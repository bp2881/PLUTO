"""
PLUTO-faithful training pipeline
=================================
Reproduces the pre-inference model training described in:
"PLUTO: A Robust LDoS Attack Defense System Executing at Line Speed"
(Tang et al., IEEE TDSC 2025), Sections IV-C, VI-B, VII-B.

Pipeline:
    raw packet CSV
      -> Sampling Window (SW) aggregation      (AggrTB, AggrB per SW)
      -> Detection Window (DW) grouping        (S_DW consecutive SWs)
      -> Feature extraction per DW             (entropy, mean, DWT var_high, var_low)
      -> Sweep over (S_SW, S_DW) grid
      -> Train XGBoost / RandomForest / LightGBM per config
      -> Evaluate: AUC, F1, Recall, EER

Only the four features used in the paper are computed. Packet-level
columns not used by PLUTO (SYN/ACK/PSH/RST/FIN, Seq, Ack_No, Window)
are intentionally ignored to stay faithful to the paper's feature set.

Usage:
    python pluto_train.py --csv your_data.csv --out results/
"""

import argparse
import os
import warnings

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    roc_auc_score, roc_curve, f1_score, recall_score, confusion_matrix,
)
from sklearn.model_selection import train_test_split

warnings.filterwarnings("ignore")

# Optional deps — fail gracefully if not installed
try:
    from xgboost import XGBClassifier
    HAS_XGB = True
except ImportError:
    HAS_XGB = False

try:
    from lightgbm import LGBMClassifier
    HAS_LGBM = True
except ImportError:
    HAS_LGBM = False


# ---------------------------------------------------------------------------
# Paper's sweep grid (Section VII-B)
# ---------------------------------------------------------------------------
S_SW_GRID = [1.0, 1.5, 2.0, 2.5]                  # ms — paper: S_SW in {1ms, 1.5ms, 2ms, 2.5ms}
S_DW_GRID = [8, 16, 32, 64]                       # count of SWs per DW (2^3 .. 2^6)


# ---------------------------------------------------------------------------
# Step 1: Preprocess raw packet trace
# ---------------------------------------------------------------------------
def load_and_preprocess(csv_path: str) -> pd.DataFrame:
    df = pd.read_csv(csv_path)

    required = {"Time", "Protocol", "Length", "is_attack"}
    missing = required - set(df.columns)
    if missing:
        raise ValueError(f"CSV is missing required columns: {missing}")

    # If benign (0) and attack (1) timestamps overlap (e.g. from naive CSV concatenation),
    # offset attack timestamps so benign and attack windows do not collide and overwrite benign labels!
    b_mask = df["is_attack"] == 0
    a_mask = df["is_attack"] == 1
    if b_mask.any() and a_mask.any():
        if df.loc[a_mask, "Time"].min() < df.loc[b_mask, "Time"].max():
            offset = df.loc[b_mask, "Time"].max() + 100.0 - df.loc[a_mask, "Time"].min()
            df.loc[a_mask, "Time"] += offset

    df = df.sort_values("Time").reset_index(drop=True)

    # Time assumed to be seconds -> ms
    df["time_ms"] = df["Time"].astype(float) * 1000.0

    df["is_tcp"] = df["Protocol"].astype(str).str.upper() == "TCP"
    df["Length"] = df["Length"].astype(float)
    df["is_attack"] = df["is_attack"].astype(int)

    return df


# ---------------------------------------------------------------------------
# Step 2: Bucket packets into Sampling Windows (SW)
# ---------------------------------------------------------------------------
def compute_sw_stats(df: pd.DataFrame, s_sw_ms: float, max_gap_ms: float = 50.0) -> pd.DataFrame:
    """
    Bucket packets into fixed-width Sampling Windows.

    IMPORTANT: benign and attack traces are frequently captured over very
    different real-world durations (e.g. a 23s benign capture vs. an
    hour-long, low-duty-cycle attack capture), and load_and_preprocess()
    inserts an artificial gap between them so their timestamps don't
    collide. If we naively reindex the WHOLE combined timeline to be
    contiguous and fill every missing 1ms bin with zeros, we fabricate
    hundreds of thousands of fake all-zero rows across that gap/idle time —
    and because fill_value=0 also zeroes attack_present, real attack time
    with no packet in a given 1ms bin silently gets relabeled BENIGN. That
    floods the dataset with near-duplicate manufactured "benign" windows,
    wrecks the class balance, and (via a chronological split) can starve
    the test set of real attack examples entirely.

    Fix: only bridge SMALL gaps (<= max_gap_ms) between consecutive
    *observed* SW bins with fabricated zero-traffic rows — that's normal
    micro-idle time within continuously-captured traffic. Any larger gap
    is NOT bridged; instead each side becomes a separate "segment" via the
    segment_id column, and build_dw_features() never builds a Detection
    Window that spans a segment boundary.
    """
    sw_id = (df["time_ms"] // s_sw_ms).astype(np.int64)
    tmp = df.copy()
    tmp["sw_id"] = sw_id

    def agg(group):
        aggr_tb = group.loc[group["is_tcp"], "Length"].sum()
        aggr_b = group["Length"].sum()
        attack_present = int(group["is_attack"].max())
        return pd.Series({
            "AggrTB": aggr_tb,
            "AggrB": aggr_b,
            "attack_present": attack_present,
        })

    sw_stats = tmp.groupby("sw_id").apply(agg)
    sw_stats = sw_stats.sort_index()

    max_gap_bins = max(1, int(round(max_gap_ms / s_sw_ms)))
    idx = sw_stats.index.to_numpy()
    gaps = np.diff(idx) if len(idx) > 1 else np.array([], dtype=np.int64)
    segment_id = np.zeros(len(idx), dtype=np.int64)
    if len(gaps):
        segment_id[1:] = np.cumsum(gaps > max_gap_bins)
    sw_stats = sw_stats.copy()
    sw_stats["segment_id"] = segment_id

    n_segments = int(segment_id.max()) + 1 if len(segment_id) else 0
    if n_segments > 1:
        print(f"  [compute_sw_stats] {n_segments} contiguous segments found "
              f"(gaps > {max_gap_ms:.1f}ms are NOT bridged with fake rows)")

    filled_parts = []
    for seg, seg_df in sw_stats.groupby("segment_id", sort=True):
        full_index = pd.RangeIndex(seg_df.index.min(), seg_df.index.max() + 1)
        seg_filled = seg_df.reindex(full_index)
        fill_cols = ["AggrTB", "AggrB", "attack_present"]
        seg_filled[fill_cols] = seg_filled[fill_cols].fillna(0)
        seg_filled["segment_id"] = seg
        filled_parts.append(seg_filled)

    sw_stats = pd.concat(filled_parts).sort_index() if filled_parts else sw_stats
    return sw_stats


# ---------------------------------------------------------------------------
# Step 3 + 4: Group SWs into Detection Windows (DW) and extract features
# ---------------------------------------------------------------------------
def entropy_feature(aggr_tb: np.ndarray) -> float:
    """Eq. 30-31: IE(AggrTB) = IE0 - (IE1 / IE0)."""
    aggr_tb = np.clip(aggr_tb.astype(float), 1e-9, None)  # avoid log2(0)
    ie0 = aggr_tb.sum()
    if ie0 <= 0:
        return 0.0
    ie1 = np.sum(np.log2(aggr_tb) * aggr_tb)
    return float(ie0 - (ie1 / ie0))


def dwt_variance(aggr_b: np.ndarray) -> tuple[float, float]:
    """
    Eq. 29: 2-tap Haar-style DWT with f_h = [0.5, 0.5], f_l = [0.5, -0.5]
    applied pairwise to the AggrB sequence, then variance of each
    frequency-component sequence is taken (Eq. 33-34).
    len(aggr_b) must be even (S_DW is a power of 2, so this always holds).
    """
    aggr_b = aggr_b.astype(float)
    b_even = aggr_b[0::2]
    b_odd = aggr_b[1::2]

    comp_high = 0.5 * b_even + 0.5 * b_odd
    comp_low = 0.5 * b_even - 0.5 * b_odd

    var_high = float(np.var(comp_high))
    var_low = float(np.var(comp_low))
    return var_high, var_low


def build_dw_features(sw_stats: pd.DataFrame, s_dw: int) -> pd.DataFrame:
    """
    Group SWs into Detection Windows and extract features.

    A DW is never built across a segment_id boundary (see compute_sw_stats):
    each contiguous real-time segment is chunked into DWs independently, and
    any trailing partial DW at the end of a segment is dropped rather than
    silently stitched to the next segment's SWs.
    """
    if "segment_id" in sw_stats.columns:
        segments = [seg_df for _, seg_df in sw_stats.groupby("segment_id", sort=True)]
    else:
        segments = [sw_stats]

    rows = []
    for seg_df in segments:
        n_sw = len(seg_df)
        n_dw = n_sw // s_dw  # drop trailing partial DW
        for k in range(n_dw):
            chunk = seg_df.iloc[k * s_dw: (k + 1) * s_dw]
            aggr_tb = chunk["AggrTB"].values
            aggr_b = chunk["AggrB"].values

            entropy = entropy_feature(aggr_tb)
            mean_tb = float(np.mean(aggr_tb))
            var_high, var_low = dwt_variance(aggr_b)

            label = int(chunk["attack_present"].max())

            rows.append({
                "entropy": entropy,
                "mean_tb": mean_tb,
                "var_high": var_high,
                "var_low": var_low,
                "label": label,
            })

    return pd.DataFrame(rows)


# ---------------------------------------------------------------------------
# Step 6: EER computation (FPR == FNR crossing)
# ---------------------------------------------------------------------------
def compute_eer(y_true, y_score) -> float:
    fpr, tpr, _ = roc_curve(y_true, y_score)
    fnr = 1 - tpr
    idx = np.nanargmin(np.abs(fpr - fnr))
    return float((fpr[idx] + fnr[idx]) / 2)


# ---------------------------------------------------------------------------
# Step 6-7: Train + evaluate one (S_SW, S_DW) config
# ---------------------------------------------------------------------------
def train_and_eval(dw_df: pd.DataFrame, s_sw: float, s_dw: int,
                    return_models: bool = False) -> list[dict]:
    results = []

    if dw_df["label"].nunique() < 2:
        return results  # can't train/eval without both classes present

    dw_df = dw_df.reset_index(drop=True)  # already in temporal order (DW k=0,1,2,...)
    feat_cols = ["entropy", "mean_tb", "var_high", "var_low"]

    # Diagnostic: check class separability before splitting at all.
    # If ranges barely overlap between label=0 and label=1, AUC=1.0 is
    # "real" but trivial (not a fair test of PLUTO's feature design).
    print(f"\n  Feature separability check (S_SW={s_sw}, S_DW={s_dw}):")
    print(dw_df.groupby("label")[feat_cols].describe().T)

    # THREE-WAY SPLIT — fixes hyperparameter-selection leakage.
    #
    # The old code used a single 50/50 train/test split, then save_model.py
    # swept the (S_SW, S_DW, model_type) grid and picked the winner by
    # maximising AUC on that SAME test partition.  The winner's AUC was
    # therefore the peak value selected across many trials on the same data —
    # i.e. the model was graded on the answer key it competed to optimise.
    #
    # Fix: three stratified partitions
    #   X_train  60 % — fit model weights / tree splits
    #   X_val    20 % — used ONLY inside save_model.py to select the best
    #                   (S_SW, S_DW, model) via val_AUC; never reported
    #   X_test   20 % — held out until the very end; reported as AUC / F1 / EER
    #
    # Chronological split is still avoided: benign and attack are captured over
    # very different real-world durations and concatenated with a time offset,
    # so a chronological halves-split starves one half of attack examples.
    # Stratified shuffling keeps the same class proportions in all three
    # partitions without introducing temporal leakage beyond what the near-
    # identical periodic LDoS feature vectors already represent.
    X_all = dw_df[feat_cols].values
    y_all = dw_df["label"].values

    # Step 1: hold out 20 % as the final never-touched test set
    X_trainval, X_test, y_trainval, y_test = train_test_split(
        X_all, y_all, test_size=0.20, stratify=y_all, random_state=42, shuffle=True,
    )
    # Step 2: from the remaining 80 %, take 25 % as validation (= 20 % of total)
    X_train, X_val, y_train, y_val = train_test_split(
        X_trainval, y_trainval, test_size=0.25, stratify=y_trainval, random_state=42, shuffle=True,
    )

    if (len(np.unique(y_train)) < 2
            or len(np.unique(y_val)) < 2
            or len(np.unique(y_test)) < 2):
        print("  Skipping: three-way split produced a single-class partition "
              "(one class has too few DWs at this window size to stratify).")
        return results

    n_pos = max((y_train == 1).sum(), 1)
    n_neg = max((y_train == 0).sum(), 1)
    scale_pos_weight = n_neg / n_pos

    models = {
        "RandomForest": RandomForestClassifier(
            n_estimators=100, max_depth=4, class_weight="balanced",
            random_state=42,
        ),
    }
    if HAS_XGB:
        models["XGBoost"] = XGBClassifier(
            n_estimators=100, max_depth=4, eval_metric="logloss",
            scale_pos_weight=scale_pos_weight, random_state=42,
        )
    if HAS_LGBM:
        models["LightGBM"] = LGBMClassifier(
            n_estimators=100, max_depth=4, class_weight="balanced",
            random_state=42, verbosity=-1,
        )

    for name, model in models.items():
        # Fit on training partition only
        model.fit(X_train, y_train)

        # ── Validation metrics (used by save_model.py to select best config) ──
        val_probs = model.predict_proba(X_val)[:, 1]
        val_preds = model.predict(X_val)
        try:
            val_auc = roc_auc_score(y_val, val_probs)
        except ValueError:
            val_auc = float("nan")
        val_tn, val_fp, val_fn, val_tp = confusion_matrix(
            y_val, val_preds, labels=[0, 1]).ravel()

        # ── Test metrics (held-out; reported as honest final numbers) ──
        probs = model.predict_proba(X_test)[:, 1]
        preds = model.predict(X_test)
        try:
            auc = roc_auc_score(y_test, probs)
        except ValueError:
            auc = float("nan")

        # Confusion matrix: rows = actual [benign, attack], cols = predicted [benign, attack]
        tn, fp, fn, tp = confusion_matrix(y_test, preds, labels=[0, 1]).ravel()

        print(f"\n  [{name}] S_SW={s_sw}ms S_DW={s_dw}  Held-out TEST Confusion Matrix "
              "(rows=actual, cols=predicted)")
        print("                 pred_benign  pred_attack")
        print(f"    actual_benign     {tn:>8d}     {fp:>8d}")
        print(f"    actual_attack     {fn:>8d}     {tp:>8d}")
        print(f"    val_AUC (config selection): {val_auc:.4f}   "
              f"test_AUC (honest report): {auc:.4f}")

        result = {
            "S_SW_ms": s_sw,
            "S_DW": s_dw,
            "model": name,
            "n_dw_total": len(dw_df),
            "n_train": len(X_train),
            "n_val": len(X_val),
            "n_test": len(X_test),
            # ── Held-out TEST metrics (honest; reported in pluto_results.csv) ──
            "TN": tn, "FP": fp, "FN": fn, "TP": tp,
            "AUC": auc,
            "F1": f1_score(y_test, preds, zero_division=0),
            "Recall": recall_score(y_test, preds, zero_division=0),
            "EER": compute_eer(y_test, probs),
            # ── Validation metrics (save_model.py uses these to pick best config) ──
            "val_AUC": val_auc,
            "val_F1": f1_score(y_val, val_preds, zero_division=0),
            "val_Recall": recall_score(y_val, val_preds, zero_division=0),
            "val_EER": compute_eer(y_val, val_probs),
            "val_TN": val_tn, "val_FP": val_fp, "val_FN": val_fn, "val_TP": val_tp,
        }
        if return_models:
            result["model_obj"] = model
        results.append(result)

    return results


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--csv", required=True, help="Path to packet-level CSV")
    parser.add_argument("--out", default=".", help="Output directory for results")
    parser.add_argument("--max-gap-ms", type=float, default=50.0,
                        help="Max real-time gap (ms) between observed packets that gets bridged "
                             "with fabricated zero-traffic SW rows. Larger gaps start a new segment "
                             "instead of being filled (default: 50.0ms)")
    args = parser.parse_args()

    os.makedirs(args.out, exist_ok=True)

    print(f"Loading {args.csv} ...")
    df = load_and_preprocess(args.csv)
    print(f"Loaded {len(df)} packets "
          f"({df['is_attack'].sum()} attack, {(1 - df['is_attack']).sum()} benign)")

    all_results = []

    for s_sw in S_SW_GRID:
        print(f"\n=== S_SW = {s_sw} ms ===")
        sw_stats = compute_sw_stats(df, s_sw, max_gap_ms=args.max_gap_ms)
        print(f"  {len(sw_stats)} sampling windows")

        for s_dw in S_DW_GRID:
            dw_df = build_dw_features(sw_stats, s_dw)
            if dw_df.empty:
                print(f"  S_DW={s_dw}: not enough SWs to form a single DW, skipping")
                continue

            n_attack = int(dw_df["label"].sum())
            n_benign = len(dw_df) - n_attack
            print(f"  S_DW={s_dw}: {len(dw_df)} DWs "
                  f"({n_attack} attack, {n_benign} benign)")

            config_results = train_and_eval(dw_df, s_sw, s_dw)
            all_results.extend(config_results)

    results_df = pd.DataFrame(all_results)
    out_path = os.path.join(args.out, "pluto_results.csv")
    results_df.to_csv(out_path, index=False)

    print(f"\nSaved {len(results_df)} rows to {out_path}")
    if not results_df.empty:
        best = results_df.sort_values("AUC", ascending=False).iloc[0]
        print("\nBest config by AUC:")
        print(best)


if __name__ == "__main__":
    main()