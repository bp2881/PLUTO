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
def compute_sw_stats(df: pd.DataFrame, s_sw_ms: float) -> pd.DataFrame:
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

    # Fill any empty SW bins (no packets arrived) with zeros, so DW
    # sequences are contiguous — the paper assumes continuous sampling.
    full_index = pd.RangeIndex(sw_stats.index.min(), sw_stats.index.max() + 1)
    sw_stats = sw_stats.reindex(full_index, fill_value=0)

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
    n_sw = len(sw_stats)
    n_dw = n_sw // s_dw  # drop trailing partial DW

    rows = []
    for k in range(n_dw):
        chunk = sw_stats.iloc[k * s_dw: (k + 1) * s_dw]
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

    # Chronological split (paper uses 1:1, but random-shuffled — since our
    # attack traffic isn't short isolated pulses, random split risks
    # near-duplicate neighboring DWs leaking across train/test).
    split_point = len(dw_df) // 2
    X_train = dw_df.iloc[:split_point][feat_cols].values
    y_train = dw_df.iloc[:split_point]["label"].values
    X_test = dw_df.iloc[split_point:][feat_cols].values
    y_test = dw_df.iloc[split_point:]["label"].values

    if len(np.unique(y_train)) < 2 or len(np.unique(y_test)) < 2:
        print("  Skipping: chronological split produced a single-class "
              "train or test set (attack traffic not spread across "
              "the whole trace at this window size).")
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
        model.fit(X_train, y_train)
        probs = model.predict_proba(X_test)[:, 1]
        preds = model.predict(X_test)

        try:
            auc = roc_auc_score(y_test, probs)
        except ValueError:
            auc = float("nan")

        # Confusion matrix: rows = actual [benign, attack], cols = predicted [benign, attack]
        tn, fp, fn, tp = confusion_matrix(y_test, preds, labels=[0, 1]).ravel()

        print(f"\n  [{name}] S_SW={s_sw}ms S_DW={s_dw}  Confusion Matrix "
              "(rows=actual, cols=predicted)")
        print("                 pred_benign  pred_attack")
        print(f"    actual_benign     {tn:>8d}     {fp:>8d}")
        print(f"    actual_attack     {fn:>8d}     {tp:>8d}")

        result = {
            "S_SW_ms": s_sw,
            "S_DW": s_dw,
            "model": name,
            "n_dw_total": len(dw_df),
            "n_train": len(X_train),
            "n_test": len(X_test),
            "TN": tn, "FP": fp, "FN": fn, "TP": tp,
            "AUC": auc,
            "F1": f1_score(y_test, preds, zero_division=0),
            "Recall": recall_score(y_test, preds, zero_division=0),
            "EER": compute_eer(y_test, probs),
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
    args = parser.parse_args()

    os.makedirs(args.out, exist_ok=True)

    print(f"Loading {args.csv} ...")
    df = load_and_preprocess(args.csv)
    print(f"Loaded {len(df)} packets "
          f"({df['is_attack'].sum()} attack, {(1 - df['is_attack']).sum()} benign)")

    all_results = []

    for s_sw in S_SW_GRID:
        print(f"\n=== S_SW = {s_sw} ms ===")
        sw_stats = compute_sw_stats(df, s_sw)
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
