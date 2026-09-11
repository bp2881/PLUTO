#!/usr/bin/env python3
"""
PLUTO training-data diagnostic
===============================
Run this against your raw packet-level CSV (the one you pass to
train_model.py / save_model.py as --csv) BEFORE retraining. It answers the
questions needed to explain why Attack_Probability collapses to a single
repeated value (e.g. 0.8590) for attack windows, and whether the reported
accuracy is real or an artifact of the train/test split + near-duplicate
attack windows.

Usage:
    python3 diagnose_training_data.py --csv /path/to/combined_dataset.csv \
        [--s-sw 1.0] [--s-dw 8] --out /tmp/pluto_diag

Requires ml_train.py to be importable (run from the PLUTO/ directory, or
pass --pluto-dir /path/to/PLUTO).
"""
import argparse
import os
import sys

import numpy as np
import pandas as pd


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", required=True, help="Path to raw packet-level training CSV")
    ap.add_argument("--pluto-dir", default=".", help="Path to the PLUTO project dir (contains ml_train.py)")
    ap.add_argument("--s-sw", type=float, default=1.0, help="S_SW in ms to inspect (default: paper's best, 1.0ms)")
    ap.add_argument("--s-dw", type=int, default=8, help="S_DW count to inspect (default: paper's best, 8)")
    ap.add_argument("--max-gap-ms", type=float, default=50.0,
                     help="Max real-time gap (ms) bridged with fabricated zero-traffic rows "
                          "before starting a new segment (must match ml_train.py's fixed default)")
    ap.add_argument("--out", default="/tmp/pluto_diag", help="Output dir for the two CSVs this writes")
    args = ap.parse_args()

    sys.path.insert(0, os.path.abspath(args.pluto_dir))
    from ml_train import load_and_preprocess, compute_sw_stats, build_dw_features  # noqa: E402

    os.makedirs(args.out, exist_ok=True)
    pd.set_option("display.width", 160)
    pd.set_option("display.max_columns", 20)

    def h(title):
        print("\n" + "=" * 78)
        print(title)
        print("=" * 78)

    # ── 1. Raw schema & row counts ──────────────────────────────────────
    h("1. RAW CSV — shape, dtypes, class balance")
    raw = pd.read_csv(args.csv)
    print("shape:", raw.shape)
    print(raw.dtypes)
    print("\nis_attack value_counts:")
    print(raw["is_attack"].value_counts())

    # ── 2. Preprocessed (sorted, offset, typed) ─────────────────────────
    h("2. AFTER load_and_preprocess() — Time range & resolution per class")
    df = load_and_preprocess(args.csv)
    for label, g in df.groupby("is_attack"):
        span = g["time_ms"].max() - g["time_ms"].min()
        print(f"is_attack={label}: n={len(g):,}  time_ms range=[{g['time_ms'].min():.1f}, "
              f"{g['time_ms'].max():.1f}]  span={span:.1f}ms  unique_timestamps={g['Time'].nunique():,}")

    # ── 3. Packet Length distribution per class ─────────────────────────
    h("3. Packet Length distribution per class (are attack packets near-identical size?)")
    print(df.groupby("is_attack")["Length"].describe())
    print("\nunique Length values per class:")
    print(df.groupby("is_attack")["Length"].nunique())
    print("\nTop 10 most common Length values, attack rows only:")
    print(df.loc[df["is_attack"] == 1, "Length"].value_counts().head(10))
    print("\nTop 10 most common Length values, benign rows only:")
    print(df.loc[df["is_attack"] == 0, "Length"].value_counts().head(10))

    # ── 4. Protocol mix per class ────────────────────────────────────────
    h("4. Protocol distribution per class")
    print(df.groupby("is_attack")["Protocol"].value_counts())

    # ── 5. Build the DW feature table at the chosen (S_SW, S_DW) ────────
    h(f"5. Derived DW features @ S_SW={args.s_sw}ms, S_DW={args.s_dw}, max_gap_ms={args.max_gap_ms}")
    sw_stats = compute_sw_stats(df, args.s_sw, max_gap_ms=args.max_gap_ms)
    dw = build_dw_features(sw_stats, args.s_dw)
    print("total DWs:", len(dw))
    print(dw["label"].value_counts())
    feat_cols = ["entropy", "mean_tb", "var_high", "var_low"]

    print("\nPer-class feature summary:")
    print(dw.groupby("label")[feat_cols].describe().T)

    print("\nUnique feature-vector count per class (rounded to 6 decimals):")
    dw_r = dw.copy()
    for c in feat_cols:
        dw_r[c] = dw_r[c].round(6)
    for label, g in dw_r.groupby("label"):
        n_unique = g.drop_duplicates(subset=feat_cols).shape[0]
        print(f"  label={label}: {len(g):,} rows -> {n_unique:,} unique feature vectors "
              f"({100 * n_unique / len(g):.1f}% unique)")

    dup_count = dw_r.duplicated(subset=feat_cols).sum()
    print(f"\nExact duplicate feature rows (any class, rounded to 6dp): {dup_count:,} / {len(dw_r):,}")

    # ── 6. Three-way split sanity check (mirrors fixed ml_train.py) ──────────
    h("6. What the three-way 60/20/20 split actually contains (train/val/test)")
    from sklearn.model_selection import train_test_split
    y_all = dw["label"].values
    if len(np.unique(y_all)) < 2:
        print("Only one class present at this (S_SW, S_DW) -- cannot split/stratify.")
    else:
        X_tv, X_test, y_tv, y_test = train_test_split(
            dw[feat_cols].values, y_all, test_size=0.20, stratify=y_all,
            random_state=42, shuffle=True,
        )
        X_tr, X_val, y_train, y_val = train_test_split(
            X_tv, y_tv, test_size=0.25, stratify=y_tv,
            random_state=42, shuffle=True,
        )
        print(f"train (60%): n={len(y_train)}  benign={int((y_train == 0).sum())}  "
              f"attack={int((y_train == 1).sum())}")
        print(f"val   (20%): n={len(y_val)}   benign={int((y_val == 0).sum())}  "
              f"attack={int((y_val == 1).sum())}  ← config selection only")
        print(f"test  (20%): n={len(y_test)}   benign={int((y_test == 0).sum())}  "
              f"attack={int((y_test == 1).sum())}  ← final honest report")

    # ── 7. Save artifacts for inspection ─────────────────────────────────
    dw_path = os.path.join(args.out, "dw_features.csv")
    dw.to_csv(dw_path, index=False)
    print(f"\nSaved full DW feature table -> {dw_path}")

    print("\nDone. Please share this console output (or the file above) back.")


if __name__ == "__main__":
    main()