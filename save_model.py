#!/usr/bin/env python3
"""
Export the best PLUTO pre-inference model as a .pkl file.
===========================================================
Delegates training to ml_train.train_and_eval() to avoid code duplication.
Trains models across the paper's (S_SW, S_DW) grid and saves the one
with the highest AUC, together with its window configuration.

Usage:
    # Full sweep (slow on large datasets):
    python save_model.py --csv combined_dataset.csv

    # Specific config (fast — use after you already know the best S_SW/S_DW):
    python save_model.py --csv combined_dataset.csv --s-sw 2.0 --s-dw 32
"""

import sys
import os
import json
import argparse
import warnings

import joblib
import numpy as np
import pandas as pd

# Ensure ml_train.py is importable from the same directory
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from ml_train import (
    load_and_preprocess,
    compute_sw_stats,
    build_dw_features,
    train_and_eval,
    S_SW_GRID,
    S_DW_GRID,
)

warnings.filterwarnings("ignore")


# ---------------------------------------------------------------------------
# Train one (S_SW, S_DW) config and return results *with* model objects
# ---------------------------------------------------------------------------
def train_config(dw_df: pd.DataFrame, s_sw: float, s_dw: int) -> list[dict]:
    """
    Train all available model types for one (S_SW, S_DW) configuration.
    Delegates to ml_train.train_and_eval() with return_models=True.
    """
    results = train_and_eval(dw_df, s_sw, s_dw, return_models=True)
    # Remap key names for compatibility with the selection logic below
    for r in results:
        r["name"] = r.pop("model")       # 'model' -> 'name' (string)
        r["model"] = r.pop("model_obj")  # 'model_obj' -> 'model' (fitted object)
    return results


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(
        description="Train and export the best PLUTO pre-inference model")
    ap.add_argument("--csv", required=True,
                    help="Path to packet-level CSV (e.g. combined_dataset.csv)")
    ap.add_argument("--out", default=".",
                    help="Output directory for .pkl and .json")
    ap.add_argument("--s-sw", type=float, default=None,
                    help="Use a specific S_SW value (skip full grid sweep)")
    ap.add_argument("--s-dw", type=int, default=None,
                    help="Use a specific S_DW value (skip full grid sweep)")
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)

    print(f"Loading {args.csv} ...")
    df = load_and_preprocess(args.csv)
    print(f"  {len(df):,} packets  "
          f"({int(df['is_attack'].sum()):,} attack, "
          f"{int((1 - df['is_attack']).sum()):,} benign)")

    # Determine sweep grid
    sw_grid = [args.s_sw] if args.s_sw else S_SW_GRID
    dw_grid = [args.s_dw] if args.s_dw else S_DW_GRID

    all_results = []

    for s_sw in sw_grid:
        print(f"\n=== S_SW = {s_sw} ms ===")
        sw_stats = compute_sw_stats(df, s_sw)
        print(f"  {len(sw_stats):,} sampling windows")

        for s_dw in dw_grid:
            dw_df = build_dw_features(sw_stats, s_dw)
            if dw_df.empty:
                print(f"  S_DW={s_dw}: not enough SWs to form a DW, skipping")
                continue

            n_atk = int(dw_df["label"].sum())
            print(f"  S_DW={s_dw}: {len(dw_df):,} DWs "
                  f"({n_atk:,} attack, {len(dw_df) - n_atk:,} benign)")

            all_results.extend(train_config(dw_df, s_sw, s_dw))

    if not all_results:
        print("\nERROR: No valid configurations found.")
        sys.exit(1)

    # Pick best by AUC
    best = max(all_results,
               key=lambda r: r["AUC"] if not np.isnan(r["AUC"]) else -1)

    # Save model
    model_path = os.path.join(args.out, "pluto_best_model.pkl")
    joblib.dump(best["model"], model_path)

    # Save config so topo.py knows the correct S_SW / S_DW
    config = {
        "S_SW_ms":    best["S_SW_ms"],
        "S_DW":       int(best["S_DW"]),
        "model_name": best["name"],
        "AUC":        float(best["AUC"]),
        "F1":         float(best["F1"]),
        "Recall":     float(best["Recall"]),
        "EER":        float(best["EER"]),
    }
    config_path = os.path.join(args.out, "pluto_best_config.json")
    with open(config_path, "w") as f:
        json.dump(config, f, indent=2)

    print(f"\n{'=' * 60}")
    print(f"Best model: {best['name']}  "
          f"(S_SW={best['S_SW_ms']}ms, S_DW={best['S_DW']})")
    print(f"  AUC={best['AUC']:.4f}  F1={best['F1']:.4f}  "
          f"Recall={best['Recall']:.4f}  EER={best['EER']:.4f}")
    print(f"  Confusion: TN={best['TN']}  FP={best['FP']}  "
          f"FN={best['FN']}  TP={best['TP']}")
    print(f"\nSaved model  → {model_path}")
    print(f"Saved config → {config_path}")


if __name__ == "__main__":
    main()
