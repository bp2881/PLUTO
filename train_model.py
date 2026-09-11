#!/usr/bin/env python3
"""
Step 1: Train According to Dataset
====================================
Automated training script for the PLUTO LDoS defense pre-inference model.
Defaults to '/home/pranav/Downloads/nit_internship/combined_dataset.csv' if no CSV path is specified.
Produces 'pluto_best_model.pkl' and 'pluto_best_config.json'.

Usage:
    .venv/bin/python train_model.py
    .venv/bin/python train_model.py --csv /path/to/custom_dataset.csv --s-sw 2.0 --s-dw 32
"""

import sys
import os
import argparse
import subprocess

DEFAULT_CSV_PATH = "/home/pranav/Downloads/nit_internship/combined_dataset.csv"

def main():
    parser = argparse.ArgumentParser(description="Step 1: Train PLUTO ML Model from Dataset")
    parser.add_argument("--csv", default=DEFAULT_CSV_PATH, help="Path to combined_dataset.csv")
    parser.add_argument("--out", default=".", help="Output directory for model and config")
    parser.add_argument("--s-sw", type=float, default=None, help="Specific S_SW in ms (skip grid sweep)")
    parser.add_argument("--s-dw", type=int, default=None, help="Specific S_DW count (skip grid sweep)")
    parser.add_argument("--max-gap-ms", type=float, default=50.0,
                        help="Max real-time gap (ms) bridged with fabricated zero-traffic rows "
                             "before starting a new segment (default: 50.0ms)")
    args = parser.parse_args()

    if not os.path.exists(args.csv):
        print(f"[!] ERROR: Dataset not found at {args.csv}")
        print("    Please provide a valid path using --csv <path_to_csv>")
        sys.exit(1)

    print("=" * 60)
    print("   PLUTO: STEP 1 - TRAINING MODEL FROM DATASET")
    print("=" * 60)
    print(f"[*] Target Dataset : {args.csv}")
    print(f"[*] Output Dir     : {args.out}")

    cmd = [sys.executable, "save_model.py", "--csv", args.csv, "--out", args.out,
           "--max-gap-ms", str(args.max_gap_ms)]
    if args.s_sw is not None:
        cmd.extend(["--s-sw", str(args.s_sw)])
    if args.s_dw is not None:
        cmd.extend(["--s-dw", str(args.s_dw)])

    print(f"[*] Running: {' '.join(cmd)}\n")
    res = subprocess.run(cmd)
    if res.returncode != 0:
        print("[!] Training failed.")
        sys.exit(res.returncode)

    print("\n[*] Step 1 Complete: Model and config generated successfully.")

if __name__ == "__main__":
    main()