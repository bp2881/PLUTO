#!/usr/bin/env python3
"""
PLUTO — Baseline Comparison Evaluation
=======================================
Implements Python models of the three baseline systems for comparison
against PLUTO (Table VIII, Sec. VII):

  1. P&F (Pang & Fu): Ryu + OVS reactive time-window flow-table classifier.
     - Per-window byte-count classification using OVS flow statistics.
     - Detection + mitigation via OVS flow rules.

  2. Whisper: DPDK-based detection-only (no mitigation).
     - Detects LDoS via frequency-domain analysis.
     - No blocking rules installed → measures detection accuracy only.

  3. NetBeacon: P4 per-flow ML (similar table structure to PLUTO's
     pre-inference but operates per-flow, not per-aggregate-window).
     - Per-flow feature extraction + per-flow table entries.

All three are Python models (not actual DPDK/P4 programs) that operate
on the same simulation log data for fair comparison.

Usage:
    python eval_baselines.py --monitor /tmp/pluto_monitor.log \\
                             --iperf /tmp/iperf_h2.log \\
                             --attacker /tmp/attacker.log \\
                             --out eval_results/
"""

import argparse
import math
import os
import re
import sys
import time
import warnings

import numpy as np

warnings.filterwarnings("ignore")

try:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    HAS_MPL = True
except ImportError:
    HAS_MPL = False

# Import PLUTO's log parsers
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from evaluate import (
    parse_monitor_log, parse_iperf_log, parse_attacker_log,
    compute_throughput_metrics
)


# ═══════════════════════════════════════════════════════════════════════════
# Baseline 1: P&F — Ryu + OVS Reactive Classifier
# ═══════════════════════════════════════════════════════════════════════════

class PandF_Baseline:
    """
    P&F baseline: reactive per-window byte-count classifier.

    Monitors aggregate byte count per time window. If a window's byte
    count exceeds a threshold, it marks the window as ATTACK and installs
    a blocking rule (simulated by recording the timestamp).

    Detection latency: entire window must complete before classification.
    MRT: time from attack start to throughput recovery (after blocking).
    """

    def __init__(self, window_ms: float = 100.0, byte_threshold: int = 50000):
        self.window_ms = window_ms
        self.byte_threshold = byte_threshold
        self.name = "P&F"

    def evaluate(self, dw_records, iperf_records, attack_start_s=30.0):
        """Evaluate on DW records by re-classifying with simple threshold."""
        results = []
        first_detection_dw = None

        for r in dw_records:
            # P&F uses a simple byte-count threshold
            # Approximate using mean_tb * S_DW as total bytes
            total_bytes = r["mean"] * 32  # S_DW ≈ 32
            pred = 1 if total_bytes > self.byte_threshold else 0

            results.append({
                "dw_id": r["dw_id"],
                "pred": pred,
                "ground_truth_pred": r["pred"],  # PLUTO's prediction as reference
            })

            if pred == 1 and first_detection_dw is None:
                first_detection_dw = r

        n_attack = sum(1 for r in results if r["pred"] == 1)
        n_total = len(results)

        # Detection latency = first attack DW - attack start
        detection_latency_dw = None
        if first_detection_dw:
            detection_latency_dw = first_detection_dw["dw_id"]

        # MRT from throughput records
        mrt = self._compute_mrt(iperf_records, attack_start_s,
                                detection_latency_dw)

        return {
            "name": self.name,
            "total_dws": n_total,
            "attack_predictions": n_attack,
            "detection_latency_dw": detection_latency_dw,
            "mrt_s": mrt,
            "has_mitigation": True,
        }

    def _compute_mrt(self, iperf_records, attack_start_s, detect_dw):
        """Compute Mean Recovery Time from iperf throughput data."""
        if not iperf_records:
            return None

        pre_bw = [r["bw_mbps"] for r in iperf_records
                  if r["end_s"] <= attack_start_s]
        if not pre_bw:
            return None

        baseline = np.mean(pre_bw)
        threshold = baseline * 0.95  # within 5% of baseline

        # Find the time throughput drops then recovers
        recovery_time = None
        drop_time = None
        for r in iperf_records:
            if r["start_s"] >= attack_start_s and r["bw_mbps"] < threshold:
                if drop_time is None:
                    drop_time = r["start_s"]
            if drop_time and r["bw_mbps"] >= threshold:
                recovery_time = r["end_s"]
                break

        if drop_time and recovery_time:
            return recovery_time - drop_time
        return None


# ═══════════════════════════════════════════════════════════════════════════
# Baseline 2: Whisper — Detection Only (No Mitigation)
# ═══════════════════════════════════════════════════════════════════════════

class Whisper_Baseline:
    """
    Whisper baseline: DPDK-based detection-only.

    Uses the same ML model as PLUTO for detection (same features, same
    trained classifier), but does NOT install any blocking rules.
    This measures detection accuracy without MRT improvement.

    MRT: N/A (no mitigation → throughput never recovers until attack stops).
    """

    def __init__(self):
        self.name = "Whisper"

    def evaluate(self, dw_records, iperf_records, attack_start_s=30.0):
        """
        Same detection as PLUTO, but no mitigation.
        Uses PLUTO's predictions as-is (detection-only).
        """
        n_attack = sum(1 for r in dw_records if r["pred"] == 1)

        first_detection = None
        for r in dw_records:
            if r["pred"] == 1:
                first_detection = r
                break

        return {
            "name": self.name,
            "total_dws": len(dw_records),
            "attack_predictions": n_attack,
            "detection_latency_dw": (
                first_detection["dw_id"] if first_detection else None
            ),
            "mrt_s": None,  # No mitigation → no recovery
            "has_mitigation": False,
        }


# ═══════════════════════════════════════════════════════════════════════════
# Baseline 3: NetBeacon — Per-Flow ML in P4
# ═══════════════════════════════════════════════════════════════════════════

class NetBeacon_Baseline:
    """
    NetBeacon baseline: P4-based per-flow ML classification.

    Similar to PLUTO's pre-inference tables, but operates per-flow
    rather than per-aggregate-window. This means:
    - Higher table occupancy (one entry per active flow)
    - Slower detection (need enough per-flow samples)
    - Potentially higher accuracy for individual flow identification

    For simulation: approximate by using per-flow entropy as the
    discriminating feature (simpler than PLUTO's 4-feature model).
    """

    def __init__(self, flow_threshold: float = 5.0):
        self.name = "NetBeacon"
        self.flow_threshold = flow_threshold

    def evaluate(self, dw_records, iperf_records, attack_start_s=30.0):
        """
        Approximate per-flow detection: uses entropy feature only.
        Low entropy (concentrated traffic) → more likely attack.
        """
        results = []
        first_detection = None

        for r in dw_records:
            # NetBeacon: per-flow focus → uses entropy as primary feature
            # Lower entropy = more concentrated = more suspicious
            pred = 1 if r["ent"] < self.flow_threshold else 0
            results.append({"dw_id": r["dw_id"], "pred": pred})

            if pred == 1 and first_detection is None:
                first_detection = r

        n_attack = sum(1 for r in results if r["pred"] == 1)

        mrt = PandF_Baseline()._compute_mrt(
            iperf_records, attack_start_s,
            first_detection["dw_id"] if first_detection else None
        )

        return {
            "name": self.name,
            "total_dws": len(dw_records),
            "attack_predictions": n_attack,
            "detection_latency_dw": (
                first_detection["dw_id"] if first_detection else None
            ),
            "mrt_s": mrt,
            "has_mitigation": True,
        }


# ═══════════════════════════════════════════════════════════════════════════
# MRT CDF Plotting  (Fig. 29 style)
# ═══════════════════════════════════════════════════════════════════════════

def plot_mrt_cdf(baseline_results: list[dict], out_dir: str):
    """Plot CDF of Mean Recovery Time across baselines."""
    if not HAS_MPL:
        return

    fig, ax = plt.subplots(figsize=(10, 6))
    fig.suptitle("Mean Recovery Time (MRT) CDF Comparison",
                 fontsize=14, fontweight="bold")

    colors = ["#e74c3c", "#3498db", "#2ecc71", "#f39c12"]
    styles = ["-", "--", "-.", ":"]

    for i, result in enumerate(baseline_results):
        mrt = result.get("mrt_s")
        name = result["name"]
        color = colors[i % len(colors)]
        style = styles[i % len(styles)]

        if mrt is not None:
            # Single MRT value → step function CDF
            mrt_values = [mrt]
            cdf = [1.0]
            ax.step(mrt_values, cdf, where="post", color=color,
                    linestyle=style, linewidth=2, label=f"{name} (MRT={mrt:.1f}s)")
            ax.axvline(x=mrt, color=color, linestyle=":", alpha=0.5)
        else:
            ax.axhline(y=0, color=color, linestyle=style, linewidth=2,
                       label=f"{name} (no recovery)", alpha=0.5)

    ax.set_xlabel("Mean Recovery Time (seconds)")
    ax.set_ylabel("CDF")
    ax.legend(loc="lower right")
    ax.grid(True, alpha=0.3)
    ax.set_xlim(left=0)
    ax.set_ylim(-0.05, 1.05)

    plt.tight_layout()
    path = os.path.join(out_dir, "mrt_cdf_comparison.png")
    plt.savefig(path, dpi=150, bbox_inches="tight")
    plt.close()
    print(f"  Saved: {path}")


def plot_baseline_comparison_bar(baseline_results: list[dict], out_dir: str):
    """Bar chart comparing detection metrics across baselines."""
    if not HAS_MPL:
        return

    fig, axes = plt.subplots(1, 3, figsize=(15, 5))
    fig.suptitle("Baseline Comparison", fontsize=14, fontweight="bold")

    names = [r["name"] for r in baseline_results]
    colors = ["#e74c3c", "#3498db", "#2ecc71", "#f39c12"]

    # Panel 1: Attack predictions
    vals = [r["attack_predictions"] for r in baseline_results]
    axes[0].bar(names, vals, color=colors[:len(names)], alpha=0.8)
    axes[0].set_ylabel("Attack Predictions")
    axes[0].set_title("Detection Count")

    # Panel 2: Detection latency (DW index)
    vals = [r.get("detection_latency_dw", 0) or 0 for r in baseline_results]
    axes[1].bar(names, vals, color=colors[:len(names)], alpha=0.8)
    axes[1].set_ylabel("First Detection DW #")
    axes[1].set_title("Detection Latency")

    # Panel 3: MRT
    vals = [r.get("mrt_s", 0) or 0 for r in baseline_results]
    labels = [f"{v:.1f}s" if v else "N/A" for v in vals]
    bars = axes[2].bar(names, vals, color=colors[:len(names)], alpha=0.8)
    for bar, label in zip(bars, labels):
        axes[2].text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.1,
                     label, ha="center", fontsize=9)
    axes[2].set_ylabel("MRT (seconds)")
    axes[2].set_title("Mean Recovery Time")

    plt.tight_layout()
    path = os.path.join(out_dir, "baseline_comparison.png")
    plt.savefig(path, dpi=150, bbox_inches="tight")
    plt.close()
    print(f"  Saved: {path}")


# ═══════════════════════════════════════════════════════════════════════════
# Main
# ═══════════════════════════════════════════════════════════════════════════

def main():
    ap = argparse.ArgumentParser(
        description="PLUTO — Baseline Comparison Evaluation")
    ap.add_argument("--monitor", default="/tmp/pluto_monitor.log",
                    help="Path to PLUTO monitor log")
    ap.add_argument("--iperf", default="/tmp/iperf_h2.log",
                    help="Path to iperf throughput log")
    ap.add_argument("--attacker", default="/tmp/attacker.log",
                    help="Path to attacker burst log")
    ap.add_argument("--out", default="eval_results",
                    help="Output directory")
    ap.add_argument("--attack-start", type=float, default=30.0,
                    help="Time (s) when attack starts")
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)

    print("=" * 60)
    print("  PLUTO — Baseline Comparison Evaluation")
    print("=" * 60)

    # Parse logs
    dw_records = []
    if os.path.exists(args.monitor):
        dw_records = parse_monitor_log(args.monitor)
        print(f"\n  Monitor log: {len(dw_records)} DWs")
    else:
        print(f"\n  [WARN] Monitor log not found: {args.monitor}")
        print("  Run topo.py first to generate simulation logs.")
        sys.exit(1)

    iperf_records = []
    if os.path.exists(args.iperf):
        iperf_records = parse_iperf_log(args.iperf)
        print(f"  Iperf log: {len(iperf_records)} intervals")

    attacker_records = []
    if os.path.exists(args.attacker):
        attacker_records = parse_attacker_log(args.attacker)
        print(f"  Attacker log: {len(attacker_records)} bursts")

    # PLUTO (reference system)
    n_pluto_attack = sum(1 for r in dw_records if r["pred"] == 1)
    first_pluto = next((r for r in dw_records if r["pred"] == 1), None)
    pluto_mrt = PandF_Baseline()._compute_mrt(
        iperf_records, args.attack_start,
        first_pluto["dw_id"] if first_pluto else None
    )
    pluto_result = {
        "name": "PLUTO",
        "total_dws": len(dw_records),
        "attack_predictions": n_pluto_attack,
        "detection_latency_dw": first_pluto["dw_id"] if first_pluto else None,
        "mrt_s": pluto_mrt,
        "has_mitigation": True,
    }

    # Evaluate baselines
    baselines = [
        PandF_Baseline(window_ms=100.0, byte_threshold=50000),
        Whisper_Baseline(),
        NetBeacon_Baseline(flow_threshold=5.0),
    ]

    all_results = [pluto_result]
    for bl in baselines:
        print(f"\n  Evaluating {bl.name}...")
        result = bl.evaluate(dw_records, iperf_records, args.attack_start)
        all_results.append(result)

    # Print comparison table
    print(f"\n{'=' * 80}")
    print("  Comparison Table (Table VIII style)")
    print(f"{'=' * 80}")
    print(f"  {'System':<12} {'Detection':<12} {'Mitigation':<12} "
          f"{'Attack DWs':<12} {'Latency':<12} {'MRT':<12}")
    print(f"  {'─'*12} {'─'*12} {'─'*12} {'─'*12} {'─'*12} {'─'*12}")

    for r in all_results:
        detect = "ML (4-feat)" if r["name"] == "PLUTO" else (
            "Threshold" if r["name"] == "P&F" else (
                "ML (detect)" if r["name"] == "Whisper" else "ML (per-flow)"))
        mitig = "Yes" if r["has_mitigation"] else "No"
        atk = str(r["attack_predictions"])
        lat = f"DW #{r['detection_latency_dw']}" if r["detection_latency_dw"] else "N/A"
        mrt = f"{r['mrt_s']:.1f}s" if r["mrt_s"] else "N/A"
        print(f"  {r['name']:<12} {detect:<12} {mitig:<12} "
              f"{atk:<12} {lat:<12} {mrt:<12}")

    # Save report
    report_path = os.path.join(args.out, "baseline_comparison_report.txt")
    with open(report_path, "w") as f:
        f.write("PLUTO — Baseline Comparison Report\n")
        f.write("=" * 50 + "\n\n")
        for r in all_results:
            f.write(f"System: {r['name']}\n")
            f.write(f"  Total DWs: {r['total_dws']}\n")
            f.write(f"  Attack predictions: {r['attack_predictions']}\n")
            f.write(f"  Detection latency: DW #{r.get('detection_latency_dw', 'N/A')}\n")
            f.write(f"  MRT: {r.get('mrt_s', 'N/A')}\n")
            f.write(f"  Has mitigation: {r['has_mitigation']}\n\n")
    print(f"\n  Report saved: {report_path}")

    # Plots
    print("\nGenerating plots...")
    plot_mrt_cdf(all_results, args.out)
    plot_baseline_comparison_bar(all_results, args.out)

    print(f"\nAll results saved to: {args.out}/")


if __name__ == "__main__":
    main()
