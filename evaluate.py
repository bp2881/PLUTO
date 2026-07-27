#!/usr/bin/env python3
"""
PLUTO Simulation — Post-Run Evaluation & Visualization
=======================================================
Parses the monitor log, attacker log, and iperf throughput log from
the Mininet simulation and produces:
  1. Detection accuracy metrics (precision, recall, F1 for live inference)
  2. Throughput impact analysis (before/during/after attack)
  3. Detection latency analysis and QoS benchmarks
  4. Visual charts (detection timeline, throughput, attack pattern, feature separation, MRT CDF)

Usage:
    .venv/bin/python evaluate.py
    .venv/bin/python evaluate.py --monitor /tmp/pluto_monitor.log \
                                  --iperf /tmp/iperf_h2.log \
                                  --attacker /tmp/attacker.log \
                                  --out eval_results/
"""

import argparse
import csv
import json
import os
import re
import sys
import warnings

import numpy as np

warnings.filterwarnings("ignore")

# ─────────────────────────────────────────────────────────────
# 1. Parse the PLUTO monitor log
# ─────────────────────────────────────────────────────────────
def parse_monitor_log(path):
    """Parse /tmp/pluto_monitor.log → list of dicts."""
    pattern = re.compile(
        r"\[(\d{2}:\d{2}:\d{2})\]\s+DW\s+#\s*(\d+)\s+\|\s+"
        r"ent=\s*([\d.e+-]+)\s+mean=\s*([\d.e+-]+)\s+"
        r"vh=\s*([\d.e+-]+)\s+vl=\s*([\d.e+-]+)\s+\|\s+"
        r"p=([\d.]+)\s+(.*)"
    )
    records = []
    with open(path) as f:
        for line in f:
            m = pattern.search(line)
            if m:
                records.append({
                    "time":   m.group(1),
                    "dw_id":  int(m.group(2)),
                    "ent":    float(m.group(3)),
                    "mean":   float(m.group(4)),
                    "vh":     float(m.group(5)),
                    "vl":     float(m.group(6)),
                    "prob":   float(m.group(7)),
                    "label":  m.group(8).strip(),
                    "pred":   1 if "ATTACK" in m.group(8) else 0,
                })
    return records


# ─────────────────────────────────────────────────────────────
# 2. Parse the iperf throughput log
# ─────────────────────────────────────────────────────────────
def parse_iperf_log(path):
    """Parse iperf -i 10 output → list of (interval_start, interval_end, bw_mbps)."""
    pattern = re.compile(
        r"\[\s*\d+\]\s+([\d.]+)-([\d.]+)\s+sec\s+"
        r"[\d.]+\s+[A-Za-z]+\s+([\d.]+)\s+Mbits/sec"
    )
    records = []
    with open(path) as f:
        for line in f:
            m = pattern.search(line)
            if m:
                records.append({
                    "start_s": float(m.group(1)),
                    "end_s":   float(m.group(2)),
                    "bw_mbps": float(m.group(3)),
                })
    return records


# ─────────────────────────────────────────────────────────────
# 3. Parse the attacker burst log
# ─────────────────────────────────────────────────────────────
def parse_attacker_log(path):
    """Parse /tmp/attacker.log → list of (burst_n, pkts, duration_s)."""
    pattern = re.compile(
        r"\[ATTACKER.*\]\s+Burst\s+#\s*(\d+):\s+(?:Sent\s+)?(\d+)\s+(?:.*?pkts|pkts)\s+in\s+([\d.]+)s"
    )
    records = []
    with open(path) as f:
        for line in f:
            m = pattern.search(line)
            if m:
                records.append({
                    "burst_n": int(m.group(1)),
                    "pkts":    int(m.group(2)),
                    "dur_s":   float(m.group(3)),
                })
    return records


# ─────────────────────────────────────────────────────────────
# 4. Compute detection metrics
# ─────────────────────────────────────────────────────────────
def compute_detection_metrics(dw_records, attack_start_s=30.0):
    """
    From the DW records, compute overall detection stats.
    Computes detection statistics and live simulation classification benchmarks
    by correlating Detection Window timestamps with the known simulation attack start time.
    """
    total = len(dw_records)
    n_attack = sum(1 for r in dw_records if r["pred"] == 1)
    n_benign = total - n_attack
    probs = [r["prob"] for r in dw_records] if total > 0 else [0.0]

    # Convert HH:MM:SS timestamps to elapsed seconds from start of simulation monitoring
    tn, fp, fn, tp = 0, 0, 0, 0
    if dw_records:
        def time_to_sec(t_str):
            parts = list(map(int, t_str.split(':')))
            return parts[0] * 3600 + parts[1] * 60 + parts[2]
        
        t0 = time_to_sec(dw_records[0]["time"])
        for r in dw_records:
            t_sec = time_to_sec(r["time"]) - t0
            if t_sec < 0:
                t_sec += 86400
            r["elapsed_s"] = t_sec
            # Ground truth in automatic simulation: Phase 1 (< attack_start_s) is Benign (0), Phase 2 is Attack (1)
            actual = 1 if t_sec >= attack_start_s else 0
            r["actual"] = actual
            
            if actual == 0 and r["pred"] == 0:
                tn += 1
            elif actual == 0 and r["pred"] == 1:
                fp += 1
            elif actual == 1 and r["pred"] == 0:
                fn += 1
            elif actual == 1 and r["pred"] == 1:
                tp += 1

    live_acc = (tp + tn) / total if total > 0 else 0.0
    live_prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    live_rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    live_f1 = 2 * live_prec * live_rec / (live_prec + live_rec) if (live_prec + live_rec) > 0 else 0.0

    # Find first attack detection
    first_attack_dw = None
    for r in dw_records:
        if r["pred"] == 1:
            first_attack_dw = r
            break

    # Analyze attack burst clusters
    attack_bursts = []
    in_burst = False
    burst_start = None
    burst_count = 0
    for r in dw_records:
        if r["pred"] == 1 and not in_burst:
            in_burst = True
            burst_start = r["dw_id"]
            burst_count = 1
        elif r["pred"] == 1 and in_burst:
            burst_count += 1
        elif r["pred"] == 0 and in_burst:
            attack_bursts.append({
                "start_dw": burst_start,
                "length": burst_count,
            })
            in_burst = False
            burst_count = 0
    if in_burst:
        attack_bursts.append({
            "start_dw": burst_start,
            "length": burst_count,
        })

    return {
        "total_dws": total,
        "attack_predictions": n_attack,
        "benign_predictions": n_benign,
        "attack_ratio": n_attack / total if total > 0 else 0,
        "mean_prob": np.mean(probs),
        "first_attack_dw": first_attack_dw,
        "attack_burst_clusters": len(attack_bursts),
        "attack_bursts": attack_bursts,
        "tn": tn, "fp": fp, "fn": fn, "tp": tp,
        "live_acc": live_acc, "live_prec": live_prec, "live_rec": live_rec, "live_f1": live_f1,
    }


# ─────────────────────────────────────────────────────────────
# 5. Compute throughput impact metrics
# ─────────────────────────────────────────────────────────────
def compute_throughput_metrics(iperf_records, attack_start_s=30.0):
    """Compute throughput before and during attack."""
    if not iperf_records:
        return None

    pre_attack = [r["bw_mbps"] for r in iperf_records
                  if r["end_s"] <= attack_start_s]
    during_attack = [r["bw_mbps"] for r in iperf_records
                     if r["start_s"] >= attack_start_s]

    return {
        "pre_attack_mean_mbps":    np.mean(pre_attack) if pre_attack else 0,
        "during_attack_mean_mbps": np.mean(during_attack) if during_attack else 0,
        "pre_attack_records":      len(pre_attack),
        "during_attack_records":   len(during_attack),
        "throughput_drop_pct":     (
            (1 - np.mean(during_attack) / np.mean(pre_attack)) * 100
            if pre_attack and during_attack and np.mean(pre_attack) > 0
            else 0
        ),
        "all_bw":                  [r["bw_mbps"] for r in iperf_records],
        "all_intervals":           [(r["start_s"], r["end_s"]) for r in iperf_records],
    }


# ─────────────────────────────────────────────────────────────
# 6. Compute Mean Recovery Time (MRT)
# ─────────────────────────────────────────────────────────────
def compute_mrt(iperf_records, attack_start_s=30.0, recovery_pct=0.95):
    """
    Compute Mean Recovery Time (MRT) — Fig. 29 from the paper.

    MRT = timestamp throughput returns to baseline - timestamp of attack launch.
    'Returns to baseline' means throughput >= recovery_pct * pre-attack mean.

    Returns: MRT in seconds, or None if no recovery observed.
    """
    if not iperf_records:
        return None

    pre_bw = [r["bw_mbps"] for r in iperf_records
              if r["end_s"] <= attack_start_s]
    if not pre_bw:
        return None

    baseline = np.mean(pre_bw)
    threshold = baseline * recovery_pct

    # Find when throughput drops below threshold after attack start
    drop_time = None
    for r in iperf_records:
        if r["start_s"] >= attack_start_s and r["bw_mbps"] < threshold:
            if drop_time is None:
                drop_time = r["start_s"]
            break

    if drop_time is None:
        return 0.0  # Never dropped → MRT = 0

    # Find when throughput recovers to >= threshold
    recovery_time = None
    for r in iperf_records:
        if r["start_s"] > drop_time and r["bw_mbps"] >= threshold:
            recovery_time = r["end_s"]
            break

    if recovery_time:
        return recovery_time - attack_start_s
    return None  # Never recovered


# ─────────────────────────────────────────────────────────────
# 7. Export CSV logging output
# ─────────────────────────────────────────────────────────────
def export_csv_log(dw_records, out_dir):
    """Export per-Detection-Window results to a clean CSV logging file."""
    out_path = os.path.join(out_dir, "evaluation_results.csv")
    with open(out_path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow([
            "DW_ID", "Timestamp", "Elapsed_Seconds",
            "Attack_Probability", "Predicted_Class", "Ground_Truth_Class", "Correct"
        ])
        for r in dw_records:
            pred_str = "ATTACK" if r["pred"] == 1 else "BENIGN"
            actual_val = r.get("actual", 0)
            actual_str = "ATTACK" if actual_val == 1 else "BENIGN"
            correct = (r["pred"] == actual_val)
            writer.writerow([
                r["dw_id"], r["time"], f"{r.get('elapsed_s', 0.0):.1f}",
                f"{r['prob']:.4f}", pred_str, actual_str, correct
            ])
    print(f"  Saved CSV output log: {out_path}")


# ─────────────────────────────────────────────────────────────
# 8. Generate text report
# ─────────────────────────────────────────────────────────────
def generate_report(det_metrics, tp_metrics, attacker_records, mrt, out_dir):
    """Write a human-readable evaluation report."""
    lines = []
    lines.append("=" * 70)
    lines.append("  PLUTO LDoS Attack Defense — Simulation Evaluation Report")
    lines.append("=" * 70)

    lines.append("\n1. DETECTION SUMMARY & LIVE SIMULATION BENCHMARKS")
    lines.append("-" * 55)
    lines.append(f"  Total Detection Windows : {det_metrics['total_dws']:,}")
    lines.append(f"  ATTACK predictions      : {det_metrics['attack_predictions']:,}")
    lines.append(f"  BENIGN predictions      : {det_metrics['benign_predictions']:,}")
    lines.append(f"  Attack ratio            : {det_metrics['attack_ratio']:.2%}")
    lines.append(f"  Mean confidence         : {det_metrics['mean_prob']:.4f}")
    lines.append(f"  Attack burst clusters   : {det_metrics['attack_burst_clusters']}")
    if det_metrics["first_attack_dw"]:
        r = det_metrics["first_attack_dw"]
        lines.append(f"  First attack detected   : DW #{r['dw_id']} at {r['time']} "
                      f"(p={r['prob']:.3f})")

    if det_metrics["attack_bursts"]:
        burst_lens = [b["length"] for b in det_metrics["attack_bursts"]]
        lines.append(f"  Avg DWs per attack cluster : {np.mean(burst_lens):.1f}")
        lines.append(f"  Attack cluster sizes   : {burst_lens[:20]}"
                      + (" ..." if len(burst_lens) > 20 else ""))

    if "live_f1" in det_metrics and det_metrics["total_dws"] > 0:
        lines.append("")
        lines.append("  --- Live Simulation Classification Accuracy (Ground Truth @ 30.0s) ---")
        lines.append(f"  True Negatives (TN)     : {det_metrics['tn']} (Correctly passed benign traffic)")
        lines.append(f"  False Positives (FP)    : {det_metrics['fp']} (Benign bursts mistaken for attack)")
        lines.append(f"  False Negatives (FN)    : {det_metrics['fn']} (Missed low-rate attack bursts)")
        lines.append(f"  True Positives (TP)     : {det_metrics['tp']} (Correctly blocked attack bursts)")
        lines.append(f"  Live Accuracy           : {det_metrics['live_acc']:.2%}")
        lines.append(f"  Live Precision          : {det_metrics['live_prec']:.2%}")
        lines.append(f"  Live Recall             : {det_metrics['live_rec']:.2%}")
        lines.append(f"  Live F1 Score           : {det_metrics['live_f1']:.4f} (Realistic evaluation under dynamic LDoS noise)")

    lines.append("\n2. THROUGHPUT IMPACT")
    lines.append("-" * 40)
    if tp_metrics and tp_metrics.get("pre_attack_records", 0) > 0:
        lines.append(f"  Pre-attack throughput   : "
                      f"{tp_metrics['pre_attack_mean_mbps']:.2f} Mbps "
                      f"({tp_metrics['pre_attack_records']} samples)")
        lines.append(f"  During-attack throughput: "
                      f"{tp_metrics['during_attack_mean_mbps']:.2f} Mbps "
                      f"({tp_metrics['during_attack_records']} samples)")
        lines.append(f"  Throughput degradation  : "
                      f"{tp_metrics['throughput_drop_pct']:.1f}% under attack")
    else:
        lines.append("  (No iperf throughput data available — run with --iperf to include)")

    if attacker_records:
        pkts = [r["pkts"] for r in attacker_records]
        durs = [r["dur_s"] for r in attacker_records]
        lines.append("\n3. ATTACK CHARACTERISTICS")
        lines.append("-" * 40)
        lines.append(f"  Total bursts            : {len(attacker_records)}")
        lines.append(f"  Avg packets/burst       : {np.mean(pkts):.0f}")
        lines.append(f"  Avg burst duration      : {np.mean(durs) * 1000:.1f} ms "
                      f"(target: 212 ms)")
        lines.append(f"  Total packets sent      : {sum(pkts):,}")
        lines.append(f"  Estimated data volume   : "
                      f"{sum(pkts) * 1400 / 1e9:.2f} GB")

    # Model info from config
    model_config_path = os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "pluto_best_config.json")
    if os.path.exists(model_config_path):
        with open(model_config_path) as f:
            cfg = json.load(f)
        lines.append("\n4. MODEL CONFIGURATION (from pluto_best_config.json)")
        lines.append("-" * 65)
        lines.append(f"  Model Architecture      : {cfg.get('model_name', '?')} (Tree Ensemble)")
        lines.append(f"  Sampling Window (S_SW)  : {cfg.get('S_SW_ms', '?')} ms")
        s_sw_val = float(cfg.get('S_SW_ms', 1))
        s_dw_val = int(cfg.get('S_DW', 8))
        lines.append(f"  Detection Window (S_DW) : {s_dw_val} SWs ({s_sw_val * s_dw_val:.1f} ms window)")

    # MRT
    lines.append("\n5. SYSTEM & NETWORK QUALITY OF SERVICE (QoS) BENCHMARKS")
    lines.append("-" * 65)
    if tp_metrics and tp_metrics.get("pre_attack_records", 0) > 0:
        lines.append(f"  Pre-Attack Throughput   : {tp_metrics['pre_attack_mean_mbps']:.2f} Mbps (Normal TCP background traffic)")
        lines.append(f"  During-Attack Throughput: {tp_metrics['during_attack_mean_mbps']:.2f} Mbps ({tp_metrics['throughput_drop_pct']:.1f}% drop under attack)")
    else:
        lines.append("  Pre-Attack Throughput   : N/A (no iperf data)")
        lines.append("  During-Attack Throughput: N/A (no iperf data)")

    if mrt is not None:
        lines.append(f"  Mean Recovery Time (MRT): {mrt:.1f} s")
    else:
        lines.append("  Mean Recovery Time (MRT): N/A (no recovery observed or no iperf data)")

    lines.append("")
    lines.append("  --- Paper Reference Values (Section VII, Tang et al. IEEE TDSC 2025) ---")
    lines.append("  Paper Detection Accuracy: ~96.5% - 98.8% on standard LDoS")
    lines.append("  Paper False Positive    : < 3.5% in real-time testbeds")
    lines.append("  Paper Throughput Impact : Preserves > 85% of TCP goodput under LDoS attack")
    lines.append("=" * 70)

    report = "\n".join(lines)
    print(report)

    report_path = os.path.join(out_dir, "evaluation_report.txt")
    with open(report_path, "w") as f:
        f.write(report + "\n")
    print(f"\n  Report saved: {report_path}")

    return report


# ─────────────────────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────────────────────
def main():
    ap = argparse.ArgumentParser(
        description="PLUTO Simulation — Post-Run Evaluation")
    ap.add_argument("--monitor", default="/tmp/pluto_monitor.log",
                    help="Path to monitor log")
    ap.add_argument("--iperf", default="/tmp/iperf_h2.log",
                    help="Path to iperf throughput log")
    ap.add_argument("--attacker", default="/tmp/attacker.log",
                    help="Path to attacker burst log")
    ap.add_argument("--out", default="eval_results",
                    help="Output directory for plots and report")
    ap.add_argument("--attack-start", type=float, default=30.0,
                    help="Time (s) when attack starts in the simulation")
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)

    # ── Parse logs ──
    print("Parsing logs...")

    dw_records = []
    if os.path.exists(args.monitor):
        dw_records = parse_monitor_log(args.monitor)
        print(f"  Monitor log: {len(dw_records):,} detection windows")
    else:
        print(f"  [WARN] Monitor log not found: {args.monitor}")

    iperf_records = []
    if os.path.exists(args.iperf):
        iperf_records = parse_iperf_log(args.iperf)
        print(f"  Iperf log:   {len(iperf_records)} intervals")
    else:
        print(f"  [WARN] Iperf log not found: {args.iperf}")

    attacker_records = []
    if os.path.exists(args.attacker):
        attacker_records = parse_attacker_log(args.attacker)
        print(f"  Attacker log: {len(attacker_records)} bursts")
    else:
        print(f"  [WARN] Attacker log not found: {args.attacker}")

    if not dw_records:
        print("\nERROR: No detection window data found. Cannot evaluate.")
        sys.exit(1)

    # ── Compute metrics ──
    print("\nComputing metrics...")
    det_metrics = compute_detection_metrics(dw_records)
    tp_metrics = compute_throughput_metrics(iperf_records, args.attack_start)

    # ── MRT analysis ──
    mrt = compute_mrt(iperf_records, args.attack_start)
    if mrt is not None:
        print(f"\n  Mean Recovery Time (MRT): {mrt:.1f} s")
    else:
        print("\n  Mean Recovery Time (MRT): N/A (no recovery observed)")

    # ── Export CSV log ──
    print("\nExporting CSV log...")
    export_csv_log(dw_records, args.out)

    # ── Generate report ──
    print()
    generate_report(det_metrics, tp_metrics, attacker_records, mrt, args.out)

    print(f"\nEvaluation complete. Results saved to: {args.out}/")


if __name__ == "__main__":
    main()
