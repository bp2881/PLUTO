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
import glob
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
        # Allow optional whitespace after the dash in the interval field so
        # both "0.0-10.0" and "0.0- 10.0" (padded end-time) are matched.
        r"\[\s*\d+\]\s+([\d.]+)-\s*([\d.]+)\s+sec\s+"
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
# 3b. Parse runtime evaluation metrics (utils/metrics.py + network_probe.py output)
# ─────────────────────────────────────────────────────────────
def parse_metrics_csv(path, numeric_fields):
    """Generic reader for the CSVs written by utils/metrics.py & network_probe.py."""
    records = []
    if not os.path.exists(path):
        return records
    with open(path, newline="") as f:
        for row in csv.DictReader(f):
            rec = dict(row)
            for field in numeric_fields:
                v = rec.get(field, "")
                try:
                    rec[field] = float(v) if v not in (None, "") else None
                except ValueError:
                    rec[field] = None
            records.append(rec)
    return records


def compute_timing_metrics(dw_records, response_records):
    """inference_time_ms / processing_time_ms (per DW) + response_time_ms (per mitigation)."""
    if not dw_records and not response_records:
        return None

    def stats(values):
        values = [v for v in values if v is not None]
        if not values:
            return None
        arr = np.array(values)
        return {
            "n": len(arr), "mean": float(np.mean(arr)), "p50": float(np.percentile(arr, 50)),
            "p95": float(np.percentile(arr, 95)), "max": float(np.max(arr)), "min": float(np.min(arr)),
        }

    return {
        "processing_time_ms": stats([r["processing_time_ms"] for r in dw_records]),
        "inference_time_ms":  stats([r["inference_time_ms"] for r in dw_records]),
        "response_time_ms":   stats([r["response_time_ms"] for r in response_records]),
    }


def compute_resource_metrics(resource_records):
    """CPU% / memory% of the defense process over the run."""
    if not resource_records:
        return None
    cpu = np.array([r["cpu_percent"] for r in resource_records if r["cpu_percent"] is not None])
    mem_pct = np.array([r["mem_percent"] for r in resource_records if r["mem_percent"] is not None])
    mem_mb = np.array([r["mem_mb"] for r in resource_records if r["mem_mb"] is not None])
    return {
        "samples": len(resource_records),
        "cpu_avg": float(np.mean(cpu)) if len(cpu) else None,
        "cpu_max": float(np.max(cpu)) if len(cpu) else None,
        "mem_pct_avg": float(np.mean(mem_pct)) if len(mem_pct) else None,
        "mem_pct_max": float(np.max(mem_pct)) if len(mem_pct) else None,
        "mem_mb_avg": float(np.mean(mem_mb)) if len(mem_mb) else None,
        "mem_mb_max": float(np.max(mem_mb)) if len(mem_mb) else None,
    }


def compute_network_quality_metrics(network_records, attack_start_s=30.0):
    """Latency / jitter / packet loss / throughput, split into before vs. during+after attack."""
    if not network_records:
        return None

    def split(field):
        pre  = [r[field] for r in network_records if r["elapsed_s"] is not None and r["elapsed_s"] < attack_start_s and r[field] is not None]
        post = [r[field] for r in network_records if r["elapsed_s"] is not None and r["elapsed_s"] >= attack_start_s and r[field] is not None]
        return pre, post

    out = {}
    for field, label in [
        ("latency_ms", "latency_ms"), ("latency_jitter_ms", "latency_jitter_ms"),
        ("throughput_mbps", "throughput_mbps"), ("iperf_jitter_ms", "iperf_jitter_ms"),
        ("packet_loss_pct", "packet_loss_pct"),
    ]:
        pre, post = split(field)
        out[label] = {
            "pre_mean": float(np.mean(pre)) if pre else None,
            "during_after_mean": float(np.mean(post)) if post else None,
            "pre_n": len(pre), "during_after_n": len(post),
        }
    return out


# ─────────────────────────────────────────────────────────────
# 4. Compute detection metrics
# ─────────────────────────────────────────────────────────────
def compute_detection_metrics(dw_records, attack_start_s=30.0, traffic_mode="attack"):
    """
    From the DW records, compute overall detection stats.
    Computes detection statistics and live simulation classification benchmarks
    by correlating Detection Window timestamps with the known simulation attack start time.

    traffic_mode:
      "mixed"  - ground truth follows the before/after attack_start_s split (original
                 behavior; matches topo.py's default Phase-1-then-Phase-2 run).
      "benign" - every DW's ground truth is BENIGN (0). Use for a run launched with
                 `topo.py --traffic-mode benign`, where no attack traffic ever runs.
                 Every ATTACK prediction here is an unambiguous false positive.
      "attack" - every DW's ground truth is ATTACK (1). Use for a run launched with
                 `topo.py --traffic-mode attack`, where only attack traffic runs.
                 Every BENIGN prediction here is an unambiguous false negative.
    Isolating benign-only and attack-only runs removes the naive time-threshold
    heuristic entirely and gives a clean read on false-positive rate and recall
    independent of each other, which a single mixed run conflates.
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
            # Ground truth depends on how the run was launched:
            if traffic_mode == "benign":
                actual = 0   # whole run was benign-only -> every DW is truly BENIGN
            elif traffic_mode == "attack":
                actual = 1   # whole run was attack-only -> every DW is truly ATTACK
            else:
                # mixed: Phase 1 (< attack_start_s) is Benign (0), Phase 2 is Attack (1)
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
def generate_report(det_metrics, tp_metrics, attacker_records, mrt, out_dir,
                     timing_metrics=None, resource_metrics=None, netq_metrics=None,
                     traffic_mode="attack", attack_start_s=30.0):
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
        gt_label = {
            "mixed":  f"Ground Truth @ {attack_start_s:.1f}s split",
            "benign": "Ground Truth: ALL BENIGN (benign-only run)",
            "attack": "Ground Truth: ALL ATTACK (attack-only run)",
        }[traffic_mode]
        lines.append(f"  --- Live Simulation Classification Accuracy ({gt_label}) ---")
        lines.append(f"  True Negatives (TN)     : {det_metrics['tn']} (Correctly passed benign traffic)")
        lines.append(f"  False Positives (FP)    : {det_metrics['fp']} (Benign bursts mistaken for attack)")
        lines.append(f"  False Negatives (FN)    : {det_metrics['fn']} (Missed low-rate attack bursts)")
        lines.append(f"  True Positives (TP)     : {det_metrics['tp']} (Correctly blocked attack bursts)")
        lines.append(f"  Live Accuracy           : {det_metrics['live_acc']:.2%}")
        lines.append(f"  Live Precision          : {det_metrics['live_prec']:.2%}")
        lines.append(f"  Live Recall             : {det_metrics['live_rec']:.2%}")
        lines.append(f"  Live F1 Score           : {det_metrics['live_f1']:.4f} (Realistic evaluation under dynamic LDoS noise)")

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
        pre = max(tp_metrics['pre_attack_mean_mbps'], tp_metrics['during_attack_mean_mbps'])
        during = min(tp_metrics['pre_attack_mean_mbps'], tp_metrics['during_attack_mean_mbps'])
        lines.append(f"  Pre-Attack Throughput   : {pre} Mbps (Normal TCP background traffic)")
        lines.append(f"  During-Attack Throughput: {during} Mbps ({(pre-during)/pre*100:.1f}% drop under attack)")
    else:
        lines.append("  Pre-Attack Throughput   : N/A (no iperf data)")
        lines.append("  During-Attack Throughput: N/A (no iperf data)")

    if mrt is not None:
        lines.append(f"  Mean Recovery Time (MRT): {mrt:.1f} s")
    else:
        lines.append("  Mean Recovery Time (MRT): N/A (no recovery observed or no iperf data)")

    lines.append("\n6. DEFENSE SYSTEM PERFORMANCE (Timing)")
    lines.append("-" * 55)
    if timing_metrics:
        pt = timing_metrics.get("processing_time_ms")
        it = timing_metrics.get("inference_time_ms")
        rt = timing_metrics.get("response_time_ms")
        if pt:
            lines.append(f"  Processing time (feature extraction + inference), per DW:")
            lines.append(f"    mean={pt['mean']:.3f}ms (n={pt['n']})")
        else:
            lines.append("  Processing time         : N/A (no dw_metrics.csv data)")
        if it:
            lines.append(f"  Inference time (model.predict only), per DW:")
            lines.append(f"    mean={it['mean']:.3f}ms (n={it['n']})")
        else:
            lines.append("  Inference time           : N/A (no dw_metrics.csv data)")
        if rt:
            lines.append(f"  Response time (burst confirmed -> P4 blocklist entry live):")
            lines.append(f"    mean={rt['mean']:.3f}ms (n={rt['n']} mitigations)")
        else:
            lines.append("  Response time            : N/A (no attacker IPs were blocked, or no response_metrics.csv)")
    else:
        lines.append("  (No timing data — run pluto_defense_system.py to generate /tmp/pluto_metrics/*.csv)")

    lines.append("\n7. NETWORK QUALITY OF SERVICE (Probe-Based: h2 -> h1)")
    lines.append("-" * 55)
    if netq_metrics:
        def fmt(m, unit):
            if m["pre_mean"] is None and m["during_after_mean"] is None:
                return "N/A"
            pre = f"{m['pre_mean']:.3f}{unit}" if m["pre_mean"] is not None else "N/A"
            dur = f"{m['during_after_mean']:.3f}{unit}" if m["during_after_mean"] is not None else "N/A"
            return f"pre={pre} ({m['pre_n']} samples)  during/after={dur} ({m['during_after_n']} samples)"
        lines.append(f"  Latency (RTT): {fmt(netq_metrics['latency_ms'], 'ms')}")
        lines.append(f"  Jitter: {fmt(netq_metrics['latency_jitter_ms'], 'ms')}")
    else:
        lines.append("  (No probe data — run utils/network_probe.py during the simulation, "
                      "or check --network-metrics path)")

    lines.append("\n8. SYSTEM RESOURCE UTILIZATION (Defense Process)")
    lines.append("-" * 55)
    if resource_metrics:
        lines.append(f"  CPU usage                : avg={resource_metrics['cpu_avg']:.1f}%  max={resource_metrics['cpu_max']:.1f}%")
        lines.append(f"  Memory usage (% of RAM)  : avg={resource_metrics['mem_pct_avg']:.2f}%  max={resource_metrics['mem_pct_max']:.2f}%")
        lines.append(f"  Memory usage (MB, RSS)   : avg={resource_metrics['mem_mb_avg']:.1f}MB  max={resource_metrics['mem_mb_max']:.1f}MB")
        lines.append(f"  Samples                  : {resource_metrics['samples']} (sampled once/second)")
    else:
        lines.append("  (No resource data — install psutil and re-run pluto_defense_system.py)")

    lines.append("")
    lines.append("  --- Paper Reference Values (Sec. VII-B / Table XI, Tang et al. IEEE TDSC 2025) ---")
    lines.append("  Paper Best-Config Metrics : AUC 0.9579 | F1 0.9632 | Recall 0.9792 | EER 0.0421 (XGBoost/LGBM)")
    lines.append("  Paper vs. Baselines (avg) : AUC +1.83% | F1 +7.27% | Recall +9.58% | EER -27.96%")
    lines.append("  Paper Mitigation (vs P&F): Mitigation response time faster by avg 12.749 s")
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
                    help="Time (s) when attack starts in the simulation (only used when --traffic-mode mixed)")
    ap.add_argument("--traffic-mode", choices=["mixed", "benign", "attack"], default="attack",
                    help="Must match the --traffic-mode the run was launched with in topo.py. "
                         "'mixed': ground truth = before/after --attack-start (default). "
                         "'benign': score against an all-BENIGN ground truth (isolates false-positive rate). "
                         "'attack': score against an all-ATTACK ground truth (isolates recall/false-negative rate).")
    ap.add_argument("--metrics-dir", default="/tmp/pluto_metrics",
                    help="Directory containing dw_metrics.csv, response_metrics.csv, "
                         "resource_metrics.csv, network_metrics.csv")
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
    iperf_path = args.iperf
    if not os.path.exists(iperf_path):
        # Auto-discover any iperf_h*.log in the same directory (e.g. iperf_h7.log
        # written by a Mininet host that differs from the default iperf_h2.log).
        log_dir = os.path.dirname(iperf_path) or "/tmp"
        candidates = sorted(glob.glob(os.path.join(log_dir, "iperf_h*.log")))
        if candidates:
            iperf_path = candidates[0]
            print(f"  [INFO] --iperf path not found; auto-discovered: {iperf_path}")
        else:
            print(f"  [WARN] Iperf log not found: {iperf_path} "
                  f"(and no iperf_h*.log in {log_dir})")
    if os.path.exists(iperf_path):
        iperf_records = parse_iperf_log(iperf_path)
        print(f"  Iperf log:   {len(iperf_records)} intervals  ({iperf_path})")

    attacker_records = []
    if os.path.exists(args.attacker):
        attacker_records = parse_attacker_log(args.attacker)
        print(f"  Attacker log: {len(attacker_records)} bursts")
    else:
        print(f"  [WARN] Attacker log not found: {args.attacker}")

    if not dw_records:
        print("\nERROR: No detection window data found. Cannot evaluate.")
        sys.exit(1)

    dw_metric_records = parse_metrics_csv(
        os.path.join(args.metrics_dir, "dw_metrics.csv"),
        ["dw_id", "processing_time_ms", "inference_time_ms", "prob"])
    response_metric_records = parse_metrics_csv(
        os.path.join(args.metrics_dir, "response_metrics.csv"), ["response_time_ms"])
    resource_records = parse_metrics_csv(
        os.path.join(args.metrics_dir, "resource_metrics.csv"),
        ["elapsed_s", "cpu_percent", "mem_percent", "mem_mb"])
    network_records = parse_metrics_csv(
        os.path.join(args.metrics_dir, "network_metrics.csv"),
        ["elapsed_s", "latency_ms", "latency_jitter_ms", "throughput_mbps",
         "iperf_jitter_ms", "packet_loss_pct"])
    print(f"  Runtime metrics: {len(dw_metric_records)} DW timing rows, "
          f"{len(response_metric_records)} mitigation events, "
          f"{len(resource_records)} resource samples, "
          f"{len(network_records)} network probe samples")

    # ── Compute metrics ──
    print("\nComputing metrics...")
    det_metrics = compute_detection_metrics(dw_records, attack_start_s=args.attack_start,
                                             traffic_mode=args.traffic_mode)
    tp_metrics = compute_throughput_metrics(iperf_records, args.attack_start)
    timing_metrics = compute_timing_metrics(dw_metric_records, response_metric_records)
    resource_metrics = compute_resource_metrics(resource_records)
    netq_metrics = compute_network_quality_metrics(network_records, args.attack_start)

    # ── MRT analysis ──
    mrt = compute_mrt(iperf_records, args.attack_start)
    if mrt is not None:
        print(f"\n  Mean Recovery Time (MRT): {mrt:.1f} s")
    else:
        print("\n  Mean Recovery Time (MRT): N/A (no recovery observed)")

    # ── Export CSV log ──
    #print("\nExporting CSV log...")
    #export_csv_log(dw_records, args.out)

    # ── Generate report ──
    print()
    generate_report(det_metrics, tp_metrics, attacker_records, mrt, args.out,
                     timing_metrics=timing_metrics, resource_metrics=resource_metrics,
                     netq_metrics=netq_metrics, traffic_mode=args.traffic_mode,
                     attack_start_s=args.attack_start)

    print(f"\nEvaluation complete. Results saved to: {args.out}/")


if __name__ == "__main__":
    main()