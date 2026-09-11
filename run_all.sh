#!/usr/bin/env bash
#
# run_eval_loop.sh
#
# Sweeps over N attack-parameter configs (4 parallel arrays: T, t, R_pps,
# R_mbps). For each config i, runs the PLUTO LDoS attack/eval pipeline
# RUNS_PER_CONFIG times, cleaning mininet state before every run, auto-
# exiting the Mininet CLI, and appending selected metrics from each
# evaluation_report.txt into a CSV file dedicated to that config.
#
# Usage:
#   chmod +x run_eval_loop.sh
#   ./run_eval_loop.sh
#
set -uo pipefail

PYTHON_BIN="/home/pranav/.pyenv/versions/3.10.20/bin/python"
REPORT_FILE="./eval_results/evaluation_report.txt"
RUNS_PER_CONFIG=10

# ── Parallel config arrays ─────────────────────────────────────────────
# Index i across all four arrays defines "config i".
# Fill these in with as many entries as you like — the arrays just need
# to all be the same length.
ATTACK_T_S_LIST=(1.5 2.0 2.0 2.0 2.0)          # Attack cycle / period T (seconds)
ATTACK_t_S_LIST=(0.3 0.1 0.2 0.3 0.1)          # Burst duration t (seconds)
ATTACK_R_PPS_LIST=(8924.6 2231.15 4462.3 6693.45 8924.6)   # Attack rate R (packets/sec)
ATTACK_R_MBPS_LIST=(100 25 50 75 100)         # Attack rate R (Mbps) — for labelling only

NUM_CONFIGS=${#ATTACK_T_S_LIST[@]}

# Sanity check: all four arrays must be the same length.
for arr_name in ATTACK_t_S_LIST ATTACK_R_PPS_LIST ATTACK_R_MBPS_LIST; do
    declare -n arr_ref="$arr_name"
    if [ "${#arr_ref[@]}" -ne "$NUM_CONFIGS" ]; then
        echo "[!] Config array length mismatch: ATTACK_T_S_LIST has $NUM_CONFIGS entries, $arr_name has ${#arr_ref[@]}." >&2
        exit 1
    fi
done

mkdir -p ./eval_results

# CSV header (shared across all per-config files)
HEADER="run,timestamp,attack_cycle_T_s,attack_duration_t_s,attack_rate_R_mbps,attack_rate_R_pps,total_detection_windows,attack_predictions,benign_predictions,attack_ratio,mean_confidence,attack_burst_clusters,first_attack_detected,avg_dws_per_cluster,attack_cluster_sizes,TN,FP,FN,TP,live_accuracy,live_precision,live_recall,live_f1,pre_attack_throughput_mbps,during_attack_throughput_mbps,response_time_mean_ms,processing_time_mean_ms,inference_time_mean_ms,latency_rtt_pre_ms,latency_rtt_during_ms,jitter_pre_ms,jitter_during_ms,cpu_avg_pct,mem_avg_pct,mem_avg_mb"

# Extracts the first regex capture group from the report, or "NA" if not found.
# Strips thousands-separator commas so values like "1,234" become "1234" and
# don't corrupt CSV column alignment.
# Always reads with sudo since the file is written by a root process.
extract() {
    local pattern="$1"
    local val
    val=$(sudo grep -oP "$pattern" "$REPORT_FILE" 2>/dev/null | head -n1)
    val="${val//,/}"          # strip thousands separators
    if [ -z "$val" ]; then
        echo "NA"
    else
        echo "$val"
    fi
}

for ((c = 0; c < NUM_CONFIGS; c++)); do
    ATTACK_T_S="${ATTACK_T_S_LIST[$c]}"
    ATTACK_t_S="${ATTACK_t_S_LIST[$c]}"
    ATTACK_R_PPS="${ATTACK_R_PPS_LIST[$c]}"
    ATTACK_R_MBPS="${ATTACK_R_MBPS_LIST[$c]}"

    # One CSV per config, indexed by c and tagged with its parameters.
    b_num=$((c + 8))
    CSV_FILE="./eval_results/batch_${b_num}.csv"

    if [ ! -f "$CSV_FILE" ]; then
        echo "$HEADER" > "$CSV_FILE"
    fi

    echo "################################################"
    echo "  CONFIG $c / $((NUM_CONFIGS - 1))  ->  T=$ATTACK_T_S  t=$ATTACK_t_S  R=$ATTACK_R_PPS pps (${ATTACK_R_MBPS} Mbps)"
    echo "  Output CSV: $CSV_FILE"
    echo "################################################"

    for i in $(seq 1 "$RUNS_PER_CONFIG"); do
        echo "=============================================="
        echo "  CONFIG $c — RUN $i / $RUNS_PER_CONFIG"
        echo "=============================================="

        echo "[*] Cleaning up mininet..."
        sudo mn -c

        echo "[*] Running topo.py (attack mode) — Mininet CLI will be exited automatically..."
        # Pipe "exit" into stdin so the Mininet CLI quits without user interaction.
        # stdout/stderr flow to terminal so you can still see progress.
        echo "exit" | sudo "$PYTHON_BIN" topo.py --traffic-mode attack \
            --attack-t  "$ATTACK_T_S" \
            --attack-l  "$ATTACK_t_S" \
            --attack-rate "$ATTACK_R_PPS"

        echo "[*] Running evaluate.py..."
        sudo "$PYTHON_BIN" evaluate.py

        if ! sudo test -f "$REPORT_FILE"; then
            echo "[!] Report file not found after config $c run $i — skipping row." >&2
            continue
        fi

        # ── Detection summary ──────────────────────────────────────────
        total_dw=$(extract    'Total Detection Windows\s*:\s*\K[\d,]+')
        attack_pred=$(extract 'ATTACK predictions\s*:\s*\K[\d,]+')
        benign_pred=$(extract 'BENIGN predictions\s*:\s*\K[\d,]+')
        attack_ratio=$(extract 'Attack ratio\s*:\s*\K[\d,.]+%')
        mean_conf=$(extract   'Mean confidence\s*:\s*\K[\d,.]+')
        burst_clusters=$(extract 'Attack burst clusters\s*:\s*\K[\d,]+')
        first_attack=$(extract   'First attack detected\s*:\s*\KDW[^)]+\)')
        avg_dws=$(extract        'Avg DWs per attack cluster\s*:\s*\K[\d,.]+')
        # Cluster sizes field contains commas, so wrap in quotes
        raw_sizes=$(sudo grep -oP 'Attack cluster sizes\s*:\s*\K\[[^\]]*\]( \.\.\.)?' "$REPORT_FILE" 2>/dev/null | head -n1)
        cluster_sizes="\"${raw_sizes:-NA}\""

        # ── Confusion matrix & live metrics ─────────────────────────────
        tn=$(extract       'True Negatives \(TN\)\s*:\s*\K[\d,]+')
        fp=$(extract       'False Positives \(FP\)\s*:\s*\K[\d,]+')
        fn=$(extract       'False Negatives \(FN\)\s*:\s*\K[\d,]+')
        tp=$(extract       'True Positives \(TP\)\s*:\s*\K[\d,]+')
        live_acc=$(extract  'Live Accuracy\s*:\s*\K[\d,.]+%')
        live_prec=$(extract 'Live Precision\s*:\s*\K[\d,.]+%')
        live_rec=$(extract  'Live Recall\s*:\s*\K[\d,.]+%')
        live_f1=$(extract   'Live F1 Score\s*:\s*\K[\d,.]+')

        # ── Throughput ────────────────────────────────────────────────
        pre_thr=$(extract    'Pre-Attack Throughput\s*:\s*\K[\d,.]+ Mbps')
        during_thr=$(extract 'During-Attack Throughput\s*:\s*\K[\d,.]+ Mbps')

        # ── Response time (mean only, no max) ───────────────────────────
        resp_mean=$(sudo grep -oP 'Response time.*?mean=\K[\d,.]+ms' "$REPORT_FILE" 2>/dev/null | head -n1)
        resp_mean="${resp_mean//,/}"
        # Fallback: check the line after "Response time" header
        if [ -z "$resp_mean" ]; then
            resp_mean=$(sudo grep -A1 'Response time' "$REPORT_FILE" 2>/dev/null | grep -oP 'mean=\K[\d,.]+ms' | head -n1)
            resp_mean="${resp_mean//,/}"
        fi
        [ -z "$resp_mean" ] && resp_mean="NA"

        # ── Processing / inference time (mean only) ─────────────────────
        proc_mean=$(sudo grep -A1 'Processing time' "$REPORT_FILE" 2>/dev/null | grep -oP 'mean=\K[\d,.]+ms' | head -n1)
        proc_mean="${proc_mean//,/}"
        [ -z "$proc_mean" ] && proc_mean="NA"

        inf_mean=$(sudo grep -A1 'Inference time' "$REPORT_FILE" 2>/dev/null | grep -oP 'mean=\K[\d,.]+ms' | head -n1)
        inf_mean="${inf_mean//,/}"
        [ -z "$inf_mean" ] && inf_mean="NA"

        # ── Latency & jitter ─────────────────────────────────────────────
        latency_line=$(sudo grep 'Latency (RTT)' "$REPORT_FILE" 2>/dev/null | head -n1)
        latency_pre=$(echo    "$latency_line" | grep -oP 'pre=\K[\d,.]+ms')
        latency_pre="${latency_pre//,/}"
        latency_during=$(echo "$latency_line" | grep -oP 'during/after=\K[\d,.]+ms|N/A')
        latency_during="${latency_during//,/}"
        [ -z "$latency_pre"    ] && latency_pre="NA"
        [ -z "$latency_during" ] && latency_during="NA"

        jitter_line=$(sudo grep 'Jitter' "$REPORT_FILE" 2>/dev/null | head -n1)
        jitter_pre=$(echo    "$jitter_line" | grep -oP 'pre=\K[\d,.]+ms')
        jitter_pre="${jitter_pre//,/}"
        jitter_during=$(echo "$jitter_line" | grep -oP 'during/after=\K[\d,.]+ms|N/A')
        jitter_during="${jitter_during//,/}"
        [ -z "$jitter_pre"    ] && jitter_pre="NA"
        [ -z "$jitter_during" ] && jitter_during="NA"

        # ── Resource utilisation (avg only, no max) ──────────────────────
        cpu_avg=$(sudo grep 'CPU usage'             "$REPORT_FILE" 2>/dev/null | grep -oP 'avg=\K[\d,.]+%'  | head -n1)
        cpu_avg="${cpu_avg//,/}"
        mem_pct_avg=$(sudo grep 'Memory usage (% of RAM)' "$REPORT_FILE" 2>/dev/null | grep -oP 'avg=\K[\d,.]+%'  | head -n1)
        mem_pct_avg="${mem_pct_avg//,/}"
        mem_mb_avg=$(sudo grep  'Memory usage (MB, RSS)'  "$REPORT_FILE" 2>/dev/null | grep -oP 'avg=\K[\d,.]+MB' | head -n1)
        mem_mb_avg="${mem_mb_avg//,/}"
        [ -z "$cpu_avg"     ] && cpu_avg="NA"
        [ -z "$mem_pct_avg" ] && mem_pct_avg="NA"
        [ -z "$mem_mb_avg"  ] && mem_mb_avg="NA"

        timestamp=$(date '+%Y-%m-%d %H:%M:%S')

        row="$i,$timestamp,$ATTACK_T_S,$ATTACK_t_S,$ATTACK_R_MBPS,$ATTACK_R_PPS,$total_dw,$attack_pred,$benign_pred,$attack_ratio,$mean_conf,$burst_clusters,$first_attack,$avg_dws,$cluster_sizes,$tn,$fp,$fn,$tp,$live_acc,$live_prec,$live_rec,$live_f1,$pre_thr,$during_thr,$resp_mean,$proc_mean,$inf_mean,$latency_pre,$latency_during,$jitter_pre,$jitter_during,$cpu_avg,$mem_pct_avg,$mem_mb_avg"

        echo "$row" >> "$CSV_FILE"
        echo "[*] Config $c run $i complete — row appended to $CSV_FILE"
    done

    echo "[*] Config $c done — $RUNS_PER_CONFIG runs saved to $CSV_FILE"
done

echo "=============================================="
echo "Done. All $NUM_CONFIGS configs x $RUNS_PER_CONFIG runs saved to ./eval_results/"
echo "=============================================="