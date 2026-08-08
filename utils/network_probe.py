#!/usr/bin/env python3
"""
network_probe.py
=================
Runs on a host that is NOT part of the attack or the benign-traffic
generation (h2 by default), so its measurements reflect actual network
quality-of-service rather than being conflated with the traffic it's
generating itself.

Every --interval seconds, for --duration seconds total, it:
  1. Pings the target (latency: rtt avg + mdev as a latency-jitter proxy).
  2. Runs a short `iperf3 -u --json` UDP test against an `iperf3 -s` server
     on the target (throughput, jitter, and packet loss %).
     iperf3 with --json always reports jitter + loss on the CLIENT side in
     the "end" summary, so the result is available regardless of whether the
     server's final acknowledgement reaches the client.

Requires `iperf3` binary and an `iperf3 -s` server already listening on
--port at the target (topo.py starts one on h1:6001).

Output: append-only CSV at --log with one row per probe cycle.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # this file lives in utils/
from metrics import CsvMetricWriter

PING_RE = re.compile(r"rtt min/avg/max/mdev = ([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+) ms")


def ping_once(target: str, count: int = 5, timeout_s: int = 2):
    try:
        out = subprocess.run(
            ["ping", "-c", str(count), "-i", "0.2", "-W", str(timeout_s), target],
            capture_output=True, text=True, timeout=count + timeout_s + 2,
        ).stdout
    except Exception:
        return None
    m = PING_RE.search(out)
    if not m:
        return None
    return {
        "rtt_min_ms": float(m.group(1)),
        "rtt_avg_ms": float(m.group(2)),
        "rtt_max_ms": float(m.group(3)),
        "rtt_mdev_ms": float(m.group(4)),  # standard iputils latency-jitter proxy
    }


def iperf_udp_once(target: str, port: int, duration_s: float = 2.0, bandwidth: str = "2M"):
    """Run a short iperf3 UDP probe and return throughput, jitter, and packet loss.

    Uses iperf3 with --json so the full end-summary (including jitter and
    packet-loss) is always present in the client's stdout — no server
    acknowledgement is required.  The relevant path in the JSON is:
        end -> streams[0] -> udp -> {jitter_ms, lost_percent, bits_per_second}
    """
    try:
        result = subprocess.run(
            [
                "iperf3", "-c", target, "-u",
                "-p", str(port),
                "-t", str(int(duration_s)),
                "-b", bandwidth,
                "--json",
            ],
            capture_output=True, text=True, timeout=duration_s + 8,
        )
        raw = result.stdout.strip()
        if not raw:
            return None

        data = json.loads(raw)
    except (Exception, json.JSONDecodeError):
        return None

    try:
        udp = data["end"]["streams"][0]["udp"]
        bw_mbps = udp["bits_per_second"] / 1_000_000
        return {
            "throughput_mbps": round(bw_mbps, 3),
            "jitter_ms":       round(udp["jitter_ms"], 3),
            "lost_pkts":       udp["lost_packets"],
            "total_pkts":      udp["packets"],
            "packet_loss_pct": round(udp["lost_percent"], 2),
        }
    except (KeyError, IndexError, TypeError):
        # JSON parsed but missing expected fields — return throughput-only
        try:
            bw_mbps = data["end"]["sum"]["bits_per_second"] / 1_000_000
            return {
                "throughput_mbps": round(bw_mbps, 3),
                "jitter_ms":       None,
                "lost_pkts":       None,
                "total_pkts":      None,
                "packet_loss_pct": None,
            }
        except (KeyError, TypeError):
            return None


def run_probe(target: str, port: int, duration_s: float, interval_s: float, log_path: str):
    writer = CsvMetricWriter(log_path, [
        "timestamp", "elapsed_s",
        "latency_ms", "latency_jitter_ms",
        "throughput_mbps", "iperf_jitter_ms", "packet_loss_pct",
    ])
    start = time.time()
    print(f"[PROBE] Measuring latency/jitter/throughput/packet-loss -> {target}:{port} "
          f"every {interval_s}s for {duration_s}s via iperf3 UDP --json (log: {log_path})")

    while (time.time() - start) < duration_s:
        cycle_start = time.time()

        ping_res = ping_once(target)
        iperf_res = iperf_udp_once(target, port)

        def _v(d, key):
            """Return d[key] if d exists and value is not None, else ''."""
            return d[key] if d and d.get(key) is not None else ""

        row = {
            "timestamp":        time.strftime("%H:%M:%S"),
            "elapsed_s":        round(time.time() - start, 2),
            "latency_ms":       _v(ping_res,  "rtt_avg_ms"),
            "latency_jitter_ms":_v(ping_res,  "rtt_mdev_ms"),
            "throughput_mbps":  _v(iperf_res, "throughput_mbps"),
            "iperf_jitter_ms":  _v(iperf_res, "jitter_ms"),
            "packet_loss_pct":  _v(iperf_res, "packet_loss_pct"),
        }
        writer.write(**row)
        print(f"[PROBE] t={row['elapsed_s']:>6.1f}s  "
              f"latency={row['latency_ms']}ms  jitter={row['iperf_jitter_ms']}ms  "
              f"throughput={row['throughput_mbps']}Mbps  loss={row['packet_loss_pct']}%")

        elapsed = time.time() - cycle_start
        time.sleep(max(0.0, interval_s - elapsed))

    writer.close()
    print("[PROBE] Done.")


def main():
    ap = argparse.ArgumentParser(description="PLUTO network quality-of-service probe")
    ap.add_argument("--target", required=True, help="Victim IP to probe (e.g. 10.0.0.1)")
    ap.add_argument("--port", type=int, default=6001, help="iperf UDP server port on target")
    ap.add_argument("--duration", type=float, default=300, help="Total probing duration (s)")
    ap.add_argument("--interval", type=float, default=5.0, help="Seconds between probe cycles")
    ap.add_argument("--log", default="/tmp/pluto_network_metrics.csv", help="Output CSV path")
    args = ap.parse_args()
    run_probe(args.target, args.port, args.duration, args.interval, args.log)


if __name__ == "__main__":
    main()
