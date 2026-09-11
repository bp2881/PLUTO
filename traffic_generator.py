#!/usr/bin/env python3
"""
Script 2: PLUTO Real-Time Traffic Generator
=============================================
Orchestrates both normal benign traffic and LDoS attack bursts in real time
across Mininet hosts.

Modes:
  1. --mode server : Runs on victim (h1) to receive incoming traffic (via iperf server).
  2. --mode normal : Runs on benign hosts (h2, h3, h5) to generate realistic TCP/UDP
                     background traffic. Logs throughput to /tmp/iperf_h2.log.
  3. --mode attack : Runs on attacker host (h7) to generate LDoS UDP bursts.
                     Use --style fixed (default; paper-faithful, T=minRTO=1s,
                     L~RTT~212ms) or --style random for a non-paper stress test
                     with dynamically varying T/L.

Usage:
    # Victim (h1):
    python traffic_generator.py --mode server --port 5001

    # Benign Host (h2):
    python traffic_generator.py --mode normal --target 10.0.0.1 --duration 300 --log /tmp/iperf_h2.log

    # Attacker Host (h7) — Fixed-rate LDoS (default, paper-faithful):
    python traffic_generator.py --mode attack --target 10.0.0.1 --duration 120 --flows 72 --log /tmp/attacker.log

    # Attacker Host (h7) — Randomized LDoS (non-paper stress test):
    python traffic_generator.py --mode attack --style random --target 10.0.0.1 --duration 120 --flows 72 --log /tmp/attacker.log
"""

import argparse

from server_sink import run_clean_sink
from benign_traffic import generate_discrete_traffic
from random_traffic import run_random_attack
from attacker_traffic import run_fixed_attack

VICTIM_IP         = "10.0.0.1"
ATTACK_FLOW_COUNT = 72   # paper Sec. VII-B: "IP pool of size 72"


def main():
    parser = argparse.ArgumentParser(description="Script 2: PLUTO Real-Time Traffic Generator")
    parser.add_argument("--mode",     choices=["server", "normal", "attack"], required=True, help="Traffic generation mode")
    parser.add_argument("--target",   default=VICTIM_IP, help="Target IP address (default: 10.0.0.1)")
    parser.add_argument("--port",     type=int, default=5001, help="Target port for server/normal traffic (default: 5001)")
    parser.add_argument("--duration", type=int, default=60, help="Duration in seconds (default: 60)")
    parser.add_argument("--interval", type=int, default=3, help="Throughput reporting interval in seconds (default: 3)")
    parser.add_argument("--flows",    type=int, default=ATTACK_FLOW_COUNT, help="Number of simulated attacker flows (default: 72, paper's IP pool size)")
    parser.add_argument("--style",    choices=["random", "fixed"], default="fixed", help="Attack style: fixed (default; paper-faithful periodic T=1s/L~212ms) or random (non-paper stress test with dynamic T/L)")
    parser.add_argument("--t",        type=float, default=1.0, help="Fixed attack period T in seconds (default: 1.0s = minRTO, only used with --style fixed)")
    parser.add_argument("--l",        type=float, default=0.212, help="Fixed burst duration L in seconds (default: 0.212s = paper's measured avg RTT, only used with --style fixed)")
    parser.add_argument("--rate",      type=float, default=None,  help="Target packet rate in packets/sec during each burst (default: None = full line rate, only used with --style fixed)")
    parser.add_argument("--log",      default=None, help="Optional log file path (/tmp/iperf_h2.log or /tmp/attacker.log)")
    args = parser.parse_args()

    if args.mode == "server":
        run_clean_sink(args.port)
    elif args.mode == "normal":
        print(f"[*] Generating Random & Discrete TCP/UDP Web Bursts -> {args.target}:{args.port} (Duration: {args.duration}s)")
        generate_discrete_traffic(args.target, args.port, args.duration, args.interval, args.log)
    elif args.mode == "attack":
        if args.style == "fixed":
            rate_label = f"{args.rate} pps" if args.rate is not None else "line rate"
            print(f"[*] Generating Fixed-Rate LDoS Attack Bursts -> {args.target} (T={args.t}s, L={args.l}s, Rate: {rate_label}, Flows: {args.flows}, Duration: {args.duration}s)")
            run_fixed_attack(args.target, args.flows, args.duration, t_period=args.t, l_duration=args.l, pkt_rate=args.rate, log_path=args.log)
        else:
            print(f"[*] Generating Randomized LDoS Attack Bursts -> {args.target} (Flows: {args.flows}, Duration: {args.duration}s)")
            run_random_attack(args.target, args.flows, args.duration, log_path=args.log)


if __name__ == "__main__":
    main()