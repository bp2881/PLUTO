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
                     Use --style random (default) for randomized T/L, or --style fixed
                     for standard periodic T/L.

Usage:
    # Victim (h1):
    python traffic_generator.py --mode server --port 5001

    # Benign Host (h2):
    python traffic_generator.py --mode normal --target 10.0.0.1 --duration 300 --log /tmp/iperf_h2.log

    # Attacker Host (h7) — Randomized LDoS (default):
    python traffic_generator.py --mode attack --target 10.0.0.1 --duration 120 --flows 72 --log /tmp/attacker.log

    # Attacker Host (h7) — Fixed-rate LDoS:
    python traffic_generator.py --mode attack --style fixed --target 10.0.0.1 --duration 120 --flows 72 --log /tmp/attacker.log
"""

import argparse

from server_sink import run_clean_sink
from benign_traffic import generate_discrete_traffic
from random_traffic import run_random_attack
from attacker_traffic import run_fixed_attack

VICTIM_IP         = "10.0.0.1"
ATTACK_FLOW_COUNT = 300


def main():
    parser = argparse.ArgumentParser(description="Script 2: PLUTO Real-Time Traffic Generator")
    parser.add_argument("--mode",     choices=["server", "normal", "attack"], required=True, help="Traffic generation mode")
    parser.add_argument("--target",   default=VICTIM_IP, help="Target IP address (default: 10.0.0.1)")
    parser.add_argument("--port",     type=int, default=5001, help="Target port for server/normal traffic (default: 5001)")
    parser.add_argument("--duration", type=int, default=60, help="Duration in seconds (default: 60)")
    parser.add_argument("--interval", type=int, default=3, help="Throughput reporting interval in seconds (default: 3)")
    parser.add_argument("--flows",    type=int, default=ATTACK_FLOW_COUNT, help="Number of simulated attacker flows (default: 300)")
    parser.add_argument("--style",    choices=["random", "fixed"], default="random", help="Attack style: random (dynamic T/L) or fixed (periodic T/L)")
    parser.add_argument("--log",      default=None, help="Optional log file path (/tmp/iperf_h2.log or /tmp/attacker.log)")
    args = parser.parse_args()

    if args.mode == "server":
        run_clean_sink(args.port)
    elif args.mode == "normal":
        print(f"[*] Generating Random & Discrete TCP/UDP Web Bursts -> {args.target}:{args.port} (Duration: {args.duration}s)")
        generate_discrete_traffic(args.target, args.port, args.duration, args.interval, args.log)
    elif args.mode == "attack":
        if args.style == "fixed":
            print(f"[*] Generating Fixed-Rate LDoS Attack Bursts -> {args.target} (Flows: {args.flows}, Duration: {args.duration}s)")
            run_fixed_attack(args.target, args.flows, args.duration, log_path=args.log)
        else:
            print(f"[*] Generating Randomized LDoS Attack Bursts -> {args.target} (Flows: {args.flows}, Duration: {args.duration}s)")
            run_random_attack(args.target, args.flows, args.duration, log_path=args.log)


if __name__ == "__main__":
    main()
