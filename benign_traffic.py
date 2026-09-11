#!/usr/bin/env python3
"""
PLUTO Benign Traffic Generator (Random & Discrete Mode)
=======================================================
Generates legitimate, random, and discrete TCP/UDP background traffic
(simulating discrete web browsing, API requests, file transfers, and user pauses)
without relying on static datasets or continuous saturated iperf floods.

Usage:
    python benign_traffic.py --target 10.0.0.1 --duration 120 --log /tmp/iperf_h2.log
"""

import argparse
import os
import random
import socket
import subprocess
import sys
import time

VICTIM_IP = "10.0.0.1"
DEFAULT_PORT = 5001


def generate_discrete_traffic(target, port, duration, interval, log_path):
    print(f"[*] Generating Random & Discrete Benign Traffic -> {target}:{port}")
    print("[*] Simulating web requests, API transactions, and user pauses")
    print(f"[*] Duration : {duration}s | Interval : {interval}s | Log : {log_path}")

    out_file = None
    if log_path:
        log_dir = os.path.dirname(log_path)
        if log_dir and not os.path.exists(log_dir):
            os.makedirs(log_dir, exist_ok=True)
        try:
            if os.path.exists(log_path):
                os.remove(log_path)
        except OSError:
            pass
        out_file = open(log_path, "w", buffering=1)

    start_time = time.time()
    last_report_time = start_time
    bytes_sent_in_interval = 0
    total_bytes = 0
    interval_idx = 0

    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    try:
        while time.time() - start_time < duration:
            # 1. Simulate diverse web/API/streaming transactions
            # Randomize protocol: 75% TCP-like discrete burst, 25% UDP DNS/QUIC request
            proto = "TCP" if random.random() < 0.75 else "UDP"
            
            # Simulate multi-tier traffic profile:
            # - Heavy file download / video chunk (20% chance): 150 to 600 packets
            # - Standard web page / API response (50% chance): 40 to 120 packets
            # - Small keep-alive / DNS request (30% chance): 10 to 30 packets
            r_val = random.random()
            if r_val < 0.20:
                num_packets = random.randint(150, 600)
            elif r_val < 0.70:
                num_packets = random.randint(40, 120)
            else:
                num_packets = random.randint(10, 30)

            pkt_size = random.randint(200, 1400)
            payload = os.urandom(pkt_size)

            if proto == "UDP":
                for _ in range(num_packets):
                    try:
                        udp_sock.sendto(payload, (target, port))
                        bytes_sent_in_interval += pkt_size
                        total_bytes += pkt_size
                    except OSError:
                        pass
                    time.sleep(random.uniform(0.0002, 0.0015))
            else:
                # Discrete TCP connection attempt / burst
                tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                tcp_sock.settimeout(0.2)
                try:
                    tcp_sock.connect((target, port))
                    for _ in range(num_packets):
                        tcp_sock.sendall(payload)
                        bytes_sent_in_interval += pkt_size
                        total_bytes += pkt_size
                        time.sleep(random.uniform(0.0002, 0.0015))
                    tcp_sock.close()
                except (OSError, socket.timeout):
                    # If server sink is closed/refused, fall back to UDP packet delivery
                    # so switch s7 still sees realistic discrete background bytes
                    for _ in range(num_packets):
                        try:
                            udp_sock.sendto(payload, (target, port))
                            bytes_sent_in_interval += pkt_size
                            total_bytes += pkt_size
                        except OSError:
                            pass
                        time.sleep(random.uniform(0.0002, 0.0015))
                finally:
                    try:
                        tcp_sock.close()
                    except OSError:
                        pass

            # 2. Check if we need to log throughput interval (matching exact iperf format)
            now = time.time()
            if now - last_report_time >= interval:
                dur = now - last_report_time
                mbps = (bytes_sent_in_interval * 8) / (dur * 1_000_000)
                t_start = last_report_time - start_time
                t_end = now - start_time
                # Format matches real iperf -i output:
                #   [  1]  0.0-10.0 sec  4.30 MBytes  3.61 Mbits/sec
                # parse_iperf_log expects the Transfer column before Mbits/sec.
                # Use :.1f (no width padding) for the interval so there is never
                # a space between the dash and the end-time digit — the regex in
                # evaluate.py:parse_iperf_log uses ([\d.]+)-([\d.]+) which does
                # not tolerate a space after the dash.
                mb_sent = bytes_sent_in_interval / 1_000_000
                log_line = (
                    f"[  1] {t_start:.1f}-{t_end:.1f} sec"
                    f"  {mb_sent:.2f} MBytes"
                    f"  {mbps:.2f} Mbits/sec\n"
                )
                sys.stdout.write(log_line)
                if out_file:
                    out_file.write(log_line)
                bytes_sent_in_interval = 0
                last_report_time = now
                interval_idx += 1

            # 3. Discrete user think-time / pause between network transactions (shorter for higher volume)
            time.sleep(random.uniform(0.01, 0.15))

    except KeyboardInterrupt:
        print("\n[*] Benign traffic generation interrupted by user.")
    finally:
        udp_sock.close()
        if out_file:
            out_file.close()
        print(f"[*] Benign traffic generation finished. Total sent: {total_bytes / 1_000_000:.2f} MB")


def main():
    parser = argparse.ArgumentParser(description="PLUTO Benign Traffic Generator")
    parser.add_argument("--target",   default=VICTIM_IP, help="Target server IP (default: 10.0.0.1)")
    parser.add_argument("--port",     type=int, default=DEFAULT_PORT, help="Target server port (default: 5001)")
    parser.add_argument("--duration", type=int, default=60, help="Duration of benign traffic in seconds (default: 60)")
    parser.add_argument("--interval", type=int, default=3, help="Throughput reporting interval in seconds (default: 3)")
    parser.add_argument("--log",      default="/tmp/iperf_h2.log", help="Log file path for throughput (default: /tmp/iperf_h2.log)")
    parser.add_argument("--mode",     choices=["discrete", "iperf"], default="discrete", help="Traffic mode: discrete random web/API bursts (default) or continuous iperf flood")
    args = parser.parse_args()

    if args.mode == "iperf":
        print(f"[*] Generating Saturated iperf TCP Traffic -> {args.target}:{args.port}")
        cmd = ["iperf", "-c", args.target, "-p", str(args.port), "-t", str(args.duration), "-i", str(args.interval)]
        if args.log:
            try:
                if os.path.exists(args.log):
                    os.remove(args.log)
            except OSError:
                pass
            with open(args.log, "w") as out_file:
                process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
                for line in process.stdout:
                    sys.stdout.write(line)
                    out_file.write(line)
                process.wait()
        else:
            subprocess.run(cmd)
    else:
        generate_discrete_traffic(args.target, args.port, args.duration, args.interval, args.log)


if __name__ == "__main__":
    main()
