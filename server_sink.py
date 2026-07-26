#!/usr/bin/env python3
"""
PLUTO Server Traffic Sink
=========================
Runs on the victim host (h1) to listen and receive incoming TCP/UDP traffic streams
from benign hosts and attackers without throwing protocol handshake errors.

Usage:
    python server_sink.py --port 5001
"""

import argparse
import socket
import sys
import threading
import time


def run_clean_sink(port: int):
    print(f"[*] Starting PLUTO Clean Traffic Sink on TCP/UDP port {port}...")
    stats = {"bytes": 0, "last_bytes": 0, "last_time": time.time()}

    def tcp_server():
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("0.0.0.0", port))
            s.listen(50)
            while True:
                conn, _ = s.accept()
                threading.Thread(target=handle_tcp, args=(conn,), daemon=True).start()
        except Exception:
            pass
        finally:
            s.close()

    def handle_tcp(conn):
        try:
            while True:
                data = conn.recv(8192)
                if not data:
                    break
                stats["bytes"] += len(data)
        except Exception:
            pass
        finally:
            conn.close()

    def udp_server():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("0.0.0.0", port))
            while True:
                data, _ = s.recvfrom(8192)
                stats["bytes"] += len(data)
        except Exception:
            pass
        finally:
            s.close()

    t1 = threading.Thread(target=tcp_server, daemon=True)
    t2 = threading.Thread(target=udp_server, daemon=True)
    t1.start()
    t2.start()

    print(f"[*] Traffic Sink actively receiving discrete web/API bursts on port {port}...")
    try:
        while True:
            time.sleep(3)
            now = time.time()
            dur = now - stats["last_time"]
            delta = stats["bytes"] - stats["last_bytes"]
            if delta > 0 and dur > 0:
                mbps = (delta * 8) / (dur * 1_000_000)
                tot_mb = stats["bytes"] / 1_000_000
                print(f"[SINK] Received: {tot_mb:.2f} MB total | Rate: {mbps:.2f} Mbits/sec")
                sys.stdout.flush()
            stats["last_bytes"] = stats["bytes"]
            stats["last_time"] = now
    except KeyboardInterrupt:
        print("\n[*] Traffic Sink stopped by user.")


def main():
    parser = argparse.ArgumentParser(description="PLUTO Server Traffic Sink")
    parser.add_argument("--port", type=int, default=5001, help="Listening port (default: 5001)")
    args = parser.parse_args()

    run_clean_sink(args.port)


if __name__ == "__main__":
    main()
