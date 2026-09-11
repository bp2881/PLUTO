#!/usr/bin/env python3
"""
Script 1: PLUTO Real-Time Defense & Mitigation System
======================================================
Faithful to: Tang et al., "PLUTO: A Robust LDoS Attack Defense System
Executing at Line Speed", IEEE TDSC 2025.

Role:
  - Standalone real-time packet monitoring, feature extraction, inference,
    and mitigation daemon.
  - Receives packets from switch interfaces in real time via raw AF_PACKET sockets.
  - Aggregates packets into Sampling Windows (SW) and Detection Windows (DW).
  - Computes the 4 PLUTO features (Entropy, Mean TB, DWT Var High, DWT Var Low).
  - Runs real-time inference using the trained tree ensemble model.
  - Prints MANDATORY REAL-TIME LOGS to stdout and /tmp/pluto_monitor.log.
  - On ATTACK detection -> activates Algorithm 1 (AUHT) and installs real-time
    drop rules into the P4/BMv2 `blocklist` table (+ software Bloom Filter).

Usage:
    sudo .venv/bin/python pluto_defense_system.py --switch s1 --ifaces s1-eth1 s1-eth2 s1-eth3 s1-eth4
"""

import argparse
import json
import os
import select
import signal
import socket
import struct
import subprocess
import sys
import time
import zlib
import warnings

warnings.filterwarnings("ignore")

import numpy as np
import joblib

# Import feature functions from ml_train.py
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "utils"))
try:
    from ml_train import entropy_feature, dwt_variance
except ImportError:
    print("[!] ERROR: Cannot import ml_train.py. Make sure it is in the same directory.")
    sys.exit(1)

# P4/BMv2 control API — replaces the old `ovs-ofctl` shell-outs.
from switch_cli import add_blocklist_entry, dump_blocklist

# Runtime evaluation metrics: inference/processing/response time + CPU/MEM.
from metrics import CsvMetricWriter, ResourceMonitor, Timer

# Thrift ports are assigned as 9090 + device_id, and device_id is handed out
# in switch-creation order by topo.py (s1..s13 -> device_id 0..12).
SWITCH_THRIFT_PORTS = {f"s{i}": 9090 + (i - 1) for i in range(1, 14)}

# ═══════════════════════════════════════════════════════════════════════════
# Constants & Bloom Filter / AUHT Specifications (Sec. V-C, VI-D)
# ═══════════════════════════════════════════════════════════════════════════
TPSM_DURATION_S = 60
BLOOM_SIZE      = 1 << 20       # 2^20 entries per register
BLOOM_SEED_0    = 0x00000000
BLOOM_SEED_1    = 0x9e3779b9
DEFAULT_S_SW_MS = 1.0      # 1.0 ms — matches the smallest S_SW_GRID value in ml_train.py
DEFAULT_S_DW    = 8         # matches the smallest S_DW_GRID value in ml_train.py


class BloomBlocklist:
    """Bounded-memory Bloom filter matching P4 implementation (Sec. VI-D)."""
    def __init__(self):
        self.reg0 = bytearray(BLOOM_SIZE)
        self.reg1 = bytearray(BLOOM_SIZE)
        self.count = 0

    def _hash0(self, key: bytes) -> int:
        return zlib.crc32(key, BLOOM_SEED_0) % BLOOM_SIZE

    def _hash1(self, key: bytes) -> int:
        return zlib.crc32(key, BLOOM_SEED_1) % BLOOM_SIZE

    def add(self, src_ip: str):
        key = src_ip.encode()
        idx0 = self._hash0(key)
        idx1 = self._hash1(key)
        self.reg0[idx0] = 1
        self.reg1[idx1] = 1
        self.count += 1

    def test(self, src_ip: str) -> bool:
        key = src_ip.encode()
        idx0 = self._hash0(key)
        idx1 = self._hash1(key)
        return self.reg0[idx0] == 1 and self.reg1[idx1] == 1


class AsyncUpdateHashTable:
    """Algorithm 1 — Async-Update Hash Table (AUHT) for periodic & randomized burst detection."""
    S_CW_MS  = 40.0
    BURST_TH = 1500  # 1 MTU, per paper Sec. VII-B ("we set BURST_TH to 1500")

    def __init__(self, blocklist: BloomBlocklist):
        self.s_cw_s          = self.S_CW_MS / 1000.0
        self.burst_threshold = self.BURST_TH
        self.start_time      = time.time()
        self.global_cw_id    = 0
        self.flow_cw_id      = {}
        self.bytes_consec    = {}
        self.num_null        = {}
        self.burst_count     = {}
        self.blocklist       = blocklist

    def _sync_global_cw(self, ts: float):
        self.global_cw_id = int((ts - self.start_time) / self.s_cw_s)

    def process_packet(self, src_ip: str, length: int, ts: float):
        self._sync_global_cw(ts)

        if self.blocklist.test(src_ip):
            return True, False

        if src_ip not in self.flow_cw_id:
            self.flow_cw_id[src_ip]   = self.global_cw_id
            self.bytes_consec[src_ip] = length
            self.num_null[src_ip]     = 0
            self.burst_count[src_ip]  = 0
            return False, False

        cw_diff = self.global_cw_id - self.flow_cw_id[src_ip]
        bytes_burst = 0
        is_attack_burst = False

        if cw_diff <= 1:
            self.bytes_consec[src_ip] += length
        else:
            bytes_burst = self.bytes_consec[src_ip]
            self.bytes_consec[src_ip] = length
            prev_null = self.num_null.get(src_ip, 0)
            is_periodic = (prev_null > 0 and prev_null == cw_diff)
            self.num_null[src_ip] = cw_diff

            # Algorithm 1 / Sec. IV-B, V-C prior rule (strict, as stated in the paper):
            # "a flow is identified as an LDoS attack flow if its arrival packets
            #  exhibit a periodic burst pattern" -> bytes_burst > BURST_TH AND isPeriodic.
            if bytes_burst > self.burst_threshold and is_periodic:
                self.burst_count[src_ip] = self.burst_count.get(src_ip, 0) + 1
                is_attack_burst = True

        self.flow_cw_id[src_ip] = self.global_cw_id

        if is_attack_burst:
            self.blocklist.add(src_ip)
            return True, True

        return False, False


class PlutoDefenseSystem:
    def __init__(self, switch: str, ifaces: list[str], model, s_sw_ms: float, s_dw: int,
                 log_path: str, metrics_dir: str = "/tmp/pluto_metrics"):
        self.switch   = switch
        self.ifaces   = ifaces
        self.model    = model
        self.s_sw_s   = s_sw_ms / 1000.0
        self.s_sw_ms  = s_sw_ms
        self.s_dw     = s_dw
        self.log_path = log_path
        self.running  = True

        self.aggr_tb = 0
        self.aggr_b  = 0
        self.sw_buf  = []

        self.dw_count          = 0
        self.attack_detections = 0
        self.benign_detections = 0

        self.tpsm_active   = False
        self.tpsm_start    = 0.0
        self.blocklist     = BloomBlocklist()
        self.auht          = None
        self.blocked_flows = set()

        # ── Evaluation metrics (inference/processing/response time, CPU/MEM) ──
        self.metrics_dir = metrics_dir
        os.makedirs(self.metrics_dir, exist_ok=True)
        self.dw_metrics = CsvMetricWriter(
            os.path.join(self.metrics_dir, "dw_metrics.csv"),
            ["timestamp", "dw_id", "processing_time_ms", "inference_time_ms", "pred", "prob"],
        )
        self.response_metrics = CsvMetricWriter(
            os.path.join(self.metrics_dir, "response_metrics.csv"),
            ["timestamp", "src_ip", "response_time_ms"],
        )
        self.resource_monitor = ResourceMonitor(
            os.path.join(self.metrics_dir, "resource_metrics.csv"),
            interval_s=1.0, label="pluto_defense_system",
        )
        self._inference_times_ms  = []
        self._processing_times_ms = []
        self._response_times_ms   = []

    def start(self, duration_s: float = 0):
        log_dir = os.path.dirname(self.log_path)
        if log_dir and not os.path.exists(log_dir):
            os.makedirs(log_dir, exist_ok=True)

        try:
            if os.path.exists(self.log_path):
                os.remove(self.log_path)
        except OSError:
            pass

        logf = open(self.log_path, "w", buffering=1)
        socks = self._bind_sockets()
        if not socks:
            print("[!] ERROR: No sockets could be bound! Are you running as root (sudo)?")
            logf.close()
            return

        self.resource_monitor.start()

        print("\033[1;36m╔══════════════════════════════════════════════════════════════╗\033[0m")
        print("\033[1;36m║     PLUTO REAL-TIME DEFENSE & MITIGATION SYSTEM ONLINE       ║\033[0m")
        print("\033[1;36m╚══════════════════════════════════════════════════════════════╝\033[0m")
        print(f"[*] Switch     : {self.switch}")
        print(f"[*] Interfaces : {', '.join(self.ifaces)} ({len(socks)} active)")
        print(f"[*] Parameters : S_SW={self.s_sw_ms}ms, S_DW={self.s_dw}")
        print(f"[*] Log File   : {self.log_path}")
        print("[*] Filter     : CONFINED STRICTLY to traffic_generator.py (Ports 5001 & 9000-9999)")
        print("[*] Status     : STANDBY — Monitoring confined simulation traffic (silent when idle)...\n")

        start_time = time.time()
        last_sw_id = 0

        try:
            while self.running:
                now = time.time()
                if duration_s > 0 and (now - start_time) >= duration_s:
                    print("\n[*] Specified duration expired. Shutting down defense monitor.")
                    break

                current_sw_id = int((now - start_time) / self.s_sw_s)
                next_deadline = start_time + (current_sw_id + 1) * self.s_sw_s
                timeout = max(0.0, next_deadline - now)
                
                ready, _, _ = select.select(socks, [], [], min(timeout, 0.005))
                for sock in ready:
                    self._drain(sock, time.time())

                now = time.time()
                current_sw_id = int((now - start_time) / self.s_sw_s)

                if current_sw_id > last_sw_id:
                    n_elapsed = current_sw_id - last_sw_id

                    if self.aggr_b > 0:
                        ts_sw = time.strftime("%H:%M:%S")
                        kb_total = self.aggr_b / 1024.0
                        kb_tcp = self.aggr_tb / 1024.0
                        ip_tag = f"[{getattr(self, 'last_src_ip', '?')} -> {getattr(self, 'last_dst_ip', '?')}] " if hasattr(self, 'last_src_ip') else ""
                        print(f"[{ts_sw}] SW Active | {ip_tag}Captured: {kb_total:>6.1f} KB (TCP: {kb_tcp:>6.1f} KB) | Buffer: {len(self.sw_buf)+1}/{self.s_dw}")
                        sys.stdout.flush()

                    self.sw_buf.append((self.aggr_tb, self.aggr_b))
                    self.aggr_tb = 0
                    self.aggr_b  = 0

                    if n_elapsed > 1:
                        for _ in range(n_elapsed - 1):
                            self.sw_buf.append((0, 0))

                    last_sw_id = current_sw_id

                    while len(self.sw_buf) >= self.s_dw:
                        dw_slice = self.sw_buf[:self.s_dw]
                        self.sw_buf = self.sw_buf[self.s_dw:]

                        if sum(x[1] for x in dw_slice) > 0:
                            self._process_dw(dw_slice, logf)

                if self.tpsm_active and (now - self.tpsm_start) > TPSM_DURATION_S:
                    print("\033[1;33m[PLUTO] TPSM deactivated (60 s expired)\033[0m")
                    self.tpsm_active = False
                    self.auht        = None
        except KeyboardInterrupt:
            print("\n[*] Interrupted by user.")
        finally:
            for s in socks:
                s.close()
            logf.close()
            self.resource_monitor.stop()
            self.dw_metrics.close()
            self.response_metrics.close()
            self._print_summary()

    def stop(self):
        self.running = False

    def _bind_sockets(self):
        out = []
        for iface in self.ifaces:
            try:
                s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
                s.bind((iface, 0))
                s.setblocking(False)
                out.append(s)
            except OSError as e:
                print(f"[!] Warning: Cannot bind interface {iface}: {e}")
        return out

    def _drain(self, sock, now):
        while True:
            try:
                data, addr = sock.recvfrom(65535)
            except (BlockingIOError, OSError):
                return

            if addr[2] == 4:  # PACKET_OUTGOING -> skip to avoid double-count
                continue

            pkt = self._parse(data)
            if pkt is None:
                continue

            # Exclude background Linux/Mininet noise (LLDP, IGMP, MDNS, ARP, broadcast)
            # When monitoring in Mininet, ignore loopback (127.0.0.x) OpenFlow controller keepalives!
            # Only count traffic from valid simulation hosts (10.0.0.x), unless running in standalone loopback mode (--switch lo).
            if self.switch == "lo":
                if not (pkt["src_ip"].startswith("127.0.0.") or pkt["src_ip"] == "localhost"):
                    continue
            else:
                if not pkt["src_ip"].startswith("10.0.0."):
                    continue

            if pkt["dst_ip"].startswith("224.") or pkt["dst_ip"].endswith(".255") or pkt["dst_ip"] == "255.255.255.255":
                continue

            # Confine monitoring strictly to traffic generated by traffic_generator.py:
            # - Port 5001: Normal benign web/API bursts (--mode normal / --mode server)
            # - Ports 9000-9999: Randomized LDoS attack bursts (--mode attack)
            # This completely eliminates all Linux, OVS, Mininet, and background system chatter!
            if pkt["dst_port"] != 5001 and not (9000 <= pkt["dst_port"] <= 9999):
                continue

            self.aggr_b += pkt["length"]
            if pkt["is_tcp"]:
                self.aggr_tb += pkt["length"]
            self.last_src_ip = pkt["src_ip"]
            self.last_dst_ip = pkt["dst_ip"]

            if self.tpsm_active and self.auht is not None:
                t_detect = time.perf_counter()
                blocked, newly = self.auht.process_packet(pkt["src_ip"], pkt["length"], now)
                if newly:
                    self._install_mitigation(pkt["src_ip"], t_detect)

    @staticmethod
    def _parse(data):
        if len(data) < 20:
            return None

        ip_offset = None
        if len(data) >= 34 and struct.unpack("!H", data[12:14])[0] == 0x0800 and (data[14] >> 4) == 4:
            ip_offset = 14  # Standard Ethernet II (14 bytes)
        elif len(data) >= 24 and (data[4] >> 4) == 4:
            ip_offset = 4   # Linux Loopback / Null (4 bytes)
        elif len(data) >= 36 and struct.unpack("!H", data[14:16])[0] == 0x0800 and (data[16] >> 4) == 4:
            ip_offset = 16  # Linux Cooked Capture / SLL (16 bytes)
        elif len(data) >= 20 and (data[0] >> 4) == 4:
            ip_offset = 0   # Raw IPv4

        if ip_offset is None or len(data) < ip_offset + 20:
            return None

        ihl       = (data[ip_offset] & 0x0F) * 4
        total_len = struct.unpack("!H", data[ip_offset+2:ip_offset+4])[0]
        proto     = data[ip_offset+9]
        src_ip    = socket.inet_ntoa(data[ip_offset+12:ip_offset+16])
        dst_ip    = socket.inet_ntoa(data[ip_offset+16:ip_offset+20])

        dst_port  = 0
        if proto in (6, 17) and len(data) >= ip_offset + ihl + 4:
            dst_port = struct.unpack("!H", data[ip_offset+ihl+2 : ip_offset+ihl+4])[0]

        return {
            "is_tcp":   proto == 6,
            "length":   total_len,
            "proto":    proto,
            "src_ip":   src_ip,
            "dst_ip":   dst_ip,
            "dst_port": dst_port,
        }

    def _process_dw(self, dw_slice, logf):
        self.dw_count += 1

        with Timer() as t_total:
            aggr_tb = np.array([x[0] for x in dw_slice], dtype=float)
            aggr_b  = np.array([x[1] for x in dw_slice], dtype=float)

            ent      = entropy_feature(aggr_tb)
            mean_tb  = float(np.mean(aggr_tb))
            vh, vl   = dwt_variance(aggr_b)
            features = np.array([[ent, mean_tb, vh, vl]])

            with Timer() as t_infer:
                pred = int(self.model.predict(features)[0])
                prob = float(self.model.predict_proba(features)[0][1])

        processing_time_ms = t_total.ms
        inference_time_ms  = t_infer.ms
        self._processing_times_ms.append(processing_time_ms)
        self._inference_times_ms.append(inference_time_ms)
        self.dw_metrics.write(
            timestamp=time.strftime("%H:%M:%S"), dw_id=self.dw_count,
            processing_time_ms=round(processing_time_ms, 4),
            inference_time_ms=round(inference_time_ms, 4),
            pred=pred, prob=round(prob, 4),
        )

        if pred == 1:
            self.attack_detections += 1
        else:
            self.benign_detections += 1

        ts  = time.strftime("%H:%M:%S")
        tag = "\033[1;31m*** ATTACK ***\033[0m" if pred == 1 else "\033[1;32m    BENIGN   \033[0m"
        line = (f"[{ts}] DW #{self.dw_count:>4d} | "
                f"ent={ent:>12.1f}  mean={mean_tb:>10.1f}  "
                f"vh={vh:>12.1f}  vl={vl:>12.1f} | "
                f"p={prob:.3f} {tag}")

        print(line)
        # Timing goes to stdout + dw_metrics.csv only, kept OUT of the
        # monitor log line above so evaluate.py's log parser is unaffected.
        print(f"          └─ proc={processing_time_ms:.3f}ms  infer={inference_time_ms:.3f}ms")
        logf.write(line + "\n")

        if pred == 1 and not self.tpsm_active:
            print("\033[1;33m[PLUTO] ========================================================\033[0m")
            print("\033[1;33m[PLUTO]   ATTACK DETECTED — Activating TPSM (Algorithm 1, 60s)\033[0m")
            print("\033[1;33m[PLUTO] ========================================================\033[0m")
            self.tpsm_active = True
            self.tpsm_start  = time.time()
            self.auht        = AsyncUpdateHashTable(self.blocklist)

    def _install_mitigation(self, src_ip: str, t_detect: float = None):
        if src_ip in self.blocked_flows:
            return
        self.blocked_flows.add(src_ip)

        if self.switch != "lo":
            thrift_port = SWITCH_THRIFT_PORTS.get(self.switch)
            if thrift_port is not None:
                # Same effect as the old `ovs-ofctl add-flow priority=65000,
                # ip,nw_src=X,actions=drop`, but as a P4Runtime/Thrift table
                # entry in the `blocklist` exact-match table of pluto.p4.
                counter_idx = len(self.blocked_flows) % 1024
                add_blocklist_entry(thrift_port, src_ip, counter_idx)
            else:
                print(f"[!] Unknown switch '{self.switch}' — no Thrift port mapping; skipping dataplane install.")

        # Response time = burst confirmation (AUHT) -> dataplane enforcement live.
        if t_detect is not None:
            response_time_ms = (time.perf_counter() - t_detect) * 1000.0
            self._response_times_ms.append(response_time_ms)
            self.response_metrics.write(
                timestamp=time.strftime("%H:%M:%S"), src_ip=src_ip,
                response_time_ms=round(response_time_ms, 4),
            )
            rt_str = f" (response_time={response_time_ms:.2f}ms)"
        else:
            rt_str = ""

        print(f"\033[1;35m[PLUTO MITIGATION] BLOCKED Attack Flow -> src_ip: {src_ip} "
              f"(Bloom Filter + P4 blocklist table entry installed){rt_str}\033[0m")

    def _print_summary(self):
        print("\n\033[1;36m╔══════════════════════════════════════════════════════════════╗\033[0m")
        print("\033[1;36m║                  PLUTO DEFENSE SYSTEM SUMMARY                ║\033[0m")
        print("\033[1;36m╚══════════════════════════════════════════════════════════════╝\033[0m")
        print(f"  Total DWs Processed : {self.dw_count}")
        print(f"  BENIGN Predictions  : {self.benign_detections}")
        print(f"  ATTACK Predictions  : {self.attack_detections}")
        print(f"  Blocked Attacker IPs: {len(self.blocked_flows)}")
        print(f"  Monitor Log Saved   : {self.log_path}")

        if self._processing_times_ms:
            p = np.array(self._processing_times_ms)
            i = np.array(self._inference_times_ms)
            print("\n  Timing (per Detection Window):")
            print(f"    Processing time  : avg={p.mean():.3f}ms  p95={np.percentile(p, 95):.3f}ms  max={p.max():.3f}ms")
            print(f"    Inference time   : avg={i.mean():.3f}ms  p95={np.percentile(i, 95):.3f}ms  max={i.max():.3f}ms")
        if self._response_times_ms:
            r = np.array(self._response_times_ms)
            print(f"    Response time    : avg={r.mean():.3f}ms  p95={np.percentile(r, 95):.3f}ms  max={r.max():.3f}ms  "
                  f"(n={len(r)} mitigations)")
        print(f"  Metrics CSVs saved  : {self.metrics_dir}/{{dw_metrics,response_metrics,resource_metrics}}.csv")

        if self.blocked_flows:
            print("\n  Blocked Source IPs:")
            for ip in list(self.blocked_flows)[:15]:
                print(f"    - {ip}")
            if len(self.blocked_flows) > 15:
                print(f"    ... and {len(self.blocked_flows) - 15} more.")

        print("\n  Active P4 blocklist entries on " + self.switch + ":")
        try:
            thrift_port = SWITCH_THRIFT_PORTS.get(self.switch)
            out = dump_blocklist(thrift_port) if thrift_port is not None else ""
            drop_rules = [l.strip() for l in out.splitlines() if l.strip() and "Dumping" not in l]
            for r in drop_rules[:10]:
                print(f"    {r}")
            if not drop_rules:
                print("    (none)")
        except Exception:
            print("    (Could not dump P4 switch table — is simple_switch_CLI on PATH?)")
        print()


def main():
    parser = argparse.ArgumentParser(description="Script 1: PLUTO Real-Time Defense & Mitigation System")
    parser.add_argument("--switch",   default="s1", help="Target switch name (default: s1)")
    parser.add_argument("--ifaces",   nargs="+", default=["s1-eth1", "s1-eth2", "s1-eth3", "s1-eth4"], help="Switch interfaces to sniff")
    parser.add_argument("--model",    default="pluto_best_model.pkl", help="Path to trained model (.pkl)")
    parser.add_argument("--config",   default="pluto_best_config.json", help="Path to model config (.json)")
    parser.add_argument("--log",      default="/tmp/pluto_monitor.log", help="Path for mandatory real-time log")
    parser.add_argument("--metrics-dir", default="/tmp/pluto_metrics",
                         help="Directory for dw_metrics.csv, response_metrics.csv, resource_metrics.csv")
    parser.add_argument("--duration", type=float, default=0, help="Run duration in seconds (0 = indefinite)")
    args = parser.parse_args()

    if not os.path.exists(args.model):
        print(f"[!] ERROR: Model file not found: {args.model}")
        print("    Please run train_model.py first!")
        sys.exit(1)

    model = joblib.load(args.model)

    s_sw_ms = DEFAULT_S_SW_MS
    s_dw    = DEFAULT_S_DW
    if os.path.exists(args.config):
        try:
            with open(args.config) as f:
                cfg = json.load(f)
            s_sw_ms = cfg.get("S_SW_ms", DEFAULT_S_SW_MS)
            s_dw    = cfg.get("S_DW", DEFAULT_S_DW)
        except Exception as e:
            print(f"[!] Warning: Could not load config {args.config}: {e}")

    defense = PlutoDefenseSystem(args.switch, args.ifaces, model, s_sw_ms, s_dw, args.log, args.metrics_dir)

    def sig_handler(sig, frame):
        defense.stop()

    signal.signal(signal.SIGINT, sig_handler)
    signal.signal(signal.SIGTERM, sig_handler)

    defense.start(duration_s=args.duration)


if __name__ == "__main__":
    main()
