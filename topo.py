#!/usr/bin/env python3
"""
PLUTO LDoS Attack Defense — Mininet Simulation
================================================
Faithful to: Tang et al., "PLUTO: A Robust LDoS Attack Defense System
Executing at Line Speed", IEEE TDSC 2025, Section VII-B.

Architecture (matching the paper):
  - Sampling Window (SW)  → aggregate AggrTB, AggrB per window   (Sec IV-A)
  - Detection Window (DW) → S_DW consecutive SWs                 (Sec IV-A)
  - Feature extraction     → entropy, mean, DWT var_high/var_low  (Sec IV-C)
  - Pre-inference          → trained ML model predicts 0/1        (Sec V-B)
  - TPSM activation        → 60 s per-flow state management      (Sec IV-B)
  - Algorithm 1            → AUHT periodic-burst detection        (Sec V-C)
  - Blocklist              → OVS drop rules for attack flows      (Sec VI-D)

Simulation phases:
  Phase 1 (0 – 30 s)  : Background TCP traffic only  → model should predict BENIGN
  Phase 2 (30 s – end) : LDoS attack from h7 (Palo Alto) → h1 (Houston)
                         → model detects → TPSM → per-flow filtering → block

Usage:
  # 1. Train & export the model (one-time):
  .venv/bin/python save_model.py --csv combined_dataset.csv

  # 2. Run the simulation (requires root for Mininet):
  sudo $(pwd)/.venv/bin/python topo.py
"""

import argparse
import zlib
import json
import os
import select
import socket
import struct
import subprocess
import sys
import textwrap
import threading
import time
import warnings

warnings.filterwarnings("ignore")

import numpy as np
import joblib

from mininet.net import Mininet
from mininet.node import RemoteController, OVSController, Host, OVSKernelSwitch
from mininet.cli import CLI
from mininet.log import setLogLevel, info, error
from mininet.link import TCLink

# Import the exact feature functions from the user's ml_train.py (unmodified)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ml_train import entropy_feature, dwt_variance


# ═══════════════════════════════════════════════════════════════════════════
# Paper Constants  (Section II-A, IV-A/B, VII-B, Table IX)
# ═══════════════════════════════════════════════════════════════════════════
ATTACK_PERIOD_S   = 1.0       # T  = minRTO = 1 s  (RFC 2988)
BURST_DURATION_S  = 0.212     # L  ≈ 212 ms         (avg RTT, Fig. 27)
ATTACK_FLOW_COUNT = 72        # IP pool size = 72   (Section VII-B)
TPSM_DURATION_S   = 60        # TPSM active for 1 minute
NORMAL_PHASE_S    = 30        # benign-only traffic before attack
ATTACK_PHASE_S    = 120       # how long the attack runs
VICTIM_IP         = "10.0.0.1"
ATTACKER_IP       = "10.0.0.7"
ADS_SWITCH        = "s7"      # PLUTO deployed at Palo Alto
# s7 interfaces (determined by link order in build_network)
ADS_IFACES        = ["s7-eth1", "s7-eth2", "s7-eth3", "s7-eth4"]
DEFAULT_S_SW_MS   = 2.0
DEFAULT_S_DW      = 32


# ═══════════════════════════════════════════════════════════════════════════
# Algorithm 1 — Async-Update Hash Table (AUHT)
# Flow-based Attacker Filtering  (Section V-C, VI-D)
# ═══════════════════════════════════════════════════════════════════════════
# ═══════════════════════════════════════════════════════════════════════════
# Bloom Filter Blocklist  (Sec. VI-D)
# Replaces per-flow OVS rules with bounded-memory Bloom filter.
# 2 × 2^20 1-bit registers, two CRC32-variant hash functions.
# ═══════════════════════════════════════════════════════════════════════════
BLOOM_SIZE = 1 << 20            # 2^20 = 1,048,576 entries per register
BLOOM_SEED_0 = 0x00000000       # CRC32 variant 0 seed
BLOOM_SEED_1 = 0x9e3779b9       # CRC32 variant 1 seed (golden ratio)


class BloomBlocklist:
    """Blocked Bloom filter matching the P4 implementation (Sec. VI-D)."""

    def __init__(self):
        self.reg0 = bytearray(BLOOM_SIZE)      # 1-bit register 0
        self.reg1 = bytearray(BLOOM_SIZE)      # 1-bit register 1
        self.count = 0                          # number of set flows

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
    """
    Python equivalent of the P4-based AUHT described in Algorithm 1.

    Per-flow state is tracked in Counting Windows (CW).
    A flow is flagged as LDoS if it shows a *periodic burst pattern*:
      - consecutive null CWs (silence) followed by a burst of bytes
      - the null gap is the same across successive bursts  (isPeriodic)
      - burst bytes exceed a threshold

    Fixed per-paper spec (Sec. V-C):
      - S_CW  = 40 ms (not tied to S_SW)
      - BURST_TH = 1500 bytes (not 50000)
      - Hash key = source IP only (not 5-tuple)
    """

    S_CW_MS   = 40.0       # Counting Window = 40 ms (Sec. V-C)
    BURST_TH  = 1500       # burst threshold = 1500 bytes (Sec. V-C)

    def __init__(self):
        self.s_cw_s          = self.S_CW_MS / 1000.0
        self.burst_threshold = self.BURST_TH
        self.start_time      = time.time()
        self.global_cw_id    = 0

        # Per-flow hash arrays  (paper: size 2^17)
        self.flow_cw_id    = {}        # CW_id^flow[F]
        self.bytes_consec  = {}        # bytes_consec^flow[F]
        self.num_null      = {}        # num_null^flow[F]
        self.blocklist     = BloomBlocklist()

    # ── helpers ──
    def _sync_global_cw(self, ts: float):
        self.global_cw_id = int((ts - self.start_time) / self.s_cw_s)

    # ── per-packet entry point ──
    def process_packet(self, src_ip: str, length: int, ts: float):
        """
        Args:
            src_ip:  source IP string (hash key — Sec. V-C: src IP only)
            length:  packet length in bytes
            ts:      packet timestamp (epoch seconds)

        Returns (is_blocked: bool, is_newly_detected: bool).
        """
        self._sync_global_cw(ts)

        if self.blocklist.test(src_ip):
            return True, False

        if src_ip not in self.flow_cw_id:
            self.flow_cw_id[src_ip]   = self.global_cw_id
            self.bytes_consec[src_ip] = length
            self.num_null[src_ip]     = 0
            return False, False

        cw_diff = self.global_cw_id - self.flow_cw_id[src_ip]
        is_periodic  = False
        bytes_burst  = 0

        if cw_diff <= 1:
            # Same / adjacent CW → still in the burst, accumulate
            self.bytes_consec[src_ip] += length
        else:
            # Gap detected → previous burst ended
            bytes_burst = self.bytes_consec[src_ip]
            self.bytes_consec[src_ip] = length          # reset

            # Periodicity check: gap == previous gap?
            prev_null = self.num_null.get(src_ip, 0)
            is_periodic = (prev_null > 0 and prev_null == cw_diff)
            self.num_null[src_ip] = cw_diff

        self.flow_cw_id[src_ip] = self.global_cw_id

        if is_periodic and bytes_burst > self.burst_threshold:
            self.blocklist.add(src_ip)
            return True, True            # newly blocked

        return False, False


# ═══════════════════════════════════════════════════════════════════════════
# PLUTO Monitor — real-time SW / DW aggregation + pre-inference
# ═══════════════════════════════════════════════════════════════════════════
class PlutoMonitor(threading.Thread):
    """
    Background thread that:
      1. Sniffs packets on the ADS switch interfaces (AF_PACKET, RX only)
      2. Aggregates into Sampling Windows  (AggrTB, AggrB)
      3. Groups S_DW consecutive SWs into a Detection Window
      4. Extracts the 4 features (entropy, mean, DWT var_high, var_low)
      5. Runs the pre-inference model
      6. On ATTACK → activates TPSM with Algorithm 1 per-flow filtering
    """

    def __init__(self, switch: str, ifaces: list[str],
                 model, s_sw_ms: float, s_dw: int,
                 log_path: str = "/tmp/pluto_monitor.log"):
        super().__init__(daemon=True)
        self.switch   = switch
        self.ifaces   = ifaces
        self.model    = model
        self.s_sw_s   = s_sw_ms / 1000.0
        self.s_sw_ms  = s_sw_ms
        self.s_dw     = s_dw
        self.running  = True
        self.log_path = log_path

        # SW accumulation
        self.aggr_tb = 0
        self.aggr_b  = 0
        self.sw_buf  = []            # [(AggrTB, AggrB), ...]

        # DW stats
        self.dw_count           = 0
        self.attack_detections  = 0
        self.benign_detections  = 0

        # TPSM / Algorithm 1
        self.tpsm_active  = False
        self.tpsm_start   = 0.0
        self.auht         = None
        self.blocked_flows = set()

    # ── main loop ──
    def run(self):
        logf = open(self.log_path, "w")
        socks = self._bind_sockets()
        if not socks:
            error("[PLUTO] ERROR — no sockets could be bound!\n")
            logf.close()
            return

        info(f"[PLUTO] Monitor started on {self.switch}  "
             f"({len(socks)} ifaces, S_SW={self.s_sw_ms}ms, S_DW={self.s_dw})\n")

        sw_deadline = time.time() + self.s_sw_s

        while self.running:
            now = time.time()
            timeout = max(0.0, sw_deadline - now)

            ready, _, _ = select.select(socks, [], [], timeout)
            for sock in ready:
                self._drain(sock, time.time())

            now = time.time()
            if now >= sw_deadline:
                # ── SW completed ──
                self.sw_buf.append((self.aggr_tb, self.aggr_b))
                self.aggr_tb = 0
                self.aggr_b  = 0
                sw_deadline  = now + self.s_sw_s

                # ── DW completed? ──
                if len(self.sw_buf) >= self.s_dw:
                    self._process_dw(logf)
                    self.sw_buf = []

            # ── TPSM timeout ──
            if self.tpsm_active and (now - self.tpsm_start) > TPSM_DURATION_S:
                info("[PLUTO] TPSM deactivated (60 s expired)\n")
                self.tpsm_active = False
                self.auht        = None

        for s in socks:
            s.close()
        logf.close()

    def stop(self):
        self.running = False

    # ── socket helpers ──
    def _bind_sockets(self):
        out = []
        for iface in self.ifaces:
            try:
                s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                                  socket.ntohs(0x0003))
                s.bind((iface, 0))
                s.setblocking(False)
                out.append(s)
            except OSError as e:
                info(f"[PLUTO] Cannot bind {iface}: {e}\n")
        return out

    def _drain(self, sock, now):
        """Read all pending packets from one raw socket."""
        while True:
            try:
                data, addr = sock.recvfrom(65535)
            except BlockingIOError:
                return

            # addr[2] == 4  →  PACKET_OUTGOING  →  skip to avoid double-count
            if addr[2] == 4:
                continue

            pkt = self._parse(data)
            if pkt is None:
                continue

            # ── SW aggregation ──
            self.aggr_b += pkt["length"]
            if pkt["is_tcp"]:
                self.aggr_tb += pkt["length"]

            # ── per-flow filtering (only while TPSM active) ──
            # Paper Sec. V-C: hash key = source IP only (not 5-tuple)
            if self.tpsm_active and self.auht is not None:
                blocked, newly = self.auht.process_packet(
                    pkt["src_ip"], pkt["length"], now)
                if newly:
                    self._install_bloom_drop(pkt)

    # ── packet parsing ──
    @staticmethod
    def _parse(data):
        """Parse an Ethernet frame → dict with IP-level fields, or None."""
        if len(data) < 34:
            return None
        eth_type = struct.unpack("!H", data[12:14])[0]
        if eth_type != 0x0800:           # not IPv4
            return None
        ihl       = (data[14] & 0x0F) * 4
        total_len = struct.unpack("!H", data[16:18])[0]
        proto     = data[23]
        src_ip    = socket.inet_ntoa(data[26:30])
        dst_ip    = socket.inet_ntoa(data[30:34])
        src_port = dst_port = 0
        if proto in (6, 17) and len(data) >= 14 + ihl + 4:
            src_port, dst_port = struct.unpack("!HH",
                                               data[14 + ihl:14 + ihl + 4])
        return {
            "is_tcp":    proto == 6,
            "length":    total_len,
            "proto":     proto,
            "src_ip":    src_ip,
            "dst_ip":    dst_ip,
            "src_port":  src_port,
            "dst_port":  dst_port,
            "flow_id":   (src_ip, dst_ip, proto, src_port, dst_port),
        }

    # ── DW feature extraction + inference ──
    def _process_dw(self, logf):
        self.dw_count += 1

        aggr_tb = np.array([x[0] for x in self.sw_buf], dtype=float)
        aggr_b  = np.array([x[1] for x in self.sw_buf], dtype=float)

        # Exact same feature extraction as ml_train.py  (Eq. 25-34)
        ent       = entropy_feature(aggr_tb)
        mean_tb   = float(np.mean(aggr_tb))
        vh, vl    = dwt_variance(aggr_b)
        features  = np.array([[ent, mean_tb, vh, vl]])

        pred = int(self.model.predict(features)[0])
        prob = float(self.model.predict_proba(features)[0][1])

        if pred == 1:
            self.attack_detections += 1
        else:
            self.benign_detections += 1

        # ── pretty-print ──
        ts  = time.strftime("%H:%M:%S")
        tag = ("\033[1;31m*** ATTACK ***\033[0m" if pred == 1
               else "\033[1;32m    BENIGN   \033[0m")
        line = (f"[{ts}] DW #{self.dw_count:>4d} | "
                f"ent={ent:>12.1f}  mean={mean_tb:>10.1f}  "
                f"vh={vh:>12.1f}  vl={vl:>12.1f} | "
                f"p={prob:.3f} {tag}")
        info(line + "\n")
        logf.write(line + "\n")
        logf.flush()

        # ── activate TPSM on first detection ──
        if pred == 1 and not self.tpsm_active:
            info("\033[1;33m[PLUTO] =========================================="
                 "==================\033[0m\n")
            info("\033[1;33m[PLUTO]   ATTACK DETECTED — Activating TPSM "
                 "(Algorithm 1, 60 s)\033[0m\n")
            info("\033[1;33m[PLUTO] =========================================="
                 "==================\033[0m\n")
            self.tpsm_active = True
            self.tpsm_start  = time.time()
            self.auht        = AsyncUpdateHashTable()   # S_CW=40ms, BURST_TH=1500 (fixed per paper)

    # ── Bloom-filter blocklist (replaces OVS flow-rule blocking) ──
    def _install_bloom_drop(self, pkt):
        """Add source IP to Bloom-filter blocklist (bounded memory, O(1))."""
        src_ip = pkt["src_ip"]
        if src_ip in self.blocked_flows:
            return
        self.blocked_flows.add(src_ip)

        # Also install an OVS rule for immediate effect in the Mininet
        # software path (the Bloom filter is the authoritative check in P4,
        # but OVS doesn't have Bloom filters, so we use src-IP-only rules)
        cmd = (f"ovs-ofctl add-flow {self.switch} "
               f"priority=65000,ip,"
               f"nw_src={src_ip},"
               f"actions=drop")
        os.system(cmd)
        info(f"\033[1;35m[PLUTO] BLOCKED src_ip: "
             f"{src_ip} (Bloom filter + OVS backup)\033[0m\n")


# ═══════════════════════════════════════════════════════════════════════════
# LDoS Attack Script  (runs on h7 via system python)
# ═══════════════════════════════════════════════════════════════════════════
def write_attack_script(path: str):
    """
    Write a standalone Python script that generates LDoS traffic.
    Parameters match Section II-A / Table IX but randomized dynamically:
      T = random between 0.5s and 2.5s
      L = random between 0.05s and 0.5s
    """
    code = textwrap.dedent(f"""\
        #!/usr/bin/env python3
        \"\"\"LDoS attack generator — runs on h7 (Palo Alto).\"\"\"
        import socket, time, random, sys

        TARGET  = "{VICTIM_IP}"
        N_FLOWS = {ATTACK_FLOW_COUNT}        # number of flows
        PKT_SZ  = 1400                       # bytes per packet
        PORTS   = list(range(9000, 9000 + N_FLOWS))

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        print(f"[ATTACKER] LDoS: Generating RANDOMIZED bursts → {{TARGET}}")
        sys.stdout.flush()
        burst_n = 0

        try:
            while True:
                # Randomize T and L for this specific burst
                t_val = round(random.uniform(0.5, 2.5), 2)
                l_val = round(random.uniform(0.05, 0.5), 2)
                
                t0 = time.time()
                cnt = 0
                while time.time() - t0 < l_val:
                    try:
                        sock.sendto(b"\\\\x00" * PKT_SZ,
                                    (TARGET, random.choice(PORTS)))
                        cnt += 1
                    except Exception:
                        pass
                burst_n += 1
                dur = time.time() - t0
                print(f"[ATTACKER] Burst #{{burst_n}}: {{cnt}} pkts in {{dur:.3f}}s (T={{t_val}}s, L={{l_val}}s)")
                sys.stdout.flush()
                gap = t_val - dur
                if gap > 0:
                    time.sleep(gap)
        except KeyboardInterrupt:
            pass
        finally:
            sock.close()
            print("[ATTACKER] Stopped")
    """)
    with open(path, "w") as f:
        f.write(code)
    os.chmod(path, 0o755)


# ═══════════════════════════════════════════════════════════════════════════
# Mininet Topology  (user-provided, Epoch-like / Internet Topology Zoo)
# ═══════════════════════════════════════════════════════════════════════════
def build_network():
    """Construct the 13-switch topology and start the network."""

    net = Mininet(topo=None, build=False,
                  ipBase="10.0.0.0/12", autoSetMacs=True)

    # ── Controller ──
    info("\033[1;36m*** Adding controller\033[0m\n")
    c0 = net.addController("c0", controller=RemoteController,
                           ip="127.0.0.1", protocol="tcp", port=6633)

    # ── Switches (13 cities) ──
    info("\033[1;36m*** Add switches\033[0m\n")
    sw = {}
    city = [
        ("s1",  "0000000000000001"),   # Houston
        ("s2",  "0000000000000002"),   # Princeton
        ("s3",  "0000000000000003"),   # Atlanta
        ("s4",  "0000000000000004"),   # Pittsburgh
        ("s5",  "0000000000000005"),   # Ithaca
        ("s6",  "0000000000000006"),   # Seattle
        ("s7",  "0000000000000007"),   # Palo Alto  ← ADS
        ("s8",  "0000000000000008"),   # San Diego
        ("s9",  "0000000000000009"),   # Salt Lake City
        ("s10", "000000000000000a"),   # Boulder
        ("s11", "000000000000000b"),   # Lincoln NE
        ("s12", "000000000000000c"),   # Champaign
        ("s13", "000000000000000d"),   # Ann Arbor
    ]
    for name, dpid in city:
        sw[name] = net.addSwitch(name, cls=OVSKernelSwitch, dpid=dpid)

    # ── Hosts ──
    info("\033[1;36m*** Add hosts\033[0m\n")
    hs = {}
    for i in range(1, 14):
        hs[f"h{i}"] = net.addHost(f"h{i}", cls=Host,
                                  ip=f"10.0.0.{i}", defaultRoute=None)

    # ── Local links  (host ↔ switch, 1 Gbps, 0 ms) ──
    info("\033[1;36m*** Add links\033[0m\n")
    local_kw = {"bw": 1000.0, "delay": "0ms"}
    for i in range(1, 14):
        net.addLink(sw[f"s{i}"], hs[f"h{i}"], cls=TCLink, **local_kw)

    # ── City links  (switch ↔ switch, 128 Mbps, propagation delay) ──
    city_links = [
        ("s1",  "s3",  "5.7301ms"),
        ("s1",  "s12", "6.7101ms"),
        ("s1",  "s8",  "10.6415ms"),
        ("s2",  "s3",  "5.752ms"),
        ("s2",  "s5",  "1.4156ms"),
        ("s4",  "s13", "1.8972ms"),
        ("s5",  "s13", "3.0254ms"),
        ("s6",  "s10", "8.1465ms"),
        ("s6",  "s7",  "5.7441ms"),    # Seattle ↔ Palo Alto
        ("s7",  "s13", "16.7352ms"),   # Palo Alto ↔ Ann Arbor
        ("s7",  "s8",  "3.5271ms"),    # Palo Alto ↔ San Diego
        ("s9",  "s10", "2.8798ms"),
        ("s10", "s12", "7.3524ms"),
        ("s11", "s12", "3.6408ms"),
        ("s12", "s13", "2.2703ms"),
    ]
    for a, b, delay in city_links:
        net.addLink(sw[a], sw[b], cls=TCLink, bw=128.0, delay=delay)

    # ── Start ──
    info("\n\033[1;36m*** Starting network\033[0m\n")
    net.build()
    for ctrl in net.controllers:
        ctrl.start()
    for i in range(1, 14):
        net.get(f"s{i}").start([c0])

    # ── Post-config: switch IPs, RSTP, standalone fail-mode ──
    info("\n\033[1;36m*** Post-configure switches\033[0m\n")
    for i in range(1, 14):
        s = net.get(f"s{i}")
        s.cmd(f"ifconfig s{i} 10.0.8.{i}")
        s.cmd(f"ovs-vsctl set bridge s{i} rstp_enable=true")
        # Standalone fail-mode → works even without an SDN controller
        s.cmd(f"ovs-vsctl set-fail-mode s{i} standalone")

    info("\033[1;33m*** Waiting 18 s for RSTP convergence …\033[0m\n")
    time.sleep(18)

    return net, c0


# ═══════════════════════════════════════════════════════════════════════════
# Simulation Orchestration
# ═══════════════════════════════════════════════════════════════════════════
def run_simulation(net, model, s_sw_ms: float, s_dw: int):

    h1 = net.get("h1")   # victim   (Houston)
    h2 = net.get("h2")   # benign   (Princeton)
    h3 = net.get("h3")   # benign   (Atlanta)
    h5 = net.get("h5")   # benign   (Ithaca)
    h7 = net.get("h7")   # attacker (Palo Alto)

    # ─────────── Phase 1: background TCP traffic ───────────
    info("\n\033[1;36m╔═══════════════════════════════════════════════"
         "═════════════╗\033[0m\n")
    info("\033[1;36m║  Phase 1 — Background TCP Traffic             "
         "             ║\033[0m\n")
    info("\033[1;36m╚═══════════════════════════════════════════════"
         "═════════════╝\033[0m\n")

    # iperf server on victim
    h1.cmd("iperf -s -p 5001 &")
    time.sleep(1)

    # Multiple TCP flows (paper: "Iperf to send multiple TCP flows")
    h2.cmd("iperf -c 10.0.0.1 -p 5001 -t 300 -i 10 "
           "> /tmp/iperf_h2.log 2>&1 &")
    h3.cmd("iperf -c 10.0.0.1 -p 5001 -t 300 > /dev/null 2>&1 &")
    h5.cmd("iperf -c 10.0.0.1 -p 5001 -t 300 > /dev/null 2>&1 &")

    info("[SIM] iperf TCP flows active: h2→h1, h3→h1, h5→h1\n")

    # ─────────── Start PLUTO monitor ───────────
    monitor = PlutoMonitor(ADS_SWITCH, ADS_IFACES, model, s_sw_ms, s_dw)
    monitor.start()

    info(f"\033[1;33m[SIM] Monitoring benign traffic for "
         f"{NORMAL_PHASE_S} s …\033[0m\n")
    time.sleep(NORMAL_PHASE_S)

    # ─────────── Phase 2: LDoS attack ───────────
    info("\n\033[1;31m╔═══════════════════════════════════════════════"
         "═════════════╗\033[0m\n")
    info("\033[1;31m║  Phase 2 — LDoS Attack: h7 (Palo Alto) → h1 ("
         "Houston)    ║\033[0m\n")
    info(f"\033[1;31m║  T={ATTACK_PERIOD_S}s   L={BURST_DURATION_S}s"
         f"   flows={ATTACK_FLOW_COUNT}"
         f"                             ║\033[0m\n")
    info("\033[1;31m╚═══════════════════════════════════════════════"
         "═════════════╝\033[0m\n\n")

    attack_script = "/tmp/ldos_attack.py"
    write_attack_script(attack_script)
    h7.cmd(f"python3 {attack_script} > /tmp/attacker.log 2>&1 &")

    info(f"\033[1;33m[SIM] Attack running. Observing for "
         f"{ATTACK_PHASE_S} s …\033[0m\n")
    time.sleep(ATTACK_PHASE_S)

    # ─────────── Summary ───────────
    info("\n\033[1;36m╔═══════════════════════════════════════════════"
         "═════════════╗\033[0m\n")
    info("\033[1;36m║                  Simulation Summary            "
         "            ║\033[0m\n")
    info("\033[1;36m╚═══════════════════════════════════════════════"
         "═════════════╝\033[0m\n")
    info(f"  Detection Windows processed : {monitor.dw_count}\n")
    info(f"  BENIGN predictions          : {monitor.benign_detections}\n")
    info(f"  ATTACK predictions          : {monitor.attack_detections}\n")
    info(f"  Flows blocked (Algorithm 1) : {len(monitor.blocked_flows)}\n")
    info(f"  Monitor log                 : {monitor.log_path}\n")
    info(f"  Attacker log                : /tmp/attacker.log\n")
    info(f"  Iperf throughput log        : /tmp/iperf_h2.log\n\n")

    # Show blocked flows (keyed by source IP only per Sec. V-C)
    if monitor.blocked_flows:
        info("  Blocked source IPs:\n")
        for src_ip in list(monitor.blocked_flows)[:20]:
            info(f"    {src_ip}\n")
        if len(monitor.blocked_flows) > 20:
            info(f"    … and {len(monitor.blocked_flows) - 20} more\n")

    # Show OVS rules on s7
    info("\n  OVS drop rules on s7:\n")
    rules = subprocess.run(["ovs-ofctl", "dump-flows", "s7"],
                           capture_output=True, text=True)
    drop_rules = [l.strip() for l in rules.stdout.splitlines()
                  if "actions=drop" in l]
    for r in drop_rules[:10]:
        info(f"    {r}\n")
    if len(drop_rules) > 10:
        info(f"    … and {len(drop_rules) - 10} more drop rules\n")
    if not drop_rules:
        info("    (none)\n")

    # ─────────── Interactive CLI ───────────
    info("\n\033[1;36m*** Entering Mininet CLI  (type 'exit' to quit)"
         "\033[0m\n")
    info("  Useful commands:\n")
    info("    h1 iperf -c 10.0.0.2 -p 5001 -t 5   "
         " # test post-filtering throughput\n")
    info("    sh ovs-ofctl dump-flows s7            "
         " # inspect blocking rules\n")
    info("    sh cat /tmp/pluto_monitor.log          # full detection log\n")
    info("    sh cat /tmp/iperf_h2.log               # throughput over time\n")
    info("    sh cat /tmp/attacker.log               # attack burst log\n\n")
    CLI(net)

    # Cleanup
    monitor.stop()
    h7.cmd("kill %python3 2>/dev/null")
    h1.cmd("kill %iperf 2>/dev/null")
    h2.cmd("kill %iperf 2>/dev/null")
    h3.cmd("kill %iperf 2>/dev/null")
    h5.cmd("kill %iperf 2>/dev/null")


# ═══════════════════════════════════════════════════════════════════════════
# Main
# ═══════════════════════════════════════════════════════════════════════════
def main():
    ap = argparse.ArgumentParser(
        description="PLUTO LDoS Attack Defense — Mininet Simulation")
    ap.add_argument("--model",  default="pluto_best_model.pkl",
                    help="Path to trained model (.pkl)")
    ap.add_argument("--config", default="pluto_best_config.json",
                    help="Path to model config (.json)")
    ap.add_argument("--s-sw",   type=float, default=None,
                    help="Override S_SW (ms)")
    ap.add_argument("--s-dw",   type=int, default=None,
                    help="Override S_DW")
    args = ap.parse_args()

    # ── Load model ──
    if not os.path.exists(args.model):
        error(f"\n[ERROR] Model file not found: {args.model}\n")
        error("  Run first:\n")
        error("    .venv/bin/python save_model.py --csv combined_dataset.csv\n\n")
        sys.exit(1)

    model = joblib.load(args.model)
    info(f"[PLUTO] Loaded model from {args.model}\n")

    # ── Load config ──
    s_sw_ms = DEFAULT_S_SW_MS
    s_dw    = DEFAULT_S_DW
    if os.path.exists(args.config):
        with open(args.config) as f:
            cfg = json.load(f)
        s_sw_ms = cfg.get("S_SW_ms", DEFAULT_S_SW_MS)
        s_dw    = cfg.get("S_DW",    DEFAULT_S_DW)
        info(f"[PLUTO] Config: S_SW={s_sw_ms}ms  S_DW={s_dw}  "
             f"model={cfg.get('model_name', '?')}  "
             f"AUC={cfg.get('AUC', 0):.4f}\n")
    else:
        info(f"[PLUTO] No config found, using defaults: "
             f"S_SW={s_sw_ms}ms  S_DW={s_dw}\n")

    # ── CLI overrides ──
    if args.s_sw is not None:
        s_sw_ms = args.s_sw
    if args.s_dw is not None:
        s_dw = args.s_dw

    setLogLevel("info")

    # ── Build & run ──
    net, _c0 = build_network()
    try:
        run_simulation(net, model, s_sw_ms, s_dw)
    finally:
        net.stop()


if __name__ == "__main__":
    main()
