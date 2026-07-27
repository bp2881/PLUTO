#!/usr/bin/env python3
"""
PLUTO LDoS Attack Defense — Mininet Simulation Orchestrator
=============================================================
Faithful to: Tang et al., "PLUTO: A Robust LDoS Attack Defense System
Executing at Line Speed", IEEE TDSC 2025, Section VII-B.

Architecture (Decoupled & Modular Real-Time Workflow):
  1. Step 1 (Offline/Pre-requisite): Model training via `train_model.py`
  2. Step 2 (Real-Time Simulation): This script (topo.py) builds the 13-switch
     Internet Topology Zoo network and orchestrates two real-time scripts:
     - Script 1 (pluto_defense_system.py): Sniffs switch interfaces, computes
       features in real time, runs inference, prints mandatory real-time logs,
       and installs mitigation rules (Bloom Filter + OVS drop rules).
     - Script 2 (traffic_generator.py): Orchestrates normal benign traffic and
       randomized LDoS UDP burst attacks across hosts.

Simulation phases:
  Phase 1 (0 – 30 s)  : Background TCP traffic only  -> Script 1 monitors & logs BENIGN
  Phase 2 (30 s – end) : LDoS attack from h7 -> h1   -> Script 1 detects -> activates
                         Algorithm 1 (AUHT) -> blocks attack flows in real time.

Usage:
  # 1. Train model from dataset:
  .venv/bin/python train_model.py --csv /home/pranav/Downloads/nit_internship/combined_dataset.csv

  # 2. Run simulation (requires root/sudo for Mininet):
  sudo .venv/bin/python topo.py
"""

import argparse
import os
import subprocess
import sys
import time
import warnings

warnings.filterwarnings("ignore")

from mininet.net import Mininet
from mininet.node import RemoteController, OVSKernelSwitch, Host
from mininet.cli import CLI
from mininet.log import setLogLevel, info, error
from mininet.link import TCLink

# ═══════════════════════════════════════════════════════════════════════════
# Paper Constants (Section II-A, IV-A/B, VII-B, Table IX)
# ═══════════════════════════════════════════════════════════════════════════
ATTACK_PERIOD_S   = 1.0       # T = minRTO = 1 s
BURST_DURATION_S  = 0.212     # L ≈ 212 ms
ATTACK_FLOW_COUNT = 300       # IP pool size = 300
NORMAL_PHASE_S    = 95        # benign-only traffic before attack (30% = ~88 DWs)
ATTACK_PHASE_S    = 220       # how long the attack runs (70% = ~220 DWs)
VICTIM_IP         = "10.0.0.1"
ATTACKER_IP       = "10.0.0.7"
ADS_SWITCH        = "s7"      # PLUTO deployed at Palo Alto
ADS_IFACES        = ["s7-eth1", "s7-eth2", "s7-eth3", "s7-eth4"]


# ═══════════════════════════════════════════════════════════════════════════
# Mininet Topology (Internet Topology Zoo / Abilene-style 13 cities)
# ═══════════════════════════════════════════════════════════════════════════
def build_network():
    """Construct the 13-switch topology and start the network."""
    net = Mininet(topo=None, build=False, ipBase="10.0.0.0/12", autoSetMacs=True)

    # ── Controller ──
    info("\033[1;36m*** Adding controller\033[0m\n")
    c0 = net.addController("c0", controller=RemoteController,
                           ip="127.0.0.1", protocol="tcp", port=6633)

    # ── Switches (13 cities) ──
    info("\033[1;36m*** Add switches\033[0m\n")
    sw = {}
    cities = [
        ("s1",  "0000000000000001"),   # Houston
        ("s2",  "0000000000000002"),   # Princeton
        ("s3",  "0000000000000003"),   # Atlanta
        ("s4",  "0000000000000004"),   # Pittsburgh
        ("s5",  "0000000000000005"),   # Ithaca
        ("s6",  "0000000000000006"),   # Seattle
        ("s7",  "0000000000000007"),   # Palo Alto (ADS deployed here)
        ("s8",  "0000000000000008"),   # San Diego
        ("s9",  "0000000000000009"),   # Salt Lake City
        ("s10", "000000000000000a"),   # Boulder
        ("s11", "000000000000000b"),   # Lincoln NE
        ("s12", "000000000000000c"),   # Champaign
        ("s13", "000000000000000d"),   # Ann Arbor
    ]
    for name, dpid in cities:
        sw[name] = net.addSwitch(name, cls=OVSKernelSwitch, dpid=dpid)

    # ── Hosts ──
    info("\033[1;36m*** Add hosts\033[0m\n")
    hs = {}
    for i in range(1, 14):
        hs[f"h{i}"] = net.addHost(f"h{i}", cls=Host, ip=f"10.0.0.{i}", defaultRoute=None)

    # ── Local links (host <-> switch, 1 Gbps, 0 ms) ──
    info("\033[1;36m*** Add links\033[0m\n")
    local_kw = {"bw": 1000.0, "delay": "0ms"}
    for i in range(1, 14):
        net.addLink(sw[f"s{i}"], hs[f"h{i}"], cls=TCLink, **local_kw)

    # ── City links (switch <-> switch, 128 Mbps, propagation delay) ──
    city_links = [
        ("s1",  "s3",  "5.7301ms"),
        ("s1",  "s12", "6.7101ms"),
        ("s1",  "s8",  "10.6415ms"),
        ("s2",  "s3",  "5.752ms"),
        ("s2",  "s5",  "1.4156ms"),
        ("s4",  "s13", "1.8972ms"),
        ("s5",  "s13", "3.0254ms"),
        ("s6",  "s10", "8.1465ms"),
        ("s6",  "s7",  "5.7441ms"),    # Seattle <-> Palo Alto
        ("s7",  "s13", "16.7352ms"),   # Palo Alto <-> Ann Arbor
        ("s7",  "s8",  "3.5271ms"),    # Palo Alto <-> San Diego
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
        s.cmd(f"ovs-vsctl set-fail-mode s{i} standalone")

    info("\033[1;33m*** Waiting 18 s for RSTP convergence ...\033[0m\n")
    time.sleep(18)

    return net


# ═══════════════════════════════════════════════════════════════════════════
# Simulation Orchestration (Launching Script 1 & Script 2 in Real-Time)
# ═══════════════════════════════════════════════════════════════════════════
def run_simulation(net, model_path: str, config_path: str):
    h1 = net.get("h1")   # victim   (Houston)
    h10 = net.get("h10") # benign   (Indianapolis)
    h11 = net.get("h11") # benign   (Atlanta)
    h13 = net.get("h13") # benign   (New York)
    h7 = net.get("h7")   # attacker (Palo Alto)

    script_dir = os.path.dirname(os.path.abspath(__file__))
    tg_script  = os.path.join(script_dir, "traffic_generator.py")
    def_script = os.path.join(script_dir, "pluto_defense_system.py")
    python     = sys.executable

    # Track all background host processes for cleanup
    bg_procs = []

    # ─────────── Phase 1: Background TCP Traffic ───────────
    info("\n\033[1;36m╔══════════════════════════════════════════════════════════════╗\033[0m\n")
    info("\033[1;36m║  Phase 1 — Background TCP Traffic (Normal Phase)            ║\033[0m\n")
    info("\033[1;36m╚══════════════════════════════════════════════════════════════╝\033[0m\n")

    # Launch Script 2 (--mode server) on victim h1
    info("[SIM] Launching Script 2 (Server Mode) on Victim Host h1...\n")
    p_server = h1.popen(
        [python, "-u", tg_script, "--mode", "server", "--port", "5001"],
        stdout=open("/tmp/h1_server.log", "w"),
        stderr=open("/tmp/h1_server_err.log", "w"),
    )
    bg_procs.append(("h1-server", p_server))
    time.sleep(1)

    # Verify server started
    if p_server.poll() is not None:
        error(f"\033[1;31m[SIM] WARNING: Server on h1 exited immediately (rc={p_server.returncode}). Check /tmp/h1_server_err.log\033[0m\n")

    # Launch Script 2 (--mode normal) on benign hosts
    # We spawn all benign traffic on h7 because OVS RSTP (Spanning Tree) 
    # routes other hosts around s7. h7 is directly connected to s7!
    info("[SIM] Launching Script 2 (Normal Mode) on Benign Host h7...\n")
    for i in range(3):
        p = h7.popen(
            [python, "-u", tg_script,
             "--mode", "normal",
             "--target", VICTIM_IP,
             "--port", "5001",
             "--duration", "330",
             "--interval", "10",
             "--log", f"/tmp/iperf_h7_{i}.log"],
            stdout=open(f"/tmp/h7_normal_{i}.log", "w"),
            stderr=open(f"/tmp/h7_normal_{i}_err.log", "w"),
        )
        bg_procs.append((f"h7-normal-{i}", p))

    time.sleep(2)

    # Verify benign traffic generators started
    for name, proc in bg_procs:
        if proc.poll() is not None:
            error(f"\033[1;31m[SIM] WARNING: {name} exited immediately (rc={proc.returncode}). Check /tmp/*_err.log\033[0m\n")

    # Launch Script 1 (Real-Time Defense & Mitigation System) in the background
    info("[SIM] Launching Script 1 (Real-Time Defense & Mitigation System)...\n")
    defense_log = "/tmp/pluto_monitor.log"
    total_sim_duration = NORMAL_PHASE_S + ATTACK_PHASE_S + 5
    defense_cmd = [
        python, "-u", def_script,
        "--switch", ADS_SWITCH,
        "--ifaces", *ADS_IFACES,
        "--model", model_path,
        "--config", config_path,
        "--log", defense_log,
        "--duration", str(total_sim_duration)
    ]
    defense_env = os.environ.copy()
    defense_env["PYTHONUNBUFFERED"] = "1"
    defense_proc = subprocess.Popen(
        defense_cmd,
        env=defense_env,
        stdout=sys.stdout,
        stderr=sys.stderr,
    )

    info(f"\033[1;33m[SIM] Observing benign traffic for {NORMAL_PHASE_S} s ...\033[0m\n")
    time.sleep(NORMAL_PHASE_S)

    # ─────────── Phase 2: LDoS Attack Traffic ───────────
    info("\n\033[1;31m╔══════════════════════════════════════════════════════════════╗\033[0m\n")
    info("\033[1;31m║  Phase 2 — LDoS Attack: h7 (Palo Alto) -> h1 (Houston)       ║\033[0m\n")
    info(f"\033[1;31m║  T={ATTACK_PERIOD_S}s   L={BURST_DURATION_S}s   flows={ATTACK_FLOW_COUNT}                           ║\033[0m\n")
    info("\033[1;31m╚══════════════════════════════════════════════════════════════╝\033[0m\n\n")

    # Launch Script 2 (--mode attack) on attacker h7
    info("[SIM] Launching Script 2 (Attack Mode) on Attacker Host h7...\n")
    p_attack = h7.popen(
        [python, "-u", tg_script,
         "--mode", "attack",
         "--target", VICTIM_IP,
         "--duration", str(ATTACK_PHASE_S),
         "--flows", str(ATTACK_FLOW_COUNT),
         "--log", "/tmp/attacker.log"],
        stdout=open("/tmp/h7_attack.log", "w"),
        stderr=open("/tmp/h7_attack_err.log", "w"),
    )
    bg_procs.append(("h7-attack", p_attack))

    time.sleep(2)
    if p_attack.poll() is not None:
        error(f"\033[1;31m[SIM] WARNING: Attack on h7 exited immediately (rc={p_attack.returncode}). Check /tmp/h7_attack_err.log\033[0m\n")

    info(f"\033[1;33m[SIM] Attack running in real time. Observing for {ATTACK_PHASE_S} s ...\033[0m\n")
    time.sleep(ATTACK_PHASE_S)

    # Wait for defense daemon to finish printing its summary
    info("\n[SIM] Simulation phase complete. Waiting for defense monitor summary...\n")
    try:
        defense_proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        defense_proc.terminate()
        defense_proc.wait()

    # ─────────── Interactive CLI ───────────
    info("\n\033[1;36m*** Entering Mininet CLI (type 'exit' to quit)\033[0m\n")
    info("  Useful inspection commands:\n")
    info("    h1 iperf -c 10.0.0.2 -p 5001 -t 5    # Test post-mitigation throughput\n")
    info("    sh ovs-ofctl dump-flows s7            # Inspect OVS drop rules on s7\n")
    info("    sh cat /tmp/pluto_monitor.log         # View mandatory real-time logs\n")
    info("    sh cat /tmp/iperf_h2.log              # View benign throughput over time\n")
    info("    sh cat /tmp/attacker.log              # View LDoS attack burst history\n\n")
    CLI(net)

    # Cleanup background processes
    info("[SIM] Cleaning up host background processes...\n")
    for name, proc in bg_procs:
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass


def main():
    parser = argparse.ArgumentParser(description="PLUTO Simulation Orchestrator (Decoupled Real-Time Architecture)")
    parser.add_argument("--model",  default="pluto_best_model.pkl", help="Path to trained model (.pkl)")
    parser.add_argument("--config", default="pluto_best_config.json", help="Path to model config (.json)")
    parser.add_argument("--manual", action="store_true", help="Start Mininet topology only (no automatic simulation) for running scripts separately")
    args = parser.parse_args()

    if not os.path.exists(args.model) and not args.manual:
        error(f"\n[!] ERROR: Model file not found: {args.model}\n")
        error("    Please run Step 1 first:\n")
        error("      .venv/bin/python train_model.py\n\n")
        sys.exit(1)

    setLogLevel("info")

    net = build_network()
    try:
        if args.manual:
            info("\n\033[1;36m╔══════════════════════════════════════════════════════════════╗\033[0m\n")
            info("\033[1;36m║  MANUAL MODE — Mininet Topology Online (No Auto-Simulation)  ║\033[0m\n")
            info("\033[1;36m╚══════════════════════════════════════════════════════════════╝\033[0m\n")
            info("  You have two ways to run Script 1 and Script 2 separately:\n\n")
            info("  ── WAY 1: Directly inside this Mininet CLI prompt (Easiest) ──\n")
            info("    mininet> h1 .venv/bin/python traffic_generator.py --mode server --port 5001 &\n")
            info("    mininet> h2 .venv/bin/python traffic_generator.py --mode normal --target 10.0.0.1 --duration 120 --log /tmp/iperf_h2.log &\n")
            info("    mininet> h7 .venv/bin/python traffic_generator.py --mode attack --target 10.0.0.1 --duration 60 --flows 72 --log /tmp/attacker.log &\n\n")
            info("  ── WAY 2: In Separate External Terminal Windows (using pgrep for host PIDs) ──\n")
            info("  [Terminal 1 - Defense System on Switch s7]:\n")
            info("    sudo .venv/bin/python pluto_defense_system.py --switch s7 --ifaces s7-eth1 s7-eth2 s7-eth3 s7-eth4\n\n")
            info("  [Terminal 2 - Traffic Sink on Victim h1]:\n")
            info("    sudo mnexec -a $(pgrep -f \"mininet:h1\") .venv/bin/python traffic_generator.py --mode server --port 5001\n\n")
            info("  [Terminal 3 - Normal Traffic from Benign Host h2]:\n")
            info("    sudo mnexec -a $(pgrep -f \"mininet:h2\") .venv/bin/python traffic_generator.py --mode normal --target 10.0.0.1 --duration 120 --log /tmp/iperf_h2.log\n\n")
            info("  [Terminal 4 - LDoS Attack Bursts from Attacker h7]:\n")
            info("    sudo mnexec -a $(pgrep -f \"mininet:h7\") .venv/bin/python traffic_generator.py --mode attack --target 10.0.0.1 --duration 60 --flows 72 --log /tmp/attacker.log\n\n")
            CLI(net)
        else:
            run_simulation(net, args.model, args.config)
    finally:
        net.stop()


if __name__ == "__main__":
    main()
