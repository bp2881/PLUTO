#!/usr/bin/env python3
"""
PLUTO LDoS Attack Defense — Mininet Simulation Orchestrator (P4/BMv2 edition)
==============================================================================
Faithful to: Tang et al., "PLUTO: A Robust LDoS Attack Defense System
Executing at Line Speed", IEEE TDSC 2025, Section VII-B.

This is the P4/BMv2 replacement for the original OVS-based topo.py. Only the
DATAPLANE changed:

  OVS (OVSKernelSwitch + OpenFlow controller + RSTP)
      -> BMv2 `simple_switch` running p4src/pluto.p4, with a static,
         loop-free forwarding table computed once at start-up from the
         known topology (BFS shortest path), pushed over each switch's
         Thrift CLI port.

  ovs-ofctl add-flow ... nw_src=X,drop
      -> a `blocklist` table entry pushed to switch s7's Thrift port
         (see pluto_defense_system.py's _install_mitigation()).

Everything else — the two real-time scripts, simulation phases, timing
constants — is unchanged from the original.

Usage:
  1. Compile the P4 program (also done automatically if missing):
       make build            # or: p4c-bm2-ss --p4v 16 p4src/pluto.p4 -o p4src/pluto.json
  2. Train the model (unchanged):
       .venv/bin/python train_model.py --csv <dataset.csv>
  3. Run the simulation (requires root/sudo for Mininet + bmv2):
       sudo .venv/bin/python topo.py
"""

import argparse
import os
import subprocess
import sys
import time
import warnings
from collections import deque
from functools import partial

warnings.filterwarnings("ignore")

from mininet.net import Mininet
from mininet.node import Host
from mininet.cli import CLI
from mininet.log import setLogLevel, info, error
from mininet.link import TCLink

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "utils"))
from p4_mininet import P4Switch
from switch_cli import add_forward_entry

# ═══════════════════════════════════════════════════════════════════════════
# Paper Constants (Section II-A, IV-A/B, VII-B, Table IX)
# ═══════════════════════════════════════════════════════════════════════════
ATTACK_PERIOD_S   = 1.0    # ATTACK CYCLE (T)   
ATTACK_PKT_RATE   = 4464.3    # R     
BURST_DURATION_S  = 0.1    # t
ATTACK_FLOW_COUNT = 72      
NORMAL_PHASE_S    = 0      
ATTACK_PHASE_S    = 40       
VICTIM_IP         = "10.0.0.1"
ATTACKER_IP       = "10.0.0.7"
ADS_SWITCH        = "s7"      # PLUTO deployed at Palo Alto
ADS_IFACES        = ["s7-eth1", "s7-eth2", "s7-eth3", "s7-eth4"]

P4_JSON = os.path.join(os.path.dirname(os.path.abspath(__file__)), "p4src", "pluto.json")
P4_SRC  = os.path.join(os.path.dirname(os.path.abspath(__file__)), "p4src", "pluto.p4")

CITIES = [f"s{i}" for i in range(1, 14)]
CITY_LINKS = [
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


def host_mac(i: int) -> str:
    return f"08:00:00:00:00:{i:02x}"


def switch_mac(i: int) -> str:
    return f"08:00:00:0{i:x}:00:01" if i < 10 else f"08:00:00:{i:x}:00:01"


def wait_for_switches(sw: dict, timeout: float = 20.0):
    """Block until every BMv2 switch's Thrift port accepts a TCP connection.

    Replaces the bare time.sleep(3) — guarantees switches are actually ready
    before install_static_routes pushes table entries via simple_switch_CLI.
    A switch whose Thrift port isn't open yet will silently swallow every
    table_add, leaving the forwarding table empty (default_action = drop_pkt).
    """
    import socket
    deadline = time.time() + timeout
    info("\033[1;33m*** Waiting for all BMv2 Thrift ports to be ready ...\033[0m\n")
    for name, switch in sw.items():
        port = switch.thrift_port
        while time.time() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                    break
            except OSError:
                time.sleep(0.1)
        else:
            raise RuntimeError(
                f"[!] {name} Thrift port {port} not ready after {timeout}s — "
                "BMv2 switch may have crashed. Check logs."
            )
    info("\033[1;32m*** All BMv2 switches ready\033[0m\n")


# ═══════════════════════════════════════════════════════════════════════════
# Mininet Topology (Internet Topology Zoo / Abilene-style 13 cities)
# ═══════════════════════════════════════════════════════════════════════════
def maybe_compile_p4():
    if os.path.exists(P4_JSON) and os.path.getmtime(P4_JSON) >= os.path.getmtime(P4_SRC):
        return
    info("\033[1;36m*** Compiling p4src/pluto.p4 with p4c-bm2-ss ...\033[0m\n")
    subprocess.run(["p4c-bm2-ss", "--p4v", "16", P4_SRC, "-o", P4_JSON], check=True)


def build_network():
    """Construct the 13-switch topology (BMv2/P4 dataplane) and start it."""
    maybe_compile_p4()

    p4switch = partial(P4Switch, json_path=P4_JSON, log_console=False, pcap_dump=False)
    net = Mininet(topo=None, build=False, ipBase="10.0.0.0/12", autoSetMacs=False, switch=p4switch)

    # ── Switches (13 cities) — bmv2 simple_switch, no OpenFlow controller needed ──
    info("\033[1;36m*** Add switches (BMv2 simple_switch)\033[0m\n")
    sw = {}
    for i, name in enumerate(CITIES, start=1):
        sw[name] = net.addSwitch(name, cls=p4switch)

    # ── Hosts (explicit IP + MAC so the static routes below are deterministic) ──
    info("\033[1;36m*** Add hosts\033[0m\n")
    hs = {}
    for i in range(1, 14):
        hs[f"h{i}"] = net.addHost(f"h{i}", cls=Host, ip=f"10.0.0.{i}/12",
                                   mac=host_mac(i), defaultRoute=None)

    # ── Local links (host <-> switch, 1 Gbps, 0 ms) ──
    info("\033[1;36m*** Add links\033[0m\n")
    local_kw = {"bw": 1000.0, "delay": "0ms"}
    for i in range(1, 14):
        net.addLink(sw[f"s{i}"], hs[f"h{i}"], cls=TCLink, **local_kw)

    # ── City links (switch <-> switch, 128 Mbps, propagation delay) ──
    for a, b, delay in CITY_LINKS:
        net.addLink(sw[a], sw[b], cls=TCLink, bw=128.0, delay=delay)

    # ── Start (no controller: each bmv2 switch is a standalone dataplane) ──
    info("\n\033[1;36m*** Starting network\033[0m\n")
    net.build()
    for i in range(1, 14):
        net.get(f"s{i}").start([])

    wait_for_switches(sw)

    # ── Static ARP + promiscuous mode (no ARP handling in the P4 program) ──
    info("\033[1;36m*** Installing static ARP entries on hosts\033[0m\n")
    for i in range(1, 14):
        h = hs[f"h{i}"]
        h.cmd(f"ifconfig h{i}-eth0 promisc")
        for j in range(1, 14):
            if i == j:
                continue
            h.cmd(f"arp -s 10.0.0.{j} {host_mac(j)}")

    # ── Compute & install static, loop-free routes on every switch ──
    info("\033[1;36m*** Computing shortest-path routes and pushing to switches\033[0m\n")
    install_static_routes(net, sw, hs)

    return net, sw, hs


def _neighbors_graph():
    """Adjacency list over switches+hosts, mirroring the physical links above."""
    graph = {n: [] for n in CITIES + [f"h{i}" for i in range(1, 14)]}
    for i in range(1, 14):
        graph[f"s{i}"].append(f"h{i}")
        graph[f"h{i}"].append(f"s{i}")
    for a, b, _ in CITY_LINKS:
        graph[a].append(b)
        graph[b].append(a)
    return graph


def _bfs_next_hop(graph, src, dst):
    """Return the first hop from src towards dst (BFS shortest path, unweighted)."""
    if src == dst:
        return None
    visited = {src}
    q = deque([(src, None)])
    parent = {}
    while q:
        node, _ = q.popleft()
        for nb in graph[node]:
            if nb not in visited:
                visited.add(nb)
                parent[nb] = node
                if nb == dst:
                    cur = dst
                    while parent[cur] != src:
                        cur = parent[cur]
                    return cur
                q.append((nb, node))
    return None


def install_static_routes(net, sw, hs):
    graph = _neighbors_graph()
    failures = []

    for i, sname in enumerate(CITIES, start=1):
        switch = net.get(sname)
        thrift_port = switch.thrift_port
        for j in range(1, 14):
            dst_ip = f"10.0.0.{j}"
            if sname == f"s{j}":
                next_hop = f"h{j}"
            else:
                next_hop = _bfs_next_hop(graph, sname, f"h{j}")
            if next_hop is None:
                continue

            neighbor_node = net.get(next_hop)
            conns = switch.connectionsTo(neighbor_node)
            if not conns:
                failures.append(f"{sname}->dst={dst_ip}: no link to {next_hop}")
                continue
            intf, _ = conns[0]
            port = switch.ports[intf]

            result = add_forward_entry(
                thrift_port=thrift_port,
                dst_ip=dst_ip,
                dst_mac=host_mac(j),
                src_mac=switch_mac(i),
                egress_port=port,
            )
            # simple_switch_CLI prints "Entry has been added" on success.
            # An empty result means the CLI timed out (switch not ready);
            # "Error" in result means the CLI rejected the entry.
            if not result or ("Error" in result and "table_add" not in result):
                failures.append(
                    f"{sname}->dst={dst_ip} port={port}: CLI returned {result!r}"
                )

    if failures:
        for f in failures:
            error(f"\033[1;31m[!] Route install FAILED: {f}\033[0m\n")
        raise RuntimeError(
            f"{len(failures)} of {13*12} route entries failed to install. "
            "The most common cause is simple_switch_CLI running under the wrong "
            "Python interpreter (missing 'thrift' package). "
            "See utils/switch_cli.py _find_simple_switch_CLI()."
        )
    info("\033[1;32m*** Static routes installed on all 13 switches\033[0m\n")


# ═══════════════════════════════════════════════════════════════════════════
# Simulation Orchestration (Launching Script 1 & Script 2 in Real-Time)
# ═══════════════════════════════════════════════════════════════════════════
def run_simulation(net, model_path: str, config_path: str, traffic_mode: str = "attack",
                   attack_period_s: float = None, burst_duration_s: float = None,
                   attack_phase_s_override: int = None, pkt_rate: float = None):
    """
    traffic_mode:
      "mixed"  - Phase 1 benign-only, then Phase 2 benign+attack (original/default behavior).
      "benign" - Benign traffic only, for the whole run. No attack burst is ever launched.
                 Use this to measure the model's false-positive rate on clean traffic in
                 isolation, without any ground-truth ambiguity.
      "attack" - Attack traffic only, for the whole run (no benign background traffic).
                 Use this to measure the model's recall/false-negative rate on attack
                 traffic in isolation.
    Isolating the two lets evaluate.py score each run against a single, unambiguous
    ground-truth label instead of the mixed run's naive "before/after 30s" split.
    """
    assert traffic_mode in ("mixed", "benign", "attack")

    # Resolve effective attack parameters — CLI overrides win over module constants.
    eff_attack_period_s  = attack_period_s  if attack_period_s  is not None else ATTACK_PERIOD_S
    eff_burst_duration_s = burst_duration_s if burst_duration_s is not None else BURST_DURATION_S
    eff_attack_phase_s   = attack_phase_s_override if attack_phase_s_override is not None else ATTACK_PHASE_S
    eff_pkt_rate         = pkt_rate if pkt_rate is not None else ATTACK_PKT_RATE

    # Phase durations depend on traffic_mode: benign/attack-only runs use the full
    # NORMAL_PHASE_S + ATTACK_PHASE_S span as a single uninterrupted phase.
    if traffic_mode == "mixed":
        normal_phase_s, attack_phase_s = NORMAL_PHASE_S, eff_attack_phase_s
    elif traffic_mode == "attack":
        normal_phase_s, attack_phase_s = NORMAL_PHASE_S + eff_attack_phase_s, 0
    else:  # "attack"
        normal_phase_s, attack_phase_s = 0, NORMAL_PHASE_S + eff_attack_phase_s

    h1 = net.get("h1")   # victim   (Houston)
    h2 = net.get("h2")   # neutral quality-probe host (not attacker/benign traffic source)
    h7 = net.get("h7")   # attacker (Palo Alto)

    script_dir  = os.path.dirname(os.path.abspath(__file__))
    tg_script   = os.path.join(script_dir, "traffic_generator.py")
    def_script  = os.path.join(script_dir, "pluto_defense_system.py")
    probe_script = os.path.join(script_dir, "utils", "network_probe.py")
    python      = sys.executable

    bg_procs = []

    info("\n\033[1;36m╔══════════════════════════════════════════════════════════════╗\033[0m\n")
    info("\033[1;36m║  Phase 1 — Background TCP Traffic (Normal Phase)            ║\033[0m\n")
    info("\033[1;36m╚══════════════════════════════════════════════════════════════╝\033[0m\n")

    info("[SIM] Launching Script 2 (Server Mode) on Victim Host h1...\n")
    p_server = h1.popen(
        [python, "-u", tg_script, "--mode", "server", "--port", "5001"],
        stdout=open("/tmp/h1_server.log", "w"),
        stderr=open("/tmp/h1_server_err.log", "w"),
    )
    bg_procs.append(("h1-server", p_server))
    time.sleep(1)

    if p_server.poll() is not None:
        error(f"\033[1;31m[SIM] WARNING: Server on h1 exited immediately (rc={p_server.returncode}). Check /tmp/h1_server_err.log\033[0m\n")

    info("[SIM] Launching iperf3 server on h1:6001 (for network quality metrics)...\n")
    # Must use iperf3 — network_probe.py uses `iperf3 -c -u --json` on the client
    # side; iperf3 clients cannot connect to a classic iperf server.
    p_iperf_srv = h1.popen(
        ["iperf3", "-s", "-p", "6001"],
        stdout=open("/tmp/h1_iperf_udp.log", "w"),
        stderr=open("/tmp/h1_iperf_udp_err.log", "w"),
    )
    bg_procs.append(("h1-iperf-udp-server", p_iperf_srv))
    time.sleep(1)

    info("[SIM] Launching network quality probe (latency/jitter/throughput/packet-loss) on h2 -> h1...\n")
    total_probe_duration = normal_phase_s + attack_phase_s + 10
    p_probe = h2.popen(
        [python, "-u", probe_script,
         "--target", VICTIM_IP, "--port", "6001",
         "--duration", str(total_probe_duration), "--interval", "5",
         "--log", "/tmp/pluto_metrics/network_metrics.csv"],
        stdout=open("/tmp/h2_probe.log", "w"),
        stderr=open("/tmp/h2_probe_err.log", "w"),
    )
    bg_procs.append(("h2-network-probe", p_probe))

    if traffic_mode == "benign":
        info("[SIM] traffic-mode=attack -> skipping benign background traffic entirely.\n")
    else:
        info("[SIM] Launching Script 2 (Normal Mode) on Benign Host h7...\n")
        normal_traffic_duration = normal_phase_s + attack_phase_s + 15
        for i in range(3):
            p = h7.popen(
                [python, "-u", tg_script,
                 "--mode", "normal",
                 "--target", VICTIM_IP,
                 "--port", "5001",
                 "--duration", str(normal_traffic_duration),
                 "--interval", "10",
                 "--log", f"/tmp/iperf_h7_{i}.log"],
                stdout=open(f"/tmp/h7_normal_{i}.log", "w"),
                stderr=open(f"/tmp/h7_normal_{i}_err.log", "w"),
            )
            bg_procs.append((f"h7-normal-{i}", p))

    time.sleep(2)
    for name, proc in bg_procs:
        if proc.poll() is not None:
            error(f"\033[1;31m[SIM] WARNING: {name} exited immediately (rc={proc.returncode}). Check /tmp/*_err.log\033[0m\n")

    info("[SIM] Launching Script 1 (Real-Time Defense & Mitigation System)...\n")
    defense_log = "/tmp/pluto_monitor.log"
    total_sim_duration = normal_phase_s + attack_phase_s + 5
    defense_cmd = [
        python, "-u", def_script,
        "--switch", ADS_SWITCH,
        "--ifaces", *ADS_IFACES,
        "--model", model_path,
        "--config", config_path,
        "--log", defense_log,
        "--metrics-dir", "/tmp/pluto_metrics",
        "--duration", str(total_sim_duration)
    ]
    defense_env = os.environ.copy()
    defense_env["PYTHONUNBUFFERED"] = "1"
    defense_proc = subprocess.Popen(defense_cmd, env=defense_env, stdout=sys.stdout, stderr=sys.stderr)

    if normal_phase_s > 0:
        info(f"\033[1;33m[SIM] Observing benign traffic for {normal_phase_s} s ...\033[0m\n")
        time.sleep(normal_phase_s)

    if traffic_mode == "attack":
        info("\n[SIM] traffic-mode=benign -> skipping attack phase entirely.\n")
        info(f"\033[1;33m[SIM] Observing benign-only traffic for the remainder ({attack_phase_s} s) ...\033[0m\n")
        # Nothing further to launch; just let the benign background traffic run out.
    else:
        info("\n\033[1;31m╔══════════════════════════════════════════════════════════════╗\033[0m\n")
        info("\033[1;31m║  Phase 2 — LDoS Attack: h7 (Palo Alto) -> h1 (Houston)       ║\033[0m\n")
        info(f"\033[1;31m║  T={eff_attack_period_s}s   L={eff_burst_duration_s}s   flows={ATTACK_FLOW_COUNT}                           ║\033[0m\n")
        info("\033[1;31m╚══════════════════════════════════════════════════════════════╝\033[0m\n\n")

        info("[SIM] Launching Script 2 (Attack Mode) on Attacker Host h7...\n")
        _attack_cmd = [
            python, "-u", tg_script,
            "--mode", "attack",
            "--style", "fixed",
            "--t", str(eff_attack_period_s),
            "--l", str(eff_burst_duration_s),
            "--target", VICTIM_IP,
            "--duration", str(attack_phase_s),
            "--flows", str(ATTACK_FLOW_COUNT),
        ]
        if eff_pkt_rate is not None:
            _attack_cmd += ["--rate", str(eff_pkt_rate)]
        _attack_cmd += ["--log", "/tmp/attacker.log"]
        p_attack = h7.popen(
            _attack_cmd,
            stdout=open("/tmp/h7_attack.log", "w"),
            stderr=open("/tmp/h7_attack_err.log", "w"),
        )
        bg_procs.append(("h7-attack", p_attack))

        time.sleep(2)
        if p_attack.poll() is not None:
            error(f"\033[1;31m[SIM] WARNING: Attack on h7 exited immediately (rc={p_attack.returncode}). Check /tmp/h7_attack_err.log\033[0m\n")

        info(f"\033[1;33m[SIM] Attack running in real time. Observing for {attack_phase_s} s ...\033[0m\n")
        time.sleep(attack_phase_s)

    info("\n[SIM] Simulation phase complete. Waiting for defense monitor summary...\n")
    try:
        defense_proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        defense_proc.terminate()
        defense_proc.wait()

    info("\n\033[1;36m*** Entering Mininet CLI (type 'exit' to quit)\033[0m\n")
    info("  Useful inspection commands:\n")
    info("    h1 iperf -c 10.0.0.2 -p 5001 -t 5    # Test post-mitigation throughput\n")
    info("    sh simple_switch_CLI --thrift-port 9096 <<< 'table_dump blocklist'   # s7 blocklist (device_id 6 -> port 9090+6)\n")
    info("    sh cat /tmp/pluto_monitor.log         # View mandatory real-time logs\n")
    info("    sh cat /tmp/attacker.log              # View LDoS attack burst history\n")
    info("    sh ls /tmp/pluto_metrics/             # dw_metrics.csv, response_metrics.csv, resource_metrics.csv, network_metrics.csv\n")
    info("  Then evaluate everything (including the new metrics) with:\n")
    info(f"    python3 evaluate.py --traffic-mode {traffic_mode}\n\n")
    CLI(net)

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
    parser = argparse.ArgumentParser(description="PLUTO Simulation Orchestrator (P4/BMv2 dataplane)")
    parser.add_argument("--model",  default="pluto_best_model.pkl", help="Path to trained model (.pkl)")
    parser.add_argument("--config", default="pluto_best_config.json", help="Path to model config (.json)")
    parser.add_argument("--manual", action="store_true", help="Start topology only (no automatic simulation)")
    parser.add_argument("--traffic-mode", choices=["mixed", "benign", "attack"], default="attack",
                        help="'mixed' (default): benign phase then benign+attack phase, as in the paper. "
                             "'benign': benign traffic only, whole run, no attack ever launched — isolates the "
                             "false-positive rate. 'attack': attack traffic only, whole run, no benign background "
                             "traffic — isolates the recall/false-negative rate. Pass the matching --traffic-mode "
                             "to evaluate.py afterwards so ground truth is scored correctly.")
    parser.add_argument("--attack-t", type=float, default=None,
                        help="Attack period T in seconds (default: ATTACK_PERIOD_S=1.0 from constants). "
                             "This is the interval between LDoS burst onsets and should match TCP minRTO.")
    parser.add_argument("--attack-l", type=float, default=None,
                        help="Burst duration L in seconds (default: BURST_DURATION_S=0.212 from constants). "
                             "This is how long each UDP flood burst lasts; the paper uses ~avg RTT.")
    parser.add_argument("--attack-rate", type=float, default=None,
                        help="Packet rate in packets/sec during each burst (default: None = full line rate). "
                             "Lower values simulate a slower, stealthier attacker.")
    parser.add_argument("--attack-duration", type=int, default=None,
                        help="Attack phase duration in seconds (default: ATTACK_PHASE_S=60 from constants). "
                             "Overrides only the attack phase; the normal/benign phase is unchanged.")
    args = parser.parse_args()

    if not os.path.exists(args.model) and not args.manual:
        error(f"\n[!] ERROR: Model file not found: {args.model}\n")
        error("    Please run Step 1 first:\n")
        error("      .venv/bin/python train_model.py\n\n")
        sys.exit(1)

    setLogLevel("info")

    net, sw, hs = build_network()
    try:
        if args.manual:
            info("\n\033[1;36m╔══════════════════════════════════════════════════════════════╗\033[0m\n")
            info("\033[1;36m║  MANUAL MODE — P4/BMv2 Topology Online (No Auto-Simulation)  ║\033[0m\n")
            info("\033[1;36m╚══════════════════════════════════════════════════════════════╝\033[0m\n")
            info("    mininet> h1 python3 traffic_generator.py --mode server --port 5001 &\n")
            info("    mininet> h2 python3 traffic_generator.py --mode normal --target 10.0.0.1 --duration 120 --log /tmp/iperf_h2.log &\n")
            info("    mininet> h7 python3 traffic_generator.py --mode attack --target 10.0.0.1 --duration 60 --flows 72 --log /tmp/attacker.log &\n")
            info("    mininet> sh python3 pluto_defense_system.py --switch s7 --ifaces s7-eth1 s7-eth2 s7-eth3 s7-eth4 &\n\n")
            CLI(net)
        else:
            run_simulation(net, args.model, args.config,
                           traffic_mode=args.traffic_mode,
                           attack_period_s=args.attack_t,
                           burst_duration_s=args.attack_l,
                           attack_phase_s_override=args.attack_duration,
                           pkt_rate=args.attack_rate)
    finally:
        net.stop()


if __name__ == "__main__":
    main()