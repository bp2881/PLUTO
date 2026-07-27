# PLUTO LDoS Attack Defense System

This project is a reproduction of the evaluation methodology and data plane implementation from the paper **"PLUTO: A Robust LDoS Attack Defense System Executing at Line Speed"** (Tang et al., IEEE TDSC 2025).

It implements a comprehensive line-speed defense system with three major parts:
1. **Machine Learning Training Pipeline**: Pre-processes raw packet datasets into Sampling Windows (SW) and Detection Windows (DW), computes time-series and frequency features, and trains a high-precision tree ensemble model (`pluto_best_model.pkl`).
2. **Real-Time Line-Speed Defense & Mitigation**: A live packet inspection system (`pluto_defense_system.py`) executing at line speed across Linux/Mininet network interfaces. It computes window features on the fly, runs instant tree inference, activates Algorithm 1 (AUHT) upon attack detection, and installs hardware-level Open vSwitch drop rules and Bloom Filter blocklist entries in real time.
3. **Mininet Simulation & QoS Evaluation Suite**: A 13-switch topology (Internet Topology Zoo) orchestrating dense, decoupled live background TCP/UDP transactions (300 attacker flows and massive benign traffic). Includes an evaluation suite (`evaluate.py`) that benchmarks real-time accuracy and outputs standard CSV logs.

## Prerequisites

- **OS**: Linux (Ubuntu 22.04+ recommended)
- **Mininet**: Required for network simulation and namespace isolation.
- **Open vSwitch**: Required for line-speed hardware drop rule enforcement.
- **Python**: 3.10+

## Installation

1. **Install Mininet and Open vSwitch** (system level):
   ```bash
   sudo apt-get update
   sudo apt-get install mininet openvswitch-switch openvswitch-testcontroller
   ```
2. **Setup Python Virtual Environment**:
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ```

---

## Workflow (How to Run Every Time)

The simulation workflow is modularized into three simple steps: Model Training, Real-Time Simulation, and Evaluation.

### Step 1: Train Model According to Dataset
First, train and export the PLUTO pre-inference tree ensemble model from your dataset (`combined_dataset.csv`):

```bash
.venv/bin/python train_model.py
```
*This generates `pluto_best_model.pkl` and `pluto_best_config.json` in the project directory.*

### Step 2: Run the Real-Time Mininet Simulation
The simulation constructs the 13-switch Internet Topology Zoo network and automatically orchestrates both the PLUTO defense daemon and the traffic generators. The attack spans **300 attacker flows** with massive overlapping benign background traffic.

```bash
# Clean up any previous Mininet / OVS state first:
sudo mn -c

# Launch the simulation orchestrator:
sudo .venv/bin/python topo.py
```

*The simulation runs in phases:*
1. **0s – 18s**: RSTP network convergence.
2. **18s – 113s (Phase 1, 95s)**: Massive benign background TCP/UDP traffic. The defense system accurately logs `BENIGN` predictions (~30% of total simulation).
3. **113s – 333s (Phase 2, 220s)**: High-density Randomized LDoS UDP burst attacks begin. The defense system detects bursts, activates Algorithm 1 (AUHT), logs `ATTACK` detections (~70% of total simulation), and enforces real-time drop rules on the bottleneck switch `s7`.

### Step 3: Post-Simulation Evaluation
After the simulation finishes and drops back to the prompt, evaluate the exact real-time accuracy of the defense.

```bash
.venv/bin/python evaluate.py --monitor /tmp/pluto_monitor.log --iperf /tmp/iperf_h7_0.log --attacker /tmp/attacker_random.log --out eval_results/
```
*This script parses the real-time simulation logs and generates exactly two standard output files:*
- **Comprehensive Text Report (`eval_results/evaluation_report.txt`)**: Outputs ML error metrics, mitigation delays, inference times, CPU/Memory profiling, and detection summaries from the live test.
- **Standard CSV Logging Output (`eval_results/evaluation_results.csv`)**: A clean tabular dataset mapping every Detection Window (DW) to its predicted class, ground truth, and timestamp for your records.

---

## Directory Structure

- `train_model.py`: Automated Step 1 runner to train and export the ML model.
- `save_model.py` & `ml_train.py`: Core ML training pipeline generating `pluto_best_model.pkl`.
- `pluto_defense_system.py`: Real-time defense script (Script 1) for line-speed packet sniffing, inference, and OVS drop rule mitigation.
- `traffic_generator.py`: Multi-mode traffic generator wrapper (Script 2).
- `topo.py`: Mininet orchestrator constructing the 13-switch topology and coordinating all scripts.
- `benign_traffic.py`, `random_traffic.py`, `attacker_traffic.py`, `server_sink.py`: Standalone traffic execution scripts imported automatically by the generator.
- `evaluate.py`: Evaluation and reporting suite generating clean text reports and CSV logs.
- `eval_results/`: Output directory storing the evaluation text and CSV reports.

---

## Advanced / Optional: Manual Execution

If you want to run `pluto_defense_system.py` (Script 1) and `traffic_generator.py` (Script 2) separately while connecting them together manually, you have two options:

#### Option A: Inside Mininet Topology
Start the topology in `--manual` mode:
```bash
sudo mn -c
sudo .venv/bin/python topo.py --manual
```
Then, directly inside the `mininet>` prompt:
```mininet
mininet> h1 .venv/bin/python traffic_generator.py --mode server --port 5001 &
mininet> h7 .venv/bin/python traffic_generator.py --mode normal --target 10.0.0.1 --duration 330 &
mininet> h7 .venv/bin/python traffic_generator.py --mode attack --target 10.0.0.1 --duration 220 --flows 300 &
```
*(In a separate terminal, run `sudo .venv/bin/python pluto_defense_system.py --switch s7 --ifaces s7-eth1 s7-eth2 s7-eth3 s7-eth4` to monitor)*

#### Option B: Standalone Local Testing (Loopback without Mininet)
You can test the scripts directly over your local machine's loopback interface (`lo`) without Mininet:
```bash
# Terminal 1: Monitor loopback interface
sudo .venv/bin/python pluto_defense_system.py --switch lo --ifaces lo --log /tmp/pluto_monitor.log

# Terminal 2: Generate randomized LDoS attack bursts to localhost
.venv/bin/python random_traffic.py --target 127.0.0.1 --duration 60 --flows 300
```
