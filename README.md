# PLUTO LDoS Attack Defense System

This project is a reproduction of the evaluation methodology and data plane implementation from the paper **"PLUTO: A Robust LDoS Attack Defense System Executing at Line Speed"** (Tang et al., IEEE TDSC 2025).

It implements a comprehensive line-speed defense system with three major parts:
1. **Machine Learning Training Pipeline**: Pre-processes raw packet datasets into Sampling Windows (SW) and Detection Windows (DW), computes time-series and frequency features (Entropy, Mean TB, DWT High/Low-Frequency Variance), and trains a high-precision tree ensemble model (`pluto_best_model.pkl`).
2. **Real-Time Line-Speed Defense & Mitigation**: A live packet inspection system (`pluto_defense_system.py`) executing at line speed across Linux/Mininet network interfaces. It computes window features on the fly, runs instant tree inference, activates Algorithm 1 (AUHT) upon attack detection, and installs hardware-level Open vSwitch drop rules and Bloom Filter blocklist entries in real time.
3. **Mininet Simulation & QoS Evaluation Suite**: A 13-switch topology (Internet Topology Zoo) orchestrating decoupled, randomized live background TCP/UDP transactions and dynamic LDoS attack bursts. Includes an evaluation suite (`evaluate.py`) that benchmarks ML error metrics (RMSE, MAE, Accuracy) and network Quality of Service (QoS) metrics (throughput degradation, latency, jitter, packet loss %, CPU, and memory footprint).

## Prerequisites

- **OS**: Linux (Ubuntu 22.04+ recommended)
- **Mininet**: Required for the network simulation and network namespace isolation.
- **Open vSwitch**: Required for line-speed hardware drop rule enforcement (`ovs-ofctl`).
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

## Workflow (How to Run Every Time)

The simulation workflow is modularized into distinct steps: model training from dataset, real-time Mininet simulation with decoupled defense and traffic generator scripts, and post-simulation evaluation.

### 1. Step 1: Train Model According to Dataset
First, train and export the PLUTO pre-inference tree ensemble model from your dataset. You can use the automated runner `train_model.py`, which defaults to `/home/pranav/Downloads/nit_internship/combined_dataset.csv`:

```bash
# Automatically train on combined_dataset.csv and export the best model:
.venv/bin/python train_model.py

# Or specify a custom dataset and fixed grid parameters:
.venv/bin/python train_model.py --csv /path/to/custom_dataset.csv
```
*This generates `pluto_best_model.pkl` and `pluto_best_config.json` in the project directory.*

### 2. Step 2: Run the Real-Time Mininet Simulation
The simulation uses a decoupled, real-time architecture:
- **Script 1 (`pluto_defense_system.py`)**: Acts as the real-time defense & mitigation system. It sniffs packets on switch interfaces (`s7-eth1`..`s7-eth4`), computes Sampling Window / Detection Window features at line speed, runs ML inference, outputs **mandatory real-time logs**, and installs immediate Open vSwitch drop rules / Bloom Filter blocklist entries when attacks are detected.
- **Script 2 (`traffic_generator.py`)**: Orchestrates real-time traffic generation across hosts (server receiver on `h1`, benign TCP/UDP traffic on `h2, h3, h5`, and randomized LDoS UDP bursts on `h7`).
- **Orchestrator (`topo.py`)**: Constructs the 13-switch Internet Topology Zoo network and launches Script 1 and Script 2 concurrently.

To run the full simulation in real time:

```bash
# Clean up any previous Mininet / OVS state first:
sudo mn -c

# Launch the simulation orchestrator:
sudo .venv/bin/python topo.py
```
*The simulation runs in phases:*
1. **0s – 18s**: RSTP network convergence.
2. **18s – 48s (Phase 1, 30s)**: Benign background TCP traffic only (`h2, h3, h5` → `h1`). The defense system logs `BENIGN` predictions.
3. **48s – 168s (Phase 2, 120s)**: Randomized LDoS UDP burst attacks (`h7` → `h1`). The defense system detects bursts, activates Algorithm 1 (AUHT), logs `ATTACK` detections, and enforces real-time drop rules on switch `s7`.
4. **End of Run**: Prints a complete defense summary and enters the interactive Mininet CLI for inspection.

#### Understanding Terminal Output & Two-Stage Blocking Architecture
PLUTO uses an intelligent **Two-Stage Detection & Mitigation Architecture** designed to prevent accidentally blocking normal benign users who happen to be active when an attack occurs:
- 🟢 **Green (`BENIGN`)**: Normal network traffic. The defense system remains dormant with 0% CPU overhead for packet tracking.
- 🔴 **Red (`*** ATTACK ***` & Yellow Banner)**: **Stage 1 (Pre-Inference Window Alert)**. The Random Forest model has detected the statistical waveform of an LDoS burst (high DWT variance and entropy drop) across the Detection Window. This activates **Algorithm 1 (TPSM / AUHT)** for 60 seconds. *Note: Seeing red in the terminal does NOT instantly add every active IP to the blocklist, as that would unfairly ban benign users (False Positives).*
- 🟣 **Magenta / Purple (`[PLUTO MITIGATION] BLOCKED Attack Flow...`)**: **Stage 2 (Algorithm 1 AUHT Confirmation)**. While TPSM is active, Algorithm 1 tracks individual packet timestamps per source IP at line speed. As soon as it confirms that a specific IP (e.g., `10.0.0.7`) is generating repeated periodic LDoS pulses, it triggers mitigation. **This is the exact moment the IP is added to the 8 KB Bloom Filter blocklist and the hardware Open vSwitch drop rule (`actions=drop`) is installed at priority 65000!**

### 2.1 Optional: Running Scripts Separately (Manual Interconnection)
If you want to run `pluto_defense_system.py` (Script 1) and `traffic_generator.py` (Script 2) separately while connecting them together in real time, you have two options:

#### Option A: Inside Mininet Topology (Full OVS Drop Rule Enforced)
Start the Mininet topology in `--manual` mode so it sets up the network without launching automatic background processes:
```bash
sudo mn -c
sudo .venv/bin/python topo.py --manual
```
Once the topology starts, you have two ways to run Script 1 and Script 2 separately:

**Way 1: Directly inside the Mininet CLI prompt (Easiest)**
You don't need separate terminal windows or `sudo` or `mnexec`! Directly in the `mininet>` prompt, run `traffic_generator.py` in its different modes (or use the standalone helper scripts `server_sink.py`, `benign_traffic.py`, and `random_traffic.py`):
```mininet
# 1. Start Server Sink on victim h1:
mininet> h1 .venv/bin/python traffic_generator.py --mode server --port 5001 &

# 2. Start Normal Benign Traffic from host h2 -> h1:
mininet> h2 .venv/bin/python traffic_generator.py --mode normal --target 10.0.0.1 --duration 120 --log /tmp/iperf_h2.log &

# 3. Start Randomized LDoS Attack Bursts from attacker h7 -> h1:
mininet> h7 .venv/bin/python traffic_generator.py --mode attack --target 10.0.0.1 --duration 60 --flows 72 --log /tmp/attacker.log &
```
*(In a separate terminal, run `sudo .venv/bin/python pluto_defense_system.py --switch s1 --ifaces s1-eth1 s1-eth2 s1-eth3 s1-eth4` to monitor switch s1 (which sees ALL benign and attack traffic entering victim h1))*

**Way 2: In Separate External Terminal Windows (using `pgrep` for host PIDs)**
If you prefer running commands in separate terminal windows outside the Mininet CLI prompt, note that `mnexec -a` requires the host's **PID** (not the hostname string `"h1"` or `"h7"`). Use `$(pgrep -f "mininet:<host>$")` (with the `$` anchor to avoid matching `h10`..`h13`) to attach to each host's network namespace:
```bash
# Terminal 1: Run the real-time defense monitoring switch s1 interfaces FIRST (captures 100% of benign and attack traffic)
sudo .venv/bin/python pluto_defense_system.py --switch s1 --ifaces s1-eth1 s1-eth2 s1-eth3 s1-eth4

# Terminal 2: Start traffic sink on victim host h1
sudo mnexec -a $(pgrep -f "mininet:h1$") .venv/bin/python traffic_generator.py --mode server --port 5001

# Terminal 3: Start benign traffic from host h2 -> h1
sudo mnexec -a $(pgrep -f "mininet:h2$") .venv/bin/python traffic_generator.py --mode normal --target 10.0.0.1 --duration 20 --log /tmp/iperf_h2.log

# Terminal 4: Start randomized LDoS attack bursts from attacker h7 -> h1
sudo mnexec -a $(pgrep -f "mininet:h7$") .venv/bin/python traffic_generator.py --mode attack --target 10.0.0.1 --duration 60 --flows 72 --log /tmp/attacker.log
```

#### Option B: Standalone Local Testing (Loopback without Mininet)
Because `pluto_defense_system.py` supports flexible packet offset parsing (Ethernet II, Linux Loopback, and Cooked headers), you can test Script 1 and the traffic scripts connecting directly over your local machine's loopback interface (`lo` / `127.0.0.1`) without launching Mininet:
```bash
# Terminal 1 (requires root/sudo for raw socket binding): Monitor loopback interface
sudo .venv/bin/python pluto_defense_system.py --switch lo --ifaces lo --log /tmp/pluto_monitor.log

# Terminal 2: Generate randomized LDoS attack bursts to localhost
.venv/bin/python random_traffic.py --target 127.0.0.1 --duration 60 --flows 72
```

### 3. Step 3: Post-Simulation Evaluation
After the simulation finishes, evaluate the effectiveness of the defense (throughput impact, recovery time, QoS metrics, and ML accuracy).

**Evaluate System Performance, QoS & ML Accuracy:**
```bash
.venv/bin/python evaluate.py --monitor /tmp/pluto_monitor.log --iperf /tmp/iperf_h2.log --attacker /tmp/attacker_random.log --out eval_results/
```
*This script parses the real-time simulation logs and performs a 10,000-sample randomized test, generating:*
- **Comprehensive Evaluation Report (`eval_results/evaluation_report.txt`)**: Outputs ML error metrics (RMSE, MAE, Accuracy, Precision, Recall, F1) and System QoS benchmarks (Inference Time, Total Processing Time, Mitigation Delay, Packet Loss %, Throughput, Jitter, Latency, CPU %, Memory %).
- **Visual Charts**: Generates `detection_timeline.png`, `throughput_impact.png`, `attack_pattern.png`, `feature_separation.png`, and `mrt_cdf.png`.

---

## Directory Structure
The repository is structured cleanly around the 3-step simulation workflow:

- `train_model.py`: Automated Step 1 runner to train and export the ML model from `combined_dataset.csv`.
- `save_model.py` & `ml_train.py`: Core ML training pipeline that pre-processes datasets and exports `pluto_best_model.pkl`. `save_model.py` delegates training to `ml_train.py` to avoid code duplication.
- `pluto_best_model.pkl` & `pluto_best_config.json`: Trained tree ensemble model and parameter configuration ($S_{SW}=1.0\text{ms}, S_{DW}=8$).
- `pluto_defense_system.py`: Real-time defense script (Script 1) for line-speed packet sniffing, feature extraction, live inference, real-time logging, and OVS drop rule mitigation.
- `traffic_generator.py`: Multi-mode traffic generator wrapper (Script 2) orchestrating phased traffic across Mininet hosts. Delegates to standalone scripts via imports (no duplicated code).
- `topo.py`: Mininet orchestrator constructing the 13-switch Internet Topology Zoo network and running Script 1 and Script 2 concurrently.
- `benign_traffic.py`: Standalone random/discrete benign traffic generator simulating normal TCP/UDP user web and API bursts. Also imported by `traffic_generator.py --mode normal`.
- `random_traffic.py`: Standalone randomized LDoS attacker generating dynamic UDP flood bursts where period $T$ and duration $L$ vary per burst. Also imported by `traffic_generator.py --mode attack --style random`.
- `attacker_traffic.py`: Standalone standard LDoS attacker generating periodic UDP flood bursts with fixed period $T$ and duration $L$. Also imported by `traffic_generator.py --mode attack --style fixed`.
- `server_sink.py`: Standalone traffic sink listening on victim host (`h1`). Also imported by `traffic_generator.py --mode server`.
- `evaluate.py`: Evaluation and reporting suite generating comprehensive QoS, latency, throughput, ML classification metrics, and visual charts.
- `eval_results/`: Output directory storing evaluation charts and the textual evaluation report.
- `requirements.txt`: Python dependencies.
- `README.md`: Complete project documentation and usage instructions.
