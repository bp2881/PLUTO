# PLUTO LDoS Attack Defense System

This project is a reproduction of the evaluation methodology and data plane implementation from the paper **"PLUTO: A Robust LDoS Attack Defense System Executing at Line Speed"** (Tang et al., IEEE TDSC 2025). 

It implements a comprehensive line-speed defense system with three major parts:
1. **P4 Data Plane Implementation**: Implements the PLUTO components in P4₁₆ (BMv2 / v1model) including the Function Tool (fixed-point math for Log2, Sqrt, Sin, Cos, $2^x$), stateful feature computation (Entropy, Variance, DWT), a 2-MAU-stage pre-inference table structure, the AUHT (Algorithm 1) for burst detection, and a bounded-memory Bloom Filter blocklist.
2. **Machine Learning Feature Extraction & Training Pipeline**: Processes raw packet datasets into Sampling Windows (SW) and Detection Windows (DW), computes features, and evaluates tree ensemble models (XGBoost/RandomForest). Provides an offline tool (`model_to_p4.py`) to convert trained models directly into P4 table entries.
3. **Mininet Real-Time Simulation**: A 13-switch topology (Internet Topology Zoo) simulating background traffic and LDoS burst attacks with an embedded traffic monitor mimicking the PLUTO defense system. Includes advanced evaluation scripts to measure detection latency, Mean Recovery Time (MRT), and compare against baseline systems (P&F, Whisper, NetBeacon).

## Prerequisites

- **OS**: Linux (Ubuntu 22.04+ recommended)
- **Mininet**: Required for the network simulation.
- **p4c compiler (optional)**: Required for P4 resource usage evaluation.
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

## Workflow

### 1. Model Training & Exporting
First, train and evaluate the models on your dataset (`combined_dataset.csv`), and then export the best-performing model to be used by the live simulation:

```bash
# Evaluate models across parameter grids
.venv/bin/python ml_train.py --csv combined_dataset.csv --out eval_results

# Export the best model
.venv/bin/python save_model.py --csv combined_dataset.csv
```
*This generates `pluto_best_model.pkl` and `pluto_best_config.json`.*

### 2. (Optional) Convert Model to P4 Table Entries
To run the pre-inference component on the P4 data plane, you can convert the trained tree ensemble model into P4 LPM and Ternary table entries:
```bash
.venv/bin/python model_to_p4.py --model pluto_best_model.pkl --config pluto_best_config.json --out p4src/tables/
```

### 3. Run the Live Mininet Simulation
Simulate a live network under LDoS attack while the PLUTO defense mechanism runs to intercept and drop malicious bursts. (Note: The embedded LDoS attack generator dynamically randomizes attack periods `T` and burst durations `L` on the fly to thoroughly test model resilience).

```bash
# Clean up any stale Mininet state first
sudo mn -c

# Run the simulation
sudo .venv/bin/python topo.py
```
*The simulation runs in phases: 18s RSTP convergence, 30s benign traffic, and 120s attack traffic.*

### 4. Post-Simulation Evaluation
After the simulation finishes, evaluate the effectiveness of the defense (throughput impact, recovery time, baseline comparisons) and the accuracy of the P4 components.

**Evaluate Throughput & Mean Recovery Time (MRT):**
```bash
.venv/bin/python evaluate.py --monitor /tmp/pluto_monitor.log --iperf /tmp/iperf_h2.log --attacker /tmp/attacker.log --out eval_results/
```
*This parses the simulation logs and generates the MRT CDF (`mrt_cdf.png`), a full timeline, throughput impact plot, and attack pattern analysis.*

**Evaluate Large-Scale Randomized Accuracy:**
```bash
.venv/bin/python ryunet_random_sim.py
```
*This performs a high-speed simulation against 10,000 synthetic random DWs (both benign noise and varied attack bursts) to calculate the true F1-score without running Mininet.*

**Run Baseline Comparison (PLUTO vs P&F, Whisper, NetBeacon):**
```bash
.venv/bin/python eval_baselines.py --monitor /tmp/pluto_monitor.log --iperf /tmp/iperf_h2.log --attacker /tmp/attacker.log --out eval_results/
```
*This compares detection latency, attack predictions, and mitigation effectiveness across state-of-the-art baselines.*

**Evaluate P4 Function Tool Fixed-Point Math Accuracy:**
```bash
.venv/bin/python eval_function_tool.py --out eval_results/
```
*This sweeps operand ranges for Log2, Sqrt, Sin, Cos, and $2^x$ to measure the relative error (RE) of the P4 fixed-point approximations.*

**Evaluate P4 Compiler Resource Usage:**
```bash
.venv/bin/python eval_resources.py --p4-dir p4src/ --out eval_results/
```
*This analyzes the P4 code to estimate TCAM/SRAM table occupancy, register memory usage, and MAU stage allocation.*

---

## Directory Structure
- `p4src/`: The complete PLUTO P4₁₆ data plane implementation.
  - `pluto.p4`: Main program.
  - `include/`: Components including `function_tool.p4`, `feature_compute.p4`, `pre_inference.p4`, `auht.p4`, and `bloom_blocklist.p4`.
- `topo.py`: Mininet script constructing the topology, background traffic generation, LDoS attack tool, and PLUTO monitor.
- `model_to_p4.py`: Offline script to convert a trained tree ensemble into P4 pre-inference table entries.
- `ml_train.py` & `save_model.py`: ML pipeline generating performance metrics across parameter grids and saving the best model.
- `evaluate.py`: Parser to calculate throughput degradation (MRT) and visualize simulation log data.
- `eval_baselines.py`: Evaluates P&F, Whisper, and NetBeacon baseline models.
- `eval_function_tool.py`: Validates P4 fixed-point math relative errors.
- `eval_resources.py`: Extracts and parses hardware resource utilization from P4 code.
- `ryunet_random_sim.py`: High-speed synthetic simulator for validating accuracy against 10,000 randomized LDoS patterns.
- `eval_results/`: Output directory containing generated plots, tables, and evaluation reports.
