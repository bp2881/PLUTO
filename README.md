# PLUTO LDoS Attack Defense System

This project is a reproduction of the evaluation methodology from the paper **"PLUTO: A Robust LDoS Attack Defense System Executing at Line Speed"** (Tang et al., IEEE TDSC 2025). 

It implements a two-part system:
1. **Machine Learning Feature Extraction & Training Pipeline**: Processes raw packet datasets into Sampling Windows (SW) and Detection Windows (DW), computes entropy, mean, and Haar DWT variance (high and low frequencies) as per the paper, and evaluates XGBoost/RandomForest/LightGBM models.
2. **Mininet Real-Time Simulation**: A 13-switch topology (Internet Topology Zoo) simulating background traffic and LDoS burst attacks (T=1s, L=212ms) with an embedded traffic monitor mimicking the PLUTO line-speed defense system (TPSM & AUHT algorithms).

## Prerequisites

- **OS**: Linux (Ubuntu 22.04+ recommended)
- **Mininet**: Required for the network simulation.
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

### 1. Statistical Evaluation & Paper Replication
To evaluate the models on your dataset (`combined_dataset.csv`) across the grid of Sampling Windows (`S_SW`) and Detection Windows (`S_DW`) as done in the paper:

```bash
# Run the full grid search and training sweep (Warning: this takes ~10 minutes for 8.5M packets)
.venv/bin/python ml_train.py --csv combined_dataset.csv --out eval_results

# Generate CDF feature plots and Parameter Sensitivity Heatmaps
.venv/bin/python plot_paper_stats.py
```
*Results are saved as PNGs and CSVs in the `eval_results/` directory.*

### 2. Exporting the Best Model
Once evaluated, export the best-performing model to be used by the live simulation:

```bash
.venv/bin/python save_model.py --csv combined_dataset.csv
```
*This generates `pluto_best_model.pkl` and `pluto_best_config.json`.*

### 3. Running the Live Mininet Simulation
Simulate a live network under LDoS attack while the PLUTO defense mechanism runs in a background thread to intercept and drop malicious bursts.

```bash
# Clean up any stale Mininet state first
sudo mn -c

# Run the simulation
sudo .venv/bin/python topo.py
```
*The simulation runs in phases: 18s RSTP convergence, 30s benign traffic, and 120s attack traffic.* 
*When done, type `exit` in the mininet CLI.*

### 4. Post-Simulation Evaluation
Evaluate the effectiveness of the defense during the simulation (e.g. measuring the degradation of TCP throughput and the exact timing of LDoS bursts).

```bash
.venv/bin/python evaluate.py
```
*This parses the simulation logs and generates a full timeline, throughput impact plot, and attack pattern analysis in `eval_results/`.*

---

## Directory Structure
- `ml_train.py`: ML pipeline generating performance metrics across parameter grids.
- `plot_paper_stats.py`: Generates plots replicating the paper's statistical evaluations (CDFs and heatmaps).
- `save_model.py`: Script to generate the `.pkl` artifact for simulation.
- `topo.py`: Mininet script constructing the topology, background traffic generation, and LDoS attack tool.
- `evaluate.py`: Parser to calculate throughput degradation and visualize log data.
- `eval_results/`: Output directory containing generated plots, models, and evaluation reports.
