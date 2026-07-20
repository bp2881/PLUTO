#!/usr/bin/env python3
"""
PLUTO Statistical Evaluation & Paper Replication
===============================================
Generates statistical evaluations matching the PLUTO paper:
1. Cumulative Distribution Functions (CDF) of the 4 features to show statistical separability.
2. Parameter Sensitivity (Heatmaps/Line plots) showing the impact of S_SW and S_DW on AUC/F1.

Usage:
    .venv/bin/python plot_paper_stats.py
"""

import os
import sys
import pandas as pd
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import seaborn as sns
from ml_train import load_and_preprocess, compute_sw_stats, build_dw_features

def plot_cdfs(df_features, out_dir):
    """Plot the Cumulative Distribution Functions for the 4 features."""
    print("Generating CDF plots for features...")
    
    benign = df_features[df_features["label"] == 0]
    attack = df_features[df_features["label"] == 1]
    
    features = [
        ("entropy", "Information Entropy (AggrTB)"),
        ("mean_tb", "Mean of AggrTB"),
        ("var_high", "DWT High-Frequency Variance"),
        ("var_low", "DWT Low-Frequency Variance")
    ]
    
    fig, axes = plt.subplots(2, 2, figsize=(14, 10))
    fig.suptitle("Cumulative Distribution Functions (CDF) of PLUTO Features", fontsize=16, fontweight="bold")
    axes = axes.flatten()
    
    for idx, (feat_col, feat_name) in enumerate(features):
        ax = axes[idx]
        
        # Sort and compute CDF for benign
        b_vals = np.sort(benign[feat_col].values)
        b_cdf = np.arange(1, len(b_vals) + 1) / len(b_vals)
        ax.plot(b_vals, b_cdf, color="#2ecc71", label="Benign Traffic", linewidth=2)
        
        # Sort and compute CDF for attack
        if len(attack) > 0:
            a_vals = np.sort(attack[feat_col].values)
            a_cdf = np.arange(1, len(a_vals) + 1) / len(a_vals)
            ax.plot(a_vals, a_cdf, color="#e74c3c", label="Attack Traffic", linewidth=2)
            
        ax.set_title(feat_name)
        ax.set_xlabel("Feature Value")
        ax.set_ylabel("CDF")
        ax.grid(True, alpha=0.3)
        ax.legend(loc="lower right")
        
        # Use log scale for features that span huge ranges
        if feat_col in ["var_high", "var_low"]:
            ax.set_xscale("symlog")
            
    plt.tight_layout()
    out_path = os.path.join(out_dir, "feature_cdfs.png")
    plt.savefig(out_path, dpi=150)
    plt.close()
    print(f"Saved {out_path}")

def plot_parameter_sensitivity(results_csv, out_dir):
    """Plot heatmaps and line plots showing effect of S_SW and S_DW on Model Performance."""
    print("Generating parameter sensitivity plots...")
    
    if not os.path.exists(results_csv):
        print(f"Error: {results_csv} not found. Ensure ml_train.py finishes first.")
        return
        
    df = pd.read_csv(results_csv)
    # We filter for a specific model for clarity, e.g., RandomForest
    df_rf = df[df["model"] == "RandomForest"].copy()
    
    if df_rf.empty:
        df_rf = df
        
    # Heatmap for AUC
    pivot_auc = df_rf.pivot(index="S_SW_ms", columns="S_DW", values="AUC")
    pivot_f1 = df_rf.pivot(index="S_SW_ms", columns="S_DW", values="F1")
    
    fig, axes = plt.subplots(1, 2, figsize=(14, 5))
    fig.suptitle("Parameter Sensitivity (RandomForest)", fontsize=16, fontweight="bold")
    
    sns.heatmap(pivot_auc, annot=True, fmt=".4f", cmap="YlGnBu", ax=axes[0])
    axes[0].set_title("AUC across (S_SW, S_DW)")
    axes[0].set_xlabel("Detection Window Size (S_DW in SWs)")
    axes[0].set_ylabel("Sampling Window Size (S_SW in ms)")
    
    sns.heatmap(pivot_f1, annot=True, fmt=".4f", cmap="YlGnBu", ax=axes[1])
    axes[1].set_title("F1 Score across (S_SW, S_DW)")
    axes[1].set_xlabel("Detection Window Size (S_DW in SWs)")
    axes[1].set_ylabel("Sampling Window Size (S_SW in ms)")
    
    plt.tight_layout()
    out_path = os.path.join(out_dir, "parameter_sensitivity.png")
    plt.savefig(out_path, dpi=150)
    plt.close()
    print(f"Saved {out_path}")

def main():
    out_dir = "eval_results"
    os.makedirs(out_dir, exist_ok=True)
    
    # 1. Parameter Sensitivity
    results_csv = os.path.join(out_dir, "pluto_results.csv")
    if os.path.exists(results_csv):
        plot_parameter_sensitivity(results_csv, out_dir)
    else:
        print(f"Waiting for {results_csv} to be generated...")
        
    # 2. CDF of Features for S_SW=1.0, S_DW=8
    print("Loading dataset for feature CDF generation (this takes a moment)...")
    df = load_and_preprocess("combined_dataset.csv")
    sw_stats = compute_sw_stats(df, s_sw_ms=1.0)
    dw_features = build_dw_features(sw_stats, s_dw=8)
    
    plot_cdfs(dw_features, out_dir)
    
    print("\nStatistical evaluation complete.")
    
if __name__ == "__main__":
    main()
