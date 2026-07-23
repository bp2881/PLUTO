#!/usr/bin/env python3
"""
Large-Scale Random Attack Simulation for PLUTO
================================================
Generates 10,000 Detection Windows (DWs) with random configurations
to test the true capability of the model and calculate a new F1-score.
"""

import sys
import time
import random
import numpy as np
import joblib
from sklearn.metrics import f1_score, precision_score, recall_score, confusion_matrix

# Import feature extraction functions from the project
from ml_train import entropy_feature, dwt_variance

def generate_random_dw(s_dw=32, is_attack=False):
    """
    Generates a single Detection Window (32 SWs).
    """
    # Base normal traffic (matching the Mininet baseline where idle = 0)
    aggr_tb = np.zeros(s_dw)
    aggr_b = np.zeros(s_dw)
    
    # Sometimes inject small background noise
    if random.random() < 0.2:
        noise_idx = random.sample(range(s_dw), k=random.randint(1, 5))
        for idx in noise_idx:
            aggr_tb[idx] = random.uniform(100, 500)
            aggr_b[idx] = aggr_tb[idx] + random.uniform(0, 100)
            
    if is_attack:
        # Inject random LDoS burst within this DW
        # An LDoS burst might span several SWs
        burst_length_sws = random.randint(2, 16) 
        start_idx = random.randint(0, s_dw - burst_length_sws)
        
        for idx in range(start_idx, start_idx + burst_length_sws):
            # Massive spikes representing bottleneck filling
            spike = random.uniform(15000, 35000)
            aggr_tb[idx] += spike
            aggr_b[idx] += spike + random.uniform(100, 1000)
            
    return aggr_tb, aggr_b

def evaluate_model_large_scale(num_samples=10000):
    model_path = "pluto_best_model.pkl"
    try:
        model = joblib.load(model_path)
        print(f"[*] Loaded model: {model_path}")
    except Exception as e:
        print(f"[!] Failed to load model: {e}")
        return

    print(f"\n[*] Generating {num_samples} random Detection Windows...")
    y_true = []
    features_list = []
    
    # 50% Attack, 50% Normal
    for _ in range(num_samples):
        is_attack = random.choice([True, False])
        y_true.append(1 if is_attack else 0)
        
        tb, b = generate_random_dw(s_dw=32, is_attack=is_attack)
        
        ent = entropy_feature(tb)
        mean_tb = float(np.mean(tb))
        vh, vl = dwt_variance(b)
        
        features_list.append([ent, mean_tb, vh, vl])
        
    X = np.array(features_list)
    y_true = np.array(y_true)
    
    print("[*] Running PLUTO Model Inference...")
    start_t = time.time()
    y_pred = model.predict(X)
    duration = time.time() - start_t
    
    # Calculate Metrics
    f1 = f1_score(y_true, y_pred)
    prec = precision_score(y_true, y_pred)
    rec = recall_score(y_true, y_pred)
    cm = confusion_matrix(y_true, y_pred)
    
    print("\n" + "="*50)
    print("   LARGE-SCALE RANDOM SIMULATION RESULTS")
    print("="*50)
    print(f"  Total Samples Tested : {num_samples} DWs")
    print(f"  Inference Time       : {duration:.4f} seconds ({(duration/num_samples)*1000:.4f} ms per DW)")
    print("-" * 40)
    print(f"  Accuracy / New F1-Score:")
    print(f"    F1 Score  : {f1:.4f}")
    print(f"    Precision : {prec:.4f}")
    print(f"    Recall    : {rec:.4f}")
    print("-" * 40)
    print(f"  Confusion Matrix:")
    print(f"                   Predicted Benign   Predicted Attack")
    print(f"    Actual Benign: {cm[0][0]:<18} {cm[0][1]}")
    print(f"    Actual Attack: {cm[1][0]:<18} {cm[1][1]}")
    print("="*50)

if __name__ == "__main__":
    evaluate_model_large_scale(10000)
