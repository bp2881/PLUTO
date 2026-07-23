#!/usr/bin/env python3
"""
PLUTO — Model-to-P4 Table Entry Generator
==========================================
Converts a trained tree ensemble (XGBoost/RandomForest/LightGBM) into
P4 table entries for the 2-MAU-stage pre-inference pipeline.

Faithful to: Tang et al., Sections V-B, VI-A, Figs. 16–17.

Pipeline:
  1. Extract all split thresholds per feature from the tree ensemble.
  2. Binary feature encoding: staircase function → LPM table per feature.
  3. Ternary path encoding: concatenate per-feature encodings into a
     ternary string per leaf path → inference_table entries.
  4. Model merging: intersect feature-interval sets across tree pairs,
     discard empty intersections, sum leaf scores offline (Fig. 17).
  5. Pruning: drop merged paths with non-positive leaf score (benign).

Output: JSON file of table entries for BMv2 simple_switch_CLI.

Usage:
    python model_to_p4.py --model pluto_best_model.pkl \\
                          --config pluto_best_config.json \\
                          --out p4src/tables/
"""

import argparse
import json
import os
import sys
import warnings
from itertools import product
from typing import Any

import joblib
import numpy as np

warnings.filterwarnings("ignore")

# Fixed-point parameters (must match headers.p4)
FRAC_WIDTH = 16
FEATURE_NAMES = ["entropy", "mean_tb", "var_high", "var_low"]
MAX_ENCODING_BITS = 32  # max thresholds per feature


# ═══════════════════════════════════════════════════════════════════════════
# 1. Extract split thresholds from tree ensemble
# ═══════════════════════════════════════════════════════════════════════════

def extract_thresholds_sklearn(model) -> dict[int, list[float]]:
    """Extract per-feature split thresholds from sklearn tree ensemble."""
    thresholds = {i: set() for i in range(len(FEATURE_NAMES))}

    if hasattr(model, 'estimators_'):
        # RandomForest / GradientBoosting
        estimators = model.estimators_
        if hasattr(estimators[0], 'tree_'):
            trees = estimators
        else:
            # GradientBoosting: estimators_ is 2D
            trees = [e for row in estimators for e in
                     (row if hasattr(row, '__iter__') else [row])]
    else:
        trees = [model]

    for tree_or_arr in trees:
        if hasattr(tree_or_arr, '__iter__') and not hasattr(tree_or_arr, 'tree_'):
            for t in tree_or_arr:
                _collect_thresholds(t, thresholds)
        else:
            _collect_thresholds(tree_or_arr, thresholds)

    # Sort and deduplicate
    return {k: sorted(v) for k, v in thresholds.items()}


def _collect_thresholds(tree_estimator, thresholds: dict):
    """Recursively collect thresholds from a single decision tree."""
    tree = tree_estimator.tree_
    feature = tree.feature
    threshold = tree.threshold

    for i in range(tree.node_count):
        if feature[i] >= 0:  # not a leaf
            feat_idx = feature[i]
            if feat_idx < len(FEATURE_NAMES):
                thresholds[feat_idx].add(float(threshold[i]))


def extract_thresholds_xgboost(model) -> dict[int, list[float]]:
    """Extract per-feature split thresholds from XGBoost model."""
    thresholds = {i: set() for i in range(len(FEATURE_NAMES))}

    try:
        booster = model.get_booster()
        dump = booster.get_dump(dump_format='json')
    except Exception:
        # Fallback: treat as sklearn-compatible
        return extract_thresholds_sklearn(model)

    for tree_json_str in dump:
        tree_dict = json.loads(tree_json_str)
        _collect_xgb_thresholds(tree_dict, thresholds)

    return {k: sorted(v) for k, v in thresholds.items()}


def _collect_xgb_thresholds(node: dict, thresholds: dict):
    """Recursively collect from XGBoost JSON tree dump."""
    if 'split' in node:
        # Internal node
        feat_name = node['split']
        # XGBoost uses "f0", "f1", etc. as feature names
        try:
            feat_idx = int(feat_name.replace('f', ''))
        except (ValueError, AttributeError):
            feat_idx = FEATURE_NAMES.index(feat_name) if feat_name in FEATURE_NAMES else -1

        if 0 <= feat_idx < len(FEATURE_NAMES):
            thresholds[feat_idx].add(float(node['split_condition']))

        for child in node.get('children', []):
            _collect_xgb_thresholds(child, thresholds)


def extract_thresholds(model) -> dict[int, list[float]]:
    """Dispatch to the right extractor based on model type."""
    model_type = type(model).__name__

    if 'XGB' in model_type:
        return extract_thresholds_xgboost(model)
    else:
        return extract_thresholds_sklearn(model)


# ═══════════════════════════════════════════════════════════════════════════
# 2. Binary Feature Encoding — LPM table entries  (Fig. 16)
# ═══════════════════════════════════════════════════════════════════════════

def float_to_fp(value: float) -> int:
    """Convert a float to Q16 fixed-point."""
    return int(value * (1 << FRAC_WIDTH)) & 0xFFFFFFFF


def generate_encoding_tables(
    thresholds: dict[int, list[float]]
) -> tuple[dict[int, list[dict]], dict[int, int]]:
    """
    For each feature, generate LPM table entries that implement the
    staircase binary encoding.

    Returns:
        encoding_tables: {feat_idx: [{"match_value": ..., "prefix_len": ...,
                                      "encoding": ...}, ...]}
        num_bits:        {feat_idx: number of threshold bits}
    """
    encoding_tables = {}
    num_bits = {}

    for feat_idx in range(len(FEATURE_NAMES)):
        thresh_list = thresholds.get(feat_idx, [])
        n_thresh = min(len(thresh_list), MAX_ENCODING_BITS)
        num_bits[feat_idx] = n_thresh

        if n_thresh == 0:
            # No thresholds → single entry, all zeros
            encoding_tables[feat_idx] = [{
                "match_value": 0,
                "prefix_len": 0,
                "encoding": 0,
                "comment": f"feature {FEATURE_NAMES[feat_idx]}: no thresholds"
            }]
            continue

        entries = []
        thresh_fp = [float_to_fp(t) for t in thresh_list[:n_thresh]]

        # Create staircase: for value in [thresh[i], thresh[i+1]),
        # bits 0..i are set.
        # LPM entry: match on the threshold value with appropriate prefix.
        for i in range(n_thresh + 1):
            # Interval: [thresh[i-1], thresh[i]) for i > 0
            # or [0, thresh[0]) for i == 0
            # or [thresh[n-1], ∞) for i == n_thresh

            # Encoding: lower i bits are set
            encoding = (1 << i) - 1 if i > 0 else 0

            if i == 0:
                # Below first threshold
                lower = 0
                upper = thresh_fp[0] if thresh_fp else 0xFFFFFFFF
            elif i == n_thresh:
                # Above last threshold
                lower = thresh_fp[i - 1]
                upper = 0xFFFFFFFF
            else:
                lower = thresh_fp[i - 1]
                upper = thresh_fp[i]

            # Compute LPM prefix length from interval width
            # We need enough prefix bits to distinguish this interval
            if lower == 0 and upper == 0xFFFFFFFF:
                prefix_len = 0
            else:
                # Find the MSb difference between lower and upper
                diff = lower ^ upper if upper > lower else 1
                msb = diff.bit_length()
                prefix_len = max(32 - msb, 1)

            entries.append({
                "match_value": lower,
                "prefix_len": prefix_len,
                "encoding": encoding,
                "threshold_range": (
                    thresh_list[i - 1] if i > 0 else 0,
                    thresh_list[i] if i < n_thresh else float('inf')
                ),
                "comment": (f"feature {FEATURE_NAMES[feat_idx]}: "
                            f"interval [{entries[-1]['threshold_range'][0] if entries else 0}"
                            f", {thresh_list[i] if i < n_thresh else '∞'})")
            })

        encoding_tables[feat_idx] = entries

    return encoding_tables, num_bits


# ═══════════════════════════════════════════════════════════════════════════
# 3. Extract leaf paths from trees
# ═══════════════════════════════════════════════════════════════════════════

def extract_leaf_paths_sklearn(model) -> list[dict]:
    """
    Extract all root-to-leaf paths from a sklearn tree ensemble.
    Each path is a dict:
      {
        "tree_idx": int,
        "constraints": {feat_idx: [(threshold_idx, direction), ...]},
        "score": float  (leaf value / probability)
      }
    """
    paths = []

    if hasattr(model, 'estimators_'):
        estimators = model.estimators_
        if hasattr(estimators[0], '__iter__'):
            trees = [(i, t) for i, row in enumerate(estimators)
                     for t in (row if hasattr(row, '__iter__') else [row])]
        else:
            trees = list(enumerate(estimators))
    else:
        trees = [(0, model)]

    for tree_idx, tree_est in trees:
        tree = tree_est.tree_
        _traverse_tree(tree, 0, {}, tree_idx, paths)

    return paths


def _traverse_tree(tree, node_id: int, constraints: dict,
                   tree_idx: int, paths: list):
    """Recursively traverse tree, collecting split constraints per path."""
    feature = tree.feature
    threshold = tree.threshold

    if feature[node_id] < 0:
        # Leaf node
        value = tree.value[node_id]
        # For classifier: probability of attack class
        if value.shape[-1] > 1:
            total = value.sum()
            score = float(value[0][1] / total) if total > 0 else 0.0
        else:
            score = float(value[0][0])

        paths.append({
            "tree_idx": tree_idx,
            "constraints": dict(constraints),
            "score": score,
        })
        return

    feat_idx = feature[node_id]
    thresh_val = float(threshold[node_id])

    # Left child: feature < threshold (direction = 0)
    left_constraints = dict(constraints)
    if feat_idx not in left_constraints:
        left_constraints[feat_idx] = []
    left_constraints[feat_idx] = left_constraints[feat_idx] + [
        (thresh_val, 0)  # 0 = less than threshold
    ]
    _traverse_tree(tree, tree.children_left[node_id],
                   left_constraints, tree_idx, paths)

    # Right child: feature >= threshold (direction = 1)
    right_constraints = dict(constraints)
    if feat_idx not in right_constraints:
        right_constraints[feat_idx] = []
    right_constraints[feat_idx] = right_constraints[feat_idx] + [
        (thresh_val, 1)  # 1 = greater or equal
    ]
    _traverse_tree(tree, tree.children_right[node_id],
                   right_constraints, tree_idx, paths)


# ═══════════════════════════════════════════════════════════════════════════
# 4. Convert leaf paths to ternary encodings
# ═══════════════════════════════════════════════════════════════════════════

def path_to_ternary(path: dict, thresholds: dict[int, list[float]],
                    num_bits: dict[int, int]) -> tuple[int, int, float]:
    """
    Convert a leaf path's constraints into a ternary encoding.

    Returns:
        (value, mask, score)
        where value & mask define the ternary match:
          bit = 1 in mask: bit must match value
          bit = 0 in mask: don't care (*)
    """
    total_bits = sum(num_bits.values())
    value = 0
    mask = 0
    offset = 0

    for feat_idx in range(len(FEATURE_NAMES)):
        n_bits = num_bits.get(feat_idx, 0)
        if n_bits == 0:
            continue

        thresh_list = thresholds.get(feat_idx, [])[:n_bits]
        constraints = path.get("constraints", {}).get(feat_idx, [])

        feat_value = 0
        feat_mask = 0

        for thresh_val, direction in constraints:
            # Find which threshold index this corresponds to
            try:
                t_idx = thresh_list.index(thresh_val)
            except ValueError:
                # Threshold not in our list — find closest
                diffs = [abs(t - thresh_val) for t in thresh_list]
                t_idx = int(np.argmin(diffs))

            if direction == 1:
                # feature >= threshold → bit t_idx must be 1
                feat_value |= (1 << t_idx)
                feat_mask |= (1 << t_idx)
            else:
                # feature < threshold → bit t_idx must be 0
                feat_mask |= (1 << t_idx)
                # value bit stays 0

        value |= (feat_value << offset)
        mask |= (feat_mask << offset)
        offset += n_bits

    return value, mask, path["score"]


# ═══════════════════════════════════════════════════════════════════════════
# 5. Model Merging  (Fig. 17)
# ═══════════════════════════════════════════════════════════════════════════

def merge_paths(ternary_paths: list[tuple[int, int, float]]) -> list[tuple[int, int, float]]:
    """
    Merge paths across trees by intersecting their ternary constraints.
    Two paths can be merged if their constraints are compatible (no bit
    position has both 0 and 1 required).

    For multi-tree ensembles: pairwise intersection, sum scores offline.
    Only keep non-empty intersections (feasible paths).
    """
    if len(ternary_paths) <= 1:
        return ternary_paths

    # Group by tree_idx (attached as 4th element)
    from collections import defaultdict
    tree_groups = defaultdict(list)
    for entry in ternary_paths:
        val, mask, score = entry[:3]
        tree_idx = entry[3] if len(entry) > 3 else 0
        tree_groups[tree_idx].append((val, mask, score))

    tree_indices = sorted(tree_groups.keys())

    if len(tree_indices) <= 1:
        return ternary_paths

    # Pairwise merge across trees
    merged = list(tree_groups[tree_indices[0]])

    for t_idx in tree_indices[1:]:
        new_merged = []
        for val_a, mask_a, score_a in merged:
            for val_b, mask_b, score_b in tree_groups[t_idx]:
                # Check compatibility: where both masks have 1,
                # values must agree
                both_care = mask_a & mask_b
                if (val_a & both_care) != (val_b & both_care):
                    continue  # incompatible — empty intersection

                # Merge: union of masks, values from either
                new_mask = mask_a | mask_b
                new_val = (val_a & mask_a) | (val_b & mask_b)
                # Where both specified, they agree (checked above)
                new_score = score_a + score_b

                new_merged.append((new_val, new_mask, new_score))

        merged = new_merged

    return merged


# ═══════════════════════════════════════════════════════════════════════════
# 6. Pruning — drop benign paths
# ═══════════════════════════════════════════════════════════════════════════

def prune_paths(merged_paths: list[tuple[int, int, float]],
                threshold: float = 0.0) -> list[tuple[int, int, float]]:
    """
    Drop paths with score ≤ threshold (benign/negative outcome).
    Only paths that can trigger TPSM need to be installed.
    """
    return [(v, m, s) for v, m, s in merged_paths if s > threshold]


# ═══════════════════════════════════════════════════════════════════════════
# 7. Generate CLI commands for BMv2 simple_switch_CLI
# ═══════════════════════════════════════════════════════════════════════════

def generate_cli_commands(
    encoding_tables: dict[int, list[dict]],
    inference_entries: list[tuple[int, int, float]],
    num_bits: dict[int, int]
) -> list[str]:
    """Generate simple_switch_CLI commands to install table entries."""
    commands = []

    # Feature encoding tables
    for feat_idx in range(len(FEATURE_NAMES)):
        table_name = f"PreInference.encode_feature_{feat_idx}_table"
        for entry in encoding_tables.get(feat_idx, []):
            val = entry["match_value"]
            plen = entry["prefix_len"]
            enc = entry["encoding"]
            commands.append(
                f"table_add {table_name} set_enc_feature_{feat_idx} "
                f"{val}/{plen} => {enc}"
            )

    # Inference table (ternary)
    for val, mask, score in inference_entries:
        # Split val and mask into per-feature 32-bit chunks
        offset = 0
        match_parts = []
        for feat_idx in range(len(FEATURE_NAMES)):
            n_bits = num_bits.get(feat_idx, 0)
            if n_bits == 0:
                match_parts.append("0&&&0")
                continue
            feat_mask_bits = ((1 << n_bits) - 1)
            feat_val = (val >> offset) & feat_mask_bits
            feat_mask = (mask >> offset) & feat_mask_bits
            # Expand to 32-bit for P4 ternary match
            match_parts.append(f"{feat_val}&&&{feat_mask}")
            offset += n_bits

        score_fp = float_to_fp(score)
        priority = 10  # all entries at same priority
        match_str = " ".join(match_parts)
        commands.append(
            f"table_add PreInference.inference_table set_leaf_score "
            f"{match_str} => {score_fp} {priority}"
        )

    return commands


# ═══════════════════════════════════════════════════════════════════════════
# 8. Generate JSON output (for programmatic installation)
# ═══════════════════════════════════════════════════════════════════════════

def generate_json_output(
    encoding_tables: dict[int, list[dict]],
    inference_entries: list[tuple[int, int, float]],
    num_bits: dict[int, int]
) -> dict:
    """Generate a JSON structure with all table entries."""
    output = {
        "metadata": {
            "frac_width": FRAC_WIDTH,
            "features": FEATURE_NAMES,
            "num_bits_per_feature": {FEATURE_NAMES[k]: v
                                     for k, v in num_bits.items()},
        },
        "encoding_tables": {},
        "inference_table": [],
    }

    for feat_idx in range(len(FEATURE_NAMES)):
        fname = FEATURE_NAMES[feat_idx]
        output["encoding_tables"][fname] = []
        for entry in encoding_tables.get(feat_idx, []):
            output["encoding_tables"][fname].append({
                "match_value_fp": entry["match_value"],
                "prefix_len": entry["prefix_len"],
                "encoding": entry["encoding"],
                "threshold_range": [
                    float(entry["threshold_range"][0]),
                    float(entry["threshold_range"][1])
                    if entry["threshold_range"][1] != float('inf')
                    else "inf"
                ] if "threshold_range" in entry else None,
            })

    for val, mask, score in inference_entries:
        output["inference_table"].append({
            "value": val,
            "mask": mask,
            "score": score,
            "score_fp": float_to_fp(score),
        })

    return output


# ═══════════════════════════════════════════════════════════════════════════
# Main
# ═══════════════════════════════════════════════════════════════════════════

def main():
    ap = argparse.ArgumentParser(
        description="Convert trained tree ensemble to P4 table entries")
    ap.add_argument("--model", default="pluto_best_model.pkl",
                    help="Path to trained model (.pkl)")
    ap.add_argument("--config", default="pluto_best_config.json",
                    help="Path to model config (.json)")
    ap.add_argument("--out", default="p4src/tables",
                    help="Output directory for generated files")
    ap.add_argument("--prune-threshold", type=float, default=0.0,
                    help="Drop paths with score ≤ this value (default: 0.0)")
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)

    # ── Load model ──
    if not os.path.exists(args.model):
        print(f"ERROR: Model file not found: {args.model}")
        print("  Run first: python save_model.py --csv combined_dataset.csv")
        sys.exit(1)

    model = joblib.load(args.model)
    print(f"Loaded model from {args.model} ({type(model).__name__})")

    if os.path.exists(args.config):
        with open(args.config) as f:
            cfg = json.load(f)
        print(f"Config: {cfg.get('model_name', '?')}  "
              f"S_SW={cfg.get('S_SW_ms', '?')}ms  S_DW={cfg.get('S_DW', '?')}")

    # ── Step 1: Extract thresholds ──
    print("\n1. Extracting split thresholds...")
    thresholds = extract_thresholds(model)
    for feat_idx, feat_name in enumerate(FEATURE_NAMES):
        thresh = thresholds.get(feat_idx, [])
        print(f"  {feat_name}: {len(thresh)} thresholds")
        if thresh:
            print(f"    range: [{min(thresh):.4f}, {max(thresh):.4f}]")

    # ── Step 2: Generate encoding tables ──
    print("\n2. Generating binary feature encoding tables...")
    encoding_tables, num_bits = generate_encoding_tables(thresholds)
    for feat_idx, feat_name in enumerate(FEATURE_NAMES):
        entries = encoding_tables.get(feat_idx, [])
        print(f"  {feat_name}: {len(entries)} LPM entries, "
              f"{num_bits.get(feat_idx, 0)} encoding bits")

    # ── Step 3: Extract leaf paths ──
    print("\n3. Extracting leaf paths from tree ensemble...")
    leaf_paths = extract_leaf_paths_sklearn(model)
    print(f"  {len(leaf_paths)} total leaf paths")

    # ── Step 4: Convert to ternary encodings ──
    print("\n4. Converting to ternary encodings...")
    ternary_paths = []
    for path in leaf_paths:
        val, mask, score = path_to_ternary(path, thresholds, num_bits)
        ternary_paths.append((val, mask, score, path["tree_idx"]))
    print(f"  {len(ternary_paths)} ternary entries")

    # ── Step 5: Model merging ──
    print("\n5. Merging paths across trees...")
    merged = merge_paths(ternary_paths)
    print(f"  {len(merged)} entries after merging")

    # ── Step 6: Pruning ──
    print(f"\n6. Pruning paths with score ≤ {args.prune_threshold}...")
    pruned = prune_paths(merged, args.prune_threshold)
    print(f"  {len(pruned)} entries after pruning "
          f"(removed {len(merged) - len(pruned)} benign paths)")

    # ── Step 7: Generate outputs ──
    print("\n7. Generating output files...")

    # CLI commands
    cli_commands = generate_cli_commands(encoding_tables, pruned, num_bits)
    cli_path = os.path.join(args.out, "table_entries.txt")
    with open(cli_path, "w") as f:
        f.write("\n".join(cli_commands))
    print(f"  CLI commands: {cli_path} ({len(cli_commands)} commands)")

    # JSON
    json_output = generate_json_output(encoding_tables, pruned, num_bits)
    json_path = os.path.join(args.out, "table_entries.json")
    with open(json_path, "w") as f:
        json.dump(json_output, f, indent=2, default=str)
    print(f"  JSON output:  {json_path}")

    # ── Summary ──
    print(f"\n{'=' * 60}")
    print("Summary:")
    print(f"  Encoding tables: {sum(len(v) for v in encoding_tables.values())} "
          f"total LPM entries across {len(FEATURE_NAMES)} features")
    print(f"  Inference table: {len(pruned)} ternary entries "
          f"(attack-indicative paths)")
    total_bits = sum(num_bits.values())
    print(f"  Total encoding width: {total_bits} bits "
          f"({num_bits})")
    print(f"  MAU stages: 2 (1 encode + 1 match)")


if __name__ == "__main__":
    main()
