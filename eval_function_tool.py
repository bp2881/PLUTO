#!/usr/bin/env python3
"""
PLUTO — Function Tool Relative Error Evaluation
================================================
Sweeps the acceptable operand range for each fixed-point function
(Log2, Sqrt, Sin, Cos, 2^x) and compares the P4 fixed-point output
to a Python double-precision reference.

Reports: mean/σ of relative error (Table VI/Fig. 25 from the paper).

Faithful to: Tang et al., Table V (operand ranges), Table VI (RE results).

Usage:
    python eval_function_tool.py --out eval_results/
"""

import argparse
import math
import os
import sys
import warnings

import numpy as np

warnings.filterwarnings("ignore")

try:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    HAS_MPL = True
except ImportError:
    HAS_MPL = False

# Fixed-point parameters (must match headers.p4)
FRAC_WIDTH = 16
FP_ONE = 1 << FRAC_WIDTH


# ═══════════════════════════════════════════════════════════════════════════
# Fixed-Point Arithmetic Model  (Python equivalent of P4 Function Tool)
# ═══════════════════════════════════════════════════════════════════════════

def to_fp(x: float) -> int:
    """Convert float to Q16 fixed-point (32-bit unsigned)."""
    return int(x * FP_ONE) & 0xFFFFFFFF


def from_fp(x_fp: int) -> float:
    """Convert Q16 fixed-point back to float."""
    # Handle signed values (bit 31 = sign)
    if x_fp & 0x80000000:
        return -(((~x_fp) + 1) & 0xFFFFFFFF) / FP_ONE
    return x_fp / FP_ONE


def fp_msb_pos(x_fp: int) -> int:
    """Find MSb position (equivalent to cal_msb_i_table)."""
    if x_fp == 0:
        return 0
    return x_fp.bit_length() - 1


def fp_log2(x_fp: int) -> int:
    """
    Log2 in fixed-point using the mapping reduction method (Eqs. 6-10).

    x_fp encodes value x as x_fp = x << 16. So:
      log2(x) = log2(x_fp) - 16
              = msb_pos(x_fp) - 16 + log2(1 + mantissa)

    where mantissa is the fractional part after normalizing x_fp so that
    the MSb is stripped, and the remaining bits form [0,1).

    log2(1+m) ≈ m - m²/2 + m³/3  (3rd-order polynomial, Eq. 8)
    """
    if x_fp <= 0:
        return 0

    msb = fp_msb_pos(x_fp)

    # The integer part of log2(x) = msb_pos(x_fp) - FRAC_WIDTH
    int_log2 = msb - FRAC_WIDTH

    # Extract mantissa: normalize x_fp so MSb is stripped
    # mantissa = (x_fp / (1 << msb)) - 1.0, but in Q16.
    if msb > 0:
        mask = (1 << msb) - 1     # mask below MSb
        remainder = x_fp & mask   # bits below MSb
        # Scale remainder to [0, 1) in Q16: (remainder << 16) / (1 << msb)
        m_fp = (remainder << FRAC_WIDTH) >> msb
    else:
        m_fp = 0

    m_fp = m_fp & 0xFFFF  # clamp to Q16 range [0, 65535]

    # log2(1+m) ≈ m - m²/2 + m³/3  (Eq. 8)
    m_sq = (m_fp * m_fp) >> 16          # m² in Q16
    m_cu = (m_sq * m_fp) >> 16          # m³ in Q16
    term1 = m_fp
    term2 = m_sq >> 1                    # m²/2
    term3 = (m_cu * 21845) >> 16         # m³/3 (1/3 in Q16 = 21845)

    log2_frac = term1 - term2 + term3

    # Final: log2(x) in Q16 = (int_log2 << 16) + log2_frac
    result = (int_log2 << FRAC_WIDTH) + log2_frac
    return result & 0xFFFFFFFF


def fp_exp2(x_fp: int) -> int:
    """
    2^x in fixed-point (Eqs. 16-17).
    2^x = 2^int_part * 2^frac_part

    2^frac ≈ 1 + f*ln(2) + f²*ln²(2)/2  (2nd-order Taylor)
    """
    int_part = (x_fp >> 16) & 0xFFFF
    frac_part = x_fp & 0xFFFF

    # 2^frac using 2nd-order Taylor: 2^f = e^(f*ln2)
    LN2_Q16 = 45426   # ln(2) in Q16
    f_ln2 = (frac_part * LN2_Q16) >> 16     # f*ln2 in Q16
    f_ln2_sq = (f_ln2 * f_ln2) >> 16         # (f*ln2)² in Q16

    exp2_frac = FP_ONE + f_ln2 + (f_ln2_sq >> 1)  # 1 + f*ln2 + (f*ln2)²/2

    # 2^int_part: left-shift
    if int_part < 16:
        result = exp2_frac << int_part
    else:
        result = exp2_frac << 15     # clamp to avoid overflow
    return result & 0xFFFFFFFF


def fp_sqrt(x_fp: int) -> int:
    """Sqrt via Log2: sqrt(x) = 2^(log2(x)/2)."""
    if x_fp <= 0:
        return 0
    log2_x = fp_log2(x_fp)
    half_log2 = log2_x >> 1  # log2(x) / 2
    return fp_exp2(half_log2)


def fp_sin(x_fp: int) -> int:
    """
    Sin in fixed-point using direct reduction (Eq. 15).
    Step 1: Reduce x mod 2π, determine quadrant
    Step 2: sin(r) ≈ r - r³/6  (3rd-order polynomial)
    """
    # Constants in Q16
    two_pi_fp = 411775    # 2π << 16
    pi_fp = 205887        # π << 16
    half_pi_fp = 102944   # π/2 << 16

    # Modulo 2π
    if x_fp >= two_pi_fp:
        x_fp = x_fp % two_pi_fp

    # Determine quadrant
    if x_fp < half_pi_fp:
        quadrant = 0
        r = x_fp
    elif x_fp < pi_fp:
        quadrant = 1
        r = pi_fp - x_fp
    elif x_fp < (pi_fp + half_pi_fp):
        quadrant = 2
        r = x_fp - pi_fp
    else:
        quadrant = 3
        r = two_pi_fp - x_fp

    # Polynomial: sin(r) ≈ r - r³/6
    r_sq = (r * r) >> 16                    # r² in Q16
    r_cu = (r_sq * r) >> 16                 # r³ in Q16
    r_cu_div6 = (r_cu * 10923) >> 16        # r³/6 (1/6 ≈ 10923/65536)

    sin_r = r - r_cu_div6

    # Apply quadrant sign
    if quadrant >= 2:
        sin_r = -sin_r

    return sin_r & 0xFFFFFFFF


def fp_cos(x_fp: int) -> int:
    """cos(x) = sin(x + π/2)."""
    return fp_sin(x_fp + 102944)  # + π/2 in Q16


# ═══════════════════════════════════════════════════════════════════════════
# Evaluation Sweep
# ═══════════════════════════════════════════════════════════════════════════

# Operand ranges from Table V (paper)
OPERAND_RANGES = {
    "Log2":  (1.0,     65536.0),      # [1, 2^16]
    "Sqrt":  (1.0,     65536.0),      # [1, 2^16] (below 1.0 Q16 loses precision)
    "Sin":   (0.0,     2 * math.pi),  # [0, 2π]
    "Cos":   (0.0,     2 * math.pi),  # [0, 2π]
    "Exp2":  (0.0,     14.0),         # [0, 14] (2^15 = 32768 fits Q16 output)
}

# Reference functions
REFERENCE_FUNCS = {
    "Log2":  math.log2,
    "Sqrt":  math.sqrt,
    "Sin":   math.sin,
    "Cos":   math.cos,
    "Exp2":  lambda x: 2 ** x,
}

# Fixed-point implementations
FP_FUNCS = {
    "Log2":  fp_log2,
    "Sqrt":  fp_sqrt,
    "Sin":   fp_sin,
    "Cos":   fp_cos,
    "Exp2":  fp_exp2,
}


def evaluate_function(name: str, n_points: int = 10000) -> dict:
    """
    Sweep the operand range at fine stride, compare fixed-point to
    double-precision reference. Report mean/σ of relative error.
    """
    lo, hi = OPERAND_RANGES[name]
    ref_func = REFERENCE_FUNCS[name]
    fp_func = FP_FUNCS[name]

    operands = np.linspace(lo, hi, n_points)
    rel_errors = []
    abs_errors = []
    fp_results = []
    ref_results = []

    for x in operands:
        # Reference (double precision)
        try:
            ref = ref_func(x)
        except (ValueError, OverflowError):
            continue

        if abs(ref) < 1e-10:
            continue  # skip near-zero to avoid division by zero in RE

        # Fixed-point computation
        x_fp = to_fp(x)
        result_fp = fp_func(x_fp)
        result_float = from_fp(result_fp)

        # Relative error
        re = abs(result_float - ref) / abs(ref)
        rel_errors.append(re)
        abs_errors.append(abs(result_float - ref))
        fp_results.append(result_float)
        ref_results.append(ref)

    rel_errors = np.array(rel_errors)
    abs_errors = np.array(abs_errors)

    return {
        "name": name,
        "n_points": len(rel_errors),
        "operand_range": (lo, hi),
        "re_mean": float(np.mean(rel_errors)) if len(rel_errors) > 0 else 0,
        "re_std": float(np.std(rel_errors)) if len(rel_errors) > 0 else 0,
        "re_max": float(np.max(rel_errors)) if len(rel_errors) > 0 else 0,
        "re_median": float(np.median(rel_errors)) if len(rel_errors) > 0 else 0,
        "ae_mean": float(np.mean(abs_errors)) if len(abs_errors) > 0 else 0,
        "ae_max": float(np.max(abs_errors)) if len(abs_errors) > 0 else 0,
        "operands": operands[:len(rel_errors)],
        "rel_errors": rel_errors,
        "fp_results": np.array(fp_results),
        "ref_results": np.array(ref_results),
    }


# ═══════════════════════════════════════════════════════════════════════════
# Plotting
# ═══════════════════════════════════════════════════════════════════════════

def plot_re_results(results: list[dict], out_dir: str):
    """Plot relative error distributions and error-vs-operand (Fig. 25)."""
    if not HAS_MPL:
        return

    n_funcs = len(results)

    # Figure 1: RE distribution histograms
    fig, axes = plt.subplots(1, n_funcs, figsize=(4 * n_funcs, 4))
    if n_funcs == 1:
        axes = [axes]
    fig.suptitle("Function Tool — Relative Error Distribution", fontsize=14,
                 fontweight="bold")

    for ax, r in zip(axes, results):
        re = r["rel_errors"]
        if len(re) == 0:
            ax.set_title(f"{r['name']} (no data)")
            continue
        ax.hist(re * 100, bins=50, color="#3498db", alpha=0.7, edgecolor="white")
        ax.axvline(r["re_mean"] * 100, color="#e74c3c", linestyle="--",
                   label=f"μ = {r['re_mean']*100:.3f}%")
        ax.set_xlabel("Relative Error (%)")
        ax.set_ylabel("Count")
        ax.set_title(f"{r['name']}")
        ax.legend(fontsize=8)

    plt.tight_layout()
    path = os.path.join(out_dir, "function_tool_re_histogram.png")
    plt.savefig(path, dpi=150, bbox_inches="tight")
    plt.close()
    print(f"  Saved: {path}")

    # Figure 2: RE vs operand value
    fig, axes = plt.subplots(1, n_funcs, figsize=(4 * n_funcs, 4))
    if n_funcs == 1:
        axes = [axes]
    fig.suptitle("Function Tool — Relative Error vs Operand", fontsize=14,
                 fontweight="bold")

    for ax, r in zip(axes, results):
        ops = r["operands"]
        re = r["rel_errors"]
        if len(re) == 0:
            continue
        ax.scatter(ops[:len(re)], re * 100, s=1, alpha=0.3, color="#2ecc71")
        ax.set_xlabel("Operand value")
        ax.set_ylabel("Relative Error (%)")
        ax.set_title(f"{r['name']}")
        ax.set_yscale("log")

    plt.tight_layout()
    path = os.path.join(out_dir, "function_tool_re_vs_operand.png")
    plt.savefig(path, dpi=150, bbox_inches="tight")
    plt.close()
    print(f"  Saved: {path}")

    # Figure 3: Actual vs Reference
    fig, axes = plt.subplots(1, n_funcs, figsize=(4 * n_funcs, 4))
    if n_funcs == 1:
        axes = [axes]
    fig.suptitle("Function Tool — Fixed-Point vs Reference", fontsize=14,
                 fontweight="bold")

    for ax, r in zip(axes, results):
        fp_r = r["fp_results"]
        ref_r = r["ref_results"]
        if len(fp_r) == 0:
            continue
        ax.scatter(ref_r, fp_r, s=1, alpha=0.3, color="#e67e22")
        lims = [min(ref_r.min(), fp_r.min()), max(ref_r.max(), fp_r.max())]
        ax.plot(lims, lims, "k--", alpha=0.5, linewidth=0.5, label="ideal")
        ax.set_xlabel("Reference (float64)")
        ax.set_ylabel("Fixed-point result")
        ax.set_title(f"{r['name']}")
        ax.legend(fontsize=8)

    plt.tight_layout()
    path = os.path.join(out_dir, "function_tool_fp_vs_ref.png")
    plt.savefig(path, dpi=150, bbox_inches="tight")
    plt.close()
    print(f"  Saved: {path}")


# ═══════════════════════════════════════════════════════════════════════════
# Main
# ═══════════════════════════════════════════════════════════════════════════

def main():
    ap = argparse.ArgumentParser(
        description="PLUTO Function Tool — Relative Error Evaluation")
    ap.add_argument("--out", default="eval_results",
                    help="Output directory for plots and report")
    ap.add_argument("--points", type=int, default=10000,
                    help="Number of test points per function")
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)

    print("=" * 60)
    print("  PLUTO Function Tool — Relative Error Evaluation")
    print("=" * 60)

    all_results = []

    for func_name in ["Log2", "Sqrt", "Sin", "Cos", "Exp2"]:
        print(f"\n{'─' * 40}")
        print(f"  {func_name}  (range: {OPERAND_RANGES[func_name]})")
        print(f"{'─' * 40}")

        result = evaluate_function(func_name, args.points)
        all_results.append(result)

        print(f"  Points evaluated : {result['n_points']}")
        print(f"  Mean RE          : {result['re_mean']*100:.4f}%")
        print(f"  Std RE (σ)       : {result['re_std']*100:.4f}%")
        print(f"  Max RE           : {result['re_max']*100:.4f}%")
        print(f"  Median RE        : {result['re_median']*100:.4f}%")
        print(f"  Mean AE          : {result['ae_mean']:.6f}")
        print(f"  Max AE           : {result['ae_max']:.6f}")

    # Summary table (Table VI style)
    print(f"\n{'=' * 60}")
    print("  Summary (Table VI style)")
    print(f"{'=' * 60}")
    print(f"  {'Function':<10} {'Range':<25} {'Mean RE%':<12} {'σ RE%':<12} {'Max RE%':<12}")
    print(f"  {'─'*10} {'─'*25} {'─'*12} {'─'*12} {'─'*12}")
    for r in all_results:
        rng = f"[{r['operand_range'][0]:.1f}, {r['operand_range'][1]:.1f}]"
        print(f"  {r['name']:<10} {rng:<25} "
              f"{r['re_mean']*100:<12.4f} {r['re_std']*100:<12.4f} "
              f"{r['re_max']*100:<12.4f}")

    # Save report
    report_path = os.path.join(args.out, "function_tool_report.txt")
    with open(report_path, "w") as f:
        f.write("PLUTO Function Tool — Relative Error Report\n")
        f.write("=" * 50 + "\n\n")
        for r in all_results:
            f.write(f"Function: {r['name']}\n")
            f.write(f"  Operand range: {r['operand_range']}\n")
            f.write(f"  Points: {r['n_points']}\n")
            f.write(f"  Mean RE: {r['re_mean']*100:.6f}%\n")
            f.write(f"  Std RE:  {r['re_std']*100:.6f}%\n")
            f.write(f"  Max RE:  {r['re_max']*100:.6f}%\n")
            f.write(f"  Mean AE: {r['ae_mean']:.8f}\n")
            f.write(f"  Max AE:  {r['ae_max']:.8f}\n\n")
    print(f"\n  Report saved: {report_path}")

    # Plots
    print("\nGenerating plots...")
    plot_re_results(all_results, args.out)

    print(f"\nAll results saved to: {args.out}/")


if __name__ == "__main__":
    main()
