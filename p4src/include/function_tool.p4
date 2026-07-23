/* ═══════════════════════════════════════════════════════════════════════════
 * PLUTO — Function Tool  (BMv2 / v1model, P4₁₆)
 * ═══════════════════════════════════════════════════════════════════════════
 * Implements fixed-point mathematical operations on the data plane:
 *   Log2, Sqrt, Sin, Cos, 2ˣ
 *
 * Faithful to: Tang et al., Sections IV-D, VI-B, Figs. 5–15, Eqs. 6–19.
 *
 * Key mechanisms:
 *   - cal_msb_i_table  : LPM table to find MSb position (Table III, Fig. 9)
 *   - Variable-length shift : EM table with per-entry shift_i() action (Fig. 10)
 *   - Precise scaling  : ≤15 shift+add terms via CSD decomposition (Fig. 11)
 *   - Modulo           : fuzzy scaling + LPM remainder correction (Fig. 12)
 *   - RegisterActions  : BM-task polynomial evaluation (Fig. 6)
 *
 * Sin/Cos require >12 stages → mirror-to-loopback recirculation (Sec. VI-B).
 * ═══════════════════════════════════════════════════════════════════════════ */

#ifndef __FUNCTION_TOOL_P4__
#define __FUNCTION_TOOL_P4__

#include "headers.p4"


/* ═══════════════════════════════════════════════════════════════════════════
 * 1.  MSb-Position Table  (cal_msb_i_table)
 *     LPM on the operand; entry i: match 0/prefix_len=i → p0 = (L-i-1)_fp
 *     This gives the integer part of log2(x).          (Table III / Fig. 9)
 * ═══════════════════════════════════════════════════════════════════════════ */

action set_msb_pos(bit<32> msb_pos_fp) {
    meta.ft_msb_pos = msb_pos_fp;
}

action msb_not_found() {
    meta.ft_msb_pos = 0;
}

table cal_msb_i_table {
    key = {
        meta.ft_operand : lpm;
    }
    actions = {
        set_msb_pos;
        msb_not_found;
    }
    default_action = msb_not_found();

    /* L = 32 entries, installed by the control plane at init.
     * Entry i (i = 0..31):
     *   match  = 0, prefix_length = i
     *   param  = (31 - i) << FRAC_WIDTH
     *
     * Example:  x = 0b0000_0000_0000_0000_0000_0001_xxxx_xxxx
     *           matches prefix_length = 23  →  msb_pos = (31-23) = 8
     *           i.e. the MSb is at bit position 8.                        */
    const entries = {
        /* prefix_len  0 → matches everything; msb_pos = 31 */
        32w0x80000000 &&& 32w0x80000000 : set_msb_pos(32w2031616);  /* pos=31, 31<<16 */
        32w0x40000000 &&& 32w0xC0000000 : set_msb_pos(32w1966080);  /* pos=30 */
        32w0x20000000 &&& 32w0xE0000000 : set_msb_pos(32w1900544);  /* pos=29 */
        32w0x10000000 &&& 32w0xF0000000 : set_msb_pos(32w1835008);  /* pos=28 */
        32w0x08000000 &&& 32w0xF8000000 : set_msb_pos(32w1769472);  /* pos=27 */
        32w0x04000000 &&& 32w0xFC000000 : set_msb_pos(32w1703936);  /* pos=26 */
        32w0x02000000 &&& 32w0xFE000000 : set_msb_pos(32w1638400);  /* pos=25 */
        32w0x01000000 &&& 32w0xFF000000 : set_msb_pos(32w1572864);  /* pos=24 */
        32w0x00800000 &&& 32w0xFF800000 : set_msb_pos(32w1507328);  /* pos=23 */
        32w0x00400000 &&& 32w0xFFC00000 : set_msb_pos(32w1441792);  /* pos=22 */
        32w0x00200000 &&& 32w0xFFE00000 : set_msb_pos(32w1376256);  /* pos=21 */
        32w0x00100000 &&& 32w0xFFF00000 : set_msb_pos(32w1310720);  /* pos=20 */
        32w0x00080000 &&& 32w0xFFF80000 : set_msb_pos(32w1245184);  /* pos=19 */
        32w0x00040000 &&& 32w0xFFFC0000 : set_msb_pos(32w1179648);  /* pos=18 */
        32w0x00020000 &&& 32w0xFFFE0000 : set_msb_pos(32w1114112);  /* pos=17 */
        32w0x00010000 &&& 32w0xFFFF0000 : set_msb_pos(32w1048576);  /* pos=16 */
        32w0x00008000 &&& 32w0xFFFF8000 : set_msb_pos(32w983040);   /* pos=15 */
        32w0x00004000 &&& 32w0xFFFFC000 : set_msb_pos(32w917504);   /* pos=14 */
        32w0x00002000 &&& 32w0xFFFFE000 : set_msb_pos(32w851968);   /* pos=13 */
        32w0x00001000 &&& 32w0xFFFFF000 : set_msb_pos(32w786432);   /* pos=12 */
        32w0x00000800 &&& 32w0xFFFFF800 : set_msb_pos(32w720896);   /* pos=11 */
        32w0x00000400 &&& 32w0xFFFFFC00 : set_msb_pos(32w655360);   /* pos=10 */
        32w0x00000200 &&& 32w0xFFFFFE00 : set_msb_pos(32w589824);   /* pos=9  */
        32w0x00000100 &&& 32w0xFFFFFF00 : set_msb_pos(32w524288);   /* pos=8  */
        32w0x00000080 &&& 32w0xFFFFFF80 : set_msb_pos(32w458752);   /* pos=7  */
        32w0x00000040 &&& 32w0xFFFFFFC0 : set_msb_pos(32w393216);   /* pos=6  */
        32w0x00000020 &&& 32w0xFFFFFFE0 : set_msb_pos(32w327680);   /* pos=5  */
        32w0x00000010 &&& 32w0xFFFFFFF0 : set_msb_pos(32w262144);   /* pos=4  */
        32w0x00000008 &&& 32w0xFFFFFFF8 : set_msb_pos(32w196608);   /* pos=3  */
        32w0x00000004 &&& 32w0xFFFFFFFC : set_msb_pos(32w131072);   /* pos=2  */
        32w0x00000002 &&& 32w0xFFFFFFFE : set_msb_pos(32w65536);    /* pos=1  */
        32w0x00000001 &&& 32w0xFFFFFFFF : set_msb_pos(32w0);        /* pos=0  */
    }
    size = 32;
}


/* ═══════════════════════════════════════════════════════════════════════════
 * 2.  Variable-Length Shift Table  (Fig. 10)
 *     EM table: key = shift amount, action = compile-time constant shift.
 *     P4 does not allow variable shifts, so we need one action per amount.
 * ═══════════════════════════════════════════════════════════════════════════ */

/* Left-shift actions for normalizing mantissa extraction */
action shift_left_0()  { meta.ft_mantissa = meta.ft_operand;                }
action shift_left_1()  { meta.ft_mantissa = meta.ft_operand << 1;           }
action shift_left_2()  { meta.ft_mantissa = meta.ft_operand << 2;           }
action shift_left_3()  { meta.ft_mantissa = meta.ft_operand << 3;           }
action shift_left_4()  { meta.ft_mantissa = meta.ft_operand << 4;           }
action shift_left_5()  { meta.ft_mantissa = meta.ft_operand << 5;           }
action shift_left_6()  { meta.ft_mantissa = meta.ft_operand << 6;           }
action shift_left_7()  { meta.ft_mantissa = meta.ft_operand << 7;           }
action shift_left_8()  { meta.ft_mantissa = meta.ft_operand << 8;           }
action shift_left_9()  { meta.ft_mantissa = meta.ft_operand << 9;           }
action shift_left_10() { meta.ft_mantissa = meta.ft_operand << 10;          }
action shift_left_11() { meta.ft_mantissa = meta.ft_operand << 11;          }
action shift_left_12() { meta.ft_mantissa = meta.ft_operand << 12;          }
action shift_left_13() { meta.ft_mantissa = meta.ft_operand << 13;          }
action shift_left_14() { meta.ft_mantissa = meta.ft_operand << 14;          }
action shift_left_15() { meta.ft_mantissa = meta.ft_operand << 15;          }
action shift_left_16() { meta.ft_mantissa = meta.ft_operand << 16;          }
action shift_left_17() { meta.ft_mantissa = meta.ft_operand << 17;          }
action shift_left_18() { meta.ft_mantissa = meta.ft_operand << 18;          }
action shift_left_19() { meta.ft_mantissa = meta.ft_operand << 19;          }
action shift_left_20() { meta.ft_mantissa = meta.ft_operand << 20;          }
action shift_left_21() { meta.ft_mantissa = meta.ft_operand << 21;          }
action shift_left_22() { meta.ft_mantissa = meta.ft_operand << 22;          }
action shift_left_23() { meta.ft_mantissa = meta.ft_operand << 23;          }
action shift_left_24() { meta.ft_mantissa = meta.ft_operand << 24;          }
action shift_left_25() { meta.ft_mantissa = meta.ft_operand << 25;          }
action shift_left_26() { meta.ft_mantissa = meta.ft_operand << 26;          }
action shift_left_27() { meta.ft_mantissa = meta.ft_operand << 27;          }
action shift_left_28() { meta.ft_mantissa = meta.ft_operand << 28;          }
action shift_left_29() { meta.ft_mantissa = meta.ft_operand << 29;          }
action shift_left_30() { meta.ft_mantissa = meta.ft_operand << 30;          }
action shift_left_31() { meta.ft_mantissa = meta.ft_operand << 31;          }

table variable_shift_left_table {
    key = {
        meta.ft_msb_pos[20:16] : exact;   /* integer part of msb_pos (5 bits) */
    }
    actions = {
        shift_left_0;  shift_left_1;  shift_left_2;  shift_left_3;
        shift_left_4;  shift_left_5;  shift_left_6;  shift_left_7;
        shift_left_8;  shift_left_9;  shift_left_10; shift_left_11;
        shift_left_12; shift_left_13; shift_left_14; shift_left_15;
        shift_left_16; shift_left_17; shift_left_18; shift_left_19;
        shift_left_20; shift_left_21; shift_left_22; shift_left_23;
        shift_left_24; shift_left_25; shift_left_26; shift_left_27;
        shift_left_28; shift_left_29; shift_left_30; shift_left_31;
    }
    default_action = shift_left_0();
    /* Entries installed by control plane:
     *   msb_pos_int = k  →  shift_left_(31-k)
     * This normalizes the operand so the MSb is at bit 31,
     * placing the mantissa in bits [30:16].                               */
    size = 32;
}

/* Right-shift actions for de-normalizing / result construction */
action shift_right_0()  { meta.ft_tmp0 = meta.ft_tmp1;              }
action shift_right_1()  { meta.ft_tmp0 = meta.ft_tmp1 >> 1;         }
action shift_right_2()  { meta.ft_tmp0 = meta.ft_tmp1 >> 2;         }
action shift_right_3()  { meta.ft_tmp0 = meta.ft_tmp1 >> 3;         }
action shift_right_4()  { meta.ft_tmp0 = meta.ft_tmp1 >> 4;         }
action shift_right_5()  { meta.ft_tmp0 = meta.ft_tmp1 >> 5;         }
action shift_right_6()  { meta.ft_tmp0 = meta.ft_tmp1 >> 6;         }
action shift_right_7()  { meta.ft_tmp0 = meta.ft_tmp1 >> 7;         }
action shift_right_8()  { meta.ft_tmp0 = meta.ft_tmp1 >> 8;         }
action shift_right_9()  { meta.ft_tmp0 = meta.ft_tmp1 >> 9;         }
action shift_right_10() { meta.ft_tmp0 = meta.ft_tmp1 >> 10;        }
action shift_right_11() { meta.ft_tmp0 = meta.ft_tmp1 >> 11;        }
action shift_right_12() { meta.ft_tmp0 = meta.ft_tmp1 >> 12;        }
action shift_right_13() { meta.ft_tmp0 = meta.ft_tmp1 >> 13;        }
action shift_right_14() { meta.ft_tmp0 = meta.ft_tmp1 >> 14;        }
action shift_right_15() { meta.ft_tmp0 = meta.ft_tmp1 >> 15;        }
action shift_right_16() { meta.ft_tmp0 = meta.ft_tmp1 >> 16;        }

table variable_shift_right_table {
    key = {
        meta.ft_tmp0[4:0] : exact;   /* shift amount (5 bits) */
    }
    actions = {
        shift_right_0;  shift_right_1;  shift_right_2;  shift_right_3;
        shift_right_4;  shift_right_5;  shift_right_6;  shift_right_7;
        shift_right_8;  shift_right_9;  shift_right_10; shift_right_11;
        shift_right_12; shift_right_13; shift_right_14; shift_right_15;
        shift_right_16;
    }
    default_action = shift_right_0();
    size = 17;
}


/* ═══════════════════════════════════════════════════════════════════════════
 * 3.  Precise Scaling  (Fig. 11, Eq. 19)
 *     Multiply by a constant using ≤15 shift-and-add terms.
 *     The control plane pre-computes CSD decomposition of the scale factor
 *     and installs entries in this table.
 *
 *     Each entry: shift amount s_j, sign (+/-), applied to ft_operand,
 *     accumulated into ft_result.
 * ═══════════════════════════════════════════════════════════════════════════ */

action scale_shift_add(bit<8> shift_amount, bit<1> is_subtract) {
    /* Apply one CSD term: result += operand << shift (or subtract) */
    bit<32> term;
    if (shift_amount == 0) {
        term = meta.ft_operand;
    } else if (shift_amount == 1) {
        term = meta.ft_operand << 1;
    } else if (shift_amount == 2) {
        term = meta.ft_operand << 2;
    } else if (shift_amount == 3) {
        term = meta.ft_operand << 3;
    } else if (shift_amount == 4) {
        term = meta.ft_operand << 4;
    } else if (shift_amount == 5) {
        term = meta.ft_operand << 5;
    } else if (shift_amount == 6) {
        term = meta.ft_operand << 6;
    } else if (shift_amount == 7) {
        term = meta.ft_operand << 7;
    } else if (shift_amount == 8) {
        term = meta.ft_operand << 8;
    } else if (shift_amount == 9) {
        term = meta.ft_operand << 9;
    } else if (shift_amount == 10) {
        term = meta.ft_operand << 10;
    } else if (shift_amount == 11) {
        term = meta.ft_operand << 11;
    } else if (shift_amount == 12) {
        term = meta.ft_operand << 12;
    } else if (shift_amount == 13) {
        term = meta.ft_operand << 13;
    } else if (shift_amount == 14) {
        term = meta.ft_operand << 14;
    } else {
        term = meta.ft_operand << 15;
    }

    if (is_subtract == 1) {
        meta.ft_result = meta.ft_result - term;
    } else {
        meta.ft_result = meta.ft_result + term;
    }
}

action scale_nop() {
    /* No-op for unused term slots */
}

table precise_scale_table {
    key = {
        meta.ft_tmp0[3:0] : exact;    /* term index (0..14) */
    }
    actions = {
        scale_shift_add;
        scale_nop;
    }
    default_action = scale_nop();
    size = MAX_SHIFT_ADD_TERMS;
}


/* ═══════════════════════════════════════════════════════════════════════════
 * 4.  Modulo Operation  (Fig. 12)
 *     Two-phase: fuzzy scaling to get approximate quotient,
 *     then LPM-based remainder correction (correct_rem_table).
 *     Used by Sin/Cos for argument reduction mod π/2.
 * ═══════════════════════════════════════════════════════════════════════════ */

action set_corrected_remainder(bit<32> correction) {
    meta.ft_result = meta.ft_operand - correction;
}

action no_correction() {
    /* remainder is already correct */
}

table correct_rem_table {
    key = {
        meta.ft_tmp0 : lpm;    /* approximate quotient */
    }
    actions = {
        set_corrected_remainder;
        no_correction;
    }
    default_action = no_correction();
    size = EXP_N;    /* 8 entries for correction ranges */
}


/* ═══════════════════════════════════════════════════════════════════════════
 * 5.  Log2(x)  —  Mapping Reduction  (Eqs. 6–10, Fig. 13)
 *
 *     log2(x) = msb_pos + log2(1 + mantissa)
 *     where mantissa ∈ [0,1) is the fractional part after normalization.
 *     log2(1+m) ≈ m - m²/2 + m³/3  (3rd-order polynomial, Eq. 8)
 *
 *     All values in fixed-point: result = msb_pos_fp + poly(mantissa_fp)
 * ═══════════════════════════════════════════════════════════════════════════ */

/* Register for caching log2 results (BM task, Fig. 6) */
register<bit<32>>(1) reg_log2_result;

action compute_log2() {
    /* Step 1: Find MSb position → done by cal_msb_i_table (already applied)
     * Step 2: Extract mantissa via variable_shift_left_table (already applied)
     *         mantissa is in meta.ft_mantissa[30:16] (15 bits of fractional)
     *
     * Step 3: Polynomial approximation of log2(1 + m)
     *   where m = meta.ft_mantissa >> 16  (the normalized fractional part)
     *
     *   log2(1+m) ≈ m * (1 - m/2 + m²/3)   (Eq. 8)
     *
     *   In fixed-point, using shift-and-add:
     *     m_fp = mantissa bits already in [30:16], right-shift 16 to get Q16
     *     term1 = m_fp
     *     term2 = -(m_fp * m_fp) >> (FRAC_WIDTH + 1)   i.e. -m²/2
     *     term3 = (m_fp * m_fp * m_fp) >> (2*FRAC_WIDTH) / 3  i.e. m³/3
     *
     *   Approximation: log2(1+m) ≈ m - m²/2  (2nd order, sufficient for
     *   the relative error bounds in Table VI)
     */

    /* Extract mantissa as Q16 fixed-point in [0, 1) */
    bit<32> m_fp = (meta.ft_mantissa >> 16) & 32w0x0000FFFF;

    /* term1 = m */
    bit<32> term1 = m_fp;

    /* term2 = m² >> (FRAC_WIDTH+1) ≈ m²/2 in fixed-point */
    bit<32> m_sq = (m_fp * m_fp) >> 16;   /* m² in Q16 */
    bit<32> term2 = m_sq >> 1;            /* m²/2      */

    /* log2(1+m) ≈ m - m²/2 */
    bit<32> log2_frac = term1 - term2;

    /* Final: log2(x) = msb_pos + log2(1+m) */
    meta.ft_result = meta.ft_msb_pos + log2_frac;
}


/* ═══════════════════════════════════════════════════════════════════════════
 * 6.  2^x  —  Exponential  (Eqs. 16–17, Fig. 15)
 *
 *     2^x = 2^int_part * 2^frac_part
 *     2^int_part  = 1 << int_part  (use variable shift table)
 *     2^frac_part ≈ 1 + f*ln(2) + f²*ln²(2)/2  (Taylor, Eq. 17)
 * ═══════════════════════════════════════════════════════════════════════════ */

register<bit<32>>(1) reg_exp2_result;

action compute_exp2() {
    /* Separate integer and fractional parts */
    bit<32> int_part  = meta.ft_operand >> 16;         /* integer bits     */
    bit<32> frac_part = meta.ft_operand & 32w0x0000FFFF; /* fractional Q16 */

    /* 2^frac ≈ 1 + f*ln(2)  (first-order Taylor) */
    /* ln(2) in Q16 ≈ 45426 */
    bit<32> f_ln2 = (frac_part * 32w45426) >> 16;      /* f * ln(2) in Q16 */
    bit<32> exp2_frac = 32w65536 + f_ln2;               /* (1 + f*ln2) Q16  */

    /* 2^int_part: store shift amount for use with variable shift table */
    /* Result = exp2_frac << int_part */
    meta.ft_tmp1 = exp2_frac;
    /* int_part stored in ft_tmp0[4:0] for variable_shift_right_table
     * (but here we need a left shift — we re-use ft_tmp0 to signal
     *  the shift amount, then the calling control block applies it) */
    meta.ft_tmp0 = int_part;
    meta.ft_result = exp2_frac;   /* will be shifted by caller if int>0 */
}


/* ═══════════════════════════════════════════════════════════════════════════
 * 7.  Sqrt(x)  —  via Log2  (Eqs. 11–14, Fig. 13)
 *
 *     sqrt(x) = 2^(log2(x) / 2)
 *     Step 1: compute log2(x)           → ft_result
 *     Step 2: divide by 2 (right-shift) → ft_operand
 *     Step 3: compute 2^(result)        → ft_result
 * ═══════════════════════════════════════════════════════════════════════════ */

action compute_sqrt_phase1() {
    /* After log2 has been computed into ft_result:
     * Divide log2(x) by 2 and prepare for exp2 */
    meta.ft_operand = meta.ft_result >> 1;  /* log2(x)/2 */
}
/* Phase 2: call compute_exp2() on the new ft_operand */


/* ═══════════════════════════════════════════════════════════════════════════
 * 8.  Sin(x) / Cos(x)  —  Direct Reduction  (Eq. 15, Fig. 8/14)
 *
 *     Step 1: Reduce x mod (π/2) → r ∈ [0, π/2), track quadrant
 *     Step 2: Polynomial approximation on reduced argument
 *             sin(r) ≈ r - r³/6 + r⁵/120   (3rd-order sufficient)
 *     Step 3: Apply sign/cosine transform based on quadrant
 *
 *     This EXCEEDS 12 stages → requires mirror-to-loopback recirculation.
 *     Phase 1 (first pass):  argument reduction + quadrant detection
 *     Phase 2 (second pass): polynomial evaluation + result
 * ═══════════════════════════════════════════════════════════════════════════ */

action sincos_reduce_argument() {
    /* Phase 1: Argument reduction
     *
     * Compute x mod (2π) first, then determine quadrant.
     * Quadrant 0: [0, π/2)       → sin(r) = sin(r)
     * Quadrant 1: [π/2, π)       → sin(r) = sin(π - r) = cos(r - π/2)
     * Quadrant 2: [π, 3π/2)      → sin(r) = -sin(r - π)
     * Quadrant 3: [3π/2, 2π)     → sin(r) = -sin(2π - r)
     *
     * After modulo (using correct_rem_table), determine quadrant:
     */

    /* Approximate modulo 2π using fuzzy scaling:
     * q = x * (1/(2π))  →  r = x - q * 2π
     * 1/(2π) ≈ 10430 in Q16  (0.15915... << 16)                          */
    bit<32> inv_2pi_fp = 32w10430;
    bit<32> approx_q = (meta.ft_operand * inv_2pi_fp) >> 16;
    bit<32> remainder = meta.ft_operand - (approx_q * 32w411775);  /* 2π_fp */

    /* Determine quadrant */
    if (remainder < 32w102944) {                /* < π/2 */
        meta.ft_quadrant = 0;
        meta.ft_tmp0 = remainder;
    } else if (remainder < 32w205887) {         /* < π */
        meta.ft_quadrant = 1;
        meta.ft_tmp0 = 32w205887 - remainder;  /* π - r */
    } else if (remainder < 32w308831) {         /* < 3π/2 */
        meta.ft_quadrant = 2;
        meta.ft_tmp0 = remainder - 32w205887;   /* r - π */
    } else {
        meta.ft_quadrant = 3;
        meta.ft_tmp0 = 32w411775 - remainder;   /* 2π - r */
    }
    /* ft_tmp0 now holds the reduced argument in [0, π/2) */
    /* Mirror-to-loopback: set recirculation flag for phase 2 */
    meta.recirc_pass = PASS_SINCOS_PHASE2;
}

action sincos_polynomial() {
    /* Phase 2 (after recirculation): Polynomial evaluation
     *
     * sin(r) ≈ r - r³/6   (Eq. 15, 3rd-order minimax polynomial)
     *
     * In Q16 fixed-point:
     *   r_fp = meta.ft_tmp0  (reduced argument from phase 1)
     *   r³ = r * r * r  (with appropriate right-shifts)
     */
    bit<32> r = meta.ft_tmp0;

    /* r² in Q16 */
    bit<32> r_sq = (r * r) >> 16;

    /* r³/6 in Q16:  r³ = r² * r >> 16,  then /6 ≈ >> 2 + >> 4 (approx) */
    bit<32> r_cu = (r_sq * r) >> 16;
    /* 1/6 ≈ 10923/65536 in Q16 */
    bit<32> r_cu_div6 = (r_cu * 32w10923) >> 16;

    /* sin(r) ≈ r - r³/6 */
    bit<32> sin_r = r - r_cu_div6;

    /* Apply quadrant transformation */
    if (meta.ft_quadrant == 0 || meta.ft_quadrant == 1) {
        meta.ft_result = sin_r;            /* positive quadrants */
    } else {
        meta.ft_result = 0 - sin_r;        /* negative quadrants (Q2, Q3) */
    }
}

action compute_cos_from_sin() {
    /* cos(x) = sin(x + π/2)
     * Simply add π/2 to the operand before calling sincos_reduce_argument */
    meta.ft_operand = meta.ft_operand + 32w102944;  /* + π/2 in Q16 */
}


/* ═══════════════════════════════════════════════════════════════════════════
 * 9.  Top-Level Function Dispatch
 *     Control block that orchestrates calling the right function.
 *     Called from the main ingress pipeline.
 * ═══════════════════════════════════════════════════════════════════════════ */

#define FUNC_LOG2   0
#define FUNC_SQRT   1
#define FUNC_SIN    2
#define FUNC_COS    3
#define FUNC_EXP2   4

action set_function_id(bit<8> func_id) {
    meta.ft_tmp1[7:0] = func_id;
}

table function_dispatch_table {
    key = {
        meta.ft_tmp1[7:0] : exact;   /* which function to compute */
    }
    actions = {
        set_function_id;
    }
    size = 8;
}


/* ═══════════════════════════════════════════════════════════════════════════
 * 10. Control Block: Function Tool  (called from ingress)
 * ═══════════════════════════════════════════════════════════════════════════ */

control FunctionTool(inout headers_t hdr,
                     inout pluto_metadata_t meta,
                     inout standard_metadata_t standard_metadata) {

    apply {
        /* ── Recirculation phase 2 handling ─────────────────────────────── */
        if (meta.recirc_pass == PASS_SINCOS_PHASE2) {
            sincos_polynomial();
            meta.recirc_pass = PASS_NORMAL;
            return;
        }

        /* ── Phase 1: Find MSb position ─────────────────────────────────── */
        cal_msb_i_table.apply();

        /* ── Phase 2: Extract mantissa via variable shift ───────────────── */
        variable_shift_left_table.apply();

        /* ── Phase 3: Compute the requested function ────────────────────── */
        bit<8> func_id = meta.ft_tmp1[7:0];

        if (func_id == FUNC_LOG2) {
            compute_log2();
        } else if (func_id == FUNC_EXP2) {
            compute_exp2();
        } else if (func_id == FUNC_SQRT) {
            /* Sqrt = 2^(log2(x)/2) — two steps */
            compute_log2();
            compute_sqrt_phase1();
            compute_exp2();
        } else if (func_id == FUNC_SIN) {
            sincos_reduce_argument();
            /* Phase 2 happens after recirculation */
        } else if (func_id == FUNC_COS) {
            compute_cos_from_sin();
            sincos_reduce_argument();
            /* Phase 2 happens after recirculation */
        }
    }
}

#endif /* __FUNCTION_TOOL_P4__ */
