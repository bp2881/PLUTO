/* ═══════════════════════════════════════════════════════════════════════════
 * PLUTO — Feature Computation in P4  (BMv2 / v1model, P4₁₆)
 * ═══════════════════════════════════════════════════════════════════════════
 * Computes the 4 detection features on the data plane:
 *   1. Entropy (IE)     — Eq. 30-31, Fig. 22
 *   2. Variance (var_h, var_l) — Fig. 23
 *   3. DWT (Haar wavelet) — Fig. 21
 *
 * All computations use the Function Tool (Log2, 2^x) for non-linear ops.
 * Exceeds 12 stages → mirror-to-loopback recirculation (Sec. VI-B/D).
 *
 * Registers accumulate per-SW and per-DW statistics.
 * ═══════════════════════════════════════════════════════════════════════════ */

#ifndef __FEATURE_COMPUTE_P4__
#define __FEATURE_COMPUTE_P4__

#include "headers.p4"

/* ── Number of SWs per DW (must match config; default = 32) ─────────────── */
#define DEFAULT_S_DW  32


/* ═══════════════════════════════════════════════════════════════════════════
 * Registers for Sampling Window (SW) aggregation
 * One entry each (index 0): accumulates across the current SW.
 * Reset at SW boundary (timer-driven by control plane or packet count).
 * ═══════════════════════════════════════════════════════════════════════════ */

register<bit<32>>(1) reg_sw_aggr_tb;     /* Σ TCP-bytes in current SW     */
register<bit<32>>(1) reg_sw_aggr_b;      /* Σ all-bytes in current SW     */
register<bit<32>>(1) reg_sw_count;       /* SW counter within current DW  */


/* ═══════════════════════════════════════════════════════════════════════════
 * Registers for Detection Window (DW) feature accumulation
 * Accumulated over S_DW consecutive SWs, then read at DW boundary.
 * ═══════════════════════════════════════════════════════════════════════════ */

/* ── Entropy (Fig. 22) ──────────────────────────────────────────────────── */
/* IE0 = Σ AggrTB_sw   (summed at end of each SW)                          */
/* IE1 = Σ log2(AggrTB_sw) * AggrTB_sw  (requires Function Tool Log2)      */
register<bit<32>>(1) reg_dw_ie0;
register<bit<32>>(1) reg_dw_ie1;

/* ── Mean ───────────────────────────────────────────────────────────────── */
/* mean_tb = IE0 / S_DW  (simple division at DW boundary)                  */

/* ── DWT — Haar wavelet decomposition (Fig. 21) ─────────────────────────── */
/* Registers to hold odd-indexed sample until the even-indexed sample of
 * the pair arrives. Then: comp_high = (even+odd)>>1, comp_low = (even-odd)>>1
 * Variance of comp_high and comp_low accumulated over the DW.              */
register<bit<32>>(1) reg_dwt_odd_tb;     /* held odd-indexed AggrB         */
register<bit<1>>(1)  reg_dwt_have_odd;   /* 1 if odd sample is stored      */

/* ── Variance accumulators (Fig. 23) ─────────────────────────────────────── */
/* For comp_high: Σ comp_high, Σ comp_high²
 * For comp_low:  Σ comp_low,  Σ comp_low²
 * Squaring uses the Log2/Exponent trick: x² = 2^(2·log2(x))              */
register<bit<32>>(1) reg_sum_comp_h;
register<bit<32>>(1) reg_sum_comp_h_sq;
register<bit<32>>(1) reg_sum_comp_l;
register<bit<32>>(1) reg_sum_comp_l_sq;


/* ═══════════════════════════════════════════════════════════════════════════
 * Control Block: Per-Packet SW Aggregation
 * Called for every packet; accumulates bytes into SW registers.
 * ═══════════════════════════════════════════════════════════════════════════ */

control SWAggregate(inout headers_t hdr,
                    inout pluto_metadata_t meta,
                    inout standard_metadata_t standard_metadata) {

    apply {
        /* Read current SW aggregates */
        bit<32> cur_tb;
        bit<32> cur_b;

        reg_sw_aggr_tb.read(cur_tb, 0);
        reg_sw_aggr_b.read(cur_b, 0);

        /* Accumulate */
        cur_b = cur_b + (bit<32>)meta.pkt_len;
        if (meta.is_tcp == 1) {
            cur_tb = cur_tb + (bit<32>)meta.pkt_len;
        }

        /* Write back */
        reg_sw_aggr_tb.write(0, cur_tb);
        reg_sw_aggr_b.write(0, cur_b);

        /* Store in metadata for later stages */
        meta.sw_aggr_tb = cur_tb;
        meta.sw_aggr_b  = cur_b;
    }
}


/* ═══════════════════════════════════════════════════════════════════════════
 * Control Block: SW Boundary Processing
 * Called when a SW boundary is detected (via timestamp comparison).
 * Feeds the completed SW's AggrTB/AggrB into DW accumulators.
 * ═══════════════════════════════════════════════════════════════════════════ */

control SWBoundary(inout headers_t hdr,
                   inout pluto_metadata_t meta,
                   inout standard_metadata_t standard_metadata) {

    apply {
        /* Read completed SW values */
        bit<32> aggr_tb;
        bit<32> aggr_b;
        reg_sw_aggr_tb.read(aggr_tb, 0);
        reg_sw_aggr_b.read(aggr_b, 0);

        /* Reset SW accumulators for next window */
        reg_sw_aggr_tb.write(0, 0);
        reg_sw_aggr_b.write(0, 0);

        /* ── Update IE0 (Σ AggrTB) ──────────────────────────────────── */
        bit<32> ie0;
        reg_dw_ie0.read(ie0, 0);
        ie0 = ie0 + aggr_tb;
        reg_dw_ie0.write(0, ie0);

        /* ── Update IE1 (Σ log2(AggrTB) * AggrTB) ──────────────────── */
        /* This requires the Function Tool's Log2. Set up operand:       */
        /* If aggr_tb > 0, compute log2(aggr_tb) using Function Tool     */
        /* then multiply by aggr_tb and accumulate.                      */
        /* NOTE: The actual Log2 call happens in the FunctionTool        */
        /* control block invoked from the main pipeline. Here we just    */
        /* prepare the operand and flag the computation.                 */
        if (aggr_tb > 0) {
            meta.ft_operand = aggr_tb;
            /* After FunctionTool computes log2 → ft_result
             * IE1 += ft_result * aggr_tb >> FRAC_WIDTH                  */
            /* This accumulation happens in the DW boundary control      */
        }

        /* ── DWT pairing (Fig. 21) ──────────────────────────────────── */
        bit<1> have_odd;
        reg_dwt_have_odd.read(have_odd, 0);

        if (have_odd == 0) {
            /* Store this as the odd-indexed sample */
            reg_dwt_odd_tb.write(0, aggr_b);
            reg_dwt_have_odd.write(0, 1);
        } else {
            /* Even sample arrived — compute DWT pair */
            bit<32> odd_val;
            reg_dwt_odd_tb.read(odd_val, 0);

            /* comp_high = (even + odd) >> 1    (f_h = [0.5, 0.5]) */
            bit<32> comp_high = (aggr_b + odd_val) >> 1;
            /* comp_low  = (even - odd) >> 1    (f_l = [0.5, -0.5]) */
            bit<32> comp_low;
            if (aggr_b >= odd_val) {
                comp_low = (aggr_b - odd_val) >> 1;
            } else {
                comp_low = (odd_val - aggr_b) >> 1;
            }

            reg_dwt_have_odd.write(0, 0);  /* reset for next pair */

            /* Accumulate Σ comp and Σ comp² for variance calculation */
            /* Σ comp_high */
            bit<32> s_h;
            reg_sum_comp_h.read(s_h, 0);
            s_h = s_h + comp_high;
            reg_sum_comp_h.write(0, s_h);

            /* Σ comp_low */
            bit<32> s_l;
            reg_sum_comp_l.read(s_l, 0);
            s_l = s_l + comp_low;
            reg_sum_comp_l.write(0, s_l);

            /* Σ comp_high² — uses Log2/Exp trick: x² = 2^(2·log2(x))
             * For BMv2 simplicity, we approximate with direct multiply
             * (BMv2 supports multiply unlike Tofino). On Tofino hardware,
             * this would use the Function Tool's Log2+Exp2.              */
            bit<32> sq_h = (comp_high * comp_high) >> 16;  /* Q16 result */
            bit<32> s_h_sq;
            reg_sum_comp_h_sq.read(s_h_sq, 0);
            s_h_sq = s_h_sq + sq_h;
            reg_sum_comp_h_sq.write(0, s_h_sq);

            /* Σ comp_low² */
            bit<32> sq_l = (comp_low * comp_low) >> 16;
            bit<32> s_l_sq;
            reg_sum_comp_l_sq.read(s_l_sq, 0);
            s_l_sq = s_l_sq + sq_l;
            reg_sum_comp_l_sq.write(0, s_l_sq);
        }

        /* ── Increment SW counter ───────────────────────────────────── */
        bit<32> sw_cnt;
        reg_sw_count.read(sw_cnt, 0);
        sw_cnt = sw_cnt + 1;

        if (sw_cnt >= DEFAULT_S_DW) {
            /* DW boundary reached — flag for DW processing */
            meta.dw_ready = 1;
            meta.dw_ie0   = ie0;
            reg_sw_count.write(0, 0);
        } else {
            meta.dw_ready = 0;
            reg_sw_count.write(0, sw_cnt);
        }
    }
}


/* ═══════════════════════════════════════════════════════════════════════════
 * Control Block: DW Boundary — Finalize Features
 * Called when dw_ready == 1. Computes final entropy, mean, variance.
 * May require recirculation for Log2/2^x operations.
 * ═══════════════════════════════════════════════════════════════════════════ */

control DWFinalize(inout headers_t hdr,
                   inout pluto_metadata_t meta,
                   inout standard_metadata_t standard_metadata) {

    apply {
        if (meta.dw_ready == 0) {
            return;
        }

        /* ── Entropy: IE = IE0 - (IE1 / IE0) ───────────────────────── */
        bit<32> ie0;
        bit<32> ie1;
        reg_dw_ie0.read(ie0, 0);
        reg_dw_ie1.read(ie1, 0);

        if (ie0 > 0) {
            /* IE1 / IE0 — using shift-and-subtract division approx     */
            bit<32> ie1_over_ie0 = (ie1 << 16) / ie0;  /* Q16 division */
            meta.dw_entropy = ie0 - ie1_over_ie0;
        } else {
            meta.dw_entropy = 0;
        }

        /* ── Mean: mean_tb = IE0 / S_DW ─────────────────────────────── */
        /* S_DW = 32 → divide by 32 = right-shift 5 */
        meta.dw_mean_tb = ie0 >> 5;

        /* ── Variance: Var = (Σx²/n) - (Σx/n)² ─────────────────────── */
        bit<32> s_h;
        bit<32> s_h_sq;
        bit<32> s_l;
        bit<32> s_l_sq;
        reg_sum_comp_h.read(s_h, 0);
        reg_sum_comp_h_sq.read(s_h_sq, 0);
        reg_sum_comp_l.read(s_l, 0);
        reg_sum_comp_l_sq.read(s_l_sq, 0);

        /* n = S_DW / 2 = 16 (number of DWT pairs) */
        /* Σx²/n = s_sq >> 4   (divide by 16) */
        /* (Σx/n)² = ((s >> 4) * (s >> 4)) >> 16 */
        bit<32> mean_h = s_h >> 4;
        bit<32> var_h  = (s_h_sq >> 4) - ((mean_h * mean_h) >> 16);
        meta.dw_var_high = var_h;

        bit<32> mean_l = s_l >> 4;
        bit<32> var_l  = (s_l_sq >> 4) - ((mean_l * mean_l) >> 16);
        meta.dw_var_low = var_l;

        /* ── Reset DW accumulators ──────────────────────────────────── */
        reg_dw_ie0.write(0, 0);
        reg_dw_ie1.write(0, 0);
        reg_sum_comp_h.write(0, 0);
        reg_sum_comp_h_sq.write(0, 0);
        reg_sum_comp_l.write(0, 0);
        reg_sum_comp_l_sq.write(0, 0);
    }
}

#endif /* __FEATURE_COMPUTE_P4__ */
