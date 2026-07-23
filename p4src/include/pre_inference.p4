/* ═══════════════════════════════════════════════════════════════════════════
 * PLUTO — Pre-Inference Tables  (BMv2 / v1model, P4₁₆)
 * ═══════════════════════════════════════════════════════════════════════════
 * 2-MAU-stage tree-ensemble inference on the data plane:
 *   Stage 1 (Encode):  4 × LPM tables, one per feature.
 *                       Each encodes the feature value into a binary string
 *                       (1 bit per split threshold, staircase function).
 *   Stage 2 (Match):   1 × ternary table (inference_table).
 *                       Concatenated per-feature encodings → leaf score.
 *
 * Table entries are generated offline by model_to_p4.py.
 *
 * Faithful to: Sec. V-B, VI-A, Figs. 16–17.
 * ═══════════════════════════════════════════════════════════════════════════ */

#ifndef __PRE_INFERENCE_P4__
#define __PRE_INFERENCE_P4__

#include "headers.p4"


/* ═══════════════════════════════════════════════════════════════════════════
 * Stage 1: Binary Feature Encoding  (Fig. 16)
 *
 * For each feature, the split thresholds from the tree ensemble define
 * a staircase function. The feature value maps to a binary string:
 *   bit_j = 1  if  feature_value >= threshold_j
 *
 * Implemented as LPM tables (one per feature). The control plane installs
 * entries covering the staircase intervals. The action sets the encoding
 * bits in metadata.
 *
 * Maximum encoding width: 32 bits per feature (up to 32 thresholds).
 * ═══════════════════════════════════════════════════════════════════════════ */

/* ── Feature 0: Entropy ─────────────────────────────────────────────────── */
action set_enc_feature_0(bit<32> encoding) {
    meta.enc_feature_0 = encoding;
}

table encode_feature_0_table {
    key = {
        meta.dw_entropy : lpm;
    }
    actions = {
        set_enc_feature_0;
    }
    default_action = set_enc_feature_0(0);
    size = 64;   /* up to 64 staircase intervals */
}

/* ── Feature 1: Mean AggrTB ─────────────────────────────────────────────── */
action set_enc_feature_1(bit<32> encoding) {
    meta.enc_feature_1 = encoding;
}

table encode_feature_1_table {
    key = {
        meta.dw_mean_tb : lpm;
    }
    actions = {
        set_enc_feature_1;
    }
    default_action = set_enc_feature_1(0);
    size = 64;
}

/* ── Feature 2: DWT var_high ────────────────────────────────────────────── */
action set_enc_feature_2(bit<32> encoding) {
    meta.enc_feature_2 = encoding;
}

table encode_feature_2_table {
    key = {
        meta.dw_var_high : lpm;
    }
    actions = {
        set_enc_feature_2;
    }
    default_action = set_enc_feature_2(0);
    size = 64;
}

/* ── Feature 3: DWT var_low ─────────────────────────────────────────────── */
action set_enc_feature_3(bit<32> encoding) {
    meta.enc_feature_3 = encoding;
}

table encode_feature_3_table {
    key = {
        meta.dw_var_low : lpm;
    }
    actions = {
        set_enc_feature_3;
    }
    default_action = set_enc_feature_3(0);
    size = 64;
}


/* ═══════════════════════════════════════════════════════════════════════════
 * Stage 2: Ternary Path Matching  (inference_table, Fig. 16-17)
 *
 * Concatenated binary encodings from all 4 features form a 128-bit
 * ternary match key. Each entry represents a (possibly merged) leaf path
 * from the tree ensemble:
 *   - Match bits corresponding to required splits = 0/1
 *   - Don't-care bits for irrelevant splits = *
 *   - Action: set_leaf_score(score_fp) where score is the (summed) leaf
 *     score in fixed-point
 *
 * After model merging (Fig. 17) and pruning (only attack-indicative paths
 * are installed), the table is typically very compact.
 * ═══════════════════════════════════════════════════════════════════════════ */

action set_leaf_score(bit<32> score_fp) {
    meta.inference_score = meta.inference_score + score_fp;
}

action inference_miss() {
    /* No matching path → benign (score stays at 0) */
}

table inference_table {
    key = {
        meta.enc_feature_0 : ternary;
        meta.enc_feature_1 : ternary;
        meta.enc_feature_2 : ternary;
        meta.enc_feature_3 : ternary;
    }
    actions = {
        set_leaf_score;
        inference_miss;
    }
    default_action = inference_miss();
    size = 512;   /* post-merging + pruning: typically << 512 entries */
}


/* ═══════════════════════════════════════════════════════════════════════════
 * Control Block: Pre-Inference Pipeline
 * Called after DW feature finalization. Encodes features, matches, decides.
 * ═══════════════════════════════════════════════════════════════════════════ */

control PreInference(inout headers_t hdr,
                     inout pluto_metadata_t meta,
                     inout standard_metadata_t standard_metadata) {

    apply {
        /* Only run inference at DW boundaries */
        if (meta.dw_ready == 0) {
            return;
        }

        /* Reset score accumulator */
        meta.inference_score = 0;

        /* ── Stage 1: Encode all 4 features ─────────────────────────── */
        encode_feature_0_table.apply();
        encode_feature_1_table.apply();
        encode_feature_2_table.apply();
        encode_feature_3_table.apply();

        /* ── Stage 2: Ternary match → leaf score ────────────────────── */
        inference_table.apply();

        /* ── Decision: attack if accumulated score > 0 ──────────────── */
        /* In fixed-point, 0 = 0x00000000. Positive scores indicate
         * attack paths survived pruning.                               */
        if (meta.inference_score > 0) {
            meta.attack_detected = 1;
        } else {
            meta.attack_detected = 0;
        }
    }
}

#endif /* __PRE_INFERENCE_P4__ */
