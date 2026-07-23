/* ═══════════════════════════════════════════════════════════════════════════
 * PLUTO — AUHT (Async-Update Hash Table)  (BMv2 / v1model, P4₁₆)
 * ═══════════════════════════════════════════════════════════════════════════
 * Algorithm 1 — Per-flow periodic burst detection using fixed-size
 * register arrays instead of Python dicts.
 *
 * Faithful to: Tang et al., Section V-C, Algorithm 1.
 *
 * Registers (3 × 2^17 = 131072 entries each):
 *   reg_cw_id_flow[hash]    — last CW id seen for this flow
 *   reg_bytes_consec[hash]  — accumulated bytes in current burst
 *   reg_num_null[hash]      — number of null (silent) CWs in last gap
 *
 * Global register (1 entry):
 *   reg_cw_id_global[0]     — current Counting Window id
 *
 * Hash key: source IP only (not 5-tuple; Sec. V-C).
 * Constants: S_CW = 40ms, BURST_TH = 1500 bytes.
 * ═══════════════════════════════════════════════════════════════════════════ */

#ifndef __AUHT_P4__
#define __AUHT_P4__

#include "headers.p4"


/* ═══════════════════════════════════════════════════════════════════════════
 * Registers
 * ═══════════════════════════════════════════════════════════════════════════ */

/* Per-flow state arrays — indexed by hash(src_ip) */
register<bit<32>>(AUHT_REG_SIZE) reg_cw_id_flow;      /* CW_id^flow[F]       */
register<bit<32>>(AUHT_REG_SIZE) reg_bytes_consec;     /* bytes_consec^flow[F] */
register<bit<32>>(AUHT_REG_SIZE) reg_num_null;         /* num_null^flow[F]     */

/* Global state — single entry, updated by control plane or timestamp calc */
register<bit<32>>(1) reg_cw_id_global;                 /* CW_id^global         */


/* ═══════════════════════════════════════════════════════════════════════════
 * Control Block: AUHT Per-Packet Processing  (Algorithm 1)
 *
 * Called for every packet when TPSM is active (attack_detected == 1).
 * Performs the full Algorithm 1 logic in register read-modify-write ops.
 * ═══════════════════════════════════════════════════════════════════════════ */

control AUHT(inout headers_t hdr,
             inout pluto_metadata_t meta,
             inout standard_metadata_t standard_metadata) {

    apply {
        /* Only process when TPSM is active */
        if (meta.attack_detected == 0) {
            return;
        }

        /* ── Step 1: Compute hash index from source IP ───────────────── */
        /* Paper uses source IP only as flow identifier (Sec. V-C)       */
        hash(meta.auht_hash_idx,
             HashAlgorithm.crc16,
             (bit<32>)0,
             { hdr.ipv4.src_addr },
             (bit<32>)AUHT_REG_SIZE);

        bit<32> idx = meta.auht_hash_idx;

        /* ── Step 2: Read global CW id ───────────────────────────────── */
        /* In BMv2, the control plane periodically updates this register
         * based on elapsed time. CW_id = floor(time / S_CW).
         * Alternatively, compute from ingress_global_timestamp:
         *   cw_id = timestamp_us / S_CW_US                              */
        reg_cw_id_global.read(meta.auht_cw_id_global, 0);

        /* Also compute from packet timestamp as fallback */
        bit<32> pkt_cw_id = (bit<32>)(standard_metadata.ingress_global_timestamp[47:0] /
                                       (bit<48>)S_CW_US);
        /* Use the larger of control-plane-set and packet-computed */
        if (pkt_cw_id > meta.auht_cw_id_global) {
            meta.auht_cw_id_global = pkt_cw_id;
            reg_cw_id_global.write(0, pkt_cw_id);
        }

        /* ── Step 3: Read per-flow state ─────────────────────────────── */
        reg_cw_id_flow.read(meta.auht_cw_id_flow, idx);
        reg_bytes_consec.read(meta.auht_bytes_consec, idx);
        reg_num_null.read(meta.auht_num_null, idx);

        /* ── Step 4: Compute CW difference ───────────────────────────── */
        meta.auht_cw_diff = meta.auht_cw_id_global - meta.auht_cw_id_flow;

        /* ── Step 5: Algorithm 1 logic ───────────────────────────────── */
        meta.auht_is_periodic = 0;
        meta.auht_block_flow  = 0;

        if (meta.auht_cw_id_flow == 0 && meta.auht_bytes_consec == 0) {
            /* First packet for this flow — initialize */
            reg_cw_id_flow.write(idx, meta.auht_cw_id_global);
            reg_bytes_consec.write(idx, (bit<32>)meta.pkt_len);
            reg_num_null.write(idx, 0);
        } else if (meta.auht_cw_diff <= 1) {
            /* Same or adjacent CW → still in burst, accumulate bytes */
            bit<32> new_bytes = meta.auht_bytes_consec + (bit<32>)meta.pkt_len;
            reg_bytes_consec.write(idx, new_bytes);
            reg_cw_id_flow.write(idx, meta.auht_cw_id_global);
        } else {
            /* Gap detected → previous burst ended */
            bit<32> burst_bytes = meta.auht_bytes_consec;

            /* Periodicity check: gap == previous gap? */
            if (meta.auht_num_null > 0 &&
                meta.auht_num_null == meta.auht_cw_diff) {
                meta.auht_is_periodic = 1;
            }

            /* Update per-flow state for new burst */
            reg_cw_id_flow.write(idx, meta.auht_cw_id_global);
            reg_bytes_consec.write(idx, (bit<32>)meta.pkt_len);
            reg_num_null.write(idx, meta.auht_cw_diff);

            /* Detection: periodic burst exceeding threshold */
            if (meta.auht_is_periodic == 1 && burst_bytes > BURST_TH) {
                meta.auht_block_flow = 1;
            }
        }
    }
}

#endif /* __AUHT_P4__ */
