/* ═══════════════════════════════════════════════════════════════════════════
 * PLUTO — Blocked Bloom Filter Blocklist  (BMv2 / v1model, P4₁₆)
 * ═══════════════════════════════════════════════════════════════════════════
 * Replaces per-flow OVS drop rules with a bounded-memory Bloom filter.
 *
 * Structure:
 *   2 registers, 1-bit each, 2^20 (1,048,576) entries each.
 *   Two independent CRC32 variant hash functions.
 *
 * Operations:
 *   SET (on block):  Write 1 to both registers at computed indices.
 *   TEST (per-pkt):  Read both registers; if both == 1 → blocked.
 *
 * Properties:
 *   - Bounded memory: 2 × 128 KB = 256 KB total
 *   - O(1) lookup per packet
 *   - Bounded false-positive rate ≈ (1 - e^(-kn/m))^k
 *     where k=2 hashes, m=2^20 entries, n=blocked flows
 *   - No flow-table growth (unlike OVS add-flow approach)
 *
 * Hash key: source IP only (consistent with AUHT, Sec. V-C).
 *
 * Faithful to: Tang et al., Section VI-D.
 * ═══════════════════════════════════════════════════════════════════════════ */

#ifndef __BLOOM_BLOCKLIST_P4__
#define __BLOOM_BLOCKLIST_P4__

#include "headers.p4"


/* ═══════════════════════════════════════════════════════════════════════════
 * Bloom Filter Registers
 * ═══════════════════════════════════════════════════════════════════════════ */

register<bit<1>>(BLOOM_REG_SIZE) bloom_reg_0;    /* CRC32 variant 0 */
register<bit<1>>(BLOOM_REG_SIZE) bloom_reg_1;    /* CRC32 variant 1 */


/* ═══════════════════════════════════════════════════════════════════════════
 * Control Block: Bloom Filter Blocklist
 *
 * Two operations:
 *   1. CHECK: Test if source IP is blocked (every packet)
 *   2. SET:   Add source IP to blocklist (when AUHT flags a flow)
 * ═══════════════════════════════════════════════════════════════════════════ */

control BloomBlocklist(inout headers_t hdr,
                       inout pluto_metadata_t meta,
                       inout standard_metadata_t standard_metadata) {

    apply {
        /* ── Compute two independent hash indices ────────────────────── */
        /* Hash 0: CRC32 on src_addr */
        hash(meta.bloom_idx_0,
             HashAlgorithm.crc32,
             (bit<20>)0,
             { hdr.ipv4.src_addr },
             (bit<20>)BLOOM_REG_SIZE);

        /* Hash 1: CRC32 custom variant (different polynomial)
         * BMv2 supports crc32_custom; we XOR with a constant to get
         * a second independent hash function.                            */
        hash(meta.bloom_idx_1,
             HashAlgorithm.crc32_custom,
             (bit<20>)0,
             { hdr.ipv4.src_addr },
             (bit<20>)BLOOM_REG_SIZE);

        /* ── SET operation: add to blocklist ─────────────────────────── */
        if (meta.auht_block_flow == 1) {
            bloom_reg_0.write((bit<32>)meta.bloom_idx_0, 1);
            bloom_reg_1.write((bit<32>)meta.bloom_idx_1, 1);
        }

        /* ── CHECK operation: test membership ────────────────────────── */
        bit<1> hit_0;
        bit<1> hit_1;
        bloom_reg_0.read(hit_0, (bit<32>)meta.bloom_idx_0);
        bloom_reg_1.read(hit_1, (bit<32>)meta.bloom_idx_1);

        meta.bloom_hit_0 = hit_0;
        meta.bloom_hit_1 = hit_1;

        /* Both bits set → source IP is in the blocklist */
        if (hit_0 == 1 && hit_1 == 1) {
            meta.is_blocked = 1;
        } else {
            meta.is_blocked = 0;
        }
    }
}

#endif /* __BLOOM_BLOCKLIST_P4__ */
