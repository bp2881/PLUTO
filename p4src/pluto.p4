/* ═══════════════════════════════════════════════════════════════════════════
 * PLUTO — Main P4 Program  (BMv2 / v1model, P4₁₆)
 * ═══════════════════════════════════════════════════════════════════════════
 * Top-level P4 program implementing the full PLUTO LDoS defense system:
 *
 *   Ingress Pipeline:
 *     1. Parse Ethernet/IPv4/TCP/UDP
 *     2. Bloom-filter blocklist check (drop if blocked)
 *     3. SW aggregation (per-packet byte accumulation)
 *     4. SW boundary detection + DW feature accumulation
 *     5. Function Tool (Log2, 2^x for feature computation)
 *     6. DW finalization (entropy, mean, variance)
 *     7. Pre-inference (2-MAU-stage ML classification)
 *     8. AUHT (Algorithm 1: periodic burst detection)
 *     9. Bloom-filter blocklist set (on new detection)
 *
 *   Egress Pipeline:
 *     Mirror-to-loopback recirculation for multi-pass ops (Sin/Cos,
 *     entropy phase 2, variance phase 2, DWT phase 2).
 *
 * Faithful to: Tang et al., "PLUTO: A Robust LDoS Attack Defense System
 * Executing at Line Speed", IEEE TDSC 2025.
 * ═══════════════════════════════════════════════════════════════════════════ */

#include <core.p4>
#include <v1model.p4>

#include "include/headers.p4"
#include "include/function_tool.p4"
#include "include/feature_compute.p4"
#include "include/pre_inference.p4"
#include "include/auht.p4"
#include "include/bloom_blocklist.p4"


/* ═══════════════════════════════════════════════════════════════════════════
 * Parser
 * ═══════════════════════════════════════════════════════════════════════════ */

parser PlutoParser(packet_in pkt,
                   out headers_t hdr,
                   inout pluto_metadata_t meta,
                   inout standard_metadata_t standard_metadata) {

    state start {
        pkt.extract(hdr.ethernet);
        transition select(hdr.ethernet.ether_type) {
            0x0800 : parse_ipv4;
            default : accept;
        }
    }

    state parse_ipv4 {
        pkt.extract(hdr.ipv4);
        /* Populate metadata from IPv4 header */
        meta.pkt_len = hdr.ipv4.total_len;
        meta.is_tcp  = (hdr.ipv4.protocol == 6) ? (bit<1>)1 : (bit<1>)0;

        transition select(hdr.ipv4.protocol) {
            6   : parse_tcp;
            17  : parse_udp;
            default : accept;
        }
    }

    state parse_tcp {
        pkt.extract(hdr.tcp);
        transition accept;
    }

    state parse_udp {
        pkt.extract(hdr.udp);
        transition accept;
    }
}


/* ═══════════════════════════════════════════════════════════════════════════
 * Checksum Verification
 * ═══════════════════════════════════════════════════════════════════════════ */

control PlutoVerifyChecksum(inout headers_t hdr,
                            inout pluto_metadata_t meta) {
    apply { /* no checksum verification needed for detection */ }
}


/* ═══════════════════════════════════════════════════════════════════════════
 * Ingress Pipeline
 * ═══════════════════════════════════════════════════════════════════════════ */

control PlutoIngress(inout headers_t hdr,
                     inout pluto_metadata_t meta,
                     inout standard_metadata_t standard_metadata) {

    /* Sub-controls */
    FunctionTool()    function_tool;
    SWAggregate()     sw_aggregate;
    SWBoundary()      sw_boundary;
    DWFinalize()      dw_finalize;
    PreInference()    pre_inference;
    AUHT()            auht;
    BloomBlocklist()  bloom_blocklist;

    /* ── L2 forwarding table (basic — not the focus of PLUTO) ─────── */
    action forward(bit<9> port) {
        standard_metadata.egress_spec = port;
    }

    action broadcast() {
        standard_metadata.mcast_grp = 1;
    }

    action drop_pkt() {
        mark_to_drop(standard_metadata);
    }

    table l2_forward {
        key = {
            hdr.ethernet.dst_addr : exact;
        }
        actions = {
            forward;
            broadcast;
            drop_pkt;
        }
        default_action = broadcast();
        size = 256;
    }

    apply {
        /* ── Handle recirculated packets (multi-pass operations) ──── */
        if (meta.is_recirculated == 1) {
            /* Resume computation from where we left off */
            function_tool.apply(hdr, meta, standard_metadata);

            /* After function tool phase 2, continue to DW finalization
             * if we were in a feature computation phase */
            if (meta.recirc_pass == PASS_ENTROPY_PHASE2 ||
                meta.recirc_pass == PASS_VARIANCE_PHASE2 ||
                meta.recirc_pass == PASS_DWT_PHASE2) {
                dw_finalize.apply(hdr, meta, standard_metadata);
                pre_inference.apply(hdr, meta, standard_metadata);
            }

            meta.is_recirculated = 0;
            meta.recirc_pass = PASS_NORMAL;

            /* Forward the original packet */
            l2_forward.apply();
            return;
        }

        /* ── Normal packet processing ─────────────────────────────── */
        if (!hdr.ipv4.isValid()) {
            /* Non-IPv4 → just forward */
            l2_forward.apply();
            return;
        }

        /* ── Step 1: Bloom-filter blocklist check ─────────────────── */
        bloom_blocklist.apply(hdr, meta, standard_metadata);

        if (meta.is_blocked == 1) {
            /* Packet from blocked source → drop immediately */
            drop_pkt();
            return;
        }

        /* ── Step 2: SW aggregation (per-packet) ──────────────────── */
        sw_aggregate.apply(hdr, meta, standard_metadata);

        /* ── Step 3: SW boundary + DW accumulation ────────────────── */
        /* SW boundary detection is approximated by packet count
         * or timestamp comparison. In BMv2, we use the control plane
         * to signal SW boundaries via a register flag.                */
        sw_boundary.apply(hdr, meta, standard_metadata);

        /* ── Step 4: Function Tool (for feature computation) ──────── */
        if (meta.dw_ready == 1) {
            /* Need Log2 for entropy computation */
            meta.ft_tmp1[7:0] = FUNC_LOG2;
            function_tool.apply(hdr, meta, standard_metadata);

            /* Check if recirculation was requested */
            if (meta.recirc_pass != PASS_NORMAL) {
                /* Mirror to loopback for phase 2 */
                meta.is_recirculated = 1;
                clone3(CloneType.I2E, 100, meta);
                return;
            }
        }

        /* ── Step 5: DW finalization ──────────────────────────────── */
        dw_finalize.apply(hdr, meta, standard_metadata);

        /* ── Step 6: Pre-inference (ML classification) ────────────── */
        pre_inference.apply(hdr, meta, standard_metadata);

        /* ── Step 7: AUHT (per-flow burst detection) ──────────────── */
        auht.apply(hdr, meta, standard_metadata);

        /* ── Step 8: Bloom-filter set (on new detection) ──────────── */
        if (meta.auht_block_flow == 1) {
            /* Re-apply bloom blocklist to SET the bits */
            bloom_blocklist.apply(hdr, meta, standard_metadata);
            /* Drop this packet too */
            drop_pkt();
            return;
        }

        /* ── Step 9: Normal L2 forwarding ─────────────────────────── */
        l2_forward.apply();
    }
}


/* ═══════════════════════════════════════════════════════════════════════════
 * Egress Pipeline
 * ═══════════════════════════════════════════════════════════════════════════ */

control PlutoEgress(inout headers_t hdr,
                    inout pluto_metadata_t meta,
                    inout standard_metadata_t standard_metadata) {

    apply {
        /* ── Mirror-to-loopback recirculation ─────────────────────── */
        /* If this is a cloned packet for recirculation, send it back
         * to the ingress pipeline via the loopback port.              */
        if (standard_metadata.instance_type == 1) {
            /* Cloned packet → recirculate */
            /* In BMv2, recirculation is done via recirculate() */
            recirculate(meta);
        }

        /* ── Drop flagged packets ─────────────────────────────────── */
        if (meta.do_drop == 1) {
            mark_to_drop(standard_metadata);
        }
    }
}


/* ═══════════════════════════════════════════════════════════════════════════
 * Checksum Computation
 * ═══════════════════════════════════════════════════════════════════════════ */

control PlutoComputeChecksum(inout headers_t hdr,
                             inout pluto_metadata_t meta) {
    apply {
        update_checksum(
            hdr.ipv4.isValid(),
            {
                hdr.ipv4.version,
                hdr.ipv4.ihl,
                hdr.ipv4.diffserv,
                hdr.ipv4.total_len,
                hdr.ipv4.identification,
                hdr.ipv4.flags,
                hdr.ipv4.frag_offset,
                hdr.ipv4.ttl,
                hdr.ipv4.protocol,
                hdr.ipv4.src_addr,
                hdr.ipv4.dst_addr
            },
            hdr.ipv4.hdr_checksum,
            HashAlgorithm.csum16
        );
    }
}


/* ═══════════════════════════════════════════════════════════════════════════
 * Deparser
 * ═══════════════════════════════════════════════════════════════════════════ */

control PlutoDeparser(packet_out pkt, in headers_t hdr) {
    apply {
        pkt.emit(hdr.ethernet);
        pkt.emit(hdr.ipv4);
        pkt.emit(hdr.tcp);
        pkt.emit(hdr.udp);
    }
}


/* ═══════════════════════════════════════════════════════════════════════════
 * V1Model Switch Instantiation
 * ═══════════════════════════════════════════════════════════════════════════ */

V1Switch(
    PlutoParser(),
    PlutoVerifyChecksum(),
    PlutoIngress(),
    PlutoEgress(),
    PlutoComputeChecksum(),
    PlutoDeparser()
) main;
