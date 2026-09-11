/* -*- P4_16 -*- */
/*
 * PLUTO LDoS Defense — P4/BMv2 dataplane
 * ========================================
 * Replaces the OVS bridges used in the original topo.py.
 *
 * What each OVS construct becomes:
 *   - OVS bridge (s1..s13, OVSKernelSwitch)   -> bmv2 `simple_switch` instance
 *     running THIS program.
 *   - OpenFlow forwarding (learned/flooded,
 *     kept loop-free by RSTP)                 -> static L3 table `ipv4_lpm`,
 *     populated once at start-up by the control script from the known,
 *     fixed topology (loop-free by construction, no RSTP needed).
 *   - `ovs-ofctl add-flow ... nw_src=X,drop`   -> a single exact-match entry
 *     in the `blocklist` table, added at run time by
 *     pluto_defense_system.py over the bmv2 Thrift control API
 *     (mirrors Algorithm 1 / AUHT + Bloom-filter mitigation exactly).
 *
 * Pipeline: parse Ethernet/IPv4 -> check blocklist (drop if hit) ->
 * L3 forward (rewrite MACs, decrement TTL, set egress port).
 */

#include <core.p4>
#include <v1model.p4>

typedef bit<9>  egressSpec_t;
typedef bit<48> macAddr_t;
typedef bit<32> ip4Addr_t;

const bit<16> TYPE_IPV4 = 0x0800;

/*************************************************************************
*********************** H E A D E R S  *********************************
*************************************************************************/

header ethernet_t {
    macAddr_t dstAddr;
    macAddr_t srcAddr;
    bit<16>   etherType;
}

header ipv4_t {
    bit<4>    version;
    bit<4>    ihl;
    bit<8>    diffserv;
    bit<16>   totalLen;
    bit<16>   identification;
    bit<3>    flags;
    bit<13>   fragOffset;
    bit<8>    ttl;
    bit<8>    protocol;
    bit<16>   hdrChecksum;
    ip4Addr_t srcAddr;
    ip4Addr_t dstAddr;
}

struct metadata_t { }

struct headers_t {
    ethernet_t ethernet;
    ipv4_t     ipv4;
}

/*************************************************************************
*********************** P A R S E R  ***********************************
*************************************************************************/

parser MyParser(packet_in packet,
                 out headers_t hdr,
                 inout metadata_t meta,
                 inout standard_metadata_t standard_metadata) {

    state start {
        transition parse_ethernet;
    }

    state parse_ethernet {
        packet.extract(hdr.ethernet);
        transition select(hdr.ethernet.etherType) {
            TYPE_IPV4: parse_ipv4;
            default:   accept;
        }
    }

    state parse_ipv4 {
        packet.extract(hdr.ipv4);
        transition accept;
    }
}

/*************************************************************************
************   C H E C K S U M    V E R I F I C A T I O N   ************
*************************************************************************/

control MyVerifyChecksum(inout headers_t hdr, inout metadata_t meta) {
    apply { }
}

/*************************************************************************
**************  I N G R E S S   P R O C E S S I N G   ******************
*************************************************************************/

control MyIngress(inout headers_t hdr,
                   inout metadata_t meta,
                   inout standard_metadata_t standard_metadata) {

    // Counts packets dropped by the PLUTO mitigation blocklist
    // (equivalent to inspecting "actions=drop" rules via ovs-ofctl dump-flows).
    counter(1024, CounterType.packets) blocklist_hits;

    action drop_pkt() {
        mark_to_drop(standard_metadata);
    }

    // PLUTO mitigation action: attacker source IP -> unconditional drop.
    // Installed dynamically by pluto_defense_system.py, one entry per
    // src_ip flagged by the Async-Update Hash Table (Algorithm 1),
    // exactly like the old `ovs-ofctl add-flow priority=65000,ip,nw_src=X,drop`.
    action pluto_block(bit<32> idx) {
        blocklist_hits.count(idx);
        mark_to_drop(standard_metadata);
    }

    action ipv4_forward(macAddr_t dstAddr, macAddr_t srcAddr, egressSpec_t port) {
        standard_metadata.egress_spec = port;
        hdr.ethernet.srcAddr = srcAddr;
        hdr.ethernet.dstAddr = dstAddr;
        hdr.ipv4.ttl = hdr.ipv4.ttl - 1;
    }

    // Mitigation table: exact match on attacker source IP.
    table blocklist {
        key = {
            hdr.ipv4.srcAddr: exact;
        }
        actions = {
            pluto_block;
            NoAction;
        }
        size = 4096;
        default_action = NoAction();
    }

    // Static L3 forwarding table, filled once at start-up from the known
    // 13-city topology (BFS shortest path) — the loop-free replacement for
    // OVS's flood + RSTP learning-switch behaviour.
    table ipv4_lpm {
        key = {
            hdr.ipv4.dstAddr: lpm;
        }
        actions = {
            ipv4_forward;
            drop_pkt;
            NoAction;
        }
        size = 1024;
        default_action = drop_pkt();
    }

    apply {
        if (hdr.ipv4.isValid()) {
            // Check PLUTO's mitigation blocklist first (like the old
            // priority=65000 OVS drop rule taking precedence over normal
            // forwarding). `exit` stops the ingress pipeline immediately
            // so a hit here can never be overridden by ipv4_lpm below.
            if (blocklist.apply().hit) {
                exit;
            }
            ipv4_lpm.apply();      // otherwise forward normally
        } else {
            // Non-IPv4 (e.g. ARP) is not handled by this dataplane; hosts
            // are configured with static ARP entries in topo.py so no ARP
            // ever needs to traverse the fabric.
            drop_pkt();
        }
    }
}

/*************************************************************************
****************  E G R E S S   P R O C E S S I N G   *******************
*************************************************************************/

control MyEgress(inout headers_t hdr,
                  inout metadata_t meta,
                  inout standard_metadata_t standard_metadata) {
    apply { }
}

/*************************************************************************
*************   C H E C K S U M    C O M P U T A T I O N   *************
*************************************************************************/

control MyComputeChecksum(inout headers_t hdr, inout metadata_t meta) {
    apply {
        update_checksum(
            hdr.ipv4.isValid(),
            { hdr.ipv4.version, hdr.ipv4.ihl, hdr.ipv4.diffserv, hdr.ipv4.totalLen,
              hdr.ipv4.identification, hdr.ipv4.flags, hdr.ipv4.fragOffset,
              hdr.ipv4.ttl, hdr.ipv4.protocol, hdr.ipv4.srcAddr, hdr.ipv4.dstAddr },
            hdr.ipv4.hdrChecksum,
            HashAlgorithm.csum16);
    }
}

/*************************************************************************
***********************  D E P A R S E R  *******************************
*************************************************************************/

control MyDeparser(packet_out packet, in headers_t hdr) {
    apply {
        packet.emit(hdr.ethernet);
        packet.emit(hdr.ipv4);
    }
}

/*************************************************************************
***********************  S W I T C H  ************************************
*************************************************************************/

V1Switch(
    MyParser(),
    MyVerifyChecksum(),
    MyIngress(),
    MyEgress(),
    MyComputeChecksum(),
    MyDeparser()
) main;
