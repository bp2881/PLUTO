/* ═══════════════════════════════════════════════════════════════════════════
 * PLUTO — Header & Metadata Definitions  (BMv2 / v1model, P4₁₆)
 * ═══════════════════════════════════════════════════════════════════════════
 * Faithful to: Tang et al., "PLUTO: A Robust LDoS Attack Defense System
 * Executing at Line Speed", IEEE TDSC 2025.
 *
 * Fixed-point format (Fig. 5):
 *   x_fp = x << FRAC_WIDTH   (FRAC_WIDTH = 16)
 *   Total width = 32 bits:  [sign:1][msb_pos:5][mantissa:10][frac:16]
 * ═══════════════════════════════════════════════════════════════════════════ */

#ifndef __HEADERS_P4__
#define __HEADERS_P4__

/* ── Fixed-point constants ──────────────────────────────────────────────── */
#define FRAC_WIDTH    16
#define FP_ONE        (1 << FRAC_WIDTH)          /* 1.0 in fixed-point     */
#define FP_WIDTH      32                          /* total bit-width        */
#define MSB_TABLE_LEN 32                          /* L = FP_WIDTH entries   */

/* ── Register sizing ────────────────────────────────────────────────────── */
#define AUHT_REG_SIZE     131072                  /* 2^17 entries           */
#define BLOOM_REG_SIZE    1048576                  /* 2^20 entries           */
#define BLOOM_INDEX_BITS  20
#define AUHT_INDEX_BITS   17

/* ── Algorithm 1 constants (Sec. V-C) ───────────────────────────────────── */
#define S_CW_US           40000                   /* S_CW = 40 ms in µs    */
#define BURST_TH          1500                    /* bytes threshold        */

/* ── Function Tool constants ────────────────────────────────────────────── */
#define MAX_SHIFT_ADD_TERMS  15                   /* Eq. 19: ≤15 terms     */
#define EXP_N                8                    /* modulo correction entries */
#define PI_FP             205887                  /* π ≈ 3.14159 << 16     */
#define HALF_PI_FP        102944                  /* π/2 << 16             */
#define TWO_PI_FP         411775                  /* 2π << 16              */
#define LN2_FP            45426                   /* ln(2) ≈ 0.6931 << 16  */

/* ── Recirculation pass IDs ─────────────────────────────────────────────── */
#define PASS_NORMAL            0
#define PASS_SINCOS_PHASE2     1
#define PASS_ENTROPY_PHASE2    2
#define PASS_VARIANCE_PHASE2   3
#define PASS_DWT_PHASE2        4
#define MAX_RECIRC_PASSES      4


/* ═══════════════════════════════════════════════════════════════════════════
 * Standard headers
 * ═══════════════════════════════════════════════════════════════════════════ */

header ethernet_t {
    bit<48> dst_addr;
    bit<48> src_addr;
    bit<16> ether_type;
}

header ipv4_t {
    bit<4>  version;
    bit<4>  ihl;
    bit<8>  diffserv;
    bit<16> total_len;
    bit<16> identification;
    bit<3>  flags;
    bit<13> frag_offset;
    bit<8>  ttl;
    bit<8>  protocol;
    bit<16> hdr_checksum;
    bit<32> src_addr;
    bit<32> dst_addr;
}

header tcp_t {
    bit<16> src_port;
    bit<16> dst_port;
    bit<32> seq_no;
    bit<32> ack_no;
    bit<4>  data_offset;
    bit<3>  res;
    bit<9>  flags;
    bit<16> window;
    bit<16> checksum;
    bit<16> urgent_ptr;
}

header udp_t {
    bit<16> src_port;
    bit<16> dst_port;
    bit<16> length;
    bit<16> checksum;
}


/* ═══════════════════════════════════════════════════════════════════════════
 * PLUTO internal metadata  (carried across recirculation passes)
 * ═══════════════════════════════════════════════════════════════════════════ */

struct pluto_metadata_t {

    /* ── Pipeline control ───────────────────────────────────────────────── */
    bit<8>  recirc_pass;          /* current recirculation pass number     */
    bit<1>  is_recirculated;      /* 1 if this is a recirculated copy      */
    bit<1>  do_drop;              /* 1 → drop the packet at deparser       */

    /* ── Packet classification ──────────────────────────────────────────── */
    bit<1>  is_tcp;               /* 1 if IPv4.protocol == 6               */
    bit<16> pkt_len;              /* IPv4.total_len (bytes)                */

    /* ── Function Tool scratch registers (Fig. 6) ───────────────────── */
    bit<32> ft_operand;           /* input  x_fp                           */
    bit<32> ft_result;            /* output f(x)_fp                        */
    bit<32> ft_msb_pos;           /* MSb position from cal_msb_i_table     */
    bit<32> ft_mantissa;          /* extracted mantissa bits               */
    bit<32> ft_tmp0;              /* scratch for intermediate values       */
    bit<32> ft_tmp1;              /* scratch for intermediate values       */
    bit<8>  ft_quadrant;          /* Sin/Cos quadrant after mod reduction  */

    /* ── Feature accumulation (per-SW, per-DW) ──────────────────────── */
    bit<32> sw_aggr_tb;           /* current SW: Σ TCP-bytes               */
    bit<32> sw_aggr_b;            /* current SW: Σ all-bytes               */
    bit<32> dw_ie0;               /* DW: IE0 = Σ AggrTB                   */
    bit<32> dw_ie1;               /* DW: IE1 = Σ log2(AggrTB)*AggrTB      */
    bit<32> dw_mean_tb;           /* DW: mean(AggrTB)                      */
    bit<32> dw_sum_comp_h;        /* DW: Σ comp_high                       */
    bit<32> dw_sum_comp_h_sq;     /* DW: Σ comp_high²                      */
    bit<32> dw_sum_comp_l;        /* DW: Σ comp_low                        */
    bit<32> dw_sum_comp_l_sq;     /* DW: Σ comp_low²                       */
    bit<32> dw_var_high;          /* DW: Var(comp_high)                     */
    bit<32> dw_var_low;           /* DW: Var(comp_low)                      */
    bit<32> dw_entropy;           /* DW: IE(AggrTB)                         */
    bit<8>  sw_count;             /* number of SWs in current DW            */
    bit<1>  dw_ready;             /* 1 when S_DW SWs have accumulated       */

    /* ── DWT pairing state ──────────────────────────────────────────── */
    bit<32> dwt_odd_sample;       /* held odd-indexed sample                */
    bit<1>  dwt_have_odd;         /* 1 if odd sample is stored              */

    /* ── Pre-inference (Component 2) ────────────────────────────────── */
    bit<32> enc_feature_0;        /* binary encoding of feature 0 (entropy) */
    bit<32> enc_feature_1;        /* binary encoding of feature 1 (mean_tb) */
    bit<32> enc_feature_2;        /* binary encoding of feature 2 (var_h)   */
    bit<32> enc_feature_3;        /* binary encoding of feature 3 (var_l)   */
    bit<32> inference_score;      /* accumulated leaf score (fixed-point)    */
    bit<1>  attack_detected;      /* 1 if inference_score > 0               */

    /* ── AUHT (Algorithm 1) ─────────────────────────────────────────── */
    bit<32> auht_hash_idx;        /* hash(src_ip) → 17-bit index            */
    bit<32> auht_cw_id_global;    /* current global CW id                   */
    bit<32> auht_cw_id_flow;      /* per-flow CW id (read from register)    */
    bit<32> auht_bytes_consec;    /* per-flow consecutive bytes              */
    bit<32> auht_num_null;        /* per-flow null-CW count                  */
    bit<32> auht_cw_diff;         /* global - flow CW id                     */
    bit<1>  auht_is_periodic;     /* periodicity flag                        */
    bit<1>  auht_block_flow;      /* 1 → add to bloom filter & drop          */

    /* ── Bloom-filter blocklist ──────────────────────────────────────── */
    bit<20> bloom_idx_0;          /* hash index for bloom register 0         */
    bit<20> bloom_idx_1;          /* hash index for bloom register 1         */
    bit<1>  bloom_hit_0;          /* 1 if bloom_reg_0[idx] == 1              */
    bit<1>  bloom_hit_1;          /* 1 if bloom_reg_1[idx] == 1              */
    bit<1>  is_blocked;           /* 1 if both bloom hits → drop             */
}


/* ═══════════════════════════════════════════════════════════════════════════
 * Parsed header struct
 * ═══════════════════════════════════════════════════════════════════════════ */

struct headers_t {
    ethernet_t  ethernet;
    ipv4_t      ipv4;
    tcp_t       tcp;
    udp_t       udp;
}

#endif /* __HEADERS_P4__ */
