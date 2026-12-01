/* Copyright (c) 2026 MakeMyTechnology. All rights reserved. */
/* upf_pkt_io_dpdk.c — DPDK PMD-based packet I/O for UPF fast path
 *
 * Replaces socket/TUN-based I/O with zero-copy DPDK poll-mode:
 *   N3 (GTP-U): TAP or AF_PACKET PMD — rte_eth_rx/tx_burst
 *   N6 (Core):  TAP PMD — connects to kernel for routing/NAT
 *   Packets:    rte_mbuf from hugepage mempool — zero-copy
 *   I/O loop:   Tight poll (no select, no syscalls on fast path)
 *
 * PMD options (selected via EAL --vdev):
 *   --vdev=net_tap0    — TAP device (portable, no NIC binding)
 *   --vdev=net_af_packet0,iface=eth0 — AF_PACKET (use existing kernel NIC)
 *
 * Pipeline:
 *   UL: N3 PMD rx → GTP-U decap → PDR match(+QFI) → QER/Meter → URR → FAR → N6 PMD tx
 *   DL: N6 PMD rx → PDR match → QER/Meter → URR → FAR → GTP-U encap → N3 PMD tx
 *
 * 3GPP references:
 *   TS 29.244 — PFCP: PDR/FAR/QER/URR pipeline
 *   TS 38.415 — GTP-U extension header (PDU Session Container + QFI)
 *   TS 23.501 §5.7 — QoS model (MBR, GBR, AMBR)
 */

#include <stdio.h>
#include <string.h>
#include <signal.h>

#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <rte_mempool.h>
#include <rte_ring.h>
#include <rte_cycles.h>
#include <rte_log.h>
#include <rte_ip.h>
#include <rte_udp.h>
#include <rte_ether.h>
#include <rte_hash.h>
#include <rte_jhash.h>
#include <rte_errno.h>

#include "upf_pkt_io.h"
#include "upf_transaction.h"
#include "upf_gtpu.h"
#include "upf_classifier.h"
#include "upf_qos_meter.h"
#include "upf_session_table.h"
#include "upf_dl_buf.h"

#define RTE_LOGTYPE_UPF RTE_LOGTYPE_USER1

/* ── Configuration ──
 * MBUF pool size and RX/TX ring sizes come from the runtime globals
 * g_upf_mbuf_pool_size, g_upf_rx_ring_size, g_upf_tx_ring_size (see
 * upf_types.h). Python calls upf_dp_set_pmd_tuning() before
 * upf_dp_init() to drive these from the DB. */
#define MBUF_CACHE_SIZE   256
#define MBUF_DATA_SIZE    RTE_MBUF_DEFAULT_BUF_SIZE
#define BURST_SIZE        32
#define GTP_U_PORT        2152

/* ── Port IDs ── */
static uint16_t n3_port_id = RTE_MAX_ETHPORTS;  /* N3 (GTP-U to/from gNB) */
static uint16_t n6_port_id = RTE_MAX_ETHPORTS;  /* N6 (to/from core network) */

/* ── L2/L3 state for REAL-NIC PMD (ENA over vfio-pci) ──
 * A TAP vdev let the kernel own ARP/IP; a hardware port does not. The
 * N3 peer (gNB) is LEARNED from the outer headers of UL GTP-U — its eth
 * src MAC + outer IP src become the DL reply's dst, and the outer IP
 * dst is our own N3 address. Learning runs on the single poll thread,
 * so plain stores suffice. One-peer cache (every UE behind one gNB
 * shares the N3 endpoint); per-TEID learning is the multi-gNB
 * follow-on. Proven on AWS ENA — scaling/core/pmd-smoke. */
static struct rte_ether_addr n3_port_mac;   /* our N3 port MAC        */
static struct rte_ether_addr n6_port_mac;   /* N6 TAP MAC             */
static struct rte_ether_addr n3_peer_mac;   /* learned gNB MAC        */
static uint32_t n3_peer_ip  = 0;            /* learned gNB IP (BE)    */
static uint32_t n3_local_ip = 0;            /* our N3 IP (BE)         */
static volatile int n3_peer_valid = 0;

/* ── Mempool ── */
static struct rte_mempool *mbuf_pool = NULL;

/* ── Stats ── */
static upf_io_stats_t io_stats;

/* ── Hash tables (same as socket-based version) ── */
#define MAX_TEID_MAP 65536
static struct rte_hash *teid_hash = NULL;
static struct rte_hash *ueip_hash = NULL;

typedef struct {
    char     imsi[16];
    uint8_t  pdu_session_id;
    uint8_t  direction;      /* 0=UL (access/N3), 1=DL (core/N9) — see upf_pkt_io.h */
} teid_map_entry_t;

static teid_map_entry_t teid_entries[MAX_TEID_MAP];
static teid_map_entry_t ueip_entries[MAX_TEID_MAP];

static volatile int running = 0;
static uint32_t last_unknown_teid = 0;
static uint32_t last_registered_teid = 0;

/* ── BUFF→FORW flush handoff (TS 29.244 §5.2.3.1) ──
 *
 * upf_pkt_io_flush_dl_buf is called on the control-plane thread
 * (upf_dp_update_far → EAL dispatch goroutine), but rte_eth_tx_burst
 * on a single TX queue is NOT thread-safe against the poll lcore.
 * So the control thread only DETACHES the session's dl_buf (shared
 * upf_dl_buf_detach) plus a snapshot of the FAR tunnel info, and
 * enqueues the pair on this MPSC rte_ring; the poll loop drains it
 * and transmits on the lcore that owns the TX queue. Snapshotting
 * the FAR (rather than keeping the pointer) also makes the record
 * immune to the session slot being deleted/reused before the drain. */
#define DL_FLUSH_RING_SIZE 256
typedef struct {
    upf_dl_buf_t *buf;              /* detached — the record owns it  */
    upf_far_t     far;              /* tunnel snapshot at BUFF→FORW   */
    char          imsi[16];
    uint8_t       pdu_session_id;
} dl_flush_req_t;

static struct rte_ring *dl_flush_ring = NULL;

/* ── Port initialization ── */

static int init_port(uint16_t port_id)
{
    struct rte_eth_conf port_conf = {0};
    struct rte_eth_dev_info dev_info;
    int ret;

    ret = rte_eth_dev_info_get(port_id, &dev_info);
    if (ret != 0) {
        RTE_LOG(ERR, UPF, "Cannot get device info for port %u: %d\n", port_id, ret);
        return ret;
    }

    /* A real NIC (ENA) rejects the all-zero config a TAP tolerates:
     * offer only advertised offloads, use the driver's own per-queue
     * defaults, and resolve socket id -1 (dev on no NUMA node, common
     * on a 1-socket box / vdev) to rte_socket_id() — passing -1 to the
     * queue setup is the -22 (EINVAL) that failed the first AWS run. */
    int sock = rte_eth_dev_socket_id(port_id);
    if (sock < 0)
        sock = (int)rte_socket_id();
    if (dev_info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE)
        port_conf.txmode.offloads |= RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE;

    /* Single RX + TX queue */
    ret = rte_eth_dev_configure(port_id, 1, 1, &port_conf);
    if (ret != 0) {
        RTE_LOG(ERR, UPF, "Cannot configure port %u: %d\n", port_id, ret);
        return ret;
    }

    /* Clamp the requested ring sizes to the driver's descriptor limits
     * (nb_max/nb_min/nb_align) — ENA's are not the socket build's
     * assumed 1024, and an out-of-range size is another -22. */
    uint16_t nb_rx = g_upf_rx_ring_size, nb_tx = g_upf_tx_ring_size;
    ret = rte_eth_dev_adjust_nb_rx_tx_desc(port_id, &nb_rx, &nb_tx);
    if (ret != 0) {
        RTE_LOG(ERR, UPF, "Cannot adjust descriptor count for port %u: %d\n", port_id, ret);
        return ret;
    }

    struct rte_eth_rxconf rxq = dev_info.default_rxconf;
    struct rte_eth_txconf txq = dev_info.default_txconf;
    txq.offloads = port_conf.txmode.offloads;

    ret = rte_eth_rx_queue_setup(port_id, 0, nb_rx, sock, &rxq, mbuf_pool);
    if (ret < 0) {
        RTE_LOG(ERR, UPF, "Cannot setup RX queue for port %u: %d\n", port_id, ret);
        return ret;
    }

    ret = rte_eth_tx_queue_setup(port_id, 0, nb_tx, sock, &txq);
    if (ret < 0) {
        RTE_LOG(ERR, UPF, "Cannot setup TX queue for port %u: %d\n", port_id, ret);
        return ret;
    }

    /* Start device */
    ret = rte_eth_dev_start(port_id);
    if (ret < 0) {
        RTE_LOG(ERR, UPF, "Cannot start port %u: %d\n", port_id, ret);
        return ret;
    }

    /* Enable promiscuous mode */
    rte_eth_promiscuous_enable(port_id);

    RTE_LOG(INFO, UPF, "PMD port %u initialized (RX=%u TX=%u)\n",
            port_id, g_upf_rx_ring_size, g_upf_tx_ring_size);
    return 0;
}

/* ── TEID / UE-IP registration (same interface as socket version) ── */

int upf_pkt_io_add_teid_map(uint32_t teid, const char *imsi, uint8_t pdu_session_id,
                            uint8_t direction)
{
    if (!teid_hash) return -1;
    uint32_t key = teid;
    int32_t idx = rte_hash_add_key(teid_hash, &key);
    if (idx < 0) return -1;
    strncpy(teid_entries[idx].imsi, imsi, 15);
    teid_entries[idx].pdu_session_id = pdu_session_id;
    teid_entries[idx].direction = direction;
    __atomic_store_n(&last_registered_teid, teid, __ATOMIC_RELAXED);
    RTE_LOG(INFO, UPF, "TEID 0x%08x registered: %s/%u dir=%s\n",
            teid, imsi, pdu_session_id, direction ? "DL(core/N9)" : "UL(access/N3)");
    return 0;
}

int upf_pkt_io_add_ueip_map(uint32_t ue_addr, const char *imsi, uint8_t pdu_session_id)
{
    if (!ueip_hash) return -1;
    int32_t idx = rte_hash_add_key(ueip_hash, &ue_addr);
    if (idx < 0) return -1;
    strncpy(ueip_entries[idx].imsi, imsi, 15);
    ueip_entries[idx].pdu_session_id = pdu_session_id;
    return 0;
}

/* Release reverse-map entries at PFCP §7.5.6 Session Deletion — the
 * PMD counterparts of the socket path's del functions (see
 * upf_pkt_io.c for the spec grounding). These hashes are NOT created
 * with RW_CONCURRENCY_LF, so rte_hash_del_key releases the slot
 * directly and no deferred-free ring is needed. Wipe the entry so a
 * racing reader resolves a zeroed (imsi, pdu_session_id) and its
 * follow-on upf_session_get returns NULL safely. */
int upf_pkt_io_del_teid_map(uint32_t teid)
{
    if (!teid_hash) return -1;
    uint32_t key = teid;
    int32_t pos = rte_hash_del_key(teid_hash, &key);
    if (pos < 0) return -1;
    memset(&teid_entries[pos], 0, sizeof(teid_entries[pos]));
    RTE_LOG(INFO, UPF, "Unregistered TEID 0x%08x\n", teid);
    return 0;
}

int upf_pkt_io_del_ueip_map(uint32_t ue_addr)
{
    if (!ueip_hash) return -1;
    int32_t pos = rte_hash_del_key(ueip_hash, &ue_addr);
    if (pos < 0) return -1;
    memset(&ueip_entries[pos], 0, sizeof(ueip_entries[pos]));
    return 0;
}

/* ── UL processing: N3 rx → GTP-U decap → classify → N6 tx ── */

static inline void process_ul_mbuf(struct rte_mbuf *mbuf)
{
    uint8_t *pkt = rte_pktmbuf_mtod(mbuf, uint8_t *);
    uint16_t pkt_len = rte_pktmbuf_data_len(mbuf);

    /* Skip Ethernet + IP + UDP headers to get GTP-U */
    /* TAP PMD delivers raw Ethernet frames */
    if (pkt_len < 14 + 20 + 8 + 8) return;  /* eth + ip + udp + gtpu min */

    uint8_t *ip_hdr = pkt + 14;  /* skip ethernet */
    uint8_t ip_proto = ip_hdr[9];
    if (ip_proto != 17) return;  /* not UDP */

    uint8_t ip_ihl = (ip_hdr[0] & 0x0F) * 4;
    uint8_t *udp_hdr = ip_hdr + ip_ihl;
    uint16_t dst_port = (udp_hdr[2] << 8) | udp_hdr[3];
    if (dst_port != GTP_U_PORT) return;  /* not GTP-U */

    uint8_t *gtpu_start = udp_hdr + 8;
    int gtpu_len = pkt_len - 14 - ip_ihl - 8;

    gtpu_decoded_t decoded;
    if (gtpu_decode(gtpu_start, gtpu_len, &decoded) < 0) {
        __atomic_add_fetch(&io_stats.gtpu_errors, 1, __ATOMIC_RELAXED);
        return;
    }

    /* TS 38.415 §5.5.2.1: QFI mandatory for 5G NR */
    if (decoded.qfi == 0) {
        __atomic_add_fetch(&io_stats.ul_dropped, 1, __ATOMIC_RELAXED);
        return;
    }

    /* Session lookup by TEID */
    int32_t idx = rte_hash_lookup(teid_hash, &decoded.teid);
    if (idx < 0) {
        __atomic_add_fetch(&io_stats.ul_dropped,    1, __ATOMIC_RELAXED);
        __atomic_add_fetch(&io_stats.ul_no_session, 1, __ATOMIC_RELAXED);
        return;
    }

    teid_map_entry_t *entry = &teid_entries[idx];
    upf_session_t *sess = upf_session_get(entry->imsi, entry->pdu_session_id);
    if (!sess) {
        __atomic_add_fetch(&io_stats.ul_dropped,    1, __ATOMIC_RELAXED);
        __atomic_add_fetch(&io_stats.ul_no_session, 1, __ATOMIC_RELAXED);
        return;
    }

    /* N9 DL ingress (ULCL return leg, TS 29.244 §5.17.2) is handled
     * by the socket backend only; the PMD backend does not yet run
     * the DL pipeline from GTP-U ingress. Drop explicitly — without
     * this guard the packet would be classified UL, match no
     * CORE-source PDR, and vanish without a trace. */
    if (entry->direction == 1) {
        RTE_LOG(DEBUG, UPF, "PMD: N9 DL ingress TEID 0x%08x not supported — drop\n",
                decoded.teid);
        rte_pktmbuf_free(mbuf);
        __atomic_add_fetch(&io_stats.ul_dropped, 1, __ATOMIC_RELAXED);
        return;
    }

    /* Learn the N3 peer from this UL frame: DL replies reverse it.
     * (Real-NIC PMD has no kernel ARP to lean on; see globals above.) */
    memcpy(&n3_peer_mac, pkt + 6, 6);        /* eth src = gNB MAC       */
    memcpy(&n3_peer_ip,  ip_hdr + 12, 4);    /* outer IP src (BE)       */
    memcpy(&n3_local_ip, ip_hdr + 16, 4);    /* outer IP dst = us (BE)  */
    n3_peer_valid = 1;

    /* Classify + QER + Meter + URR */
    upf_classify_result_t result;
    int action = upf_process_packet(sess, 0, decoded.qfi,
                                     decoded.payload, decoded.payload_len, &result);

    if (action < 0 || !result.gate_pass) {
        __atomic_add_fetch(&io_stats.ul_dropped, 1, __ATOMIC_RELAXED);
        return;
    }
    if (!result.meter_pass) {
        __atomic_add_fetch(&io_stats.ul_metered, 1, __ATOMIC_RELAXED);
        return;
    }

    /* Forward to N6: strip outer headers to the inner IP packet, then
     * prepend a fresh Ethernet header — the N6 TAP is an L2 device, so a
     * bare IP packet written to it is a malformed frame the kernel
     * drops. TAP's DPDK-side and kernel-side MACs are the same device,
     * so dst=src=port MAC delivers cleanly up the stack. */
    rte_pktmbuf_adj(mbuf, (uint16_t)(decoded.payload - pkt));
    {
        uint8_t *fr = (uint8_t *)rte_pktmbuf_prepend(mbuf, 14);
        if (!fr) {
            rte_pktmbuf_free(mbuf);
            __atomic_add_fetch(&io_stats.ul_dropped, 1, __ATOMIC_RELAXED);
            return;
        }
        struct rte_ether_hdr *eh = (struct rte_ether_hdr *)fr;
        rte_ether_addr_copy(&n6_port_mac, &eh->dst_addr);
        rte_ether_addr_copy(&n6_port_mac, &eh->src_addr);
        eh->ether_type = rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4);
    }

    /* TX to N6 port */
    uint16_t sent = rte_eth_tx_burst(n6_port_id, 0, &mbuf, 1);
    if (sent == 0) {
        rte_pktmbuf_free(mbuf);
        __atomic_add_fetch(&io_stats.ul_dropped, 1, __ATOMIC_RELAXED);
        return;
    }

    __atomic_add_fetch(&io_stats.ul_pkts, 1, __ATOMIC_RELAXED);
    __atomic_add_fetch(&io_stats.ul_bytes, decoded.payload_len, __ATOMIC_RELAXED);
}

/* ── N3 TX: build the full Eth+IPv4+UDP+GTP-U frame for the learned
 * peer and burst it out the N3 port. Shared by the live DL path and the
 * BUFF→FORW flush. Works on a real NIC (ENA) and a TAP alike; before
 * this the mbuf held a bare GTP-U PDU with no L2/L3, which no PMD
 * delivers. Returns 1 on TX, 0 if it couldn't send. ── */
static int n3_tx_gtpu_frame(uint32_t teid, uint8_t qfi,
                            const uint8_t *ip_pkt, uint16_t ip_len)
{
    if (!n3_peer_valid)
        return 0;
    uint8_t gtpu_buf[2048];
    int gtpu_len = gtpu_encode(gtpu_buf, sizeof(gtpu_buf), teid, qfi, ip_pkt, ip_len);
    if (gtpu_len <= 0)
        return 0;
    struct rte_mbuf *tx = rte_pktmbuf_alloc(mbuf_pool);
    if (!tx)
        return 0;
    uint8_t *d = rte_pktmbuf_mtod(tx, uint8_t *);
    struct rte_ether_hdr *eh = (struct rte_ether_hdr *)d;
    rte_ether_addr_copy(&n3_peer_mac, &eh->dst_addr);
    rte_ether_addr_copy(&n3_port_mac, &eh->src_addr);
    eh->ether_type = rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4);

    struct rte_ipv4_hdr *iph = (struct rte_ipv4_hdr *)(d + 14);
    iph->version_ihl = 0x45; iph->type_of_service = 0;
    iph->total_length = rte_cpu_to_be_16(20 + 8 + gtpu_len);
    iph->packet_id = 0; iph->fragment_offset = 0;
    iph->time_to_live = 64; iph->next_proto_id = 17; iph->hdr_checksum = 0;
    iph->src_addr = n3_local_ip; iph->dst_addr = n3_peer_ip;
    iph->hdr_checksum = rte_ipv4_cksum(iph);

    struct rte_udp_hdr *uh = (struct rte_udp_hdr *)(d + 34);
    uh->src_port = rte_cpu_to_be_16(GTP_U_PORT);
    uh->dst_port = rte_cpu_to_be_16(GTP_U_PORT);
    uh->dgram_len = rte_cpu_to_be_16(8 + gtpu_len);
    uh->dgram_cksum = 0;

    memcpy(d + 42, gtpu_buf, gtpu_len);
    tx->data_len = 42 + gtpu_len;
    tx->pkt_len  = 42 + gtpu_len;
    if (rte_eth_tx_burst(n3_port_id, 0, &tx, 1) == 0) {
        rte_pktmbuf_free(tx);
        return 0;
    }
    return 1;
}

/* ── DL processing: N6 rx → classify → GTP-U encap → N3 tx ── */

static inline void process_dl_mbuf(struct rte_mbuf *mbuf)
{
    uint8_t *pkt = rte_pktmbuf_mtod(mbuf, uint8_t *);
    uint16_t pkt_len = rte_pktmbuf_data_len(mbuf);

    /* TAP PMD delivers Ethernet frames — skip eth header */
    if (pkt_len < 14 + 20) return;

    uint8_t *ip_pkt = pkt + 14;
    uint16_t ip_len = pkt_len - 14;
    uint8_t version = (ip_pkt[0] >> 4) & 0x0F;
    if (version != 4) return;

    /* Extract destination IP. memcpy gives wire order (network); the
     * registered key is host order (MSB-first uint32 from the Go PFCP
     * parse). Normalize — same convention as the socket impl; missing
     * this cost the first two-host PMD run its entire DL leg. */
    uint32_t dst_addr;
    memcpy(&dst_addr, ip_pkt + 16, 4);
    dst_addr = rte_be_to_cpu_32(dst_addr);

    /* Session lookup by UE IP */
    int32_t idx = rte_hash_lookup(ueip_hash, &dst_addr);
    if (idx < 0) {
        __atomic_add_fetch(&io_stats.dl_dropped,    1, __ATOMIC_RELAXED);
        __atomic_add_fetch(&io_stats.dl_no_session, 1, __ATOMIC_RELAXED);
        return;
    }

    teid_map_entry_t *entry = &ueip_entries[idx];
    upf_session_t *sess = upf_session_get(entry->imsi, entry->pdu_session_id);
    if (!sess) {
        __atomic_add_fetch(&io_stats.dl_dropped,    1, __ATOMIC_RELAXED);
        __atomic_add_fetch(&io_stats.dl_no_session, 1, __ATOMIC_RELAXED);
        return;
    }

    /* Classify + QER + Meter + URR */
    upf_classify_result_t result;
    int action = upf_process_packet(sess, 1, 0, ip_pkt, ip_len, &result);

    if (action < 0 || !result.gate_pass) {
        __atomic_add_fetch(&io_stats.dl_dropped, 1, __ATOMIC_RELAXED);
        return;
    }
    if (!result.meter_pass) {
        __atomic_add_fetch(&io_stats.dl_metered, 1, __ATOMIC_RELAXED);
        return;
    }

    /* TS 29.244 §5.2.1 / §5.2.3.1: Buffer DL packets while FAR
     * action=BUFF — same shared implementation as the socket/TUN
     * path (upf_dl_buf.c): bounded per-session buffer, one-shot
     * §7.5.8.2 DLDR on the 0→1 transition, drop-newest overflow.
     * The inner IP payload is COPIED out of the rx mbuf into the
     * session dl_buf; the poll loop below frees the rx mbuf as for
     * any other DL verdict, so no mbuf is held across the burst
     * boundary and the mempool cannot be drained by an unreachable
     * UE. Buffered packets are slow-path by definition (paging in
     * flight), so the copy is not on the fast path. */
    if (action == 2 /* buffer */) {
        uint8_t buf_qfi = result.matched_pdr ? result.matched_pdr->qfi : 0;
        int held = upf_dl_buf_hold(sess, ip_pkt, ip_len, buf_qfi);
        if (held < 0) {
            __atomic_add_fetch(&io_stats.dl_dropped, 1, __ATOMIC_RELAXED);
            return;
        }
        RTE_LOG(DEBUG, UPF, "DL: buffered pkt %u/%u for %s/%u\n",
                sess->dl_buf->count, UPF_DL_BUF_SLOTS,
                sess->imsi, sess->pdu_session_id);
        if (held == UPF_DL_BUF_FIRST)
            upf_dl_buf_dldr_notify(sess, buf_qfi, ip_pkt[1] /* IPv4 TOS byte */);
        return;
    }

    if (action == 1 && result.far && result.far->ohc_type == 1) {
        uint8_t qfi = result.matched_pdr ? result.matched_pdr->qfi : 0;
        if (n3_tx_gtpu_frame(result.far->ohc_teid, qfi, ip_pkt, ip_len)) {
            __atomic_add_fetch(&io_stats.dl_pkts, 1, __ATOMIC_RELAXED);
            __atomic_add_fetch(&io_stats.dl_bytes, ip_len, __ATOMIC_RELAXED);
        } else {
            __atomic_add_fetch(&io_stats.dl_dropped, 1, __ATOMIC_RELAXED);
        }
    }
}

/* ── Flush DL buffer (TS 29.244 §5.2.1 / §5.2.3.1) ──
 * Bookkeeping (FIFO order, free) is the shared upf_dl_buf_flush_buf;
 * this backend supplies the PMD transmit: GTP-U encapsulate into a
 * fresh mbuf from the pool and tx_burst on the N3 port. Runs ONLY on
 * the poll lcore (see dl_flush_ring above). */
static int dl_buf_tx_pmd(void *ctx, const upf_far_t *far, uint8_t qfi,
                         const uint8_t *ip_pkt, uint16_t ip_len)
{
    (void)ctx;
    if (!mbuf_pool || n3_port_id >= RTE_MAX_ETHPORTS)
        return -1;

    /* Same full-frame builder as the live-forward TX in
     * process_dl_mbuf — Eth+IPv4+UDP+GTP-U to the UL-learned peer.
     * gtpu_len is bounded by UPF_DL_BUF_PKT_SZ (1600), well inside the
     * mbuf dataroom. */
    if (!n3_tx_gtpu_frame(far->ohc_teid, qfi, ip_pkt, ip_len))
        return -1;
    __atomic_add_fetch(&io_stats.dl_pkts, 1, __ATOMIC_RELAXED);
    __atomic_add_fetch(&io_stats.dl_bytes, ip_len, __ATOMIC_RELAXED);
    return 0;
}

/* Control-thread half of the BUFF→FORW flush: detach the buffer,
 * snapshot the FAR, hand off to the poll lcore. Returns the number
 * of packets QUEUED for flushing (the transmit itself is async on
 * the poll loop — see drain_dl_flush_ring), 0 if nothing buffered. */
int upf_pkt_io_flush_dl_buf(upf_session_t *sess, upf_far_t *far)
{
    if (!sess || !far)
        return 0;

    upf_dl_buf_t *buf = upf_dl_buf_detach(sess);
    if (!buf)
        return 0;

    dl_flush_req_t *req = malloc(sizeof(*req));
    if (!req || !dl_flush_ring) {
        /* Handoff unavailable — put the buffer back so a later
         * BUFF→FORW (or session deletion) still reclaims it. Only
         * restore if no fresh buffer appeared meanwhile. */
        free(req);
        if (sess->dl_buf == NULL)
            sess->dl_buf = buf;
        else
            free(buf);
        RTE_LOG(WARNING, UPF, "DL flush handoff unavailable for %s/%u — "
                "buffered packets stay queued\n",
                sess->imsi, sess->pdu_session_id);
        return 0;
    }

    int queued = buf->count;
    req->buf = buf;
    req->far = *far;  /* snapshot — record outlives the session slot */
    snprintf(req->imsi, sizeof(req->imsi), "%s", sess->imsi);
    req->pdu_session_id = sess->pdu_session_id;

    if (rte_ring_enqueue(dl_flush_ring, req) != 0) {
        free(req);
        if (sess->dl_buf == NULL)
            sess->dl_buf = buf;
        else
            free(buf);
        RTE_LOG(WARNING, UPF, "DL flush ring full for %s/%u — "
                "buffered packets stay queued\n",
                sess->imsi, sess->pdu_session_id);
        return 0;
    }

    RTE_LOG(INFO, UPF, "DL buffer handed to poll loop: %d packets for %s/%u\n",
            queued, sess->imsi, sess->pdu_session_id);
    return queued;
}

/* Poll-lcore half: drain pending BUFF→FORW flushes and transmit the
 * buffered packets through the fresh tunnel, FIFO per session. */
static void drain_dl_flush_ring(void)
{
    if (!dl_flush_ring)
        return;

    void *p = NULL;
    while (rte_ring_dequeue(dl_flush_ring, &p) == 0) {
        dl_flush_req_t *req = p;
        int flushed = upf_dl_buf_flush_buf(req->buf, &req->far,
                                           dl_buf_tx_pmd, NULL);
        RTE_LOG(INFO, UPF, "DL buffer flushed: %d packets for %s/%u\n",
                flushed, req->imsi, req->pdu_session_id);
        free(req);
    }
}

/* ── Main poll loop ── */

static void pmd_poll_loop(void)
{
    struct rte_mbuf *rx_bufs[BURST_SIZE];
    uint16_t nb_rx;

    RTE_LOG(INFO, UPF, "PMD poll loop started (N3=%u, N6=%u, burst=%u)\n",
            n3_port_id, n6_port_id, BURST_SIZE);

    while (running) {
        /* ── UL: Poll N3 port for GTP-U packets ── */
        if (n3_port_id < RTE_MAX_ETHPORTS) {
            nb_rx = rte_eth_rx_burst(n3_port_id, 0, rx_bufs, BURST_SIZE);
            for (uint16_t i = 0; i < nb_rx; i++) {
                upf_transaction_read_lock();
                process_ul_mbuf(rx_bufs[i]);
                upf_transaction_read_unlock();
                /* process_ul_mbuf may have freed or forwarded the mbuf */
            }
        }

        /* ── DL: Poll N6 port for IP packets (from kernel/internet) ── */
        if (n6_port_id < RTE_MAX_ETHPORTS) {
            nb_rx = rte_eth_rx_burst(n6_port_id, 0, rx_bufs, BURST_SIZE);
            for (uint16_t i = 0; i < nb_rx; i++) {
                upf_transaction_read_lock();
                process_dl_mbuf(rx_bufs[i]);
                upf_transaction_read_unlock();
                rte_pktmbuf_free(rx_bufs[i]);  /* DL creates new tx mbuf */
            }
        }

        /* ── BUFF→FORW flushes handed off by the control plane ── */
        drain_dl_flush_ring();
    }

    RTE_LOG(INFO, UPF, "PMD poll loop stopped\n");
}

/* ── Public API (same interface as socket version) ── */

int upf_pkt_io_init(const upf_pkt_io_cfg_t *cfg)
{
    if (!cfg) return -1;

    memset(&io_stats, 0, sizeof(io_stats));

    /* Create mbuf mempool from hugepages.
     * Try lookup first (may exist from previous init in same process). */
    mbuf_pool = rte_mempool_lookup("upf_mbuf_pool");
    if (mbuf_pool) {
        RTE_LOG(INFO, UPF, "mbuf pool already exists (reusing)\n");
    } else {
        mbuf_pool = rte_pktmbuf_pool_create("upf_mbuf_pool",
                                             g_upf_mbuf_pool_size, MBUF_CACHE_SIZE,
                                             0, MBUF_DATA_SIZE,
                                             rte_socket_id());
        if (!mbuf_pool) {
            RTE_LOG(WARNING, UPF, "Cannot create %u-mbuf pool (rte_errno=%d) — trying 1024\n",
                    g_upf_mbuf_pool_size, rte_errno);
            mbuf_pool = rte_pktmbuf_pool_create("upf_mbuf_pool_sm",
                                                 1024, 128, 0, MBUF_DATA_SIZE,
                                                 rte_socket_id());
        }
        if (!mbuf_pool) {
            RTE_LOG(ERR, UPF, "Cannot create mbuf pool (rte_errno=%d). "
                    "Check: sudo rm -f /dev/hugepages/rtemap_* && restart\n", rte_errno);
            return -1;
        }
    }
    RTE_LOG(INFO, UPF, "mbuf pool ready\n");

    /* Create TEID and UE-IP hash tables */
    struct rte_hash_parameters teid_params = {
        .name = "upf_teid_map", .entries = MAX_TEID_MAP,
        .key_len = sizeof(uint32_t), .hash_func = rte_jhash, .socket_id = 0,
    };
    teid_hash = rte_hash_create(&teid_params);
    if (!teid_hash) {
        RTE_LOG(ERR, UPF, "Failed to create TEID hash\n");
        return -1;
    }

    struct rte_hash_parameters ueip_params = {
        .name = "upf_ueip_map", .entries = MAX_TEID_MAP,
        .key_len = sizeof(uint32_t), .hash_func = rte_jhash, .socket_id = 0,
    };
    ueip_hash = rte_hash_create(&ueip_params);
    if (!ueip_hash) {
        RTE_LOG(ERR, UPF, "Failed to create UE-IP hash\n");
        return -1;
    }

    /* Initialize QoS metering — non-fatal, forwarding works without it */
    if (upf_qos_meter_init() < 0) {
        RTE_LOG(WARNING, UPF, "QoS meter init failed — metering disabled\n");
    }

    /* BUFF→FORW flush handoff ring (see dl_flush_ring). Lookup first —
     * may exist from a previous init in the same process, like the
     * mbuf pool above. Non-fatal: without it §5.2.3.1 buffered
     * packets stay queued on the session until deletion. */
    if (!dl_flush_ring) {
        dl_flush_ring = rte_ring_lookup("upf_dl_flush_ring");
        if (!dl_flush_ring)
            dl_flush_ring = rte_ring_create("upf_dl_flush_ring",
                                            DL_FLUSH_RING_SIZE,
                                            -1 /* SOCKET_ID_ANY */,
                                            0  /* MPMC */);
        if (!dl_flush_ring)
            RTE_LOG(WARNING, UPF, "DL flush ring create failed — "
                    "BUFF→FORW flush disabled (rte_errno=%d)\n", rte_errno);
    }

    /* Initialize available PMD ports */
    uint16_t nb_ports = rte_eth_dev_count_avail();
    RTE_LOG(INFO, UPF, "DPDK PMD ports available: %u\n", nb_ports);

    if (nb_ports >= 2) {
        /* Two ports: N3 (port 0) + N6 (port 1) */
        n3_port_id = 0;
        n6_port_id = 1;
    } else if (nb_ports == 1) {
        /* Single port: shared N3/N6 (TAP mode) */
        n3_port_id = 0;
        n6_port_id = 0;
        RTE_LOG(WARNING, UPF, "Single PMD port — N3 and N6 share port 0\n");
    } else {
        RTE_LOG(WARNING, UPF, "No PMD ports — falling back to socket I/O\n");
        return 1;  /* positive = fallback to socket mode */
    }

    /* Initialize ports */
    for (uint16_t p = 0; p < nb_ports && p < 2; p++) {
        if (init_port(p) < 0) {
            RTE_LOG(ERR, UPF, "Failed to init port %u\n", p);
            return -1;
        }
    }

    /* Cache port MACs — the frame builders need them (real-NIC PMD). */
    rte_eth_macaddr_get(n3_port_id, &n3_port_mac);
    rte_eth_macaddr_get(n6_port_id, &n6_port_mac);
    RTE_LOG(INFO, UPF,
            "DPDK PMD fast path initialized: N3=port%u (" RTE_ETHER_ADDR_PRT_FMT
            ") N6=port%u (" RTE_ETHER_ADDR_PRT_FMT ")\n",
            n3_port_id, RTE_ETHER_ADDR_BYTES(&n3_port_mac),
            n6_port_id, RTE_ETHER_ADDR_BYTES(&n6_port_mac));
    return 0;
}

int upf_pkt_io_run(void)
{
    running = 1;
    pmd_poll_loop();
    return 0;
}

void upf_pkt_io_stop(void)
{
    running = 0;
}

void upf_pkt_io_cleanup(void)
{
    running = 0;
    if (n3_port_id < RTE_MAX_ETHPORTS) rte_eth_dev_stop(n3_port_id);
    if (n6_port_id < RTE_MAX_ETHPORTS && n6_port_id != n3_port_id)
        rte_eth_dev_stop(n6_port_id);
    if (teid_hash) { rte_hash_free(teid_hash); teid_hash = NULL; }
    if (ueip_hash) { rte_hash_free(ueip_hash); ueip_hash = NULL; }
    if (dl_flush_ring) {
        /* Drain pending flush requests so their detached buffers and
         * records don't leak (the poll loop has stopped by now). */
        void *p = NULL;
        while (rte_ring_dequeue(dl_flush_ring, &p) == 0) {
            dl_flush_req_t *req = p;
            free(req->buf);
            free(req);
        }
        rte_ring_free(dl_flush_ring);
        dl_flush_ring = NULL;
    }
    /* Note: mbuf_pool freed by EAL cleanup */
}

void upf_pkt_io_get_stats(upf_io_stats_t *out)
{
    if (!out) return;
    out->ul_pkts    = __atomic_load_n(&io_stats.ul_pkts, __ATOMIC_RELAXED);
    out->ul_bytes   = __atomic_load_n(&io_stats.ul_bytes, __ATOMIC_RELAXED);
    out->dl_pkts    = __atomic_load_n(&io_stats.dl_pkts, __ATOMIC_RELAXED);
    out->dl_bytes   = __atomic_load_n(&io_stats.dl_bytes, __ATOMIC_RELAXED);
    out->ul_dropped    = __atomic_load_n(&io_stats.ul_dropped, __ATOMIC_RELAXED);
    out->dl_dropped    = __atomic_load_n(&io_stats.dl_dropped, __ATOMIC_RELAXED);
    out->ul_no_session = __atomic_load_n(&io_stats.ul_no_session, __ATOMIC_RELAXED);
    out->dl_no_session = __atomic_load_n(&io_stats.dl_no_session, __ATOMIC_RELAXED);
    out->ul_metered    = __atomic_load_n(&io_stats.ul_metered, __ATOMIC_RELAXED);
    out->dl_metered    = __atomic_load_n(&io_stats.dl_metered, __ATOMIC_RELAXED);
    out->gtpu_errors = __atomic_load_n(&io_stats.gtpu_errors, __ATOMIC_RELAXED);
    out->_debug_last_unknown_teid = __atomic_load_n(&last_unknown_teid, __ATOMIC_RELAXED);
    out->_debug_last_registered_teid = __atomic_load_n(&last_registered_teid, __ATOMIC_RELAXED);
}
