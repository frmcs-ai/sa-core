/* Copyright (c) 2026 MakeMyTechnology. All rights reserved.
 *
 * upf_dl_buf.h — shared per-session DL buffering + DLDR episode logic.
 *
 * Authoritative spec: TS 29.244 v19.5.0 (PDF: codecs/tlv-3gpp-pfcp/
 * standards/ts_129244v190500p.pdf):
 *
 *   §5.2.3.1 — FAR Apply Action = BUFF: "When instructed to buffer
 *              and notify the CP function about the arrival of a DL
 *              packet, the UP function shall notify the CP function,
 *              when it receives a first downlink packet for a given
 *              FAR"; the notification is a PFCP Session Report
 *              Request with a Downlink Data Report IE.
 *   §7.5.8.2 — Downlink Data Report IE (DLDR) carried in that
 *              Session Report Request; the DSCP of the triggering
 *              packet feeds Paging Policy Differentiation
 *              (TS 23.501 §5.4.3.2).
 *   §5.2.4   — BAR buffering parameters (packet-count bound; today
 *              the compile-time UPF_DL_BUF_SLOTS bound applies).
 *
 * One implementation for BOTH packet-I/O backends. The socket/TUN
 * path (upf_pkt_io.c) and the DPDK PMD fast path (upf_pkt_io_dpdk.c)
 * differ only in how a flushed packet is transmitted (sendto vs
 * rte_mbuf + rte_eth_tx_burst), so transmission is a callback and
 * everything else — the bounded ring bookkeeping, the 0→1 buffering-
 * episode transition that gates the one-shot DLDR, the FIFO flush
 * order, the overflow policy (drop newest, caller counts) — lives
 * here and is unit-tested backend-independently (nf/upf/
 * dl_buf_shared_test.go).
 *
 * Threading: same model as the rest of the dataplane — hold() runs
 * on the packet-I/O thread, flush() on the control-plane (EAL
 * dispatch) thread for the socket path. The PMD path must NOT call
 * rte_eth_tx_burst from the control thread (single TX queue is not
 * thread-safe), so it detaches the buffer with upf_dl_buf_detach()
 * on the control thread and drains it on the poll lcore via
 * upf_dl_buf_flush_buf().
 */

#ifndef UPF_DL_BUF_H
#define UPF_DL_BUF_H

#include "upf_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* upf_dl_buf_hold() return codes. */
#define UPF_DL_BUF_HELD   0  /* buffered; buffer was already non-empty  */
#define UPF_DL_BUF_FIRST  1  /* buffered; 0→1 transition — caller shall
                              * raise the §7.5.8.2 DLDR (one-shot per
                              * buffering episode by construction)     */
#define UPF_DL_BUF_DROP  -1  /* not buffered: slots exhausted (overflow
                              * policy: drop the NEWEST packet) or the
                              * lazy calloc failed — caller counts the
                              * drop in its own io_stats               */

/* Buffer one DL IP packet into the session's dl_buf (lazily
 * allocated). Copies at most UPF_DL_BUF_PKT_SZ bytes (longer packets
 * are truncated, matching the historical socket-path behaviour).
 * `qfi` is stored per slot so the flush re-encapsulates with the QFI
 * of the PDR that matched at buffering time. */
int upf_dl_buf_hold(upf_session_t *sess, const uint8_t *ip_pkt,
                    uint16_t ip_len, uint8_t qfi);

/* TS 29.244 v19.5.0 §7.5.8.2: enqueue a Downlink Data Report record
 * on the §7.5.8 report ring for the Go consumer (nf/upf/report.go →
 * report_wire.go → PFCP Session Report Request). Call exactly when
 * upf_dl_buf_hold() returned UPF_DL_BUF_FIRST. `dscp` is the TOS
 * (IPv4) / TC (IPv6) byte of the triggering packet for Paging Policy
 * Differentiation (TS 23.501 §5.4.3.2). Returns 0 on success, -1
 * when the ring is unavailable/full (paging trigger lost — logged). */
int upf_dl_buf_dldr_notify(const upf_session_t *sess,
                           uint8_t qfi, uint8_t dscp);

/* Backend transmit callback for flushing one buffered packet through
 * the (now valid) tunnel of `far`. Returns 0 when the packet was
 * handed to the wire, -1 on failure (the flush skips the packet and
 * keeps draining — same posture as the historical socket-path loop). */
typedef int (*upf_dl_buf_tx_fn)(void *ctx, const upf_far_t *far,
                                uint8_t qfi, const uint8_t *ip_pkt,
                                uint16_t ip_len);

/* Detach the session's buffer for out-of-thread flushing (PMD path).
 * Returns the buffer (caller now owns it — free via
 * upf_dl_buf_flush_buf) or NULL if there is nothing to flush. */
upf_dl_buf_t *upf_dl_buf_detach(upf_session_t *sess);

/* Drain a detached buffer in FIFO order through `tx`, then free it.
 * Returns the number of packets `tx` accepted. */
int upf_dl_buf_flush_buf(upf_dl_buf_t *buf, const upf_far_t *far,
                         upf_dl_buf_tx_fn tx, void *ctx);

/* TS 29.244 §5.2.3.1 BUFF→FORW: detach + drain + free the session's
 * buffer in one call (synchronous backends — the socket path). */
int upf_dl_buf_flush(upf_session_t *sess, const upf_far_t *far,
                     upf_dl_buf_tx_fn tx, void *ctx);

#ifdef __cplusplus
}
#endif

#endif /* UPF_DL_BUF_H */
