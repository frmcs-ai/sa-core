/* Copyright (c) 2026 MakeMyTechnology. All rights reserved. */
/* upf_dl_buf.c — shared per-session DL buffering + DLDR episode logic.
 *
 * Extracted verbatim from the socket/TUN path (upf_pkt_io.c
 * process_dl_packet action==2 block + upf_pkt_io_flush_dl_buf) so the
 * DPDK PMD fast path (upf_pkt_io_dpdk.c) runs the SAME bookkeeping:
 * bounded per-session ring, one-shot §7.5.8.2 DLDR on the buffer's
 * 0→1 transition, FIFO flush on BUFF→FORW, drop-newest overflow.
 * See upf_dl_buf.h for the spec grounding (TS 29.244 §5.2.3.1 /
 * §7.5.8.2) and the threading contract.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>

#include <rte_log.h>

#include "upf_dl_buf.h"
#include "upf_report.h"

#define RTE_LOGTYPE_UPF RTE_LOGTYPE_USER1

int upf_dl_buf_hold(upf_session_t *sess, const uint8_t *ip_pkt,
                    uint16_t ip_len, uint8_t qfi)
{
    if (!sess || !ip_pkt)
        return UPF_DL_BUF_DROP;

    bool was_empty = !sess->dl_buf || sess->dl_buf->count == 0;
    if (!sess->dl_buf) {
        sess->dl_buf = calloc(1, sizeof(upf_dl_buf_t));
        if (sess->dl_buf)
            RTE_LOG(INFO, UPF, "DL buffer allocated for %s/%u\n",
                    sess->imsi, sess->pdu_session_id);
    }
    if (!sess->dl_buf || sess->dl_buf->count >= UPF_DL_BUF_SLOTS) {
        /* Overflow policy: drop the NEWEST packet (the buffered ones
         * are older and already triggered the DLDR — replacing them
         * would reorder the flush). Caller counts the drop. */
        return UPF_DL_BUF_DROP;
    }

    uint16_t idx = (sess->dl_buf->head + sess->dl_buf->count) % UPF_DL_BUF_SLOTS;
    uint16_t copy_len = ip_len < UPF_DL_BUF_PKT_SZ ? ip_len : UPF_DL_BUF_PKT_SZ;
    memcpy(sess->dl_buf->pkt[idx], ip_pkt, copy_len);
    sess->dl_buf->len[idx] = copy_len;
    sess->dl_buf->qfi[idx] = qfi;
    sess->dl_buf->count++;

    return was_empty ? UPF_DL_BUF_FIRST : UPF_DL_BUF_HELD;
}

int upf_dl_buf_dldr_notify(const upf_session_t *sess,
                           uint8_t qfi, uint8_t dscp)
{
    if (!sess)
        return -1;

    /* TS 29.244 v19.5.0 §7.5.8.2: on the first DL packet that
     * arrives while the FAR is in BUFF state, the UP function
     * shall send a PFCP Session Report Request to the CP
     * function with a Downlink Data Report IE (DLDR). The caller
     * gates on the buffer transition 0 → 1 so the report is
     * one-shot per inactive period — the Go consumer routes
     * it via dlnotify.go → §4.2.3.3 step 3a Namf_Communication
     * _N1N2MessageTransfer → AMF Paging (TS 23.502 §4.8.2.2b
     * step 2 when the UE is CM-CONNECTED + RRC_INACTIVE). */
    upf_report_t rpt;
    memset(&rpt, 0, sizeof(rpt));
    rpt.type = UPF_REPORT_DLDR;
    rpt.pdu_session_id = sess->pdu_session_id;
    /* snprintf (not strncpy) guarantees NUL-termination and
     * avoids the -Wstringop-truncation false positive. */
    snprintf(rpt.imsi, sizeof(rpt.imsi), "%s", sess->imsi);
    /* SEID isn't on upf_session_t (C side) — the Go
     * forwarder (nf/upf/upfloop/upfloop.go forwardOneReport)
     * resolves it via IMSI+pduSessID lookup against the
     * Go-side session table that holds CPSEID/UPSEID. */
    rpt.seid = 0;
    rpt.u.dldr.qfi  = qfi;
    rpt.u.dldr.dscp = dscp;
    if (upf_report_enqueue(&rpt) == 0) {
        RTE_LOG(INFO, UPF,
                "§7.5.8.2 DLDR enqueued for %s/%u (QFI=%u) — buffer 0→1\n",
                sess->imsi, sess->pdu_session_id, qfi);
        return 0;
    }
    RTE_LOG(WARNING, UPF,
            "§7.5.8.2 DLDR enqueue dropped for %s/%u — paging trigger lost\n",
            sess->imsi, sess->pdu_session_id);
    return -1;
}

upf_dl_buf_t *upf_dl_buf_detach(upf_session_t *sess)
{
    if (!sess || !sess->dl_buf || sess->dl_buf->count == 0)
        return NULL;
    upf_dl_buf_t *buf = sess->dl_buf;
    sess->dl_buf = NULL;
    return buf;
}

int upf_dl_buf_flush_buf(upf_dl_buf_t *buf, const upf_far_t *far,
                         upf_dl_buf_tx_fn tx, void *ctx)
{
    if (!buf || !far || !tx)
        return 0;

    int flushed = 0;
    while (buf->count > 0) {
        uint16_t idx = buf->head;
        if (tx(ctx, far, buf->qfi[idx], buf->pkt[idx], buf->len[idx]) == 0)
            flushed++;
        buf->head = (buf->head + 1) % UPF_DL_BUF_SLOTS;
        buf->count--;
    }

    /* Free the drained buffer — no longer needed once FAR is FORW;
     * the next buffering episode lazily reallocates. */
    free(buf);
    return flushed;
}

int upf_dl_buf_flush(upf_session_t *sess, const upf_far_t *far,
                     upf_dl_buf_tx_fn tx, void *ctx)
{
    if (!sess || !far)
        return 0;

    upf_dl_buf_t *buf = upf_dl_buf_detach(sess);
    if (!buf)
        return 0;

    int flushed = upf_dl_buf_flush_buf(buf, far, tx, ctx);

    RTE_LOG(INFO, UPF, "DL buffer flushed: %d packets for %s/%u\n",
            flushed, sess->imsi, sess->pdu_session_id);
    return flushed;
}
