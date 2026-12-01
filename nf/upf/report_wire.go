// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// report_wire.go — bridges the C dataplane's §7.5.8 report ring to
// the wire-level PFCP handler: a drained DLDR record becomes a PFCP
// Session Report Request (Downlink Data Report, TS 29.244 §7.5.8.2)
// toward the SMF, which turns it into the network-triggered Service
// Request (TS 23.502 §4.2.3.3 — DDN → paging).
//
// Dataplane reality (honest):
//   - BOTH packet-I/O backends run ONE shared buffering + DLDR
//     implementation (dataplane/src/upf_dl_buf.c): DL packets that
//     hit a FAR in BUFF state are buffered in the per-session dl_buf
//     and a DLDR record is enqueued on the rte_ring at the buffer's
//     0→1 transition — once per buffering episode by construction.
//     On BUFF→FORW (re-activation) the buffer is flushed through the
//     fresh gNB tunnel (upf_pkt_io_flush_dl_buf).
//   - socket/TUN path (dataplane/src/upf_pkt_io.c): flush is
//     synchronous (sendto on the control thread).
//   - DPDK PMD path (dataplane/src/upf_pkt_io_dpdk.c): the BUFF
//     verdict copies the inner IP payload out of the rx mbuf into
//     the shared buffer (the poll loop keeps mbuf ownership); flush
//     is asynchronous — the control thread detaches the buffer onto
//     an rte_ring and the poll lcore transmits (single TX queue is
//     not thread-safe across threads). This consumer is backend-
//     agnostic: the same ring, the same record shape.
//     Verification status: the shared logic is unit-tested
//     (dl_buf_shared_test.go, incl. the EAL-backed DLDR-ring round
//     trip); the PMD flush handoff + poll-loop transmit run for real
//     under net_ring loopback vdevs in dl_buf_pmd_test.go
//     (go test -tags upf_pmd_e2e, FAST_PATH build). The classify→
//     BUFF branch inside process_dl_mbuf is compile-verified and
//     reviewed-by-symmetry only — exercising it needs packet
//     injection (TAP PMD + NET_ADMIN or real hardware).
package upf

import (
	"github.com/makemytechnology/mmt-studio-core/nf/upf/internal/logger"
	"github.com/makemytechnology/mmt-studio-core/nf/upf/pfcp"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// WireDLDRForwarding registers the ReportDLDR consumer that forwards
// drained Downlink Data Reports to the CP function via the given PFCP
// handler. Call once at startup, after pfcp.NewHandler (cmd/upf does).
// The handler applies the §8.2.26 NOCP gating and the once-per-episode
// guard; sends run on a BOUNDED set of goroutines so the report
// consumer never blocks on one send's T1 window, yet cannot amplify a
// slow CP into unbounded goroutine growth.
func WireDLDRForwarding(h *pfcp.Handler) {
	log := logger.Get("upf.report")
	slots := make(chan struct{}, config.OperatorInt("UPF_DLDR_SEND_SLOTS"))
	RegisterReportHandler(ReportDLDR, func(r *Report) {
		if r.DLDR == nil {
			return
		}
		imsi, psi := r.IMSI, r.PDUSessionID
		qfi, dscp := r.DLDR.QFI, r.DLDR.DSCP
		slots <- struct{}{}
		go func() {
			defer func() { <-slots }()
			if err := h.ReportDownlinkData(imsi, psi, qfi, dscp); err != nil {
				log.WithIMSI(imsi).Warnf("§7.5.8.2 DLDR forward pduSessID=%d: %v", psi, err)
			}
		}()
	})
}

// WireUsageReportForwarding registers the §7.5.8.3 consumer. Sends use
// a separately configured bound because charging reports must not compete
// with DL paging notifications for goroutine capacity.
func WireUsageReportForwarding(h *pfcp.Handler) {
	log := logger.Get("upf.report")
	slots := make(chan struct{}, config.OperatorInt("UPF_USAGE_REPORT_SEND_SLOTS"))
	RegisterReportHandler(ReportUsage, func(r *Report) {
		if r.Usage == nil {
			return
		}
		imsi, psi, u := r.IMSI, r.PDUSessionID, *r.Usage
		slots <- struct{}{}
		go func() {
			defer func() { <-slots }()
			if err := h.ReportUsage(imsi, psi, u.URRID, u.Trigger, u.URSEQN,
				u.MeasurementMethod, u.VolUL, u.VolDL, u.DurationSec,
				u.StartUnixSec, u.EndUnixSec); err != nil {
				log.WithIMSI(imsi).Warnf("§7.5.8.3 Usage Report forward pduSessID=%d urrID=%d urSeqN=%d: %v",
					psi, u.URRID, u.URSEQN, err)
			}
		}()
	})
}
