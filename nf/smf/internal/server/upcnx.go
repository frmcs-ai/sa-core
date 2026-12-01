// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// upcnx.go — the user-plane connection-state legs of Update SM
// Context (TS 29.502 §5.2.2.3 upCnxState) plus the UPF's Downlink
// Data Report sink:
//
//   - upCnxState=DEACTIVATED — AN Release (TS 23.502 §4.2.6 step 6):
//     N4 Session Modification flips the DL FAR to BUFF+NOCP (TS 29.244
//     §8.2.26) and drops the gNB tunnel; downlink packets buffer at
//     the UPF.
//   - upCnxState=ACTIVATING — Service Request UP re-activation
//     (TS 23.502 §4.2.3.2 step 4): the SMF re-issues the PDU Session
//     Resource Setup Request via Namf N1N2; the gNB's fresh Setup
//     Response comes back through the existing PDU_RES_SETUP_RSP
//     modify leg, which installs the new tunnel (FAR → FORW) and flips
//     the session to ACTIVATED.
//   - PFCP Session Report Request / Downlink Data Report (TS 29.244
//     §7.5.8.2, TS 23.502 §4.2.3.3 step 2a): downlink data arrived for
//     a deactivated session — the SMF triggers the AMF via
//     N1N2MessageTransfer (step 3a), which pages the CM-IDLE UE.
//
// All state transitions are persisted in the UDSF SM context
// (UpCnxState ACTIVATED/ACTIVATING/DEACTIVATED), so a pod restart
// mid-sequence recovers and a stale Session Report after re-activation
// is a no-op.
package server

import (
	"context"
	"errors"
	pfcp "github.com/makemytechnology/mmt-studio-core/codecs/gen/pfcp"
	namf "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/namf_communication"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nsmf_pdusession"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/nfpool"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
	"net/http"
	"net/netip"
)

// UpCnxState values persisted in SMContext.UpCnxState (string forms
// of TS 29.571 UpCnxState / TS 29.502 §6.1.6.3.4).
const (
	upStateActivating  = "ACTIVATING"
	upStateActivated   = "ACTIVATED"
	upStateDeactivated = "DEACTIVATED"
)

// deactivateUserPlane implements the upCnxState=DEACTIVATED leg of
// Update SM Context (TS 23.502 §4.2.6 step 6a: "N4 Session
// Modification Request (AN or N3 UPF Tunnel Info to be removed,
// Buffering on/off)"). Idempotent: an already-deactivated session is
// acknowledged without touching the UPF.
func (h *Handlers) deactivateUserPlane(ctx context.Context, w http.ResponseWriter, ref string, smCtx *SMContext) {
	if smCtx.UpCnxState == upStateDeactivated {
		up := gen.DEACTIVATED
		h.writeUpdated(w, &up)
		return
	}
	// TS 29.244 §8.2.26: BUFF + NOCP — buffer downlink packets and
	// notify the CP about the first buffered one (the §7.5.8.2
	// Downlink Data Report that later triggers paging).
	if err := h.n4cFor(smCtx.UpfID).DeactivateDownlink(ctx, smCtx.UPSEID); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "n4 deactivation: "+err.Error())
		return
	}
	smCtx.UpCnxState = upStateDeactivated
	// The gNB tunnel is gone — clear it so association recovery does
	// not re-activate a dead endpoint and a later Service Request
	// installs a fresh one.
	smCtx.GnbAddr, smCtx.GnbTEID = "", 0
	if err := h.persist(ctx, smCtx); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "persist sm context: "+err.Error())
		return
	}
	h.logger.Info("smf: user plane deactivated — DL buffering at UPF (TS 23.502 §4.2.6)",
		"ref", ref, "upSeid", smCtx.UPSEID)
	up := gen.DEACTIVATED
	h.writeUpdated(w, &up)
}

// reactivateUserPlane implements the upCnxState=ACTIVATING leg of
// Update SM Context (TS 23.502 §4.2.3.2 step 4). The SMF answers
// ACTIVATING and re-pushes the PDU Session Resource Setup Request via
// Namf N1N2 — deliverable now that the UE's NAS connection is back.
//
// Honesty note: TS 29.502 §5.2.2.3.2.2 lets the SMF return the N2 SM
// info inline in the Update response; this SMF delivers it via the
// same Namf_Communication N1N2MessageTransfer the establishment path
// uses, so one delivery machinery serves both flows. The N3 effect is
// identical: gNB Setup Response → PDU_RES_SETUP_RSP modify → UPF FAR
// FORW with the fresh tunnel (buffered packets flush).
func (h *Handlers) reactivateUserPlane(ctx context.Context, w http.ResponseWriter, ref string, smCtx *SMContext) {
	if smCtx.UpCnxState == upStateActivated && smCtx.GnbTEID != 0 {
		// UP never deactivated — nothing to re-activate.
		up := gen.ACTIVATED
		h.writeUpdated(w, &up)
		return
	}
	smCtx.UpCnxState = upStateActivating
	if err := h.persist(ctx, smCtx); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "persist sm context: "+err.Error())
		return
	}
	h.logger.Info("smf: user plane re-activation started (TS 23.502 §4.2.3.2)",
		"ref", ref, "upSeid", smCtx.UPSEID)
	go h.pushN2SetupRequest(*smCtx, "re-activation")

	up := gen.ACTIVATING
	h.writeUpdated(w, &up)
}

// pushN2SetupRequest rebuilds the PDU Session Resource Setup Request
// Transfer (TS 38.413 §9.3.4.1) from the persisted SM context — the
// UPF-side UL tunnel endpoint is unchanged — and transfers it to the
// AMF (TS 29.518 §5.2.2.3.1, n2InfoContent PDU_RES_SETUP_REQ). For a
// CM-IDLE UE the AMF answers ATTEMPTING_TO_REACH_UE and pages
// (TS 23.502 §4.2.3.3 step 4a) — the same trigger the establishment
// path exercises.
func (h *Handlers) pushN2SetupRequest(smCtx SMContext, reason string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), config.OperatorDuration("SMF_INTERNAL_OPERATION_TIMEOUT"))
	defer cancel()
	// UE-ASSOCIATED ROUTING (TS 29.518): this N1N2 must reach the
	// SERVING AMF — the pod holding the UE's N2 association — because
	// an AMF pages its OWN associations. Round-robining it gave the 1M
	// rung a 1-in-7 chance per page of reaching a gNB the UE camps on:
	// 500,000 triggers, 258 answers. The instance was captured at
	// establishment (ServingNfId); its absence is an error, never a
	// reroute — a vanished serving AMF took the UE's associations with
	// it, and that is a fact to surface, not to paper over.
	if smCtx.ServingNfId == "" || smCtx.ServingNfId == "00000000-0000-0000-0000-000000000000" {
		h.logger.Error("smf: N1N2 push has no serving AMF instance — cannot route",
			"ref", smCtx.Ref, "reason", reason)
		return false
	}
	ctx = nfpool.WithInstance(ctx, smCtx.ServingNfId)

	n3Addr, err := netip.ParseAddr(smCtx.N3Addr)
	if err != nil {
		h.logger.Error("smf: bad stored N3 addr", "ref", smCtx.Ref, "err", err)
		return false
	}
	ulBps, dlBps := bpsFromBitRate(smCtx.AmbrUplink), bpsFromBitRate(smCtx.AmbrDownlink)
	n2, err := buildSetupRequestTransfer(ulBps, dlBps, n3Addr, smCtx.N3TEID,
		smCtx.FiveQI, smCtx.ARPLevel, int(smCtx.DefaultQFI))
	if err != nil {
		h.logger.Error("smf: build N2 setup transfer", "ref", smCtx.Ref, "err", err)
		return false
	}
	if err := h.amf.TransferN1N2(ctx, smCtx.SUPI, smCtx.PDUSessionID, nil, n2, namf.PDURESSETUPREQ, smCtx.SNSSAI); err != nil {
		h.logger.Error("smf: N1N2 transfer (N2 setup request)", "ref", smCtx.Ref, "reason", reason, "err", err)
		return false
	}
	h.logger.Info("smf: N2 setup request pushed to AMF", "ref", smCtx.Ref, "reason", reason)
	return true
}

// HandleSessionReport is the sink for UPF-initiated PFCP Session
// Report Requests (TS 29.244 §7.5.8), wired into the N4 client's
// listener. A Downlink Data Report (§7.5.8.2) on a DEACTIVATED
// session means downlink data arrived while the UE is CM-IDLE
// (TS 23.502 §4.2.3.3 step 2a) — the SMF invokes Namf N1N2 with the
// re-built N2 setup request (step 3a) and the AMF pages. Stale
// reports (session re-activated or gone) are acknowledged as no-ops:
// the persisted UpCnxState is the single source of truth, so a pod
// restart or §6.4 retransmission cannot double-trigger.
//
// Returns the response SEID (§7.2.2.4.2 — the UP F-SEID when the
// session is known) and the §8.2.1 cause.
func (h *Handlers) HandleSessionReport(ctx context.Context, req *pfcp.SessionReportRequest) (uint64, uint8) {
	if req.ReportType.DLDR != 1 {
		// Only the Downlink Data Report is load-bearing today; other
		// report types are acknowledged and dropped.
		h.logger.Info("smf: session report without DLDR — acknowledged", "seid", req.SEID)
		return req.SEID, pfcp.CauseRequestAccepted
	}
	h.pm.dldr("received")
	ref, smCtx := h.findByCPSEID(ctx, req.SEID)
	if smCtx == nil {
		h.pm.dldr("unknown")
		h.logger.Warn("smf: DLDR for unknown session", "seid", req.SEID)
		return req.SEID, pfcp.CauseSessionContextNotFound
	}
	if smCtx.UpCnxState != upStateDeactivated {
		// Stale: the session was re-activated (or is mid-release)
		// after the UPF queued the report — no-op per the persisted
		// state.
		h.pm.dldr("stale")
		h.logger.Info("smf: stale DLDR — session not DEACTIVATED, ignored",
			"ref", ref, "upCnxState", smCtx.UpCnxState)
		return smCtx.UPSEID, pfcp.CauseRequestAccepted
	}

	h.logger.Info("smf: downlink data report — triggering network-initiated service request (TS 23.502 §4.2.3.3)",
		"ref", ref, "upSeid", smCtx.UPSEID)
	// DECOUPLED push. The 1M rerun's paging leg died here when this was
	// synchronous: the caller IS the PFCP transport read loop, and the
	// N1N2 POST into an AMF still saturated from the release tail
	// stalled it — 500,000 offered reports, ~38,000 pages, then the rx
	// loop froze and upf-b exhausted §7.6.2 retransmits into a socket
	// nobody was reading. The report is acknowledged as soon as the
	// session is resolved; a bounded worker pool drives the N1N2 pushes
	// at whatever rate the AMF actually sustains. A full queue is an
	// explicit, counted shed (dldr_total{outcome="shed"}) — never a
	// silent one.
	h.dldrEnqueue(*smCtx)
	return smCtx.UPSEID, pfcp.CauseRequestAccepted
}

// dldrWorkers / dldrQueueCap bound the network-triggered service-
// request pipeline. Sixteen concurrent N1N2 pushes at a healthy AMF's
// ~5-20 ms answer drain 800-3,200 pages/s per pod — above the 1,111/s
// fleet-wide operator target with one pod, let alone eight. The queue
// absorbs a full population burst arriving faster than the AMF pages:
// at 131,072 entries a pod can hold its whole ~62,500-session share of
// a 500K-UE anchor with 2x headroom (~200B each, ~26 MiB).
const (
	dldrWorkers  = 16
	dldrQueueCap = 131072
)

// dldrEnqueue hands a paging trigger to the worker pool, starting it on
// first use. Drops are LOUD: an ERROR per shed report plus the counter,
// because the UPF's once-per-episode gate means a lost report is a UE
// nobody will page until its next buffering episode.
func (h *Handlers) dldrEnqueue(smCtx SMContext) {
	h.dldrOnce.Do(func() {
		h.dldrCh = make(chan SMContext, dldrQueueCap)
		for i := 0; i < dldrWorkers; i++ {
			go func() {
				for c := range h.dldrCh {
					if h.pushN2SetupRequest(c, "downlink-data-report") {
						h.pm.dldr("pushed")
					} else {
						h.pm.dldr("push_failed")
					}
				}
			}()
		}
	})
	select {
	case h.dldrCh <- smCtx:
		h.pm.dldr("queued")
	default:
		h.pm.dldr("shed")
		h.logger.Error("smf: DLDR queue FULL — paging trigger shed; this UE will not "+
			"be paged until its next buffering episode", "ref", smCtx.Ref)
	}
}

// findByCPSEID resolves the SM context whose CP F-SEID matches the
// header SEID of a UPF-initiated message (§7.2.2.4.2: the UP function
// addresses the CP by the CP-SEID signalled at establishment). The
// CP-SEID is a deterministic hash of the context ref, so the per-UPF
// session index (the recovery path's enumeration record) is scanned —
// no extra index record to keep consistent.
func (h *Handlers) findByCPSEID(ctx context.Context, cpSeid uint64) (string, *SMContext) {
	// ONE path, no fallback. The per-session CP-SEID record is written
	// synchronously and MANDATORILY at establishment (a failed write
	// fails the establishment), so a miss here is a real state — the
	// session is gone or never existed — and is answered as such,
	// loudly. The previous design resolved a SEID by hashing every ref
	// in the sharded per-UPF index, and the 1M rung killed it twice
	// over: the scan silently accepted PARTIAL index reads under load,
	// and the detached index write had silently lost 1.6% of refs.
	// Both were fallback-shaped: quiet second paths degrading instead
	// of failing. This path has none.
	ref, ok := h.seidRecordGet(ctx, cpSeid)
	if !ok {
		return "", nil
	}
	smCtx, err := h.load(ctx, ref)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			// The record outlived its context (release crashed between
			// deletes). Self-heal the orphan; the report stays unknown.
			h.logger.Warn("smf: n4 seid record points at a missing sm context — dropping the orphan",
				"ref", ref, "seid", cpSeid)
			h.seidRecordDelete(ctx, cpSeid)
		} else {
			h.logger.Warn("smf: load sm context for DLDR", "ref", ref, "err", err)
		}
		return "", nil
	}
	return ref, smCtx
}
