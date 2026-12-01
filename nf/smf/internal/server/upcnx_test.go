// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// upcnx_test.go — unit tests for the user-plane connection-state legs
// of Update SM Context (upCnxState DEACTIVATED / ACTIVATING, TS 23.502
// §4.2.6 / §4.2.3.2) and the PFCP Session Report sink (Downlink Data
// Report → paging trigger, TS 29.244 §7.5.8.2 / TS 23.502 §4.2.3.3).
// Same fake-backed rig as timers_test.go.
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	ngap "github.com/makemytechnology/mmt-studio-core/codecs/gen/ngap"
	pfcp "github.com/makemytechnology/mmt-studio-core/codecs/gen/pfcp"
	namf "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/namf_communication"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nsmf_pdusession"
)

// postUpCnx drives UpdateSmContext with a bare upCnxState change.
func (r *rig) postUpCnx(t *testing.T, state string) *httptest.ResponseRecorder {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"upCnxState": state})
	req := httptest.NewRequest(http.MethodPost,
		"/sm-contexts/"+testRef+"/modify", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	Router(r.h).ServeHTTP(w, req)
	return w
}

func decodeUpdated(t *testing.T, w *httptest.ResponseRecorder) gen.SmContextUpdatedData {
	t.Helper()
	var out gen.SmContextUpdatedData
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode SmContextUpdatedData: %v", err)
	}
	return out
}

// waitForN2 polls the fake AMF for an async N1N2 transfer.
func waitForN2(t *testing.T, r *rig, want int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if r.amf.n2Len() >= want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("fake AMF saw %d N2 transfers, want %d", r.amf.n2Len(), want)
}

// TestHandleSessionReport_DoesNotBlockOnSlowAMF — the 1M-rerun freeze.
// HandleSessionReport is called from the PFCP transport read loop, and
// when the N1N2 push ran inline a saturated AMF stalled the loop:
// 500,000 offered reports produced ~38,000 pages and then NOTHING —
// the UPF retransmitted into a socket nobody read. The report must be
// acknowledged at ingest speed regardless of AMF latency, with the
// push drained by the worker pool.
func TestHandleSessionReport_DoesNotBlockOnSlowAMF(t *testing.T) {
	r := newRig(t)
	r.amf.delay = 200 * time.Millisecond // a "saturated" AMF
	r.seed(t, func(s *SMContext) {
		s.CPSEID = cpSEID(testRef)
		s.UpCnxState = "DEACTIVATED"
	})
	if err := r.h.seidRecordPut(context.Background(), cpSEID(testRef), testRef); err != nil {
		t.Fatalf("seidRecordPut: %v", err)
	}

	// 20 reports, ~4s of AMF work if serialized. Ingest must not care.
	start := time.Now()
	for i := 0; i < 20; i++ {
		if _, cause := r.h.HandleSessionReport(context.Background(),
			dldrReport(cpSEID(testRef))); cause != pfcp.CauseRequestAccepted {
			t.Fatalf("report %d: cause %d, want accepted", i, cause)
		}
	}
	if wall := time.Since(start); wall > 1*time.Second {
		t.Fatalf("20 reports took %v at ingest — the read loop is blocking on the AMF again", wall)
	}
	waitForN2(t, r, 1) // the pool does drive pushes
}

// TestUpdateSmContext_Deactivate — AN Release step 6 (TS 23.502
// §4.2.6): upCnxState=DEACTIVATED drives the N4 DL deactivation
// (FAR → BUFF+NOCP at the client; asserted on the wire in
// nf/smf/internal/n4) and persists DEACTIVATED with the gNB tunnel
// cleared.
func TestUpdateSmContext_Deactivate(t *testing.T) {
	r := newRig(t)
	r.seed(t, func(s *SMContext) {
		s.GnbAddr, s.GnbTEID = "192.168.1.1", 0x5678
	})

	w := r.postUpCnx(t, "DEACTIVATED")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", w.Code, w.Body.String())
	}
	if out := decodeUpdated(t, w); out.UpCnxState == nil || *out.UpCnxState != gen.DEACTIVATED {
		t.Fatalf("upCnxState = %v, want DEACTIVATED", out.UpCnxState)
	}
	if len(r.n4c.deactivations) != 1 || r.n4c.deactivations[0] != 2 {
		t.Fatalf("N4 deactivations = %v, want [2] (the seeded UP-SEID)", r.n4c.deactivations)
	}
	smCtx := r.loadCtx(t)
	if smCtx.UpCnxState != "DEACTIVATED" {
		t.Fatalf("persisted UpCnxState = %q, want DEACTIVATED", smCtx.UpCnxState)
	}
	if smCtx.GnbAddr != "" || smCtx.GnbTEID != 0 {
		t.Fatalf("gNB tunnel should be cleared, got %q/%#x", smCtx.GnbAddr, smCtx.GnbTEID)
	}

	// Idempotent repeat — no second N4 modification.
	w2 := r.postUpCnx(t, "DEACTIVATED")
	if w2.Code != http.StatusOK {
		t.Fatalf("repeat status = %d, want 200", w2.Code)
	}
	if len(r.n4c.deactivations) != 1 {
		t.Fatalf("repeat deactivation reached the UPF (%d calls)", len(r.n4c.deactivations))
	}
}

// TestUpdateSmContext_Activating_RepushesN2 — Service Request UP
// re-activation (TS 23.502 §4.2.3.2 step 4): upCnxState=ACTIVATING on
// a DEACTIVATED session answers ACTIVATING, persists the transition,
// and re-pushes the PDU Session Resource Setup Request (§9.3.4.1,
// rebuilt from the persisted UPF UL tunnel) via Namf N1N2.
func TestUpdateSmContext_Activating_RepushesN2(t *testing.T) {
	r := newRig(t)
	r.seed(t, func(s *SMContext) { s.UpCnxState = "DEACTIVATED" })

	w := r.postUpCnx(t, "ACTIVATING")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", w.Code, w.Body.String())
	}
	if out := decodeUpdated(t, w); out.UpCnxState == nil || *out.UpCnxState != gen.ACTIVATING {
		t.Fatalf("upCnxState = %v, want ACTIVATING", out.UpCnxState)
	}
	if smCtx := r.loadCtx(t); smCtx.UpCnxState != "ACTIVATING" {
		t.Fatalf("persisted UpCnxState = %q, want ACTIVATING", smCtx.UpCnxState)
	}

	waitForN2(t, r, 1)
	if r.amf.n2Types[0] != namf.PDURESSETUPREQ {
		t.Fatalf("N2 type = %s, want PDU_RES_SETUP_REQ", r.amf.n2Types[0])
	}
	var transfer ngap.PDUSessionResourceSetupRequestTransfer
	if err := transfer.UnmarshalAPER(r.amf.n2s[0]); err != nil {
		t.Fatalf("re-pushed N2 is not a §9.3.4.1 setup request transfer: %v", err)
	}
	// The UPF UL tunnel endpoint must be the persisted one (N3 TEID 3).
	var teid uint32
	for _, ie := range transfer.ProtocolIEs {
		if ie.Value.UPTransportLayerInformation != nil && ie.Value.UPTransportLayerInformation.GTPTunnel != nil {
			g := ie.Value.UPTransportLayerInformation.GTPTunnel
			teid = uint32(g.GTPTEID[0])<<24 | uint32(g.GTPTEID[1])<<16 | uint32(g.GTPTEID[2])<<8 | uint32(g.GTPTEID[3])
		}
	}
	if teid != 3 {
		t.Fatalf("re-pushed UL TEID = %#x, want the persisted N3 TEID 3", teid)
	}
}

// TestUpdateSmContext_Activating_AlreadyActive — a session whose UP
// was never deactivated answers ACTIVATED without re-pushing N2.
func TestUpdateSmContext_Activating_AlreadyActive(t *testing.T) {
	r := newRig(t)
	r.seed(t, func(s *SMContext) {
		s.GnbAddr, s.GnbTEID = "192.168.1.1", 0x5678 // live tunnel
	})

	w := r.postUpCnx(t, "ACTIVATING")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if out := decodeUpdated(t, w); out.UpCnxState == nil || *out.UpCnxState != gen.ACTIVATED {
		t.Fatalf("upCnxState = %v, want ACTIVATED (no-op)", out.UpCnxState)
	}
	time.Sleep(20 * time.Millisecond)
	if len(r.amf.n2s) != 0 {
		t.Fatalf("no N2 re-push expected for an ACTIVATED session, saw %d", len(r.amf.n2s))
	}
}

// dldrReport builds a §7.5.8.2 Session Report Request addressed by
// the session's CP F-SEID.
func dldrReport(seid uint64) *pfcp.SessionReportRequest {
	return &pfcp.SessionReportRequest{
		SEID:       seid,
		ReportType: pfcp.ReportType{DLDR: 1},
		DownlinkDataReport: &pfcp.DownlinkDataReport{
			PDRID: []pfcp.PacketDetectionRuleID{{Value: 2}},
		},
	}
}

// TestHandleSessionReport_TriggersPagingPath — a Downlink Data Report
// for a DEACTIVATED session makes the SMF invoke Namf N1N2 with the
// re-built N2 setup request (TS 23.502 §4.2.3.3 step 3a) — the exact
// trigger the AMF's paging path consumes.
func TestHandleSessionReport_TriggersPagingPath(t *testing.T) {
	r := newRig(t)
	r.seed(t, func(s *SMContext) {
		s.CPSEID = cpSEID(testRef) // production establishment derives it this way
		s.UpCnxState = "DEACTIVATED"
	})
	// The mandatory establishment-path write — the DLDR path's ONLY
	// resolution (no index fallback exists).
	if err := r.h.seidRecordPut(context.Background(), cpSEID(testRef), testRef); err != nil {
		t.Fatalf("seidRecordPut: %v", err)
	}

	respSEID, cause := r.h.HandleSessionReport(context.Background(), dldrReport(cpSEID(testRef)))
	if cause != pfcp.CauseRequestAccepted {
		t.Fatalf("cause = %d, want accepted", cause)
	}
	if respSEID != 2 {
		t.Fatalf("response SEID = %#x, want the UP-SEID 2 (§7.2.2.4.2)", respSEID)
	}
	// The push is ASYNC by design (the DLDR worker pool — the caller is
	// the PFCP read loop and must never wait on the AMF).
	waitForN2(t, r, 1)
	r.amf.mu.Lock()
	defer r.amf.mu.Unlock()
	if r.amf.n2Types[0] != namf.PDURESSETUPREQ {
		t.Fatalf("N2 type = %s, want PDU_RES_SETUP_REQ", r.amf.n2Types[0])
	}
}

// TestHandleSessionReport_ResolvesViaSEIDRecord — THE 1M-RUNG
// REGRESSION. The DLDR must resolve through the per-session CP-SEID
// record ALONE, with no index entry at all: on the 1M rung the index
// scan silently returned a partial answer under load (and the detached
// index write had lost 1.6% of refs outright), so every canary DLDR
// answered "unknown session" and the paging leg died. The record is
// written mandatorily at establishment and is the lookup's ONLY path.
func TestHandleSessionReport_ResolvesViaSEIDRecord(t *testing.T) {
	r := newRig(t)
	r.seed(t, func(s *SMContext) {
		s.CPSEID = cpSEID(testRef)
		s.UpCnxState = "DEACTIVATED"
	})
	if err := r.h.seidRecordPut(context.Background(), cpSEID(testRef), testRef); err != nil {
		t.Fatalf("seidRecordPut: %v", err)
	}

	_, cause := r.h.HandleSessionReport(context.Background(), dldrReport(cpSEID(testRef)))
	if cause != pfcp.CauseRequestAccepted {
		t.Fatalf("cause = %d, want accepted — the SEID record alone must resolve a DLDR", cause)
	}
	waitForN2(t, r, 1)
}

// TestPushN2RefusesWithoutServingAMF — a context without a serving AMF
// instance must not page AT ALL rather than round-robin: an N1N2 on
// the wrong pod does not error, it silently pages the wrong 285 gNBs
// (the 1M rung's 258-of-500,000 answers).
func TestPushN2RefusesWithoutServingAMF(t *testing.T) {
	r := newRig(t)
	r.seed(t, func(s *SMContext) {
		s.CPSEID = cpSEID(testRef)
		s.UpCnxState = "DEACTIVATED"
		s.ServingNfId = "" // pre-binding record
	})
	if err := r.h.seidRecordPut(context.Background(), cpSEID(testRef), testRef); err != nil {
		t.Fatalf("seidRecordPut: %v", err)
	}
	if ok := r.h.pushN2SetupRequest(mustLoad(t, r), "downlink-data-report"); ok {
		t.Fatal("push reported success with no serving AMF instance")
	}
	if r.amf.n2Len() != 0 {
		t.Fatal("an unroutable N1N2 was still transferred")
	}
}

func mustLoad(t *testing.T, r *rig) SMContext {
	t.Helper()
	smCtx, err := r.h.load(context.Background(), testRef)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	return *smCtx
}

// TestHandleSessionReport_NoFallbackToIndexScan — the inverse guard:
// a session that is ONLY in the per-UPF index (its SEID record
// missing) must answer cause 65, because the lookup has NO scan
// fallback. If this test starts passing with an index entry alone,
// someone has reintroduced a quiet second path — the exact mechanism
// that killed the 1M paging leg twice.
func TestHandleSessionReport_NoFallbackToIndexScan(t *testing.T) {
	r := newRig(t)
	r.seed(t, func(s *SMContext) {
		s.CPSEID = cpSEID(testRef)
		s.UpCnxState = "DEACTIVATED"
	})
	r.h.indexAdd(context.Background(), testRef) // index only, no SEID record

	_, cause := r.h.HandleSessionReport(context.Background(), dldrReport(cpSEID(testRef)))
	if cause != pfcp.CauseSessionContextNotFound {
		t.Fatalf("cause = %d, want 65 — an index entry alone must NOT resolve a DLDR", cause)
	}
	if len(r.amf.n2s) != 0 {
		t.Fatalf("index-only session triggered N1N2 — a scan fallback is back")
	}
}

// TestDeleteSMContextRemovesSEIDRecord — the release paths must not
// leak SEID records: a stale record pointing at a deleted context
// would send every later DLDR for a reused SEID into the missing-
// context fallback.
func TestDeleteSMContextRemovesSEIDRecord(t *testing.T) {
	r := newRig(t)
	r.seed(t, func(s *SMContext) { s.CPSEID = cpSEID(testRef) })
	if err := r.h.seidRecordPut(context.Background(), cpSEID(testRef), testRef); err != nil {
		t.Fatalf("seidRecordPut: %v", err)
	}
	if err := r.h.deleteSMContext(context.Background(), testRef); err != nil {
		t.Fatalf("deleteSMContext: %v", err)
	}
	if ref, ok := r.h.seidRecordGet(context.Background(), cpSEID(testRef)); ok {
		t.Fatalf("seid record survived deleteSMContext (ref %q)", ref)
	}
}

// TestHandleSessionReport_StaleNoOp — a report landing after the
// session was re-activated (pod restart / §6.4 retransmission) is
// acknowledged without triggering anything: the persisted UpCnxState
// is the single source of truth.
func TestHandleSessionReport_StaleNoOp(t *testing.T) {
	r := newRig(t)
	r.seed(t, func(s *SMContext) {
		s.CPSEID = cpSEID(testRef)
		s.UpCnxState = "ACTIVATED"
	})
	if err := r.h.seidRecordPut(context.Background(), cpSEID(testRef), testRef); err != nil {
		t.Fatalf("seidRecordPut: %v", err)
	}

	respSEID, cause := r.h.HandleSessionReport(context.Background(), dldrReport(cpSEID(testRef)))
	if cause != pfcp.CauseRequestAccepted {
		t.Fatalf("cause = %d, want accepted (stale reports are acked)", cause)
	}
	if respSEID != 2 {
		t.Fatalf("response SEID = %#x, want 2", respSEID)
	}
	if len(r.amf.n2s) != 0 {
		t.Fatalf("stale report must not trigger N1N2, saw %d", len(r.amf.n2s))
	}
}

// TestHandleSessionReport_UnknownSession — an unresolvable CP-SEID
// answers cause 65 (Session context not found, §8.2.1).
func TestHandleSessionReport_UnknownSession(t *testing.T) {
	r := newRig(t)
	_, cause := r.h.HandleSessionReport(context.Background(), dldrReport(0xDEAD))
	if cause != pfcp.CauseSessionContextNotFound {
		t.Fatalf("cause = %d, want 65 (session context not found)", cause)
	}
}
