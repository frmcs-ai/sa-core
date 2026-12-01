// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/makemytechnology/mmt-studio-core/nf/smf/internal/n4"
)

// --- SmPolicyUpdateNotify → N4 Update QER (TS 29.244 §7.5.4.5) ---------------

// TestSmPolicyUpdateNotify_UpdatesN4QER — the modified Session-AMBR
// is enforced on the user plane: alongside the NAS MODIFICATION
// COMMAND the SMF sends N4 Session Modification with Update QER on
// the session-level QER, MBR in kbps (§8.2.8).
func TestSmPolicyUpdateNotify_UpdatesN4QER(t *testing.T) {
	r := newRig(t)
	r.seed(t, func(c *SMContext) {
		c.QERID = n4.SessionQERID
		c.UPSEID = 2
	})

	body := `{"smPolicyDecision":{"sessRules":{"rule-1":{"sessRuleId":"rule-1","authSessAmbr":{"uplink":"50 Mbps","downlink":"80 Mbps"}}}}}`
	req := httptest.NewRequest(http.MethodPost,
		"/sm-policy/"+testRef+"/update", bytes.NewReader([]byte(body)))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	NotificationRouter(r.h).ServeHTTP(w, req)

	if w.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204 (body: %s)", w.Code, w.Body.String())
	}
	if len(r.n4c.ambrUpdates) != 1 {
		t.Fatalf("N4 AMBR updates = %d, want 1 (Update QER leg missing)", len(r.n4c.ambrUpdates))
	}
	upd := r.n4c.ambrUpdates[0]
	if upd.upSEID != 2 || upd.qerID != n4.SessionQERID {
		t.Fatalf("Update QER addressed (seid=%d, qer=%d), want (2, %d)",
			upd.upSEID, upd.qerID, n4.SessionQERID)
	}
	if upd.ulKbps != 50_000 || upd.dlKbps != 80_000 {
		t.Fatalf("Update QER MBR = %d/%d kbps, want 50000/80000 (§8.2.8 unit)",
			upd.ulKbps, upd.dlKbps)
	}
	// The NAS leg is unchanged — MODIFICATION COMMAND still goes out.
	if len(r.amf.n1s) != 1 {
		t.Fatalf("N1 transfers = %d, want 1", len(r.amf.n1s))
	}
}

// TestSmPolicyUpdateNotify_LegacyContextSkipsN4 — a session
// established before QER support (QERID 0 in the UDSF record) keeps
// the NAS-only behaviour: no Update QER is attempted.
func TestSmPolicyUpdateNotify_LegacyContextSkipsN4(t *testing.T) {
	r := newRig(t)
	r.seed(t, nil) // QERID zero-value

	req := httptest.NewRequest(http.MethodPost,
		"/sm-policy/"+testRef+"/update",
		bytes.NewReader([]byte(`{"smPolicyDecision":{}}`)))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	NotificationRouter(r.h).ServeHTTP(w, req)

	if w.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", w.Code)
	}
	if len(r.n4c.ambrUpdates) != 0 {
		t.Fatalf("N4 AMBR updates = %d, want 0 for a QER-less legacy context", len(r.n4c.ambrUpdates))
	}
}

// --- session restoration after UPF restart (TS 29.244 §8.2.65) ---------------

// TestRestoreN4Sessions — the recovery sweep re-creates every indexed
// session from its UDSF SM context: same CP SEID, the persisted N3
// TEID as a CP-provided F-TEID, the AMBR as the §7.5.2.5 QER, and a
// downlink re-activation for sessions that were ACTIVATED.
func TestRestoreN4Sessions(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()

	// Session 1: ACTIVATED with a live gNB tunnel.
	r.seed(t, func(c *SMContext) {
		c.QERID = n4.SessionQERID
		c.GnbAddr, c.GnbTEID = "192.168.1.1", 0x5678
	})
	r.h.indexAdd(ctx, testRef)

	if err := r.h.RestoreN4Sessions(ctx); err != nil {
		t.Fatalf("RestoreN4Sessions: %v", err)
	}
	if len(r.n4c.establishes) != 1 {
		t.Fatalf("re-establishments = %d, want 1", len(r.n4c.establishes))
	}
	p := r.n4c.establishes[0]
	if p.CPSEID != 1 || p.SUPI != testSUPI || p.PDUSessionID != testPSI {
		t.Fatalf("re-establishment identity = (%d,%s,%d), want (1,%s,%d)",
			p.CPSEID, p.SUPI, p.PDUSessionID, testSUPI, testPSI)
	}
	if p.N3TEID != 3 {
		t.Fatalf("re-establishment N3TEID = %d, want the persisted 3 (CP-provided F-TEID)", p.N3TEID)
	}
	if p.AmbrULKbps != 200_000 || p.AmbrDLKbps != 1_000_000 {
		t.Fatalf("re-establishment AMBR = %d/%d kbps, want 200000/1000000 (from '200 Mbps'/'1 Gbps')",
			p.AmbrULKbps, p.AmbrDLKbps)
	}
	if len(r.n4c.activations) != 1 {
		t.Fatalf("downlink re-activations = %d, want 1", len(r.n4c.activations))
	}
	act := r.n4c.activations[0]
	if act.gnbTEID != 0x5678 || act.gnbIP.String() != "192.168.1.1" {
		t.Fatalf("re-activated tunnel = (%s, %#x), want (192.168.1.1, 0x5678)",
			act.gnbIP, act.gnbTEID)
	}
	// The fresh UP-SEID is persisted back.
	if got := r.loadCtx(t).UPSEID; got != 1 {
		t.Fatalf("persisted UPSEID = %d, want the re-established 1", got)
	}
}

// TestRestoreN4Sessions_SkipsReleasing — a session mid-release has no
// user plane to restore; the sweep skips it.
func TestRestoreN4Sessions_SkipsReleasing(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	r.seed(t, func(c *SMContext) {
		c.PendingProc = pendingRelease
		c.UpCnxState = "RELEASING"
	})
	r.h.indexAdd(ctx, testRef)

	if err := r.h.RestoreN4Sessions(ctx); err != nil {
		t.Fatalf("RestoreN4Sessions: %v", err)
	}
	if len(r.n4c.establishes) != 0 {
		t.Fatalf("re-establishments = %d, want 0 for a RELEASING session", len(r.n4c.establishes))
	}
}

// TestRestoreN4Sessions_PrunesStaleIndexEntry — an index entry whose
// SM context is gone (released on another replica) is dropped, not
// restored.
func TestRestoreN4Sessions_PrunesStaleIndexEntry(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	r.h.indexAdd(ctx, "imsi-999990000000009-9") // no such SM context

	if err := r.h.RestoreN4Sessions(ctx); err != nil {
		t.Fatalf("RestoreN4Sessions: %v", err)
	}
	if len(r.n4c.establishes) != 0 {
		t.Fatal("stale index entry was restored")
	}
}

// TestDeleteSMContext_PrunesIndex — every release path funnels through
// deleteSMContext, which keeps the per-UPF index honest.
func TestDeleteSMContext_PrunesIndex(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	r.seed(t, nil)
	r.h.indexAdd(ctx, testRef)

	if err := r.h.deleteSMContext(ctx, testRef); err != nil {
		t.Fatalf("deleteSMContext: %v", err)
	}
	if err := r.h.RestoreN4Sessions(ctx); err != nil {
		t.Fatalf("RestoreN4Sessions: %v", err)
	}
	if len(r.n4c.establishes) != 0 {
		t.Fatal("deleted session still restorable via the index")
	}
}
