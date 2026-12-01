// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// resync_test.go — dispatcher-level tests for the AUTS
// re-synchronisation completion (TS 24.501 §5.4.1.3.6 item d /
// §5.4.1.3.7 item f + NOTE 4; call-flows scenario 4): on a synch
// failure the AMF re-requests vectors from the AUSF with
// resynchronizationInfo and re-runs the challenge; bounded to ONE
// resync attempt, then AUTHENTICATION REJECT.
package gmm

import (
	"bytes"
	"context"
	"testing"
)

// authPendingUE seeds a UE mid-5G-AKA (AUTH-PENDING, challenge RAND
// persisted, SUCI identity so the resync can re-derive supiOrSuci).
func authPendingUE() *UECtx {
	u := &UECtx{
		State:              UEStateAuthPending,
		AMFUENGAPID:        42,
		RANUENGAPID:        7,
		GNBGlobalIDHex:     "aabbcc",
		MobileIdentityKind: "SUCI",
		// NULL-scheme SUCI: type=1, PLMN 202/839, RI, scheme 0, HNPK 0,
		// MSIN 000000001 — parses to imsi-202839000000001.
		MobileIdentityHex: "0102f839f0ff000000000001",
		AuthCtxID:         "ctx-old",
		RAND:              bytes.Repeat([]byte{0x5a}, 16),
		AUTN:              bytes.Repeat([]byte{0x0a}, 16),
		HxresStar:         bytes.Repeat([]byte{0x0b}, 16),
	}
	return u
}

var testAUTS = bytes.Repeat([]byte{0xc3}, 14)

// TestAuthFailure_SynchFailure_Resyncs — first cause #21 with AUTS:
// the AMF re-requests a vector carrying resynchronizationInfo{RAND,
// AUTS}, re-issues an AUTHENTICATION REQUEST, re-arms T3560 and pins
// ResyncAttempted.
func TestAuthFailure_SynchFailure_Resyncs(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	u := authPendingUE()
	r.seedUE(t, u)

	out, err := r.d.DispatchAuthenticationFailure(ctx, u.AMFUENGAPID, u.RANUENGAPID, Cause5GMMSynchFailure, testAUTS)
	if err != nil {
		t.Fatalf("DispatchAuthenticationFailure: %v", err)
	}
	if out.Kind != OutcomeAuthRequest {
		t.Fatalf("outcome kind = %d, want OutcomeAuthRequest", out.Kind)
	}
	if len(out.NASPDU) == 0 || out.NASPDU[2] != 0x56 {
		t.Fatalf("outcome NASPDU = % x, want an AUTHENTICATION REQUEST", out.NASPDU)
	}

	// The AUSF saw resynchronizationInfo with the failed challenge's
	// RAND and the UE's AUTS (TS 29.509 §6.1.6.2.2; base64 on the
	// wire — the fake stores the decoded JSON strings).
	ri := r.ausf.resyncSeen()
	if ri == nil {
		t.Fatalf("AUSF did not receive resynchronizationInfo")
	}

	// The fresh vector replaced the stale one ("delete all unused
	// authentication vectors ... and obtain new vectors",
	// §5.4.1.3.7 item f) and the bound flag is pinned.
	next := r.loadUE(t, u.AMFUENGAPID)
	if next.State != UEStateAuthPending {
		t.Fatalf("state = %s, want AUTH-PENDING", next.State)
	}
	if next.AuthCtxID == "ctx-old" || bytes.Equal(next.RAND, u.RAND) {
		t.Fatalf("stale vector not replaced: authCtxId=%s", next.AuthCtxID)
	}
	if !next.ResyncAttempted {
		t.Fatalf("ResyncAttempted not pinned")
	}
}

// TestAuthFailure_SecondSynchFailure_Rejects — "upon receipt of two
// consecutive AUTHENTICATION FAILURE messages ... with 5GMM cause #21
// ... the network may terminate the ... procedure by sending an
// AUTHENTICATION REJECT message" (§5.4.1.3.7 NOTE 4).
func TestAuthFailure_SecondSynchFailure_Rejects(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	u := authPendingUE()
	u.ResyncAttempted = true // first round already ran
	r.seedUE(t, u)

	out, err := r.d.DispatchAuthenticationFailure(ctx, u.AMFUENGAPID, u.RANUENGAPID, Cause5GMMSynchFailure, testAUTS)
	if err != nil {
		t.Fatalf("DispatchAuthenticationFailure: %v", err)
	}
	if out.Kind != OutcomeAuthReject {
		t.Fatalf("outcome kind = %d, want OutcomeAuthReject", out.Kind)
	}
	if !bytes.Equal(out.NASPDU, []byte{0x7E, 0x00, 0x58}) {
		t.Fatalf("NASPDU = % x, want the plain AUTHENTICATION REJECT", out.NASPDU)
	}
	if r.ausf.resyncSeen() != nil {
		t.Fatalf("a second resync round reached the AUSF")
	}
	if got := r.loadUE(t, u.AMFUENGAPID).State; got != UEStateRegistrationRejected {
		t.Fatalf("state = %s, want REGISTRATION-REJECTED", got)
	}
}

// TestAuthFailure_ResyncRefusedByAUSF_Rejects — a refused resync
// (e.g. the UDM's AUTS MAC-S verification failed) terminates with
// AUTHENTICATION REJECT.
func TestAuthFailure_ResyncRefusedByAUSF_Rejects(t *testing.T) {
	r := newRig(t)
	r.ausf.failStatus = 403
	ctx := context.Background()
	u := authPendingUE()
	r.seedUE(t, u)

	out, err := r.d.DispatchAuthenticationFailure(ctx, u.AMFUENGAPID, u.RANUENGAPID, Cause5GMMSynchFailure, testAUTS)
	if err != nil {
		t.Fatalf("DispatchAuthenticationFailure: %v", err)
	}
	if out.Kind != OutcomeAuthReject {
		t.Fatalf("outcome kind = %d, want OutcomeAuthReject", out.Kind)
	}
}

// TestAuthFailure_OtherCause_Rejects — non-#21 causes terminate the
// procedure (§5.4.1.3.5; the items c/d "may also terminate"
// alternative) without touching the AUSF.
func TestAuthFailure_OtherCause_Rejects(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	u := authPendingUE()
	r.seedUE(t, u)

	out, err := r.d.DispatchAuthenticationFailure(ctx, u.AMFUENGAPID, u.RANUENGAPID, 20 /* MAC failure */, nil)
	if err != nil {
		t.Fatalf("DispatchAuthenticationFailure: %v", err)
	}
	if out.Kind != OutcomeAuthReject {
		t.Fatalf("outcome kind = %d, want OutcomeAuthReject", out.Kind)
	}
	if r.ausf.resyncSeen() != nil {
		t.Fatalf("AUSF called for a non-synch failure")
	}
}

// TestAuthFailure_WrongState_Errors — an AUTHENTICATION FAILURE with
// no challenge in flight errors out (stale/duplicate).
func TestAuthFailure_WrongState_Errors(t *testing.T) {
	r := newRig(t)
	u := registeredUE()
	r.seedUE(t, u)
	if _, err := r.d.DispatchAuthenticationFailure(context.Background(), u.AMFUENGAPID, u.RANUENGAPID, Cause5GMMSynchFailure, testAUTS); err == nil {
		t.Fatalf("accepted AUTHENTICATION FAILURE outside AUTH-PENDING")
	}
}

// TestAuthFailure_NgKSIInUse_RetriesWithNewKSI — cause #71 "ngKSI
// already in use" (TS 24.501 §5.4.1.3.7 item d): the AMF selects a
// different ngKSI and re-issues the challenge for the same vector; a
// second #71 terminates with AUTHENTICATION REJECT.
func TestAuthFailure_NgKSIInUse_RetriesWithNewKSI(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	u := authPendingUE()
	u.NgKSI = 1
	u.UENgKSI = 1
	r.seedUE(t, u)

	out, err := r.d.DispatchAuthenticationFailure(ctx, u.AMFUENGAPID, u.RANUENGAPID, Cause5GMMNgKSIAlreadyInUse, nil)
	if err != nil {
		t.Fatalf("DispatchAuthenticationFailure(#71): %v", err)
	}
	if out.Kind != OutcomeAuthRequest {
		t.Fatalf("outcome kind = %d, want OutcomeAuthRequest (re-challenge under a new ngKSI)", out.Kind)
	}
	got := r.loadUE(t, u.AMFUENGAPID)
	if got.State != UEStateAuthPending {
		t.Fatalf("state = %s, want AUTH-PENDING", got.State)
	}
	if got.NgKSI == 1 || got.NgKSI > 6 {
		t.Fatalf("ngKSI = %d, want a fresh value in 0..6 different from the refused 1", got.NgKSI)
	}
	if !got.KSIRetried {
		t.Fatalf("KSIRetried not pinned after the first #71")
	}
	if r.ausf.resyncSeen() != nil {
		t.Fatalf("AUSF resync called for an ngKSI collision (same vector must be reused)")
	}

	out, err = r.d.DispatchAuthenticationFailure(ctx, u.AMFUENGAPID, u.RANUENGAPID, Cause5GMMNgKSIAlreadyInUse, nil)
	if err != nil {
		t.Fatalf("second #71: %v", err)
	}
	if out.Kind != OutcomeAuthReject {
		t.Fatalf("second #71 outcome kind = %d, want OutcomeAuthReject", out.Kind)
	}
}

func TestSelectNgKSI_AvoidsUEAndLast(t *testing.T) {
	if k := selectNgKSI(1, 1); k == 1 || k > 6 {
		t.Fatalf("selectNgKSI(1,1) = %d", k)
	}
	if k := selectNgKSI(7, 0); k != 1 {
		t.Fatalf("selectNgKSI(no-key, 0) = %d, want 1", k)
	}
	if k := selectNgKSI(2, 1); k != 3 {
		t.Fatalf("selectNgKSI(2,1) = %d, want 3 (skip the UE's 2)", k)
	}
}
