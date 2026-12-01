// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// anrelease_admin_test.go — dispatcher-level tests for the
// AMF-initiated AN Release trigger (TS 23.502 §4.2.6 step 1
// alternative): the admin surface enters the SAME persist →
// SMF-UP-deactivate → UE CONTEXT RELEASE COMMAND → COMPLETE sequence
// the RAN-requested release runs, skipping the §8.3.2 request leg.
package gmm

import (
	"context"
	"errors"
	"testing"

	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// TestANReleaseBySUPI_FullSequence — trigger by SUPI: the release +
// guard persist, the SMF sees upCnxState=DEACTIVATED per session, the
// Release Command goes to the UE's serving gNB, and the COMPLETE
// closes into CM-IDLE through the shared DispatchANReleaseComplete.
func TestANReleaseBySUPI_FullSequence(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	u := registeredUE()
	u.PDUSessions = []PDUSessionRef{{PDUSessionID: 5, SmContextRef: "ref-5"}}
	r.seedUE(t, u)
	if err := WriteSUPIIndex(ctx, r.st, u.SUPI, UEIndex{
		AMFUENGAPID: u.AMFUENGAPID, RANUENGAPID: u.RANUENGAPID,
	}); err != nil {
		t.Fatalf("seed SUPI index: %v", err)
	}

	if err := r.d.DispatchANReleaseBySUPI(ctx, u.SUPI); err != nil {
		t.Fatalf("DispatchANReleaseBySUPI: %v", err)
	}

	// TS 23.502 §4.2.6 step 5 — UP deactivated at the SMF.
	if len(r.nsmf.upCnx) != 1 || r.nsmf.upCnx[0] != "ref-5:DEACTIVATED" {
		t.Fatalf("SMF upCnx calls = %v, want [ref-5:DEACTIVATED]", r.nsmf.upCnx)
	}
	// UE CONTEXT RELEASE COMMAND toward the serving gNB (§8.3.3.2).
	if len(r.an.calls) != 1 || r.an.calls[0] != "aabbcc/42/7" {
		t.Fatalf("Release Command sends = %v, want [aabbcc/42/7]", r.an.calls)
	}
	// Release in flight, UE not yet CM-IDLE (§4.2.6 step 7 pending).
	mid := r.loadUE(t, u.AMFUENGAPID)
	if !mid.ANReleasing || mid.CMIdle {
		t.Fatalf("mid-release state: ANReleasing=%v CMIdle=%v", mid.ANReleasing, mid.CMIdle)
	}

	// RELEASE COMPLETE — the shared close.
	if err := r.d.DispatchANReleaseComplete(ctx, u.AMFUENGAPID); err != nil {
		t.Fatalf("DispatchANReleaseComplete: %v", err)
	}
	done := r.loadUE(t, u.AMFUENGAPID)
	if done.ANReleasing || !done.CMIdle {
		t.Fatalf("post-complete state: ANReleasing=%v CMIdle=%v", done.ANReleasing, done.CMIdle)
	}
}

// TestANReleaseBySUPI_RefusesCMIdle — a CM-IDLE UE has no N2
// connection to release; the trigger answers ErrUEInCMIdle and no
// side effect runs.
func TestANReleaseBySUPI_RefusesCMIdle(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	u := registeredUE()
	u.CMIdle = true
	r.seedUE(t, u)
	if err := WriteSUPIIndex(ctx, r.st, u.SUPI, UEIndex{AMFUENGAPID: u.AMFUENGAPID}); err != nil {
		t.Fatalf("seed SUPI index: %v", err)
	}

	err := r.d.DispatchANReleaseBySUPI(ctx, u.SUPI)
	if !errors.Is(err, ErrUEInCMIdle) {
		t.Fatalf("err = %v, want ErrUEInCMIdle", err)
	}
	if len(r.an.calls) != 0 || len(r.nsmf.upCnx) != 0 {
		t.Fatalf("side effects ran despite CM-IDLE: an=%v smf=%v", r.an.calls, r.nsmf.upCnx)
	}
}

// TestANReleaseBySUPI_UnknownSUPI — resolves to state.ErrNotFound so
// the admin surface can answer 404.
func TestANReleaseBySUPI_UnknownSUPI(t *testing.T) {
	r := newRig(t)
	err := r.d.DispatchANReleaseBySUPI(context.Background(), "imsi-999990000000001")
	if !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("err = %v, want state.ErrNotFound", err)
	}
}
