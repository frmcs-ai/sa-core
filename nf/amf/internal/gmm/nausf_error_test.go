// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package gmm

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"testing"

	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/nausf"
)

func TestStartAuthenticationUserNotFoundEmitsCauseFreeAuthenticationReject(t *testing.T) {
	r := newRig(t)
	r.ausf.failStatus = http.StatusNotFound
	r.ausf.failCause = nausf.CauseUserNotFound
	u := &UECtx{
		State:              UEStateRegistrationInitiated,
		AMFUENGAPID:        42,
		RANUENGAPID:        7,
		GNBGlobalIDHex:     "aabbcc",
		MobileIdentityKind: "SUCI",
		MobileIdentityHex:  "0102f839f0ff000000000001",
	}
	r.seedUE(t, u)

	out, err := r.d.startAuthentication(context.Background(), u.AMFUENGAPID,
		u.RANUENGAPID, u.MobileIdentityKind, u.MobileIdentityHex)
	if err != nil {
		t.Fatalf("startAuthentication: %v", err)
	}
	if out.Kind != OutcomeAuthReject {
		t.Fatalf("outcome kind=%d, want OutcomeAuthReject", out.Kind)
	}
	if !bytes.Equal(out.NASPDU, []byte{0x7e, 0x00, 0x58}) {
		t.Fatalf("NASPDU=% x, want cause-free AUTHENTICATION REJECT", out.NASPDU)
	}
	got := r.loadUE(t, u.AMFUENGAPID)
	if got.State != UEStateRegistrationRejected || got.RejectCause5GMM != AuthRejectNo5GMMCause {
		t.Fatalf("state=%s cause=%d, want REGISTRATION-REJECTED and no 5GMM cause",
			got.State, got.RejectCause5GMM)
	}
}

func TestRegistrationRejectCauseForNausfUserNotFound(t *testing.T) {
	problem := &nausf.ProblemError{
		Operation:  "POST",
		StatusCode: http.StatusNotFound,
		Cause:      nausf.CauseUserNotFound,
	}
	// Procedure layers wrap SBI errors with context. The application cause
	// must still select the TS 24.501 response and never be inferred from
	// the text of the wrapper.
	got, ok := registrationRejectCauseForNausfError(fmt.Errorf("authenticate: %w", problem))
	if ok || got != 0 {
		t.Fatalf("mapping=(%d,%t), want no 5GMM mapping for AUTHENTICATION REJECT", got, ok)
	}
}

func TestRegistrationRejectCauseForServingNetworkNotAuthorized(t *testing.T) {
	problem := &nausf.ProblemError{
		Operation:  "POST",
		StatusCode: http.StatusForbidden,
		Cause:      nausf.CauseServingNetworkNotAuthorized,
	}
	got, ok := registrationRejectCauseForNausfError(problem)
	if !ok || got != RejectCauseServingNetworkNotAuthorized {
		t.Fatalf("mapping=(%d,%t), want (%d,true)", got, ok, RejectCauseServingNetworkNotAuthorized)
	}
}
