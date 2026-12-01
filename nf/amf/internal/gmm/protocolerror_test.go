// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package gmm

import (
	"context"
	"errors"
	"testing"
)

// TestDispatchInitialRegistrationProtocolError verifies the state and
// codec boundary required by local TS 24.501 §5.5.1.2.8(b): a protocol
// error produces a codec-encoded REGISTRATION REJECT, persists the
// rejected state, and cannot be called with a cause outside that clause.
func TestDispatchInitialRegistrationProtocolError(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()

	out, err := r.d.DispatchInitialRegistrationProtocolError(
		ctx, 42, 17, RejectCauseInvalidMandatoryInformation,
		errors.New("MobileIdentity5GS: invalid mandatory information"))
	if err != nil {
		t.Fatalf("DispatchInitialRegistrationProtocolError: %v", err)
	}
	if out.Kind != OutcomeRegistrationReject || out.AMFUENGAPID != 42 || out.RANUENGAPID != 17 {
		t.Fatalf("unexpected outcome: %+v", out)
	}
	if out.RejectCause5GMM != RejectCauseInvalidMandatoryInformation {
		t.Fatalf("outcome cause=%d, want %d", out.RejectCause5GMM, RejectCauseInvalidMandatoryInformation)
	}
	if len(out.NASPDU) != 4 || out.NASPDU[3] != RejectCauseInvalidMandatoryInformation {
		t.Fatalf("codec output=%x", out.NASPDU)
	}

	got := r.loadUE(t, 42)
	if got.State != UEStateRegistrationRejected || got.RejectCause5GMM != RejectCauseInvalidMandatoryInformation {
		t.Fatalf("persisted UE context=%+v", got)
	}

	if _, err := r.d.DispatchInitialRegistrationProtocolError(ctx, 43, 18, RejectCausePLMNNotAllowed, nil); err == nil {
		t.Fatalf("non-protocol cause accepted")
	}
}
