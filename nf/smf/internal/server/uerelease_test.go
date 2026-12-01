// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"testing"

	nas "github.com/makemytechnology/mmt-studio-core/codecs/gen/nas"
	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	"github.com/makemytechnology/mmt-studio-core/infra/timers"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

type releaseNSACCall struct {
	supi     string
	psi      int
	snssai   common.Snssai
	increase bool
}

type releaseNSAC struct{ calls []releaseNSACCall }

func (f *releaseNSAC) UpdateNumOfPDUs(_ context.Context, supi string, psi int, snssai common.Snssai, increase bool) (bool, error) {
	f.calls = append(f.calls, releaseNSACCall{supi: supi, psi: psi, snssai: snssai, increase: increase})
	return true, nil
}

type releaseCHF struct{ releases int }

func (*releaseCHF) CreateCharging(context.Context, string, int) (string, error) {
	return "", nil
}

func (f *releaseCHF) ReleaseCharging(context.Context, string, int64) error {
	f.releases++
	return nil
}

func encodeUEReleaseRequest(t *testing.T, pti uint8) []byte {
	t.Helper()
	raw, err := (&nas.PDUSessionReleaseRequest{
		PDUSessionID: testPSI,
		PTI:          pti,
		Cause5GSM:    &nas.FiveGSMCause{Value: gsmCauseRegularDeactivation},
	}).Encode()
	if err != nil {
		t.Fatalf("encode PDU SESSION RELEASE REQUEST: %v", err)
	}
	return raw
}

// TestUEReleaseRequest_ExactCodecAndOneTimeTeardown pins the accepted
// TS 24.501 §6.4.3.3 path end-to-end through Update SM Context:
// resources/accounting are released once, the exact generated NAS codec
// produces RELEASE COMMAND with the UE's PSI/PTI, the durable RELEASE
// marker precedes delivery, and T3592 supervises the command. A repeated
// request while that command is pending must not tear down or account a
// second time.
func TestUEReleaseRequest_ExactCodecAndOneTimeTeardown(t *testing.T) {
	r := newRig(t)
	nsac := &releaseNSAC{}
	chf := &releaseCHF{}
	r.h.WithNSAC(nsac).WithCharging(chf)
	r.seed(t, func(c *SMContext) {
		c.SNSSAI = &common.Snssai{Sst: 1}
		c.NSACIncremented = true
		c.ChargingRef = "charging-1"
	})

	const releasePTI = 0x2a
	req := encodeUEReleaseRequest(t, releasePTI)
	w := r.postUplinkN1(t, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", w.Code, w.Body.String())
	}
	if r.n4c.deletions != 1 || r.pcf.deletions != 1 || r.ip.releases != 1 || chf.releases != 1 {
		t.Fatalf("teardown = n4:%d pcf:%d ip:%d chf:%d, want 1/1/1/1",
			r.n4c.deletions, r.pcf.deletions, r.ip.releases, chf.releases)
	}
	if len(nsac.calls) != 1 || nsac.calls[0].increase || nsac.calls[0].supi != testSUPI ||
		nsac.calls[0].psi != testPSI || nsac.calls[0].snssai.Sst != 1 {
		t.Fatalf("NSAC calls = %+v, want one exact DECREASE", nsac.calls)
	}
	if len(r.amf.n1s) != 1 {
		t.Fatalf("N1 transfers = %d, want one RELEASE COMMAND", len(r.amf.n1s))
	}
	decoded, err := nas.DecodeNASMessage(r.amf.n1s[0])
	if err != nil {
		t.Fatalf("decode RELEASE COMMAND: %v", err)
	}
	cmd, ok := decoded.(*nas.PDUSessionReleaseCommand)
	if !ok {
		t.Fatalf("downlink codec type = %T, want *nas.PDUSessionReleaseCommand", decoded)
	}
	if cmd.PDUSessionID != testPSI || cmd.PTI != releasePTI || cmd.Cause5GSM.Value != gsmCauseRegularDeactivation {
		t.Fatalf("RELEASE COMMAND = PSI %d PTI %d cause #%d, want %d/%d/#%d",
			cmd.PDUSessionID, cmd.PTI, cmd.Cause5GSM.Value,
			testPSI, releasePTI, gsmCauseRegularDeactivation)
	}
	if len(r.sched.arms) != 1 {
		t.Fatalf("timer arms = %d, want one T3592", len(r.sched.arms))
	}
	arm := r.sched.arms[0]
	if arm.entityKey != testRef || arm.op.ID != TimerT3592 || arm.op.After != timers.T3592 ||
		arm.op.OnFire.Type != EventT3592Expired {
		t.Fatalf("timer arm = %+v, want %s/T3592/%v/EventT3592Expired", arm, testRef, timers.T3592)
	}
	smCtx := r.loadCtx(t)
	if smCtx.PendingProc != pendingRelease || !bytes.Equal(smCtx.PendingN1, r.amf.n1s[0]) ||
		smCtx.N1Retransmits != 0 || smCtx.UpCnxState != "RELEASING" ||
		len(smCtx.PendingN2) != 0 || len(smCtx.PendingModQFIs) != 0 {
		t.Fatalf("persisted release state = proc:%q n1:%d retrans:%d up:%q n2:%d qfis:%d",
			smCtx.PendingProc, len(smCtx.PendingN1), smCtx.N1Retransmits, smCtx.UpCnxState,
			len(smCtx.PendingN2), len(smCtx.PendingModQFIs))
	}

	// Collision/retry while the first RELEASE COMMAND is outstanding:
	// keep its exact transaction and do not repeat resource accounting.
	w = r.postUplinkN1(t, req)
	if w.Code != http.StatusOK {
		t.Fatalf("duplicate status = %d, want 200 (body: %s)", w.Code, w.Body.String())
	}
	if r.n4c.deletions != 1 || r.pcf.deletions != 1 || r.ip.releases != 1 ||
		chf.releases != 1 || len(nsac.calls) != 1 {
		t.Fatalf("duplicate repeated teardown: n4:%d pcf:%d ip:%d chf:%d nsac:%d",
			r.n4c.deletions, r.pcf.deletions, r.ip.releases, chf.releases, len(nsac.calls))
	}
	if len(r.amf.n1s) != 1 || len(r.sched.arms) != 1 {
		t.Fatalf("duplicate restarted procedure: N1=%d arms=%d", len(r.amf.n1s), len(r.sched.arms))
	}
	if got := r.loadCtx(t); got.PendingProc != pendingRelease || !bytes.Equal(got.PendingN1, smCtx.PendingN1) {
		t.Fatalf("duplicate disturbed persisted release transaction: %+v", got)
	}
}

// TestUEReleaseRequest_CompleteRequiresAndEchoesTransaction verifies
// that RELEASE COMPLETE closes the same PSI/PTI transaction and does not
// repeat any release-side accounting. A stale/mismatched Complete leaves
// T3592 and the residual SM context intact.
func TestUEReleaseRequest_CompleteRequiresAndEchoesTransaction(t *testing.T) {
	r := newRig(t)
	nsac := &releaseNSAC{}
	r.h.WithNSAC(nsac)
	r.seed(t, func(c *SMContext) {
		c.SNSSAI = &common.Snssai{Sst: 1}
		c.NSACIncremented = true
	})

	const releasePTI = 0x19
	if w := r.postUplinkN1(t, encodeUEReleaseRequest(t, releasePTI)); w.Code != http.StatusOK {
		t.Fatalf("request status = %d (body: %s)", w.Code, w.Body.String())
	}

	wrong, err := (&nas.PDUSessionReleaseComplete{PDUSessionID: testPSI, PTI: releasePTI + 1}).Encode()
	if err != nil {
		t.Fatalf("encode mismatched Complete: %v", err)
	}
	w := r.postUplinkN1(t, wrong)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("mismatched Complete status = %d, want 400 (body: %s)", w.Code, w.Body.String())
	}
	if len(r.sched.cancels) != 0 {
		t.Fatalf("mismatched Complete cancelled T3592: %v", r.sched.cancels)
	}
	if got := r.loadCtx(t); got.PendingProc != pendingRelease {
		t.Fatalf("mismatched Complete removed pending release: %+v", got)
	}

	complete, err := (&nas.PDUSessionReleaseComplete{PDUSessionID: testPSI, PTI: releasePTI}).Encode()
	if err != nil {
		t.Fatalf("encode Complete: %v", err)
	}
	w = r.postUplinkN1(t, complete)
	if w.Code != http.StatusOK {
		t.Fatalf("Complete status = %d, want 200 (body: %s)", w.Code, w.Body.String())
	}
	if len(r.sched.cancels) != 1 || r.sched.cancels[0].timerID != TimerT3592 {
		t.Fatalf("cancels = %v, want one T3592 cancel", r.sched.cancels)
	}
	if _, err := r.h.load(context.Background(), testRef); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("SM context remains after matching RELEASE COMPLETE: %v", err)
	}
	if r.n4c.deletions != 1 || r.pcf.deletions != 1 || r.ip.releases != 1 || len(nsac.calls) != 1 {
		t.Fatalf("Complete repeated teardown: n4:%d pcf:%d ip:%d nsac:%d",
			r.n4c.deletions, r.pcf.deletions, r.ip.releases, len(nsac.calls))
	}
}

// TestUEReleaseRequest_T3592ExhaustionClosesWithoutSecondTeardown pins
// TS 24.501 §6.3.3.5 a): four exact-codec retransmissions, then local
// release on the fifth expiry. Resources were already released before
// the original command and are never released/accounted twice.
func TestUEReleaseRequest_T3592ExhaustionClosesWithoutSecondTeardown(t *testing.T) {
	r := newRig(t)
	nsac := &releaseNSAC{}
	r.h.WithNSAC(nsac)
	r.seed(t, func(c *SMContext) {
		c.SNSSAI = &common.Snssai{Sst: 1}
		c.NSACIncremented = true
	})

	if w := r.postUplinkN1(t, encodeUEReleaseRequest(t, 0x33)); w.Code != http.StatusOK {
		t.Fatalf("request status = %d (body: %s)", w.Code, w.Body.String())
	}
	original := append([]byte(nil), r.amf.n1s[0]...)
	for i := 1; i <= timers.NASMaxRetransmit; i++ {
		r.fire(EventT3592Expired)
		if len(r.amf.n1s) != i+1 {
			t.Fatalf("expiry %d: total sends = %d, want %d", i, len(r.amf.n1s), i+1)
		}
		if !bytes.Equal(r.amf.n1s[i], original) {
			t.Fatalf("expiry %d changed the persisted RELEASE COMMAND codec", i)
		}
		if r.n4c.deletions != 1 || r.pcf.deletions != 1 || r.ip.releases != 1 || len(nsac.calls) != 1 {
			t.Fatalf("expiry %d repeated teardown: n4:%d pcf:%d ip:%d nsac:%d",
				i, r.n4c.deletions, r.pcf.deletions, r.ip.releases, len(nsac.calls))
		}
	}
	r.fire(EventT3592Expired)
	if len(r.amf.n1s) != 1+timers.NASMaxRetransmit {
		t.Fatalf("fifth expiry retransmitted: total sends = %d", len(r.amf.n1s))
	}
	if _, err := r.h.load(context.Background(), testRef); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("SM context remains after fifth T3592 expiry: %v", err)
	}
	if r.n4c.deletions != 1 || r.pcf.deletions != 1 || r.ip.releases != 1 || len(nsac.calls) != 1 {
		t.Fatalf("T3592 closure repeated teardown: n4:%d pcf:%d ip:%d nsac:%d",
			r.n4c.deletions, r.pcf.deletions, r.ip.releases, len(nsac.calls))
	}
}
