// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package handler

import (
	"bytes"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/makemytechnology/mmt-studio-core/nf/n3iwf/ctx"
	"github.com/makemytechnology/mmt-studio-core/nf/n3iwf/ikev2"
)

// fakeSender captures every handler-initiated transmit (DPD probes +
// their RFC 7296 §2.1 retransmissions) with timestamps.
type fakeSender struct {
	mu    sync.Mutex
	sends []fakeSend
	ch    chan []byte // signalled per send; buffered so sends never block
}

type fakeSend struct {
	msg      []byte
	dst      *net.UDPAddr
	natEncap bool
	at       time.Time
}

func newFakeSender() *fakeSender { return &fakeSender{ch: make(chan []byte, 64)} }

func (f *fakeSender) send(msg []byte, dst *net.UDPAddr, natEncap bool) error {
	cp := append([]byte(nil), msg...)
	f.mu.Lock()
	f.sends = append(f.sends, fakeSend{msg: cp, dst: dst, natEncap: natEncap, at: time.Now()})
	f.mu.Unlock()
	select {
	case f.ch <- cp:
	default:
	}
	return nil
}

func (f *fakeSender) snapshot() []fakeSend {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]fakeSend(nil), f.sends...)
}

// waitFor polls cond until it holds or the deadline passes.
func waitFor(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for %s", d, what)
}

// driveIKEAuthInitial sends the UE's first IKE_AUTH (IDi, no AUTH —
// TS 24.502 §7.3.2.1) and returns the handler's response bytes.
func driveIKEAuthInitial(t *testing.T, h *Handler, src *net.UDPAddr,
	u *ctx.UEContext, ueEnc *ikev2.CipherSuite, msgID uint32) []byte {
	t.Helper()
	idi := &ikev2.ID{Type: ikev2.IDTypeKeyID, Data: []byte{0xC0, 0xFF, 0xEE, 0x42}}
	reqHdr := ikev2.Header{
		SPIi:         u.IKEInitiator,
		SPIr:         u.IKEResponder,
		ExchangeType: ikev2.ExchangeIKEAuth,
		Flags:        ikev2.FlagInitiator,
		MessageID:    msgID,
	}
	req, err := ueEnc.EncryptedMessage(reqHdr, nil,
		[]ikev2.Payload{{Type: ikev2.PayloadIDi, Data: idi.Marshal()}})
	if err != nil {
		t.Fatalf("UE encrypt IKE_AUTH: %v", err)
	}
	resp, err := h.Handle(req, src)
	if err != nil {
		t.Fatalf("Handle IKE_AUTH: %v", err)
	}
	return resp
}

// ---- requester retransmission (RFC 7296 §2.1) ----

func TestRequesterRetransmit_BackoffThenExhaustionTearsDownSA(t *testing.T) {
	mgr := ctx.NewManager()
	h := New(mgr, "n3iwf.test.local")
	sender := newFakeSender()
	h.SetSender(sender.send)
	src := &net.UDPAddr{IP: net.ParseIP("203.0.113.60"), Port: 500}
	u, _, ueDec := runIKESAInit(t, h, src)

	// Inject short timers only now — during runIKESAInit the default
	// (63 s) half-open window applies, so slow -race setup cannot race
	// the guard. markEstablished below cancels it either way.
	base := 20 * time.Millisecond
	h.SetTimerConfig(TimerConfig{
		RetransmitBase: base,
		MaxRetransmit:  2,
		DPDInterval:    25 * time.Millisecond,
	})

	// SA "established" → DPD supervision starts; nothing ever answers
	// the probe, so §2.1 retransmission must exhaust and tear down.
	h.markEstablished(u)

	waitFor(t, 3*time.Second, "SA teardown after retransmit exhaustion", func() bool {
		return mgr.LookupBySPIi(u.IKEInitiator) == nil
	})

	sends := sender.snapshot()
	if len(sends) != 3 { // original + MaxRetransmit(2) retransmissions
		t.Fatalf("got %d transmissions, want 3 (1 original + 2 retransmits)", len(sends))
	}
	// §2.1: "A retransmission from the initiator MUST be bitwise
	// identical to the original request."
	for i := 1; i < len(sends); i++ {
		if !bytes.Equal(sends[0].msg, sends[i].msg) {
			t.Errorf("retransmission %d not bitwise identical to original (RFC 7296 §2.1)", i)
		}
	}
	// §2.4: "retransmission times MUST increase exponentially" —
	// AfterFunc never fires early, so each gap is ≥ its nominal
	// backoff (base, then 2·base); allow 10%% scheduling slack.
	gap1 := sends[1].at.Sub(sends[0].at)
	gap2 := sends[2].at.Sub(sends[1].at)
	if gap1 < base*9/10 {
		t.Errorf("first retransmit after %s, want ≥ ~%s", gap1, base)
	}
	if gap2 < 2*base*9/10 {
		t.Errorf("second retransmit after %s, want ≥ ~%s (doubled)", gap2, 2*base)
	}

	// The probe itself must be a protected INFORMATIONAL *request*
	// from the original responder: Initiator + Response flags clear,
	// Message ID 0 (our first initiated request per §2.2).
	hdr, _, _, err := ueDec.DecryptMessage(sends[0].msg)
	if err != nil {
		t.Fatalf("UE decrypt DPD probe: %v", err)
	}
	if hdr.ExchangeType != ikev2.ExchangeInformational {
		t.Errorf("probe exchange = %d, want INFORMATIONAL (RFC 7296 §2.4)", hdr.ExchangeType)
	}
	if hdr.IsResponse() || hdr.IsInitiator() {
		t.Errorf("probe flags = %#x, want request from original responder", hdr.Flags)
	}
	if hdr.MessageID != 0 {
		t.Errorf("probe MessageID = %d, want 0 (RFC 7296 §2.2)", hdr.MessageID)
	}

	// Timer state must be gone with the SA — no leaked entries.
	if h.lookupTimers(u.UEID) != nil {
		t.Errorf("saTimers entry survived teardown")
	}
}

// ---- responder duplicate handling (RFC 7296 §2.1) ----

func TestResponder_DuplicateIKEAuth_ReplaysRetainedResponse(t *testing.T) {
	mgr := ctx.NewManager()
	h := New(mgr, "n3iwf.test.local")
	src := &net.UDPAddr{IP: net.ParseIP("203.0.113.61"), Port: 500}
	u, ueEnc, _ := runIKESAInit(t, h, src)

	idi := &ikev2.ID{Type: ikev2.IDTypeKeyID, Data: []byte{0xC0, 0xFF, 0xEE, 0x42}}
	reqHdr := ikev2.Header{
		SPIi:         u.IKEInitiator,
		SPIr:         u.IKEResponder,
		ExchangeType: ikev2.ExchangeIKEAuth,
		Flags:        ikev2.FlagInitiator,
		MessageID:    1,
	}
	req, err := ueEnc.EncryptedMessage(reqHdr, nil,
		[]ikev2.Payload{{Type: ikev2.PayloadIDi, Data: idi.Marshal()}})
	if err != nil {
		t.Fatal(err)
	}
	resp1, err := h.Handle(req, src)
	if err != nil || resp1 == nil {
		t.Fatalf("first IKE_AUTH: resp=%v err=%v", resp1 != nil, err)
	}
	eapIDAfterFirst := u.EAPID

	// Duplicate request (identical bytes, same Message ID) — §2.1:
	// "the responder MUST ignore the retransmitted request except
	// insofar as it causes a retransmission of the response."
	resp2, err := h.Handle(req, src)
	if err != nil {
		t.Fatalf("duplicate IKE_AUTH: %v", err)
	}
	if !bytes.Equal(resp1, resp2) {
		t.Errorf("duplicate request got a fresh response — want retained bytes replayed (RFC 7296 §2.1)")
	}
	if u.EAPID != eapIDAfterFirst {
		t.Errorf("EAPID advanced to %d on duplicate — request was re-processed", u.EAPID)
	}
	if u.State != ctx.StateEAP5G {
		t.Errorf("state = %s after duplicate, want %s", u.State, ctx.StateEAP5G)
	}

	// A request OLDER than the retained response must be ignored
	// outright (§2.1: for forgotten responses "it MUST ignore the
	// request").
	oldHdr := ikev2.Header{
		SPIi:         u.IKEInitiator,
		SPIr:         u.IKEResponder,
		ExchangeType: ikev2.ExchangeInformational,
		Flags:        ikev2.FlagInitiator,
		MessageID:    0,
	}
	oldReq, err := ueEnc.EncryptedMessage(oldHdr, nil,
		[]ikev2.Payload{{Type: ikev2.PayloadNotify, Data: (&ikev2.Notify{}).Marshal()}})
	if err != nil {
		t.Fatal(err)
	}
	resp3, err := h.Handle(oldReq, src)
	if err != nil {
		t.Fatalf("stale-msgID request: %v", err)
	}
	if resp3 != nil {
		t.Errorf("request older than retained response was answered — must be ignored (RFC 7296 §2.1)")
	}
}

func TestResponder_IKESAInitRetransmit_ReplaysSameResponse(t *testing.T) {
	mgr := ctx.NewManager()
	h := New(mgr, "n3iwf.test.local")
	src := &net.UDPAddr{IP: net.ParseIP("203.0.113.62"), Port: 500}

	msg, ueSPIi, _, _, _, _ := buildUEInit(t)
	resp1, err := h.Handle(msg, src)
	if err != nil || resp1 == nil {
		t.Fatalf("IKE_SA_INIT: resp=%v err=%v", resp1 != nil, err)
	}

	// §2.1: a retransmission belonging to a half-open IKE SA gets
	// "the same response" — a re-processed request would mint a new
	// SPIr/nonce and the bytes could not match.
	resp2, err := h.Handle(msg, src)
	if err != nil {
		t.Fatalf("retransmitted IKE_SA_INIT: %v", err)
	}
	if !bytes.Equal(resp1, resp2) {
		t.Errorf("IKE_SA_INIT retransmit re-processed — want identical response replay (RFC 7296 §2.1)")
	}

	// Once the IKE_AUTH request has been received the retransmit
	// "belongs to an existing IKE SA where the IKE_AUTH request has
	// been already received" — the responder ignores it (§2.1).
	u := mgr.LookupBySPIi(ueSPIi)
	if u == nil {
		t.Fatal("no UE after IKE_SA_INIT")
	}
	// Rebuild the UE-side suites to drive IKE_AUTH (reuse helper).
	// runIKESAInit would mint a new SA; instead derive from context.
	ueEnc, err := ikev2.NewAESCBC_HMACSHA256_128(u.Keys.SK_ei, u.Keys.SK_ai)
	if err != nil {
		t.Fatal(err)
	}
	if resp := driveIKEAuthInitial(t, h, src, u, ueEnc, 1); resp == nil {
		t.Fatal("IKE_AUTH got no response")
	}
	resp3, err := h.Handle(msg, src)
	if err != nil {
		t.Fatalf("post-IKE_AUTH init retransmit: %v", err)
	}
	if resp3 != nil {
		t.Errorf("IKE_SA_INIT retransmit after IKE_AUTH was answered — must be ignored (RFC 7296 §2.1)")
	}
}

// ---- liveness check / DPD (RFC 7296 §2.4) ----

func TestDPD_CancelledByTraffic_FiresAfterIdle_ResponseKeepsSA(t *testing.T) {
	mgr := ctx.NewManager()
	h := New(mgr, "n3iwf.test.local")
	sender := newFakeSender()
	h.SetSender(sender.send)
	src := &net.UDPAddr{IP: net.ParseIP("203.0.113.63"), Port: 500}
	u, ueEnc, ueDec := runIKESAInit(t, h, src)
	// Short timers injected post-init so the default half-open window
	// cannot race slow -race test setup. The DPD interval is kept
	// well above the keepalive cadence so scheduler jitter under
	// -race cannot open an idle gap.
	dpd := 250 * time.Millisecond
	h.SetTimerConfig(TimerConfig{
		RetransmitBase: 20 * time.Millisecond,
		MaxRetransmit:  1,
		DPDInterval:    dpd,
	})
	h.markEstablished(u)

	// Fresh protected traffic well inside every DPD interval — the
	// probe must not fire ("receipt of a fresh cryptographically
	// protected message ... ensures liveness", RFC 7296 §2.4).
	for i := uint32(1); i <= 4; i++ {
		time.Sleep(80 * time.Millisecond)
		driveInformational(t, h, src, u, ueEnc, ueDec,
			[]ikev2.Payload{{Type: ikev2.PayloadNotify, Data: (&ikev2.Notify{}).Marshal()}}, i)
	}
	if n := len(sender.snapshot()); n != 0 {
		t.Fatalf("DPD probe sent %d time(s) despite fresh protected traffic (RFC 7296 §2.4)", n)
	}

	// Now go idle — the liveness check must fire.
	var probe []byte
	select {
	case probe = <-sender.ch:
	case <-time.After(3 * dpd):
		t.Fatal("no DPD probe after idle interval (RFC 7296 §2.4)")
	}
	probeHdr, _, _, err := ueDec.DecryptMessage(probe)
	if err != nil {
		t.Fatalf("UE decrypt DPD probe: %v", err)
	}

	// Answer as the UE: same Message ID, Response + (original)
	// Initiator flags set — this settles the pending request and the
	// SA must survive well past the retransmission window.
	respHdr := ikev2.Header{
		SPIi:         u.IKEInitiator,
		SPIr:         u.IKEResponder,
		ExchangeType: ikev2.ExchangeInformational,
		Flags:        ikev2.FlagInitiator | ikev2.FlagResponse,
		MessageID:    probeHdr.MessageID,
	}
	ueResp, err := ueEnc.EncryptedMessage(respHdr, nil,
		[]ikev2.Payload{{Type: ikev2.PayloadNotify, Data: (&ikev2.Notify{}).Marshal()}})
	if err != nil {
		t.Fatal(err)
	}
	out, err := h.Handle(ueResp, src)
	if err != nil {
		t.Fatalf("Handle DPD response: %v", err)
	}
	if out != nil {
		t.Errorf("handler answered a response — responses terminate an exchange (RFC 7296 §2.1)")
	}

	st := h.lookupTimers(u.UEID)
	if st == nil {
		t.Fatal("timer state missing for live SA")
	}
	st.mu.Lock()
	pendingCleared := st.pending == nil
	st.mu.Unlock()
	if !pendingCleared {
		t.Errorf("pending request not cleared by matching response")
	}

	// Past the full retransmission window: the SA must still exist
	// (the answered probe must not tear anything down).
	time.Sleep(100 * time.Millisecond)
	if mgr.LookupBySPIi(u.IKEInitiator) == nil {
		t.Errorf("SA torn down despite answered liveness check")
	}
}

// ---- half-open SA guard ----

func TestHalfOpenGuard_ExpiresWhenIKEAuthNeverCompletes(t *testing.T) {
	mgr := ctx.NewManager()
	h := New(mgr, "n3iwf.test.local")
	h.SetTimerConfig(TimerConfig{
		RetransmitBase: 10 * time.Millisecond,
		MaxRetransmit:  1, // half-open window = 10ms·(2²−1) = 30ms
		DPDInterval:    time.Hour,
	})
	src := &net.UDPAddr{IP: net.ParseIP("203.0.113.64"), Port: 500}

	// Drive IKE_SA_INIT directly (not runIKESAInit) — the guard may
	// legitimately fire before slow UE-side key derivation finishes,
	// so the test must not dereference a possibly-torn-down context.
	msg, ueSPIi, _, _, _, _ := buildUEInit(t)
	if _, err := h.Handle(msg, src); err != nil {
		t.Fatalf("Handle IKE_SA_INIT: %v", err)
	}

	waitFor(t, 2*time.Second, "half-open SA expiry", func() bool {
		return mgr.LookupBySPIi(ueSPIi) == nil
	})
	h.tmu.Lock()
	leaked := len(h.timers)
	h.tmu.Unlock()
	if leaked != 0 {
		t.Errorf("%d saTimers entries survived half-open expiry", leaked)
	}
}

func TestHalfOpenGuard_CancelledOnceEstablished(t *testing.T) {
	mgr := ctx.NewManager()
	h := New(mgr, "n3iwf.test.local")
	src := &net.UDPAddr{IP: net.ParseIP("203.0.113.65"), Port: 500}
	u, _, _ := runIKESAInit(t, h, src)

	// Guard armed by IKE_SA_INIT with the default window.
	st := h.lookupTimers(u.UEID)
	if st == nil {
		t.Fatal("no saTimers entry after IKE_SA_INIT")
	}
	st.mu.Lock()
	armed := st.halfOpen != nil
	st.mu.Unlock()
	if !armed {
		t.Fatal("half-open guard not armed after IKE_SA_INIT")
	}

	h.markEstablished(u) // IKE_AUTH completed — guard must be cancelled
	st.mu.Lock()
	cancelled := st.halfOpen == nil && st.established
	st.mu.Unlock()
	if !cancelled {
		t.Fatal("half-open guard not cancelled on establishment")
	}
	if mgr.LookupBySPIi(u.IKEInitiator) == nil {
		t.Fatal("established SA torn down by half-open guard")
	}
}
