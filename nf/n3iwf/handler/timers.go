// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package handler

// timers.go — IKEv2 network-side timers: requester retransmission
// (RFC 7296 §2.1), responder retained-response replay (§2.1),
// liveness check / DPD (§2.4), and a half-open SA guard (§2.4).
//
// IN-PROCESS BY DESIGN. The N3IWF is a Pattern-A NF: its IKE SA and
// ESP state are pod-local cryptographic state held in ctx.Manager,
// persisted nowhere (see nf/n3iwf/app.go and DESIGN.md) — a UE whose
// N3IWF pod dies simply re-establishes IKE. The timers below are only
// meaningful next to that pod-local SA state: a retransmission timer
// for a request whose SA no longer exists, or a DPD timer for an SA
// another pod cannot decrypt, is incoherent. Persisting them in the
// etcd-backed scheduler would therefore buy nothing and cost a
// network round-trip per IKE message — so everything here is plain
// time.AfterFunc tied to the SA lifecycle (stopped on SA delete).
//
// Role note (who initiates what): in the TS 24.502 §7.3 procedures
// the UE initiates IKE_SA_INIT, IKE_AUTH (including every EAP-5G
// leg), CREATE_CHILD_SA and INFORMATIONAL delete — the N3IWF is the
// exchange responder throughout, so §2.1 obliges it to RETAIN its
// responses for duplicate-request replay, never to retransmit
// unprompted. The only exchanges the N3IWF initiates as requester
// today are the §2.4 liveness checks (empty INFORMATIONAL) sent by
// the DPD logic below; those get the §2.1 exponential-backoff
// retransmission supervision.

import (
	"errors"
	"net"
	"sync"
	"time"

	"github.com/makemytechnology/mmt-studio-core/infra/timers"
	"github.com/makemytechnology/mmt-studio-core/nf/n3iwf/ctx"
	"github.com/makemytechnology/mmt-studio-core/nf/n3iwf/ikev2"
	"github.com/makemytechnology/mmt-studio-core/nf/n3iwf/internal/logger"
)

// Sender transmits an IKE message the N3IWF initiates (a §2.1
// request, or a §2.1 retransmission of one) to the UE. natEncap set
// means the UE's traffic arrived on UDP/4500 — the transport must
// prepend the four zero octets of RFC 7296 §3.1 and send on the
// NAT-T socket. Wired by the transport layer via SetSender; nil
// disables N3IWF-initiated exchanges (and therefore DPD).
type Sender func(msg []byte, dst *net.UDPAddr, natEncap bool) error

// TimerConfig carries the IKEv2 timer knobs. Zero fields fall back
// to the infra/timers defaults — RFC 7296 §2.1/§2.4 mandate the
// mechanisms but not the values ("the number of retries and length
// of timeouts are not covered in this specification"), so these are
// operational choices. Tests inject short durations.
type TimerConfig struct {
	// RetransmitBase is the first retransmission delay; it doubles
	// each attempt per RFC 7296 §2.4 ("retransmission times MUST
	// increase exponentially").
	RetransmitBase time.Duration

	// MaxRetransmit is how many retransmissions to attempt before
	// deeming the IKE SA failed per RFC 7296 §2.1 ("retransmit a
	// request until it either receives a corresponding response or
	// deems the IKE SA to have failed").
	MaxRetransmit int

	// DPDInterval is the idle period after which a liveness check
	// (empty INFORMATIONAL request) is sent per RFC 7296 §2.4.
	DPDInterval time.Duration
}

// DefaultTimerConfig returns the operator defaults from infra/timers.
func DefaultTimerConfig() TimerConfig {
	return TimerConfig{
		RetransmitBase: timers.IKERetransmitBase,
		MaxRetransmit:  timers.IKEMaxRetransmit,
		DPDInterval:    timers.IKEDPDInterval,
	}
}

// withDefaults fills zero fields from DefaultTimerConfig.
func (c TimerConfig) withDefaults() TimerConfig {
	d := DefaultTimerConfig()
	if c.RetransmitBase <= 0 {
		c.RetransmitBase = d.RetransmitBase
	}
	if c.MaxRetransmit <= 0 {
		c.MaxRetransmit = d.MaxRetransmit
	}
	if c.DPDInterval <= 0 {
		c.DPDInterval = d.DPDInterval
	}
	return c
}

// halfOpenWindow bounds how long an SA may sit half-open (IKE_SA_INIT
// answered, IKE_AUTH never completed). Derived from the requester's
// own §2.1 retransmission span — sum of base·2^i for i = 0..max —
// i.e. the window in which a live UE peer would still be retrying its
// IKE_AUTH. RFC 7296 §2.4 requires concluding failure only after
// "repeated attempts to contact it have gone unanswered for a timeout
// period"; the specific window is our operational choice (63 s with
// the infra/timers defaults).
func (c TimerConfig) halfOpenWindow() time.Duration {
	return c.RetransmitBase * time.Duration((int64(1)<<(c.MaxRetransmit+1))-1)
}

// pendingRequest is the one outstanding N3IWF-initiated request per
// IKE SA. One at most, because we never announce SET_WINDOW_SIZE and
// "the window size is always one until the initial exchanges
// complete" (RFC 7296 §2.3).
type pendingRequest struct {
	msg      []byte // exact bytes — §2.1: retransmission MUST be bitwise identical
	msgID    uint32
	dst      *net.UDPAddr
	natEncap bool
	attempt  int // retransmissions performed so far
	rt       *time.Timer

	onSuccess func() // response received (ICV-valid, matching Message ID)
	onFail    func() // MaxRetransmit exhausted — SA deemed failed
}

// saTimers is the per-IKE-SA timer + retained-response state, keyed
// by UEID in Handler.timers. All fields are guarded by mu — this is
// the one piece of per-UE state that timer goroutines share with the
// half-duplex message path, so unlike ctx.UEContext it carries its
// own lock. Deleted (and every timer stopped) on SA teardown.
type saTimers struct {
	mu      sync.Mutex
	stopped bool

	// requester side (§2.1 + §2.4)
	pending       *pendingRequest
	nextSendMsgID uint32 // our request counter — starts at 0 per §2.2
	dpd           *time.Timer
	lastProtectedRecv time.Time

	// responder side (§2.1): the last response sent on a protected
	// exchange, replayed verbatim on duplicate request receipt.
	// Window size is one (§2.3) so retaining a single entry suffices;
	// its lifetime is bounded by the SA itself (§2.1 lets responders
	// "forget the response after a timeout of several minutes" — we
	// forget on SA delete).
	haveRetained  bool
	retainedMsgID uint32
	retained      []byte

	// half-open guard (§2.4 operational choice)
	halfOpen    *time.Timer
	established bool
}

// stopLocked cancels every timer. Caller holds mu.
func (st *saTimers) stopLocked() {
	st.stopped = true
	if st.pending != nil && st.pending.rt != nil {
		st.pending.rt.Stop()
	}
	st.pending = nil
	if st.dpd != nil {
		st.dpd.Stop()
		st.dpd = nil
	}
	if st.halfOpen != nil {
		st.halfOpen.Stop()
		st.halfOpen = nil
	}
	st.retained = nil
	st.haveRetained = false
}

// SetSender wires the transport's transmit function for
// N3IWF-initiated requests (DPD liveness checks and their §2.1
// retransmissions). Without it the N3IWF still answers everything as
// responder, but never initiates — DPD is disabled.
func (h *Handler) SetSender(s Sender) { h.sender = s }

// SetTimerConfig overrides the RFC 7296 timer knobs (zero fields keep
// the infra/timers defaults). Call before traffic flows.
func (h *Handler) SetTimerConfig(c TimerConfig) { h.tcfg = c.withDefaults() }

// Close stops every per-SA timer. Called by the transport layer on
// shutdown so no timer goroutine outlives the sockets.
func (h *Handler) Close() {
	h.tmu.Lock()
	defer h.tmu.Unlock()
	h.closed = true
	for id, st := range h.timers {
		st.mu.Lock()
		st.stopLocked()
		st.mu.Unlock()
		delete(h.timers, id)
	}
}

// timersFor returns (creating on demand) the timer state for a live
// UE. Returns nil once the handler is closed or the UE is gone — so
// teardown can never resurrect an entry.
func (h *Handler) timersFor(ueID int) *saTimers {
	h.tmu.Lock()
	defer h.tmu.Unlock()
	if h.closed {
		return nil
	}
	if st, ok := h.timers[ueID]; ok {
		return st
	}
	if h.mgr.LookupByID(ueID) == nil {
		return nil
	}
	st := &saTimers{lastProtectedRecv: time.Now()}
	h.timers[ueID] = st
	return st
}

// lookupTimers returns the timer state if present, without creating.
func (h *Handler) lookupTimers(ueID int) *saTimers {
	h.tmu.Lock()
	defer h.tmu.Unlock()
	return h.timers[ueID]
}

// stopTimers cancels + drops all timer state for a UE. Idempotent;
// called from tearDownUE so peer-driven Delete, DPD failure and the
// half-open guard all converge on the same cleanup.
func (h *Handler) stopTimers(ueID int) {
	h.tmu.Lock()
	st, ok := h.timers[ueID]
	if ok {
		delete(h.timers, ueID)
	}
	h.tmu.Unlock()
	if !ok {
		return
	}
	st.mu.Lock()
	st.stopLocked()
	st.mu.Unlock()
}

// noteProtectedRecv records receipt of a fresh cryptographically
// protected message — per RFC 7296 §2.4 that "ensures liveness of
// the IKE SA and all of its Child SAs", so it pushes the next DPD
// probe out. Called from the message path after a successful SK
// decrypt (replays of retained responses deliberately don't count:
// §2.4 wants "fresh, i.e., not retransmitted" messages).
func (h *Handler) noteProtectedRecv(u *ctx.UEContext) {
	u.LastActivity = time.Now()
	st := h.lookupTimers(u.UEID)
	if st == nil {
		return
	}
	st.mu.Lock()
	st.lastProtectedRecv = time.Now()
	st.mu.Unlock()
}

// ---- responder retained-response replay (RFC 7296 §2.1) ----

// retainResponse stores the response just sent for a protected
// exchange so a duplicate request can be answered with the identical
// bytes per §2.1 ("the responder MUST remember each response until it
// receives a request whose sequence number is larger").
func (h *Handler) retainResponse(u *ctx.UEContext, msgID uint32, resp []byte) {
	st := h.timersFor(u.UEID)
	if st == nil {
		return // SA already torn down (e.g. INFORMATIONAL Delete IKE)
	}
	st.mu.Lock()
	if !st.stopped {
		st.haveRetained = true
		st.retainedMsgID = msgID
		st.retained = append([]byte(nil), resp...)
	}
	st.mu.Unlock()
}

// checkRetainedResponse classifies an inbound protected request
// against the retained response per §2.1: a duplicate of the last
// answered request is replayed verbatim ("the responder MUST ignore
// the retransmitted request except insofar as it causes a
// retransmission of the response"); a request older than what we've
// already forgotten is dropped ("it MUST ignore the request").
func (h *Handler) checkRetainedResponse(u *ctx.UEContext, msgID uint32) (replay []byte, drop bool) {
	st := h.lookupTimers(u.UEID)
	if st == nil {
		return nil, false
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if !st.haveRetained {
		return nil, false
	}
	if msgID == st.retainedMsgID {
		return st.retained, true
	}
	if msgID < st.retainedMsgID {
		return nil, true
	}
	return nil, false
}

// ---- requester retransmission (RFC 7296 §2.1) ----

// errRequestOutstanding: we never negotiate SET_WINDOW_SIZE, so the
// window stays one (§2.3) — a second concurrent request is a bug.
var errRequestOutstanding = errors.New("handler: IKE request already outstanding (RFC 7296 §2.3 window is one)")

// initiateInformational sends an SK-protected INFORMATIONAL request
// to the UE as exchange requester and supervises it per §2.1: the
// bitwise-identical bytes are retransmitted with exponential backoff
// (RetransmitBase doubling) until a response arrives or MaxRetransmit
// attempts are exhausted, at which point onFail runs (the caller
// tears the SA down — §2.1: the initiator "discards all state
// associated with the IKE SA and any Child SAs").
func (h *Handler) initiateInformational(u *ctx.UEContext, inner []ikev2.Payload,
	onSuccess, onFail func()) error {
	if h.sender == nil {
		return errors.New("handler: no sender wired — cannot initiate IKE requests")
	}
	if u.SuiteR == nil {
		return errors.New("handler: no SK keys — SA not established")
	}
	st := h.timersFor(u.UEID)
	if st == nil {
		return errors.New("handler: UE gone")
	}

	st.mu.Lock()
	if st.stopped {
		st.mu.Unlock()
		return errors.New("handler: SA timers stopped")
	}
	if st.pending != nil {
		st.mu.Unlock()
		return errRequestOutstanding
	}
	msgID := st.nextSendMsgID // our own request counter, starts at 0 (§2.2)

	// Build the request. We are the ORIGINAL RESPONDER of this IKE SA
	// (the UE ran IKE_SA_INIT), so the Initiator flag stays clear and,
	// being a request, so does the Response flag (§3.1).
	reqHdr := ikev2.Header{
		SPIi:         u.IKEInitiator,
		SPIr:         u.IKEResponder,
		ExchangeType: ikev2.ExchangeInformational,
		Flags:        0,
		MessageID:    msgID,
	}
	msg, err := u.SuiteR.EncryptedMessage(reqHdr, nil, inner)
	if err != nil {
		st.mu.Unlock()
		return err
	}
	st.nextSendMsgID++
	dst := &net.UDPAddr{IP: net.ParseIP(u.UEAddrIP), Port: u.UEAddrPort}
	p := &pendingRequest{
		msg: msg, msgID: msgID, dst: dst, natEncap: u.NATEncap,
		onSuccess: onSuccess, onFail: onFail,
	}
	st.pending = p
	h.scheduleRetransmitLocked(u, st, p, h.tcfg.RetransmitBase)
	st.mu.Unlock()

	return h.sender(msg, dst, p.natEncap)
}

// scheduleRetransmitLocked arms the next §2.1 retransmission of p.
// Caller holds st.mu. Each firing resends the bitwise-identical
// request and doubles the delay; after MaxRetransmit retransmissions
// the SA is deemed failed and onFail runs.
func (h *Handler) scheduleRetransmitLocked(u *ctx.UEContext, st *saTimers,
	p *pendingRequest, d time.Duration) {
	p.rt = time.AfterFunc(d, func() {
		log := logger.Get("n3iwf.ikev2")
		st.mu.Lock()
		if st.stopped || st.pending != p {
			st.mu.Unlock()
			return
		}
		p.attempt++
		attempt := p.attempt // snapshot before unlock — next fire mutates it
		if attempt > h.tcfg.MaxRetransmit {
			st.pending = nil
			onFail := p.onFail
			st.mu.Unlock()
			log.Warnf("IKE request msgID=%d to UE-%d unanswered after %d retransmissions — SA deemed failed (RFC 7296 §2.1)",
				p.msgID, u.UEID, h.tcfg.MaxRetransmit)
			if onFail != nil {
				onFail()
			}
			return
		}
		// §2.1: "A retransmission from the initiator MUST be bitwise
		// identical to the original request." §2.4: "retransmission
		// times MUST increase exponentially".
		h.scheduleRetransmitLocked(u, st, p, h.tcfg.RetransmitBase<<attempt)
		st.mu.Unlock()
		log.Debugf("retransmitting IKE request msgID=%d to UE-%d (attempt %d/%d, RFC 7296 §2.1)",
			p.msgID, u.UEID, attempt, h.tcfg.MaxRetransmit)
		if err := h.sender(p.msg, p.dst, p.natEncap); err != nil {
			log.Warnf("retransmit send to UE-%d: %v", u.UEID, err)
		}
	})
}

// handleIKEResponse consumes a response (Response flag set) to a
// request WE initiated. The SK decrypt both authenticates it and —
// per RFC 7296 §2.4 — proves peer liveness. A matching Message ID
// settles the pending request and cancels its retransmission timer.
func (h *Handler) handleIKEResponse(u *ctx.UEContext, hdr *ikev2.Header, msg []byte) error {
	log := logger.Get("n3iwf.ikev2")
	if u.SuiteI == nil {
		return errors.New("IKE response before SA keyed")
	}
	if _, _, _, err := u.SuiteI.DecryptMessage(msg); err != nil {
		log.Warnf("IKE response for UE-%d msgID=%d: SK decrypt: %v", u.UEID, hdr.MessageID, err)
		return err
	}
	h.noteProtectedRecv(u)
	st := h.lookupTimers(u.UEID)
	if st == nil {
		return nil
	}
	st.mu.Lock()
	p := st.pending
	if p == nil || p.msgID != hdr.MessageID {
		st.mu.Unlock()
		log.Debugf("IKE response for UE-%d msgID=%d matches no pending request — ignored (RFC 7296 §2.1)",
			u.UEID, hdr.MessageID)
		return nil
	}
	st.pending = nil
	if p.rt != nil {
		p.rt.Stop()
	}
	st.mu.Unlock()
	if p.onSuccess != nil {
		p.onSuccess()
	}
	return nil
}

// ---- liveness check / DPD (RFC 7296 §2.4) ----

// markEstablished is called once the signalling IPsec SA is up (the
// IKE_AUTH final response went out): it cancels the half-open guard
// and starts §2.4 liveness supervision. DPD needs the sender; when
// the transport hasn't wired one (IKE-only unit tests) the SA simply
// isn't probed.
func (h *Handler) markEstablished(u *ctx.UEContext) {
	st := h.timersFor(u.UEID)
	if st == nil {
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.stopped {
		return
	}
	st.established = true
	if st.halfOpen != nil {
		st.halfOpen.Stop()
		st.halfOpen = nil
	}
	st.lastProtectedRecv = time.Now()
	if h.sender != nil && st.dpd == nil {
		h.scheduleDPDLocked(u, st, h.tcfg.DPDInterval)
	}
}

// scheduleDPDLocked arms the next liveness evaluation. Caller holds
// st.mu.
func (h *Handler) scheduleDPDLocked(u *ctx.UEContext, st *saTimers, d time.Duration) {
	st.dpd = time.AfterFunc(d, func() { h.fireDPD(u, st) })
}

// fireDPD evaluates §2.4 liveness: "if no cryptographically protected
// messages have been received on an IKE SA or any of its Child SAs
// recently, the system needs to perform a liveness check". Fresh
// traffic inside the interval just reschedules; otherwise an empty
// INFORMATIONAL request goes out under §2.1 retransmission
// supervision, and exhaustion tears the SA down.
func (h *Handler) fireDPD(u *ctx.UEContext, st *saTimers) {
	log := logger.Get("n3iwf.ikev2")
	st.mu.Lock()
	if st.stopped {
		st.mu.Unlock()
		return
	}
	idle := time.Since(st.lastProtectedRecv)
	if idle < h.tcfg.DPDInterval {
		h.scheduleDPDLocked(u, st, h.tcfg.DPDInterval-idle)
		st.mu.Unlock()
		return
	}
	if st.pending != nil {
		// A request is already in flight — its own §2.1 supervision
		// doubles as the liveness probe (window is one per §2.3).
		h.scheduleDPDLocked(u, st, h.tcfg.DPDInterval)
		st.mu.Unlock()
		return
	}
	st.mu.Unlock()

	// §2.4: "IKE specifies an empty INFORMATIONAL request that (like
	// all IKE requests) requires an acknowledgement." Our SK codec
	// requires ≥1 inner payload, so — matching the established
	// keepalive convention in this package — the probe carries a
	// single zero Notify rather than a bare Encrypted payload.
	log.Debugf("DPD: UE-%d idle %s ≥ %s — sending liveness check (RFC 7296 §2.4)",
		u.UEID, idle.Truncate(time.Millisecond), h.tcfg.DPDInterval)
	inner := []ikev2.Payload{{Type: ikev2.PayloadNotify, Data: (&ikev2.Notify{}).Marshal()}}
	err := h.initiateInformational(u, inner,
		func() { // liveness confirmed — next probe a full interval out
			st.mu.Lock()
			if !st.stopped {
				h.scheduleDPDLocked(u, st, h.tcfg.DPDInterval)
			}
			st.mu.Unlock()
		},
		func() { // peer deemed dead
			h.teardownDeadPeer(u, "liveness check unanswered (RFC 7296 §2.4)")
		})
	if err != nil {
		log.Warnf("DPD probe for UE-%d failed to send: %v — retrying next interval", u.UEID, err)
		st.mu.Lock()
		if !st.stopped {
			h.scheduleDPDLocked(u, st, h.tcfg.DPDInterval)
		}
		st.mu.Unlock()
	}
}

// ---- half-open SA guard ----

// startHalfOpenGuard bounds how long an SA may sit between
// IKE_SA_INIT and a completed IKE_AUTH. RFC 7296 has no mandated
// half-open lifetime; §2.4 only requires that failure be concluded
// after "repeated attempts ... have gone unanswered for a timeout
// period", so the window (the §2.1 retransmission span a live peer
// would retry within — see TimerConfig.halfOpenWindow) is our
// operational choice. Re-arms on a repeated IKE_SA_INIT from the
// same UE; cancelled by markEstablished.
func (h *Handler) startHalfOpenGuard(u *ctx.UEContext) {
	st := h.timersFor(u.UEID)
	if st == nil {
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.stopped || st.established {
		return
	}
	if st.halfOpen != nil {
		st.halfOpen.Stop()
	}
	st.halfOpen = time.AfterFunc(h.tcfg.halfOpenWindow(), func() {
		st.mu.Lock()
		expired := !st.stopped && !st.established
		st.mu.Unlock()
		if expired {
			h.teardownDeadPeer(u, "IKE_AUTH never completed within the half-open window")
		}
	})
}

// teardownDeadPeer discards the SA + all Child SAs per RFC 7296 §2.1
// ("the initiator discards all state associated with the IKE SA and
// any Child SAs that were negotiated using that IKE SA"). Runs on
// timer goroutines; tearDownUE's registry/pool/manager surfaces are
// individually locked, and with the peer unresponsive there is no
// concurrent message-path traffic for this SA.
//
// Before local state goes, the AMF is told via UE Context Release
// Request (TS 38.413 §8.3.2) with cause radio-connection-with-ue-lost
// — on NWu the IKE SA is the "radio connection", and every path that
// lands here (DPD exhaustion, requester-retransmit exhaustion,
// half-open guard expiry) means that connection is gone. Best-effort:
// an absent or dead N2 link never delays the teardown.
func (h *Handler) teardownDeadPeer(u *ctx.UEContext, reason string) {
	logger.Get("n3iwf.ikev2").Warnf("tearing down IKE SA for UE-%d: %s", u.UEID, reason)
	h.releaseTowardAMF(u, CauseRadioConnectionWithUELost, reason)
	h.tearDownUE(u)
}
