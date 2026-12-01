// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package ngap

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/gmm"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/ngap/wire"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/lifecycle"
)

// AMFIdentity is the AMF-side configuration the NG Setup handler
// echoes back to the gNB in the NG Setup Response (TS 38.413
// §8.7.1.2 + §9.2.6.2). One instance is shared across all gNB
// associations on this replica.
type AMFIdentity struct {
	// AMFName — operator-friendly label (TS 38.413 §9.3.3.21).
	AMFName string

	// ServedGUAMIs — every GUAMI this AMF set can serve. The Rel-19
	// AMF set model allows multiple region/set/pointer combinations
	// per replica (TS 23.003 §2.10).
	ServedGUAMIs []ServedGUAMI

	// PLMNSupportList — the (PLMN, NSSAI) tuples this AMF advertises
	// as serving (TS 38.413 §9.3.1.31). At least one entry required.
	PLMNSupportList []PLMNSupport

	// RelativeAMFCapacity — load weight 0..255 the gNB uses to
	// distribute UEs across the set (TS 38.413 §9.3.1.30).
	// Slice 1 hard-codes; a future slice computes from real metrics.
	RelativeAMFCapacity uint8
}

// ServedGUAMI is the AMF-facing flat view of GUAMI (TS 23.003 §2.10.1).
type ServedGUAMI struct {
	PLMN        []byte // 3-octet BCD MCC+MNC
	AMFRegionID byte   // 8-bit
	AMFSetID    uint16 // 10-bit
	AMFPointer  byte   // 6-bit
}

// PLMNSupport is one (PLMN, [S-NSSAI...]) tuple from PLMNSupportList.
type PLMNSupport struct {
	PLMN    []byte // 3-octet BCD MCC+MNC
	SNSSAIs []SNSSAI
}

// SNSSAI — Single-Network Slice Selection Assistance Information
// (TS 23.003 §28.4).
type SNSSAI struct {
	SST byte
	SD  []byte // 3 octets, optional
}

// Server hosts the NGAP accept loop + per-association dispatcher.
// Implements lifecycle.Component so it composes into the AMF's
// lifecycle.Manager alongside HTTP probes, the UDSF state client, etc.
type Server struct {
	listener Listener
	store    *GnbStore
	identity AMFIdentity
	gmmDisp  *gmm.Dispatcher
	log      *slog.Logger

	// admission is the 5GMM congestion-control seam. nil admits
	// everything, which is the posture of every deployment that does
	// not call SetAdmission.
	admission *Admission

	// hoDisp / gnbGet are the handover procedure's gmm + gNB-record
	// surfaces (see handover.go). Populated from gmmDisp / store in
	// NewServer; interfaces so handler-level tests can fake them
	// without UDSF.
	hoDisp handoverDispatcher
	gnbGet gnbGetter

	// cmDisp is the connection-management surface (AN release +
	// Service Request UP re-activation; see uectxrelease.go). Populated
	// from gmmDisp in NewServer; interface so handler-level tests can
	// fake it without UDSF.
	cmDisp cmDispatcher

	// psDisp is the Xn path-switch surface (see pathswitch.go).
	// Populated from gmmDisp in NewServer; interface so handler-level
	// tests can fake it without UDSF.
	psDisp pathSwitchDispatcher

	// capMu guards relCapacity — the live Relative AMF Capacity
	// (TS 38.413 §9.3.1.32). Initialised from identity; updated by the
	// NWDAF-driven capacity poller via UpdateRelativeCapacity.
	capMu       sync.RWMutex
	relCapacity uint8

	// inFlight counts NGAP PDUs currently being handled, and draining
	// marks that a graceful shutdown has begun (drain.go). Both are
	// atomics so the drain loop can poll them without contending with
	// the dispatch path.
	inFlight atomic.Int64
	draining atomic.Bool

	// mbox takes UE-associated dispatch off the receive loop (see
	// mailbox.go). nil until Start; a nil mailbox falls back to inline
	// dispatch, which keeps every existing test's synchronous
	// expectations intact when they exercise dispatch() directly.
	mbox *mailbox

	// observeProc, when set, is called once per inbound PDU and its
	// return closure once the PDU is fully handled. It is how the AMF
	// measures in-flight NAS procedures and dispatch latency without
	// this package importing the saturation layer. Set before Run;
	// read without a lock afterwards. nil = no observation, and the
	// dispatch path is then byte-identical to before.
	observeProc func() func()

	// advertisedTNL — this AMF's N2 endpoints beyond the one a gNB
	// already dialled, offered to each gNB as it completes NG Setup
	// (see tnlassoc.go). Set once via SetAdvertisedTNLEndpoints before
	// Run; treated as immutable afterwards, so it needs no lock.
	advertisedTNL []TNLEndpoint

	mu      sync.Mutex
	started bool
	stopped bool

	cancel context.CancelFunc
	wg     sync.WaitGroup

	// gnbByPeer maps the SCTP/TCP peer-address string to the
	// GlobalGnbIDHex this association completed NG Setup with.
	// Populated by handleNGSetup on success; consulted by
	// handleInitialUEMessage to tag the UE record with its origin
	// gNB. Per-process only — failover doesn't need this map because
	// the UE record stores GNBGlobalIDHex directly.
	gnbByPeerMu sync.RWMutex
	gnbByPeer   map[string]string

	// ueConn maps AMF-UE-NGAP-ID → the UE's live gNB association so
	// SMF-initiated downlinks (N1/N2 via Namf_Communication) can be
	// pushed out-of-band. Per-process; see rememberUEConn.
	ueConnMu sync.RWMutex
	ueConn   map[int64]ueConn

	// gnbConn maps a gNB association's peer address → the connection
	// plus the TACs it broadcasts, so a Paging (TS 38.413 §9.2.5.4)
	// for an idle UE can be sent to the gNBs serving the UE's
	// registration area. Populated at NG Setup, dropped on teardown.
	// Per-process (connections are pod-local).
	gnbConnMu sync.RWMutex
	gnbConn   map[string]gnbAssoc

	// fwd is the cross-pod N2 forwarding configuration (forward.go —
	// implementation architecture, not a 3GPP interface). nil =
	// forwarding unconfigured: every downlink path keeps the legacy
	// pod-local behavior byte-identically.
	fwdMu sync.RWMutex
	fwd   *ForwardingConfig
}

// NewServer builds the Server. listener may be NewTCPListener (tests
// or pre-SCTP commits) or NewSCTPListener (follow-up commit). The
// caller chooses; there is no fallback path inside the Server.
// gmmDisp may be nil — in which case InitialUEMessage handling is
// skipped (slice 1 only handled NG Setup).
func NewServer(listener Listener, store *GnbStore, identity AMFIdentity, gmmDisp *gmm.Dispatcher, log *slog.Logger) *Server {
	if log == nil {
		log = slog.Default()
	}
	s := &Server{
		listener:    listener,
		store:       store,
		identity:    identity,
		relCapacity: identity.RelativeAMFCapacity,
		gmmDisp:     gmmDisp,
		log:         log,
		gnbByPeer:   make(map[string]string),
		ueConn:      make(map[int64]ueConn),
		gnbConn:     make(map[string]gnbAssoc),
	}
	// Nil-pointer-to-interface guards: a nil *gmm.Dispatcher / *GnbStore
	// must stay a nil interface so handlers can `== nil`-check.
	if gmmDisp != nil {
		s.hoDisp = gmmDisp
		s.cmDisp = gmmDisp
		s.psDisp = gmmDisp
	}
	if store != nil {
		s.gnbGet = store
	}
	return s
}

// GnbGlobalIDHex implements gnbIDResolver. Returns the empty string
// if NG Setup hasn't completed on this association yet.
func (s *Server) GnbGlobalIDHex(peerAddr string) string {
	s.gnbByPeerMu.RLock()
	defer s.gnbByPeerMu.RUnlock()
	return s.gnbByPeer[peerAddr]
}

// rememberGnb records the (peer → gNB-ID) mapping after a successful
// NG Setup. Called from handleNGSetup.
func (s *Server) rememberGnb(peerAddr, gnbGlobalIDHex string) {
	s.gnbByPeerMu.Lock()
	defer s.gnbByPeerMu.Unlock()
	s.gnbByPeer[peerAddr] = gnbGlobalIDHex
}

// forgetGnb removes the mapping on disconnection.
func (s *Server) forgetGnb(peerAddr string) {
	s.gnbByPeerMu.Lock()
	defer s.gnbByPeerMu.Unlock()
	delete(s.gnbByPeer, peerAddr)
}

// Name implements lifecycle.Component.
func (s *Server) Name() string { return "ngap" }

// Start launches the accept loop in a background goroutine and
// returns immediately.
func (s *Server) Start(_ context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return errors.New("ngap: Start called twice")
	}
	s.started = true
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	// Per-(association, stream) serial workers for UE-associated
	// signalling — the receive loop must never block on an SBI round
	// trip (mailbox.go).
	s.mbox = newMailbox(mailboxWorkers, mailboxDepth)
	s.mbox.start(func(it mailboxItem) { s.dispatch(it.ctx, it.conn, it.data, it.stream) })
	s.log.Info("ngap: listener ready", "addr", s.listener.LocalAddr(),
		"mailboxWorkers", mailboxWorkers, "mailboxDepth", mailboxDepth)
	s.wg.Add(1)
	go s.acceptLoop(ctx)
	if s.forwarding() != nil && s.store != nil {
		// Ownership liveness for cross-pod N2 forwarding (forward.go):
		// re-stamp this pod's gnb-ctx OwnerAddr/OwnerRefreshedAt while
		// the associations live.
		s.wg.Add(1)
		go s.ownershipRefreshLoop(ctx)
	}
	return nil
}

// Stop signals the accept loop to exit, closes the listener, and
// waits for all per-association goroutines to drain. Idempotent.
func (s *Server) Stop(ctx context.Context) error {
	s.mu.Lock()
	if !s.started || s.stopped {
		s.mu.Unlock()
		return nil
	}
	s.stopped = true
	cancel := s.cancel
	s.mu.Unlock()

	cancel()
	_ = s.listener.Close()

	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		// Connections are down; let the workers finish what they hold
		// (each item is one bounded procedure) before reporting stopped.
		if s.mbox != nil {
			s.mbox.stop()
		}
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// LocalAddr exposes the listener's bound address for tests reading
// back a ":0" ephemeral port.
func (s *Server) LocalAddr() string { return s.listener.LocalAddr() }

// Ensure Server implements lifecycle.Component at compile time.
var _ lifecycle.Component = (*Server)(nil)

// releaseConnUEs tears down the UE registry entries for a dying gNB
// association and reports the NAS signalling connection release to
// the 5GMM layer, which arms the mobile reachable timer (TS 24.501
// §5.3.7). A fresh context is used because the serve context is
// already cancelled when the deferred teardown runs during shutdown.
func (s *Server) releaseConnUEs(conn IncomingConn) {
	ids := s.forgetConnUEs(conn)
	if s.gmmDisp == nil || len(ids) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), config.OperatorDuration("AMF_NGAP_OPERATION_TIMEOUT"))
	defer cancel()
	for _, id := range ids {
		if err := s.gmmDisp.DispatchNASConnectionRelease(ctx, id); err != nil {
			s.log.Warn("ngap: NAS connection-release dispatch failed",
				"amfUeNgapId", id, "err", err)
		}
	}
}

func (s *Server) acceptLoop(ctx context.Context) {
	defer s.wg.Done()
	for {
		conn, err := s.listener.Accept(ctx)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, net.ErrClosed) {
				return
			}
			s.log.Error("ngap: accept failed", "err", err)
			// Brief backoff so transient errors don't spin.
			select {
			case <-ctx.Done():
				return
			case <-time.After(config.OperatorDuration("AMF_NGAP_ACCEPT_RETRY_INTERVAL")):
			}
			continue
		}
		s.wg.Add(1)
		go s.serveConn(ctx, conn)
	}
}

func (s *Server) serveConn(ctx context.Context, conn IncomingConn) {
	defer s.wg.Done()
	defer func() { _ = conn.Close() }()

	peer := conn.RemoteAddr()
	defer s.forgetGnb(peer)
	defer s.forgetGnbConn(peer)
	defer s.releaseConnUEs(conn)
	s.log.Info("ngap: gNB association up", "peer", peer)

	// Per-association message loop.
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		data, stream, err := conn.Recv()
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				s.log.Info("ngap: gNB disconnected", "peer", peer)
				return
			}
			s.log.Error("ngap: recv failed", "peer", peer, "err", err)
			return
		}
		s.route(ctx, conn, data, stream)
	}
}

// route decides where one inbound PDU is handled. Stream 0 (non-UE-
// associated NG-C: NG Setup, AMF Configuration Update, Overload,
// Reset — TS 38.412 §7) stays INLINE: rare, must observe association
// state synchronously, must not be reordered against a concurrent
// reset. Everything else — every UE's NAS and UE-context signalling —
// goes to the (association, stream) serial worker so a slow procedure
// on one UE never blocks the others behind the same gNB. With no
// mailbox (tests, pre-Start) it is plain inline dispatch.
func (s *Server) route(ctx context.Context, conn IncomingConn, data []byte, stream int) {
	if stream == 0 || s.mbox == nil {
		s.dispatch(ctx, conn, data, stream)
		return
	}
	if !s.mbox.enqueue(mailboxItem{ctx: ctx, conn: conn, data: data, stream: stream}) {
		// Mailbox closed (draining) or ctx done: handle inline so
		// nothing already received is dropped on the floor.
		s.dispatch(ctx, conn, data, stream)
	}
}

// MailboxDepth is the number of UE-associated PDUs parked across all
// per-(association, stream) workers — exported for the saturation
// registry. Non-zero and rising means the receive loops are outrunning
// the procedure workers; at mailboxDepth per worker they block, which
// is where SCTP flow control takes over.
func (s *Server) MailboxDepth() int {
	if s.mbox == nil {
		return 0
	}
	return s.mbox.Depth()
}

// dispatch routes one inbound PDU. Procedures wired today: NG Setup
// (slice 1) and InitialUEMessage (slice 2a). Everything else is
// logged and dropped; future slices add UplinkNASTransport,
// InitialContextSetupResponse, etc.
func (s *Server) dispatch(ctx context.Context, conn IncomingConn, data []byte, stream int) {
	// Bracket the whole handling of this PDU, decode included: a PDU
	// that fails to decode still consumed the goroutine and the time,
	// and a saturation gauge that only counted successes would read
	// low exactly when the AMF is drowning in malformed input.
	s.inFlight.Add(1)
	defer s.inFlight.Add(-1)
	if s.observeProc != nil {
		defer s.observeProc()()
	}
	env, err := wire.Decode(data)
	if err != nil {
		s.log.Warn("ngap: malformed PDU envelope",
			"peer", conn.RemoteAddr(), "err", err, "bytes", len(data))
		return
	}
	switch env.ProcedureCode {
	case procCodeNGSetup:
		handleNGSetupAndRemember(ctx, s, conn, env, stream)
	case procCodeInitialUEMessage:
		if s.gmmDisp == nil {
			s.log.Warn("ngap: InitialUEMessage received but no GMM dispatcher configured",
				"peer", conn.RemoteAddr())
			return
		}
		handleInitialUEMessage(ctx, s.gmmDisp, s, conn, env, stream, s.identity, s.admission, s.log)
	case procCodeUplinkNASTransport:
		if s.gmmDisp == nil {
			s.log.Warn("ngap: UplinkNASTransport received but no GMM dispatcher configured",
				"peer", conn.RemoteAddr())
			return
		}
		handleUplinkNASTransport(ctx, s.gmmDisp, s, conn, env, stream, s.log)
	case procCodeInitialContextSetup:
		s.handleInitialContextSetupOutcome(conn, env)
	case procCodeHandoverPreparation:
		s.handleHandoverRequired(ctx, conn, env, stream)
	case procCodeHandoverResourceAllocation:
		s.handleHandoverResourceAllocation(ctx, conn, env, stream)
	case procCodeHandoverNotification:
		s.handleHandoverNotify(ctx, conn, env, stream)
	case procCodeHandoverCancel:
		s.handleHandoverCancel(ctx, conn, env, stream)
	case procCodePathSwitchRequest:
		s.handlePathSwitchRequest(ctx, conn, env, stream)
	case procCodeUplinkRANStatusTransfer:
		s.handleUplinkRANStatusTransfer(ctx, conn, env, stream)
	case procCodeUEContextRelease:
		s.handleUEContextRelease(ctx, conn, env)
	case procCodeUEContextReleaseRequest:
		s.handleUEContextReleaseRequest(ctx, conn, env, stream)
	case procCodePDUSessionResourceSetup:
		s.handlePDUSessionResourceSetupResponse(ctx, conn, env)
	case procCodePDUSessionResourceModify:
		s.handlePDUSessionResourceModifyResponse(ctx, conn, env)
	case procCodeAMFConfigurationUpdate:
		s.handleAMFConfigurationUpdateOutcome(conn, env)
	default:
		s.log.Warn("ngap: no handler for procedureCode",
			"peer", conn.RemoteAddr(),
			"procedureCode", env.ProcedureCode,
			"messageType", env.Type.String())
	}
}

// handleNGSetupAndRemember wraps handleNGSetup so the per-association
// (peer → gNB-ID) map is populated on success. We need a side-effect
// channel that the bare handler doesn't have; the simplest path is
// to inspect the post-write store record by RemoteAddr (no good — we
// don't know the gNB-ID at write time). Instead the handler is
// instrumented to call back into rememberGnb on success via the
// extra parameter; keeps the handler free of Server-type knowledge.
func handleNGSetupAndRemember(ctx context.Context, s *Server, conn IncomingConn, env *wire.Envelope, stream int) {
	handleNGSetup(ctx, s.store, s.currentIdentity(), s.forwardPodAddr(), conn, env, stream, s.log,
		func(globalIDHex string, g *GnbContext) {
			s.rememberGnb(conn.RemoteAddr(), globalIDHex)
			s.rememberGnbConn(conn, stream, g)
			// Offer our other N2 endpoints now that this gNB knows us.
			// Runs AFTER the NG Setup Response is already on the wire,
			// so a failure here cannot affect the setup outcome.
			s.advertiseTNLTo(conn, stream)
		})
}
