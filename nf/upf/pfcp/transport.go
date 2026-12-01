// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// transport.go — PFCP UDP transport with sequence-number correlation
// and T1 retransmit.
//
// Authoritative spec: TS 29.244 v19.5.0 (PDF:
// specs/3gpp/ts_129244v190500p.pdf).
//
//	§6.1    UDP/8805 destination port (verbatim): "PFCP shall use
//	        UDP as transport protocol and the registered UDP port
//	        8805 as the destination port (see clause 7.6)."
//
//	§7.2.2.4.1 Sequence Number (verbatim): "The sequence number
//	        shall be a 24-bit value. Each PFCP entity shall maintain
//	        a counter for the sequence number … and increment it by
//	        one for each new request message."
//
//	§7.6.2  Retransmission timer T1 (verbatim): "A PFCP request
//	        message shall be retransmitted upon the expiry of the
//	        T1 timer if a response has not been received. … The
//	        default value of T1 is 3 seconds and the default number
//	        of retransmissions N1 is 4."
//
// This module owns:
//   - seq allocator per Transport (monotonic, wraps at 24 bits)
//   - pending-request map keyed by seq for response correlation
//   - per-request T1 retransmit up to N1 times (§7.6.2)
//   - one rx goroutine per socket, fan-out via the pending map
//
// Also owned here:
//   - §7.2.2.3 inbound duplicate-request detection: responses are
//     cached by (peer, seq) for the peer's T1×(N1+1) retransmission
//     window; a retransmitted request re-sends the cached response
//     without re-invoking the handler.
//   - §7.2 version handling: a request whose header carries an
//     unsupported PFCP version is answered with a PFCP Version Not
//     Supported Response (message type 11).
//
// NOT handled here:
//
//	TODO(spec: TS 29.244 §7.6.3 Heartbeat procedure) — CP-side
//	  periodic §7.4.2 Heartbeat Request origination + peer-alive
//	  state. (The UP side answers heartbeats and detects CP restart
//	  via the §8.2.65 Recovery Time Stamp at Association Setup —
//	  see handler_heartbeat.go / handler_association.go.)
package pfcp

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	genpfcp "github.com/makemytechnology/mmt-studio-core/codecs/gen/pfcp"
	runtime "github.com/makemytechnology/pfcpgen/pkg/runtime"

	"github.com/makemytechnology/mmt-studio-core/nf/upf/internal/logger"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// Default T1 retransmission cadence + N1 retry count per TS 29.244 §7.6.2.
// Configurable — operators with long-RTT N4 links set T1 higher.
const (
	DefaultT1 = 3 * time.Second
	DefaultN1 = 4
)

// ErrT1Exhausted signals the peer didn't respond after N1
// retransmissions. TS 29.244 §7.6.2: "If no response is received
// after N1 retransmissions, the PFCP entity shall consider the
// request as unanswered and take appropriate action".
var ErrT1Exhausted = errors.New("pfcp transport: T1 retransmit exhausted (§7.6.2)")

// ErrClosed is returned by pending operations when the transport
// is torn down before a response lands.
var ErrClosed = errors.New("pfcp transport: closed")

// EncodedMessage is what a producer hands to the transport.
// MsgType + SEID + IE bytes are assembled into a full PFCP PDU by
// Transport.SendRequest via the §7.2.2.1 header encoder. Sequence
// Number is allocated inside Transport — callers never choose their
// own to avoid seq collisions.
type EncodedMessage struct {
	MsgType uint8
	SEID    uint64 // 0 for node-level messages (§7.2.2.4.2); S flag flips accordingly
	IEs     []byte // payload bytes (what generated msg.Encode() returns)
}

// respCacheKey identifies one answered request per §7.2.2.3 — a
// retransmission carries the same source address + sequence number.
type respCacheKey struct {
	peer string
	seq  uint32
}

// cachedResponse is the full wire PDU of a response already sent,
// plus its expiry.
type cachedResponse struct {
	pdu     []byte
	expires time.Time
}

// pendingRequest tracks one in-flight request awaiting its response.
type pendingRequest struct {
	seq      uint32
	peer     *net.UDPAddr
	pdu      []byte      // full wire bytes, for T1 retransmit
	ch       chan []byte // response payload lands here (single-shot)
	t1       *time.Timer
	attempts int
	deadline time.Time
}

// Transport owns one UDP socket + the sequence-number correlation
// machinery. Safe for concurrent use from multiple goroutines.
// Both client (SMF PfcpBridge) and server (UPF PFCP receiver)
// can wrap a Transport — the direction is just "who calls
// SendRequest vs Handle".
type Transport struct {
	conn *net.UDPConn

	seq atomic.Uint32 // allocator; wraps at 24 bits per §7.2.2.4.1

	mu        sync.Mutex
	requestMu sync.Mutex // One handler mutation / duplicate decision at a time.
	pending   map[uint32]*pendingRequest

	// respCache backs §7.2.2.3 duplicate detection: every response
	// this transport sends is cached by (peer, seq) for the peer's
	// retransmission window, so a retransmitted request (same seq,
	// §7.6.2) gets the SAME response bytes re-sent instead of the
	// handler running twice. Entries expire after respCacheTTL;
	// pruning is amortised into cache writes.
	respCache map[respCacheKey]*cachedResponse

	t1 time.Duration
	n1 int

	closed atomic.Bool
	log    *logger.Logger

	// handler is invoked on every inbound non-response PDU. Set by
	// the consumer (e.g. pfcp.Server wraps Transport for its
	// request-handling side). Optional — nil means drop-with-log.
	handler            func(hdr *runtime.Header, payload []byte, peer *net.UDPAddr)
	headerErrorHandler func(hdr *runtime.Header, err error, peer *net.UDPAddr)
}

// NewTransport binds a UDP socket on addr (pass "" or "0.0.0.0:0"
// for an ephemeral port; "127.0.0.1:8805" for the well-known
// server port on loopback; or the UPF's service IP for real CUPS).
func NewTransport(addr string) (*Transport, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("pfcp transport: resolve %q: %w", addr, err)
	}
	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, fmt.Errorf("pfcp transport: bind %q: %w", addr, err)
	}
	t := &Transport{
		conn:      conn,
		pending:   make(map[uint32]*pendingRequest),
		respCache: make(map[respCacheKey]*cachedResponse),
		t1:        DefaultT1,
		n1:        DefaultN1,
		log:       logger.Get("pfcp.transport"),
	}
	t.seq.Store(0) // §7.2.2.4.1 starts at 0; first alloc yields 1.
	go t.readLoop()
	return t, nil
}

// LocalAddr returns the UDP socket's bound address (useful after
// "0.0.0.0:0" to discover the ephemeral port — typical for client
// transports or integration tests).
func (t *Transport) LocalAddr() *net.UDPAddr {
	if t.conn == nil {
		return nil
	}
	return t.conn.LocalAddr().(*net.UDPAddr)
}

// SetHandler installs the inbound non-response callback. Invoked
// for every message whose type is a Request or unsolicited PDU
// (not correlated to a pending sequence number).
func (t *Transport) SetHandler(h func(*runtime.Header, []byte, *net.UDPAddr)) {
	t.mu.Lock()
	t.handler = h
	t.mu.Unlock()
}

func (t *Transport) setHeaderErrorHandler(h func(*runtime.Header, error, *net.UDPAddr)) {
	t.mu.Lock()
	t.headerErrorHandler = h
	t.mu.Unlock()
}

// SetT1 overrides the retransmission cadence (§7.6.2 default 3s).
// Zero keeps the current value. Values shorter than 1s are rejected
// — accidental tight retry loops stress the correlation map.
func (t *Transport) SetT1(d time.Duration) {
	if d < config.OperatorDuration("PFCP_MINIMUM_T1") {
		return
	}
	t.mu.Lock()
	t.t1 = d
	t.mu.Unlock()
}

// Close tears down the socket. Pending requests unblock with
// ErrClosed. Idempotent.
func (t *Transport) Close() error {
	if !t.closed.CompareAndSwap(false, true) {
		return nil
	}
	err := t.conn.Close()
	t.mu.Lock()
	defer t.mu.Unlock()
	for seq, p := range t.pending {
		if p.t1 != nil {
			p.t1.Stop()
		}
		close(p.ch)
		delete(t.pending, seq)
	}
	return err
}

// allocateSeq returns the next 24-bit sequence number. Wraps at
// 0xFFFFFF per §7.2.2.4.1. Collision with an in-flight request
// under heavy load is a theoretical concern at 16M messages of
// wrap depth — mitigated by the per-request Pending map eviction
// on response + a panic-if-collision defensive check in Send.
func (t *Transport) allocateSeq() uint32 {
	for {
		v := t.seq.Add(1) & 0x00FF_FFFF
		if v != 0 {
			return v
		}
		// wrapped to 0 — skip: 0 is reserved sentinel per §7.2.2.4.1.
	}
}

// SendRequest wraps msg in a PFCP header (§7.2.2.1), sends to
// peer, and blocks until the response arrives OR T1 × N1 expires.
// Returns the response's IE payload bytes (header stripped) on
// success.
//
// §7.6.2 Retransmission rule (verbatim): "the PFCP entity shall
// retransmit a PFCP request message … upon the expiry of the T1
// timer … up to N1 times." Our timer fires every t1; on each fire
// we re-send the same bytes (same Sequence Number — the peer is
// expected to dedup per §7.2.2.3).
func (t *Transport) SendRequest(peer *net.UDPAddr, msg EncodedMessage) ([]byte, error) {
	if t.closed.Load() {
		return nil, ErrClosed
	}
	if peer == nil {
		return nil, errors.New("pfcp transport: nil peer")
	}

	seq := t.allocateSeq()
	hdr := &runtime.Header{
		Version:        1, // TS 29.244 §7.2.2.1: PFCP version 1
		HasSEID:        isSessionMessage(msg.MsgType),
		MessageType:    msg.MsgType,
		SEID:           msg.SEID,
		SequenceNumber: seq,
	}
	// §7.2.2.1: Length excludes the first 4 octets of the basic
	// header. HeaderSize accounts for the SEID-optional portion.
	length := hdr.HeaderSize() - 4 + len(msg.IEs)
	if length > 65535 {
		return nil, runtime.ErrInvalidLength
	}
	hdr.Length = uint16(length)
	pdu := append(hdr.Encode(), msg.IEs...)

	p := &pendingRequest{
		seq:      seq,
		peer:     peer,
		pdu:      pdu,
		ch:       make(chan []byte, 1),
		deadline: time.Now().Add(time.Duration(t.n1+1) * t.t1),
	}

	t.mu.Lock()
	if _, clash := t.pending[seq]; clash {
		t.mu.Unlock()
		return nil, fmt.Errorf("pfcp transport: seq %d collision (wrap under load)", seq)
	}
	// Publish a fully initialized pending request. A loopback response can
	// arrive before WriteToUDP returns; assigning the timer afterward races
	// with response correlation and can leave an unowned retransmit timer.
	p.t1 = time.AfterFunc(t.t1, func() { t.onT1Expiry(seq) })
	t.pending[seq] = p
	t.mu.Unlock()

	if _, err := t.conn.WriteToUDP(pdu, peer); err != nil {
		t.removePending(seq)
		return nil, fmt.Errorf("pfcp transport: send: %w", err)
	}

	select {
	case payload, ok := <-p.ch:
		if !ok {
			return nil, ErrClosed
		}
		return payload, nil
	case <-time.After(time.Until(p.deadline) + config.OperatorDuration("PFCP_DEADLINE_GUARD")):
		t.removePending(seq)
		return nil, ErrT1Exhausted
	}
}

// onT1Expiry fires every t1 while the request is pending. §7.6.2:
// retransmit the same bytes; increment attempt; on attempt == N1,
// let the deadline timer in SendRequest finish failing.
func (t *Transport) onT1Expiry(seq uint32) {
	t.mu.Lock()
	p, ok := t.pending[seq]
	if !ok {
		t.mu.Unlock()
		return
	}
	p.attempts++
	if p.attempts >= t.n1 {
		// No more retransmits; let SendRequest's deadline select
		// hit ErrT1Exhausted.
		t.mu.Unlock()
		return
	}
	pdu := p.pdu
	peer := p.peer
	nextT1 := t.t1
	t.mu.Unlock()

	_, _ = t.conn.WriteToUDP(pdu, peer)
	t.log.Debugf("PFCP T1 retx seq=%d attempt=%d/%d peer=%s (§7.6.2)",
		seq, p.attempts, t.n1, peer)
	p.t1.Reset(nextT1)
}

func (t *Transport) removePending(seq uint32) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if p, ok := t.pending[seq]; ok {
		if p.t1 != nil {
			p.t1.Stop()
		}
		delete(t.pending, seq)
	}
}

// readLoop drains the socket. Every inbound PDU is either:
//   - a response matching a pending request (seq → pending.ch)
//   - an unsolicited PDU (request / report) → Transport.handler
func (t *Transport) readLoop() {
	buf := make([]byte, 65536)
	for {
		if t.closed.Load() {
			return
		}
		n, from, err := t.conn.ReadFromUDP(buf)
		if err != nil {
			if t.closed.Load() {
				return
			}
			t.log.Warnf("pfcp transport: read: %v", err)
			continue
		}
		// Copy — buf is reused on next iteration.
		pdu := make([]byte, n)
		copy(pdu, buf[:n])
		go t.dispatch(pdu, from)
	}
}

// TS 29.244 §7.2.2: session messages carry S=1 even for a zero SEID
// (notably Session Establishment Request and unknown-context responses).
func isSessionMessage(msgType uint8) bool {
	return msgType >= genpfcp.MessageTypeSessionEstablishmentRequest && msgType <= genpfcp.MessageTypeSessionReportResponse
}

func (t *Transport) dispatch(pdu []byte, from *net.UDPAddr) {
	frames, err := runtime.SplitDatagram(pdu)
	if err != nil {
		if errors.Is(err, runtime.ErrInvalidVersion) {
			t.sendVersionNotSupported(pdu, from)
		} else if hdr, _, headerErr := runtime.ParseHeader(pdu); hdr != nil && headerErr != nil {
			t.mu.Lock()
			reject := t.headerErrorHandler
			t.mu.Unlock()
			if reject != nil {
				reject(hdr, headerErr, from)
			}
		}
		t.log.Warnf("pfcp transport: invalid datagram from %s: %v", from, err)
		return
	}
	// Validate the entire FO chain before any handler changes state. A
	// frame is decoded independently with its local FO flag cleared.
	for _, frame := range frames {
		single := append([]byte(nil), frame...)
		single[0] &^= 0x04
		t.dispatchFrame(single, from)
	}
}

func (t *Transport) dispatchFrame(pdu []byte, from *net.UDPAddr) {
	hdr, off, err := runtime.ParseHeader(pdu)
	if err != nil {
		// §7.2: a request whose header indicates a PFCP protocol
		// version we don't support is answered with a PFCP Version
		// Not Supported Response (message type 11) carrying OUR
		// version in the header, so the peer can downgrade.
		if errors.Is(err, runtime.ErrInvalidVersion) {
			t.sendVersionNotSupported(pdu, from)
			return
		}
		t.log.Warnf("pfcp transport: header decode from %s: %v", from, err)
		return
	}
	payload := pdu[off:]

	// Responses → correlation map. The spec doesn't have a
	// request/response bit in the header; disambiguation is by
	// message type (odd = request in §7.2 enumeration, even =
	// response — though that pattern isn't universal). We take
	// the simpler approach: look up the seq in the pending map.
	// If found, it's a response; else it's a new inbound PDU.
	t.mu.Lock()
	p, isResponse := t.pending[hdr.SequenceNumber]
	if isResponse {
		// Sequence numbers alone do not identify a response. An inbound
		// request or another peer must not consume the outstanding request.
		isResponse = p.peer.IP.Equal(from.IP) && p.peer.Port == from.Port &&
			(hdr.MessageType == p.pdu[1]+1 || hdr.MessageType == genpfcp.MessageTypeVersionNotSupportedResponse)
	}
	if isResponse {
		delete(t.pending, hdr.SequenceNumber)
	}
	t.mu.Unlock()

	if isResponse {
		if p.t1 != nil {
			p.t1.Stop()
		}
		p.ch <- payload
		return
	}
	t.requestMu.Lock()
	defer t.requestMu.Unlock()
	t.mu.Lock()
	handler := t.handler
	var dup *cachedResponse
	if c, ok := t.respCache[respCacheKey{from.String(), hdr.SequenceNumber}]; ok && time.Now().Before(c.expires) {
		dup = c
	}
	t.mu.Unlock()
	if dup != nil {
		t.log.Debugf("pfcp transport: duplicate %s seq=%d from %s — re-sending cached response (§7.2.2.3)",
			messageTypeName(hdr.MessageType), hdr.SequenceNumber, from)
		_, _ = t.conn.WriteToUDP(dup.pdu, from)
		return
	}
	if handler != nil {
		handler(hdr, payload, from)
		return
	}
	t.log.Debugf("pfcp transport: unsolicited %s (type=%d) from %s — no handler",
		messageTypeName(hdr.MessageType), hdr.MessageType, from)
}

// sendVersionNotSupported answers a version-mismatched request per
// §7.2. The foreign header's layout beyond octet 1 is unknown, so the
// sequence number is best-effort recovered assuming the v1 field
// positions (S flag in octet 1 bit 1; seq after the optional SEID).
func (t *Transport) sendVersionNotSupported(raw []byte, from *net.UDPAddr) {
	var seq uint32
	if len(raw) >= 8 {
		off := 4
		if raw[0]&0x01 != 0 { // S flag — 8-octet SEID present
			off += 8
		}
		if len(raw) >= off+3 {
			seq = uint32(raw[off])<<16 | uint32(raw[off+1])<<8 | uint32(raw[off+2])
		}
	}
	hdr := &runtime.Header{
		Version:        1,
		MessageType:    genpfcp.MessageTypeVersionNotSupportedResponse,
		SequenceNumber: seq,
	}
	hdr.Length = uint16(hdr.HeaderSize() - 4)
	if _, err := t.conn.WriteToUDP(hdr.Encode(), from); err != nil {
		t.log.Warnf("pfcp transport: send Version Not Supported Response to %s: %v", from, err)
		return
	}
	t.log.Infof("pfcp transport: answered unsupported PFCP version from %s with Version Not Supported Response (§7.2)", from)
}

// SendResponse writes a response PDU — the sequence number and
// SEID are echoed from the request. Used by server handlers after
// they've processed a request. The wire bytes are cached by
// (peer, seq) for the peer's retransmission window so §7.2.2.3
// duplicate requests get the identical response re-sent.
func (t *Transport) SendResponse(peer *net.UDPAddr, msgType uint8,
	seid uint64, seq uint32, payload []byte) error {
	if t.closed.Load() {
		return ErrClosed
	}
	hdr := &runtime.Header{
		Version:        1,
		HasSEID:        isSessionMessage(msgType),
		MessageType:    msgType,
		SEID:           seid,
		SequenceNumber: seq,
	}
	length := hdr.HeaderSize() - 4 + len(payload)
	if length > 65535 || seq > 0xFFFFFF {
		return runtime.ErrInvalidLength
	}
	hdr.Length = uint16(length)
	pdu := append(hdr.Encode(), payload...)

	// Cache for §7.2.2.3 dedup. Window = the peer's worst-case
	// retransmission span T1×(N1+1); prune expired entries lazily on
	// write so the map stays bounded without a sweeper goroutine.
	now := time.Now()
	t.mu.Lock()
	if len(t.respCache) > 4096 {
		for k, c := range t.respCache {
			if now.After(c.expires) {
				delete(t.respCache, k)
			}
		}
	}
	t.respCache[respCacheKey{peer.String(), seq}] = &cachedResponse{
		pdu:     pdu,
		expires: now.Add(time.Duration(t.n1+1) * t.t1),
	}
	t.mu.Unlock()

	_, err := t.conn.WriteToUDP(pdu, peer)
	return err
}

// messageTypeName mirrors the minimal table in messages.go for log
// output; kept local to avoid a dependency inversion (transport
// shouldn't need to know about every message type).
func messageTypeName(t uint8) string {
	switch t {
	case genpfcp.MessageTypeHeartbeatRequest:
		return "HeartbeatReq"
	case genpfcp.MessageTypeHeartbeatResponse:
		return "HeartbeatResp"
	case genpfcp.MessageTypeAssociationSetupRequest:
		return "AssocSetupReq"
	case genpfcp.MessageTypeAssociationSetupResponse:
		return "AssocSetupResp"
	case genpfcp.MessageTypeSessionEstablishmentRequest:
		return "SessEstabReq"
	case genpfcp.MessageTypeSessionEstablishmentResponse:
		return "SessEstabResp"
	case genpfcp.MessageTypeSessionModificationRequest:
		return "SessModReq"
	case genpfcp.MessageTypeSessionModificationResponse:
		return "SessModResp"
	case genpfcp.MessageTypeSessionDeletionRequest:
		return "SessDelReq"
	case genpfcp.MessageTypeSessionDeletionResponse:
		return "SessDelResp"
	case genpfcp.MessageTypeSessionReportRequest:
		return "SessReportReq"
	case genpfcp.MessageTypeSessionReportResponse:
		return "SessReportResp"
	}
	return fmt.Sprintf("type=%d", t)
}
