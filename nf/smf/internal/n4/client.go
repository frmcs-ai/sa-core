// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package n4 is the SMF's PFCP client for the N4 reference point
// (TS 29.244). It owns the UDP endpoint toward the UPF, the PFCP
// association (TS 29.244 §6.2.6), and the per-session establishment
// / modification / deletion procedures (§7.5.2, §7.5.4, §7.5.8).
//
// Statelessness boundary (implementation-plan principle 4): the UPF
// is stateful by nature; the SMF holds the authoritative session
// state (in UDSF) and can re-drive N4 from it. This client keeps
// only the transport socket and in-flight request bookkeeping in
// memory — both reconstructible on pod restart.
package n4

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	pfcp "github.com/makemytechnology/mmt-studio-core/codecs/gen/pfcp"
	"github.com/makemytechnology/pfcpgen/pkg/runtime"

	"github.com/makemytechnology/mmt-studio-core/infra/timers"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/startup"
)

// ErrNotStarted is returned by session operations before Start.
var ErrNotStarted = errors.New("n4: not started")

// Config wires the client.
type Config struct {
	// UPFAddr is the UPF's N4 endpoint, host:port (PFCP port 8805).
	UPFAddr string
	// NodeID is this SMF's node identity in PFCP messages. IPv4
	// dotted-quad or FQDN.
	NodeID string
	// RequestTimeout is retained for config compatibility.
	//
	// Deprecated: superseded by the TS 29.244 §6.4 retransmission
	// loop (RetransmitInterval / MaxRetries below); no longer read.
	RequestTimeout time.Duration
	// RetransmitInterval is timer T1 of TS 29.244 §6.4 — how long to
	// wait for a response before retransmitting the request with the
	// same sequence number. Zero means timers.TPFCPRetransmit.
	RetransmitInterval time.Duration
	// MaxRetries is counter N1 of TS 29.244 §6.4 — how many
	// retransmissions to attempt after the initial send. Zero means
	// timers.NPFCPRetries.
	MaxRetries int
	// ComponentName overrides the lifecycle component name (default
	// "n4-pfcp"). Required when several clients — the anchor plus the
	// per-DNAI local PSAs of ULCL — register on one lifecycle manager,
	// whose names must be unique.
	ComponentName string
	Logger        *slog.Logger
}

// Validate the config.
func (c Config) Validate() error {
	if c.UPFAddr == "" {
		return errors.New("n4: UPFAddr required")
	}
	if c.NodeID == "" {
		return errors.New("n4: NodeID required")
	}
	return nil
}

// EstablishResult carries what the UPF answered to session
// establishment: its F-SEID and the N3 F-TEID it chose for uplink
// (TS 29.244 §7.5.3: UP F-SEID + Created PDR).
type EstablishResult struct {
	UPSEID uint64
	N3TEID uint32
	N3Addr netip.Addr
	// QERID is the session-level QER installed for Session-AMBR
	// enforcement (TS 29.244 §7.5.2.5), 0 when no QER was signalled
	// (no AMBR in the params — legacy shape).
	QERID uint32
}

// SessionQERID is the QER ID of the session-level QER carrying the
// Session-AMBR. Per TS 29.244 §7.5.2.5 (Table 7.5.2.5-1, MBR): for
// 5GC the MBR "may be set to the value of the Session-AMBR, for a QER
// that is referenced by all the PDRs of the non-GBR QoS flows of a
// PDU session" — one well-known ID suffices because slice 1 sessions
// carry only non-GBR default-QoS-flow PDRs.
const SessionQERID = 1

// EstablishParams carries everything EstablishSession needs to build
// the TS 29.244 §7.5.2 Session Establishment Request.
type EstablishParams struct {
	CPSEID       uint64
	SUPI         string
	PDUSessionID int
	UEIP         netip.Addr
	DNN          string
	// DefaultQFI is the configured default-flow identity. It is copied
	// into both default PDRs and their QER so the UPF can validate UL QFI
	// and stamp the same QFI on DL N3 encapsulation.
	DefaultQFI uint8

	// AmbrULKbps / AmbrDLKbps is the authorized Session-AMBR in
	// kilobits per second — the unit of the MBR IE (TS 29.244 §8.2.8:
	// "The UL/DL MBR fields shall be encoded as kilobits per second").
	// Both zero ⇒ no Create QER is signalled and the PDRs carry no
	// QER ID (byte-identical to the pre-QER request shape).
	AmbrULKbps uint64
	AmbrDLKbps uint64

	// N3TEID / N3Addr, when set, switch the uplink PDR's PDI F-TEID
	// from CHOOSE (CH=1 — UP-function allocation, §5.8.2) to a
	// CP-provided F-TEID carrying this exact TEID. Used by the
	// association-recovery path to re-create a session on a restarted
	// UPF with the SAME N3 tunnel endpoint the gNB already targets.
	N3TEID uint32
	N3Addr netip.Addr

	// Flows are the dedicated QoS flows to install with the session —
	// per-flow PDR pairs + QER appended to the establishment request
	// (TS 29.244 §7.5.2.2/§7.5.2.5). Empty keeps the request
	// byte-identical to the single-flow legacy shape. Used at
	// establishment when the initial PCF decision already carries PCC
	// rules, and by the association-recovery path to re-create every
	// dedicated flow the UDSF-held SM context records.
	Flows []QoSFlowParams
}

// QoSFlowParams is one dedicated QoS flow at the N4 level: the SDF
// filters + QFI keying the per-flow PDR pair (TS 29.244 §7.5.2.2 PDI
// with SDF Filter §8.2.5 + QFI) and the per-flow QER (§7.5.2.5) with
// MBR/GBR from the referenced QosData (TS 29.512 §5.6.2.8).
//
// The per-flow PDRs deliberately carry NO F-TEID / UE IP Address in
// the PDI: the session's demux keys (N3 TEID, UE IPv4) were installed
// by the establishment-time default PDRs, and repeating them here
// would make a later Remove PDR (flow release) tear the shared
// reverse-map keys out from under the default flow. Classification
// inside the session is by SDF filter + precedence (+ QFI on UL).
type QoSFlowParams struct {
	QFI        uint8
	ULPDRID    uint16
	DLPDRID    uint16
	QERID      uint32
	Precedence uint32
	// ULFlowDescs / DLFlowDescs are IPFilterRule flow descriptions in
	// the orientation of the packets they match (UL: from UE-side to
	// remote; DL: from remote to UE-side) — the UPF classifier matches
	// the literal src/dst of each direction's traffic.
	ULFlowDescs []string
	DLFlowDescs []string
	// Per-flow MBR/GBR in kilobits per second (§8.2.8/§8.2.9). GBR
	// zero ⇒ non-GBR flow, no GBR IE signalled.
	MBRULKbps uint64
	MBRDLKbps uint64
	GBRULKbps uint64
	GBRDLKbps uint64
}

// flowCreatePDRs renders the per-flow UL/DL Create PDR pair.
func flowCreatePDRs(f QoSFlowParams, dnn string) []pfcp.CreatePDR {
	qerRef := []pfcp.QERID{{Value: f.QERID}}
	qfi := []pfcp.QFI{{Value: f.QFI}}
	ulSDF := make([]pfcp.SDFFilter, 0, len(f.ULFlowDescs))
	for _, d := range f.ULFlowDescs {
		ulSDF = append(ulSDF, pfcp.SDFFilter{FlowDescription: d})
	}
	dlSDF := make([]pfcp.SDFFilter, 0, len(f.DLFlowDescs))
	for _, d := range f.DLFlowDescs {
		dlSDF = append(dlSDF, pfcp.SDFFilter{FlowDescription: d})
	}
	return []pfcp.CreatePDR{
		{
			PDRID:      pfcp.PacketDetectionRuleID{Value: f.ULPDRID},
			Precedence: pfcp.Precedence{Value: f.Precedence},
			PDI: pfcp.PDI{
				SourceInterface: pfcp.SourceInterface{Value: pfcp.SourceInterfaceAccess},
				NetworkInstance: &pfcp.NetworkInstance{Value: []byte(dnn)},
				SDFFilter:       ulSDF,
				QFI:             qfi,
			},
			OuterHeaderRemoval: &pfcp.OuterHeaderRemoval{Value: []byte{0}}, // GTP-U/UDP/IPv4
			FARID:              &pfcp.FARID{Value: 1},                      // session UL FAR (forward to CORE)
			QERID:              qerRef,
		},
		{
			PDRID:      pfcp.PacketDetectionRuleID{Value: f.DLPDRID},
			Precedence: pfcp.Precedence{Value: f.Precedence},
			PDI: pfcp.PDI{
				SourceInterface: pfcp.SourceInterface{Value: pfcp.SourceInterfaceCore},
				NetworkInstance: &pfcp.NetworkInstance{Value: []byte(dnn)},
				SDFFilter:       dlSDF,
				// QFI on the DL PDR keys the GTP-U PDU Session
				// Container the UP function stamps on DL encap
				// (TS 38.415 §5.5.2.1 via TS 29.281 §5.2.1 extension
				// header) — the UPF dataplane reads matched_pdr->qfi.
				QFI: qfi,
			},
			FARID: &pfcp.FARID{Value: 2}, // session DL FAR (gNB tunnel / buffer state)
			QERID: qerRef,
		},
	}
}

// flowCreateQER renders the per-flow QER (TS 29.244 §7.5.2.5): gates
// open, MBR = QosData maxbr, GBR = QosData gbr for GBR flows.
func flowCreateQER(f QoSFlowParams) pfcp.CreateQER {
	q := pfcp.CreateQER{
		QERID:      pfcp.QERID{Value: f.QERID},
		GateStatus: pfcp.GateStatus{ULGate: pfcp.GateStatusUlOpen, DLGate: pfcp.GateStatusDlOpen},
		QFI:        &pfcp.QFI{Value: f.QFI},
	}
	if f.MBRULKbps > 0 || f.MBRDLKbps > 0 {
		q.MBR = &pfcp.MBR{UL: f.MBRULKbps, DL: f.MBRDLKbps} // §8.2.8 — kbps
	}
	if f.GBRULKbps > 0 || f.GBRDLKbps > 0 {
		q.GBR = &pfcp.GBR{UL: f.GBRULKbps, DL: f.GBRDLKbps} // §8.2.9 — kbps
	}
	return q
}

// Client is the lifecycle.Component owning the N4 association.
type Client struct {
	cfg    Config
	logger *slog.Logger
	// recovery is this CP function's Recovery Time Stamp
	// (TS 29.244 §7.4.2, seconds since the NTP epoch 1900-01-01).
	recovery uint32

	mu      sync.Mutex
	conn    *net.UDPConn
	started bool
	stopped bool
	assocUp bool
	// peerRecovery is the UPF's last-seen Recovery Time Stamp
	// (TS 29.244 §8.2.65 — "the UTC time when the PFCP entity
	// started"), read from the Association Setup Response and every
	// Heartbeat Response (§7.4.2.2 carries it as a mandatory IE). A
	// changed value means the UPF restarted and lost its PFCP
	// sessions; the heartbeat supervisor compares this against its
	// durable copy and drives the restoration.
	peerRecovery uint32
	seq          uint32
	pending      map[uint32]chan []byte
	done         chan struct{}

	// reportHandler serves UPF-initiated PFCP Session Report Requests
	// (TS 29.244 §7.5.8) arriving on this client's socket — the UPF
	// addresses the CP function at the source address of the CP's own
	// requests, which is exactly this dialed UDP endpoint. Late-bound
	// via SetSessionReportHandler (the SBI handlers are built after
	// the N4 client); nil answers cause 64 (request rejected).
	reportHandler SessionReportHandler
}

// Pending returns the number of PFCP requests currently awaiting a
// response — the outstanding window over N4. Cheap and non-blocking;
// the SMF registers it as a saturation queue source so a UPF that
// stops answering shows up as depth here before anything times out.
func (c *Client) Pending() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.pending)
}

// SessionReportHandler processes one PFCP Session Report Request
// (TS 29.244 §7.5.8) and returns the SEID + cause for the Session
// Report Response (§7.5.9). respSEID per §7.2.2.4.2: "the destination
// SEID value shall be set to the SEID received in the F-SEID IE" —
// the UP F-SEID of the reporting session when the CP can resolve it,
// the echoed header SEID otherwise.
type SessionReportHandler func(ctx context.Context, req *pfcp.SessionReportRequest) (respSEID uint64, cause uint8)

// SetSessionReportHandler wires the report sink after construction —
// same set-once late-binding convention as the AMF's SetPager.
func (c *Client) SetSessionReportHandler(h SessionReportHandler) {
	c.mu.Lock()
	c.reportHandler = h
	c.mu.Unlock()
}

// New builds an unconnected client.
func New(cfg Config) (*Client, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.RetransmitInterval <= 0 {
		cfg.RetransmitInterval = timers.TPFCPRetransmit
	}
	if cfg.MaxRetries <= 0 {
		cfg.MaxRetries = timers.NPFCPRetries
	}
	// NTP-era seconds: Unix epoch offset 2208988800.
	return &Client{
		cfg:      cfg,
		logger:   cfg.Logger,
		recovery: uint32(time.Now().Unix() + 2208988800),
		pending:  map[uint32]chan []byte{},
		done:     make(chan struct{}),
	}, nil
}

// Name implements lifecycle.Component.
func (c *Client) Name() string {
	if c.cfg.ComponentName != "" {
		return c.cfg.ComponentName
	}
	return "n4-pfcp"
}

// Start dials the UPF and runs the PFCP Association Setup procedure
// (TS 29.244 §6.2.6.2), retrying with bounded backoff so a UPF pod
// that is still starting doesn't crash-loop the SMF.
func (c *Client) Start(ctx context.Context) error {
	c.mu.Lock()
	if c.started {
		c.mu.Unlock()
		return errors.New("n4: Start called twice")
	}
	raddr, err := net.ResolveUDPAddr("udp", c.cfg.UPFAddr)
	if err != nil {
		c.mu.Unlock()
		return fmt.Errorf("n4: resolve UPF addr %q: %w", c.cfg.UPFAddr, err)
	}
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		c.mu.Unlock()
		return fmt.Errorf("n4: dial UPF %q: %w", c.cfg.UPFAddr, err)
	}
	c.conn = conn
	c.started = true
	c.mu.Unlock()

	go c.readLoop()

	err = startup.RetryStart(ctx, "n4-pfcp", func(rctx context.Context) error {
		return c.setupAssociation(rctx)
	}, config.OperatorDuration("SBI_CLIENT_START_RETRY_INTERVAL"),
		config.OperatorDuration("SBI_CLIENT_START_RETRY_TIMEOUT"), c.logger)
	if err != nil {
		// A failed Start must leave the client exactly as New() did so
		// the lifecycle manager's StartRetryFor loop (and the SMF's UPF
		// fleet refresh) can call Start again. Otherwise the socket and
		// reader stay alive with `started` set, and every retry fails
		// with "Start called twice" — which is how a UPF pod that was
		// merely slower to come up crash-looped the SMF at cold start.
		c.rollbackStart()
		return err
	}
	return nil
}

// rollbackStart undoes the socket/reader half of a Start whose PFCP
// association never came up, returning the client to the not-started
// state so Start can be retried.
func (c *Client) rollbackStart() {
	c.mu.Lock()
	conn := c.conn
	c.stopped = true // silences the reader's error log on the close
	c.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
	<-c.done
	c.mu.Lock()
	c.conn = nil
	c.started = false
	c.stopped = false
	c.assocUp = false
	c.done = make(chan struct{})
	c.mu.Unlock()
}

// Stop closes the socket and unblocks the reader. The lock is
// released before waiting on c.done: readLoop re-acquires c.mu when
// its Read unblocks, so holding the lock across the wait would
// deadlock (Stop holds mu waiting for done; readLoop waits for mu to
// close done).
func (c *Client) Stop(_ context.Context) error {
	c.mu.Lock()
	if !c.started || c.stopped {
		c.mu.Unlock()
		return nil
	}
	c.stopped = true
	conn := c.conn
	c.mu.Unlock()

	_ = conn.Close()
	<-c.done
	return nil
}

// Check probes the UPF with a PFCP Heartbeat (TS 29.244 §6.2.2).
func (c *Client) Check(ctx context.Context) error {
	req := &pfcp.HeartbeatRequest{
		RecoveryTimeStamp: pfcp.RecoveryTimeStamp{Value: c.recovery},
	}
	raw, err := req.Encode()
	if err != nil {
		return fmt.Errorf("n4: encode heartbeat: %w", err)
	}
	resp, err := c.exchange(ctx, raw, extractSeq(raw))
	if err != nil {
		return err
	}
	hb, ok := resp.(*pfcp.HeartbeatResponse)
	if !ok {
		return fmt.Errorf("n4: heartbeat: unexpected response %T", resp)
	}
	// §7.4.2.2: the Heartbeat Response carries the peer's Recovery
	// Time Stamp as a mandatory IE — record it so the supervisor can
	// detect a UPF restart (§8.2.65: the value is the peer's start
	// time; it changes if and only if the peer restarted).
	if hb.RecoveryTimeStamp.Value != 0 {
		c.mu.Lock()
		c.peerRecovery = hb.RecoveryTimeStamp.Value
		c.mu.Unlock()
	}
	return nil
}

// PeerRecoveryTimeStamp returns the UPF's most recently observed
// Recovery Time Stamp (TS 29.244 §8.2.65), 0 before the first
// Association Setup Response / Heartbeat Response arrived.
func (c *Client) PeerRecoveryTimeStamp() uint32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.peerRecovery
}

// AssociationUp reports whether the PFCP association with the UPF is
// currently considered alive. Set by setupAssociation, cleared by
// MarkAssociationDown when heartbeat supervision (TS 29.244 §6.2.2)
// exhausts its retransmissions.
func (c *Client) AssociationUp() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.assocUp
}

// MarkAssociationDown declares the PFCP association lost. The client
// keeps its socket — session operations will keep failing against a
// dead peer anyway — and the heartbeat supervisor re-runs the
// Association Setup procedure (TS 29.244 §6.2.6) via Reassociate on
// its next fire.
func (c *Client) MarkAssociationDown() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.assocUp = false
}

// Reassociate re-runs the PFCP Association Setup procedure
// (TS 29.244 §6.2.6.2) after the association was declared down.
func (c *Client) Reassociate(ctx context.Context) error {
	return c.setupAssociation(ctx)
}

// nodeID renders the configured node identity.
func (c *Client) nodeID() runtime.NodeID {
	if ip := net.ParseIP(c.cfg.NodeID); ip != nil && ip.To4() != nil {
		return runtime.NodeID{Type: 0, IPv4: ip.To4()}
	}
	return runtime.NodeID{Type: 2, FQDN: c.cfg.NodeID}
}

// cpFSEID renders this SMF's F-SEID for a session. The IPv4 falls
// back to 127.0.0.1 when NodeID is an FQDN — the UPF addresses the
// CP by node, the F-SEID address is informational for slice 1.
func (c *Client) cpFSEID(seid uint64) runtime.FSEID {
	ip := net.ParseIP(c.cfg.NodeID)
	if ip == nil || ip.To4() == nil {
		ip = net.IPv4(127, 0, 0, 1)
	}
	return runtime.FSEID{SEID: seid, IPv4: ip.To4()}
}

// setupAssociation runs PFCP Association Setup (TS 29.244 §6.2.6.2).
func (c *Client) setupAssociation(ctx context.Context) error {
	req := &pfcp.AssociationSetupRequest{
		SequenceNumber:    c.nextSeq(),
		NodeID:            c.nodeID(),
		RecoveryTimeStamp: pfcp.RecoveryTimeStamp{Value: c.recovery},
	}
	raw, err := req.Encode()
	if err != nil {
		return fmt.Errorf("n4: encode association setup: %w", err)
	}
	resp, err := c.exchange(ctx, raw, req.SequenceNumber)
	if err != nil {
		return err
	}
	ar, ok := resp.(*pfcp.AssociationSetupResponse)
	if !ok {
		return fmt.Errorf("n4: association setup: unexpected response %T", resp)
	}
	if ar.Cause.Value != pfcp.CauseRequestAccepted {
		return fmt.Errorf("n4: association setup rejected: cause %d", ar.Cause.Value)
	}
	c.mu.Lock()
	c.assocUp = true
	// §7.4.4.2: the Association Setup Response carries the UP
	// function's Recovery Time Stamp (§8.2.65) — first observation
	// of the peer's start time.
	if ar.RecoveryTimeStamp.Value != 0 {
		c.peerRecovery = ar.RecoveryTimeStamp.Value
	}
	c.mu.Unlock()
	c.logger.Info("n4: PFCP association established", "upf", c.cfg.UPFAddr)
	return nil
}

// EstablishSession installs the session's PDRs/FARs/QER on the UPF
// (TS 29.244 §7.5.2 Session Establishment Request):
//
//   - PDR 1 uplink:  ACCESS + F-TEID with CHOOSE (the UPF allocates
//     the N3 tunnel endpoint, §5.8.2 F-TEID allocation in the UP
//     function) — or the CP-provided F-TEID from p.N3TEID on the
//     recovery path — outer header removal, FAR 1 forwards to CORE.
//   - PDR 2 downlink: CORE + UE IP address (destination), FAR 2
//     buffers until the gNB tunnel is known (ActivateDownlink).
//   - QER 1 (when the params carry a Session-AMBR): §7.5.2.5 Create
//     QER with the MBR set to the Session-AMBR, referenced by both
//     PDRs — Table 7.5.2.5-1: "the Session-AMBR, for a QER that is
//     referenced by all the PDRs of the non-GBR QoS flows of a PDU
//     session". Gates open both directions (§8.2.7 Gate Status).
func (c *Client) EstablishSession(ctx context.Context, p EstablishParams) (EstablishResult, error) {
	if p.DefaultQFI < 1 || p.DefaultQFI > 63 {
		return EstablishResult{}, fmt.Errorf("n4: default QFI must be configured in 1..63")
	}
	ip4 := p.UEIP.As4()
	defaultQFI := []pfcp.QFI{{Value: p.DefaultQFI}}

	// Uplink PDI F-TEID: CH=1 (UP-function allocation) normally;
	// the exact previous TEID on the recovery path so the gNB's
	// uplink tunnel keeps working across the UPF restart.
	ulFTEID := &pfcp.FTEID{CH: true}
	if p.N3TEID != 0 {
		f := &pfcp.FTEID{TEID: p.N3TEID}
		if p.N3Addr.Is4() {
			n3 := p.N3Addr.As4()
			f.IPv4 = net.IP(n3[:])
		}
		ulFTEID = f
	}

	// Session-level QER (Session-AMBR). QER IDs on the PDRs and the
	// Create QER IE are emitted together or not at all, keeping the
	// no-AMBR request byte-identical to the legacy shape.
	var qerRef []pfcp.QERID
	var createQER []pfcp.CreateQER
	qerID := uint32(0)
	if p.AmbrULKbps > 0 || p.AmbrDLKbps > 0 {
		qerID = SessionQERID
		qerRef = []pfcp.QERID{{Value: qerID}}
		createQER = []pfcp.CreateQER{{
			QERID: pfcp.QERID{Value: qerID},
			QFI:   &pfcp.QFI{Value: p.DefaultQFI},
			// §8.2.7 Gate Status: UL/DL OPEN (0) — the QER exists for
			// rate enforcement, not gating.
			GateStatus: pfcp.GateStatus{ULGate: pfcp.GateStatusUlOpen, DLGate: pfcp.GateStatusDlOpen},
			// §8.2.8 MBR — kilobits per second.
			MBR: &pfcp.MBR{UL: p.AmbrULKbps, DL: p.AmbrDLKbps},
		}}
	}

	req := &pfcp.SessionEstablishmentRequest{
		SEID:           0, // establishment addresses the UPF node, not a session yet
		SequenceNumber: c.nextSeq(),
		NodeID:         c.nodeID(),
		CPFSEID:        c.cpFSEID(p.CPSEID),
		// §8.2.142 User ID — identifies the subscriber + PDU session so
		// the UP function keys its session table on (IMSI, PDU session
		// id). SUPI carries the bare IMSI digits (the UPF's C session
		// table stores a 15-digit IMSI); NAI carries the PDU session id
		// as decimal text.
		UserID: &pfcp.UserID{
			SUPI: imsiDigits(p.SUPI),
			NAI:  strconv.Itoa(p.PDUSessionID),
		},
		CreatePDR: []pfcp.CreatePDR{
			{
				PDRID:      pfcp.PacketDetectionRuleID{Value: 1},
				Precedence: pfcp.Precedence{Value: 255},
				PDI: pfcp.PDI{
					SourceInterface: pfcp.SourceInterface{Value: pfcp.SourceInterfaceAccess},
					FTEID:           ulFTEID,
					NetworkInstance: &pfcp.NetworkInstance{Value: []byte(p.DNN)},
					QFI:             defaultQFI,
				},
				OuterHeaderRemoval: &pfcp.OuterHeaderRemoval{Value: []byte{0}}, // GTP-U/UDP/IPv4
				FARID:              &pfcp.FARID{Value: 1},
				QERID:              qerRef,
			},
			{
				PDRID:      pfcp.PacketDetectionRuleID{Value: 2},
				Precedence: pfcp.Precedence{Value: 255},
				PDI: pfcp.PDI{
					SourceInterface: pfcp.SourceInterface{Value: pfcp.SourceInterfaceCore},
					UEIPAddress: []pfcp.UEIPAddress{{
						IPv4:                net.IP(ip4[:]),
						SourceOrDestination: true, // destination = downlink
					}},
					NetworkInstance: &pfcp.NetworkInstance{Value: []byte(p.DNN)},
					QFI:             defaultQFI,
				},
				FARID: &pfcp.FARID{Value: 2},
				QERID: qerRef,
			},
		},
		CreateFAR: []pfcp.CreateFAR{
			{
				FARID:       pfcp.FARID{Value: 1},
				ApplyAction: pfcp.ApplyAction{FORW: 1},
				ForwardingParameters: &pfcp.ForwardingParameters{
					DestinationInterface: pfcp.DestinationInterface{Value: pfcp.DestinationInterfaceCore},
				},
			},
			{
				// Downlink buffers until ActivateDownlink installs the
				// gNB tunnel (TS 29.244 §5.2.3 Apply Action).
				FARID:       pfcp.FARID{Value: 2},
				ApplyAction: pfcp.ApplyAction{BUFF: 1},
			},
		},
		CreateQER: createQER,
		PDNType:   &pfcp.PDNType{Value: pfcp.PDNTypeIpv4},
		APNDNN:    &pfcp.APNDNN{Value: p.DNN},
	}

	// Dedicated QoS flows riding the establishment (initial decision
	// already carries PCC rules, or association recovery re-creating
	// the flows a restarted UPF lost). Appended after the default
	// PDRs/FARs/QER so an empty p.Flows leaves the request
	// byte-identical to the legacy shape.
	for _, f := range p.Flows {
		req.CreatePDR = append(req.CreatePDR, flowCreatePDRs(f, p.DNN)...)
		req.CreateQER = append(req.CreateQER, flowCreateQER(f))
	}
	raw, err := req.Encode()
	if err != nil {
		return EstablishResult{}, fmt.Errorf("n4: encode session establishment: %w", err)
	}
	resp, err := c.exchange(ctx, raw, req.SequenceNumber)
	if err != nil {
		return EstablishResult{}, err
	}
	er, ok := resp.(*pfcp.SessionEstablishmentResponse)
	if !ok {
		return EstablishResult{}, fmt.Errorf("n4: session establishment: unexpected response %T", resp)
	}
	if er.Cause.Value != pfcp.CauseRequestAccepted {
		return EstablishResult{}, fmt.Errorf("n4: session establishment rejected: cause %d", er.Cause.Value)
	}
	out := EstablishResult{QERID: qerID}
	if er.UPFSEID != nil {
		out.UPSEID = er.UPFSEID.SEID
	}
	for _, cp := range er.CreatedPDR {
		if cp.PDRID.Value == 1 && cp.FTEID != nil {
			out.N3TEID = cp.FTEID.TEID
			if v4 := cp.FTEID.IPv4.To4(); v4 != nil {
				out.N3Addr = netip.AddrFrom4([4]byte(v4))
			}
		}
	}
	if out.N3TEID == 0 && p.N3TEID != 0 {
		// CP-provided F-TEID (CH=0): §7.5.3.2 returns Created PDR
		// with an F-TEID only when the UP function allocated it —
		// the tunnel endpoint is the one we asked for.
		out.N3TEID, out.N3Addr = p.N3TEID, p.N3Addr
	}
	if out.N3TEID == 0 {
		return EstablishResult{}, fmt.Errorf("n4: session establishment: UPF returned no N3 F-TEID in Created PDR")
	}
	return out, nil
}

// UpdateSessionAMBR pushes a modified Session-AMBR to the UP function
// via N4 Session Modification with an Update QER (TS 29.244 §7.5.4.5)
// on the session-level QER: only the MBR IE is included — per
// Table 7.5.4.5-1 NOTE 1 "The IEs which do not need to be modified
// shall not be included in the Update QER IE."
func (c *Client) UpdateSessionAMBR(ctx context.Context, upSEID uint64, qerID uint32, ambrULKbps, ambrDLKbps uint64) error {
	req := &pfcp.SessionModificationRequest{
		SEID:           upSEID,
		SequenceNumber: c.nextSeq(),
		UpdateQER: []pfcp.UpdateQER{{
			QERID: pfcp.QERID{Value: qerID},
			MBR:   &pfcp.MBR{UL: ambrULKbps, DL: ambrDLKbps}, // §8.2.8 — kbps
		}},
	}
	raw, err := req.Encode()
	if err != nil {
		return fmt.Errorf("n4: encode session modification (update QER): %w", err)
	}
	resp, err := c.exchange(ctx, raw, req.SequenceNumber)
	if err != nil {
		return err
	}
	mr, ok := resp.(*pfcp.SessionModificationResponse)
	if !ok {
		return fmt.Errorf("n4: session modification (update QER): unexpected response %T", resp)
	}
	if mr.Cause.Value != pfcp.CauseRequestAccepted {
		return fmt.Errorf("n4: session modification (update QER) rejected: cause %d", mr.Cause.Value)
	}
	return nil
}

// CreateQoSFlows installs dedicated QoS flows on an established
// session via N4 Session Modification with Create PDR / Create QER
// IEs (TS 29.244 §7.5.4.2: Create-* IEs are legal in a Modification
// Request for rules added after Establishment). One request carries
// every flow: per flow an UL/DL PDR pair with SDF Filter (§8.2.5) +
// QFI and a per-flow QER (§7.5.2.5) with MBR/GBR.
func (c *Client) CreateQoSFlows(ctx context.Context, upSEID uint64, dnn string, flows []QoSFlowParams) error {
	if len(flows) == 0 {
		return nil
	}
	req := &pfcp.SessionModificationRequest{
		SEID:           upSEID,
		SequenceNumber: c.nextSeq(),
	}
	for _, f := range flows {
		req.CreatePDR = append(req.CreatePDR, flowCreatePDRs(f, dnn)...)
		req.CreateQER = append(req.CreateQER, flowCreateQER(f))
	}
	raw, err := req.Encode()
	if err != nil {
		return fmt.Errorf("n4: encode session modification (create flows): %w", err)
	}
	resp, err := c.exchange(ctx, raw, req.SequenceNumber)
	if err != nil {
		return err
	}
	mr, ok := resp.(*pfcp.SessionModificationResponse)
	if !ok {
		return fmt.Errorf("n4: session modification (create flows): unexpected response %T", resp)
	}
	if mr.Cause.Value != pfcp.CauseRequestAccepted {
		return fmt.Errorf("n4: session modification (create flows) rejected: cause %d", mr.Cause.Value)
	}
	return nil
}

// ReleaseQoSFlows tears dedicated QoS flows down via N4 Session
// Modification with Remove PDR (TS 29.244 §7.5.4.6) + Remove QER
// (§7.5.4.9) — one request for every flow being released. The
// session's default PDRs/FARs/QER are untouched.
func (c *Client) ReleaseQoSFlows(ctx context.Context, upSEID uint64, flows []QoSFlowParams) error {
	if len(flows) == 0 {
		return nil
	}
	req := &pfcp.SessionModificationRequest{
		SEID:           upSEID,
		SequenceNumber: c.nextSeq(),
	}
	for _, f := range flows {
		req.RemovePDR = append(req.RemovePDR,
			pfcp.RemovePDR{PDRID: pfcp.PacketDetectionRuleID{Value: f.ULPDRID}},
			pfcp.RemovePDR{PDRID: pfcp.PacketDetectionRuleID{Value: f.DLPDRID}})
		req.RemoveQER = append(req.RemoveQER,
			pfcp.RemoveQER{QERID: pfcp.QERID{Value: f.QERID}})
	}
	raw, err := req.Encode()
	if err != nil {
		return fmt.Errorf("n4: encode session modification (release flows): %w", err)
	}
	resp, err := c.exchange(ctx, raw, req.SequenceNumber)
	if err != nil {
		return err
	}
	mr, ok := resp.(*pfcp.SessionModificationResponse)
	if !ok {
		return fmt.Errorf("n4: session modification (release flows): unexpected response %T", resp)
	}
	if mr.Cause.Value != pfcp.CauseRequestAccepted {
		return fmt.Errorf("n4: session modification (release flows) rejected: cause %d", mr.Cause.Value)
	}
	return nil
}

// ActivateDownlink switches FAR 2 from buffering to forwarding
// toward the gNB's N3 endpoint (TS 29.244 §7.5.4 Session
// Modification Request, Update FAR + Outer Header Creation).
func (c *Client) ActivateDownlink(ctx context.Context, upSEID uint64, gnbIP netip.Addr, gnbTEID uint32) error {
	g4 := gnbIP.As4()
	dst := pfcp.DestinationInterface{Value: pfcp.DestinationInterfaceAccess}
	req := &pfcp.SessionModificationRequest{
		SEID:           upSEID,
		SequenceNumber: c.nextSeq(),
		UpdateFAR: []pfcp.UpdateFAR{
			{
				FARID:       pfcp.FARID{Value: 2},
				ApplyAction: &pfcp.ApplyAction{FORW: 1},
				UpdateForwardingParameters: &pfcp.UpdateForwardingParameters{
					DestinationInterface: &dst,
					OuterHeaderCreation: &pfcp.OuterHeaderCreation{
						Description: runtime.OHCDescGTPUUDPIPv4,
						TEID:        gnbTEID,
						IPv4:        net.IP(g4[:]),
					},
				},
			},
		},
	}
	raw, err := req.Encode()
	if err != nil {
		return fmt.Errorf("n4: encode session modification: %w", err)
	}
	resp, err := c.exchange(ctx, raw, req.SequenceNumber)
	if err != nil {
		return err
	}
	mr, ok := resp.(*pfcp.SessionModificationResponse)
	if !ok {
		return fmt.Errorf("n4: session modification: unexpected response %T", resp)
	}
	if mr.Cause.Value != pfcp.CauseRequestAccepted {
		return fmt.Errorf("n4: session modification rejected: cause %d", mr.Cause.Value)
	}
	return nil
}

// DeactivateDownlink switches FAR 2 from forwarding back to buffering
// with CP notification — the N4 leg of AN Release (TS 23.502 §4.2.6
// step 6: "N4 Session Modification Request (buffering on)"). Apply
// Action per TS 29.244 §8.2.26: BUFF ("request the UP function to
// buffer the packets") + NOCP ("request the UP function to notify the
// CP function about the arrival of a first downlink packet being
// buffered") — the NOCP-driven §7.5.8.2 Downlink Data Report is what
// later triggers paging (TS 23.502 §4.2.3.3). No Update Forwarding
// Parameters ride along: the gNB tunnel is dropped at the UP function.
func (c *Client) DeactivateDownlink(ctx context.Context, upSEID uint64) error {
	req := &pfcp.SessionModificationRequest{
		SEID:           upSEID,
		SequenceNumber: c.nextSeq(),
		UpdateFAR: []pfcp.UpdateFAR{
			{
				FARID:       pfcp.FARID{Value: 2},
				ApplyAction: &pfcp.ApplyAction{BUFF: 1, NOCP: 1},
			},
		},
	}
	raw, err := req.Encode()
	if err != nil {
		return fmt.Errorf("n4: encode session modification (deactivate): %w", err)
	}
	resp, err := c.exchange(ctx, raw, req.SequenceNumber)
	if err != nil {
		return err
	}
	mr, ok := resp.(*pfcp.SessionModificationResponse)
	if !ok {
		return fmt.Errorf("n4: session modification (deactivate): unexpected response %T", resp)
	}
	if mr.Cause.Value != pfcp.CauseRequestAccepted {
		return fmt.Errorf("n4: session modification (deactivate) rejected: cause %d", mr.Cause.Value)
	}
	return nil
}

// DeleteSession tears the session down (TS 29.244 §7.5.8 Session
// Deletion Request).
func (c *Client) DeleteSession(ctx context.Context, upSEID uint64) error {
	req := &pfcp.SessionDeletionRequest{
		SEID:           upSEID,
		SequenceNumber: c.nextSeq(),
	}
	raw, err := req.Encode()
	if err != nil {
		return fmt.Errorf("n4: encode session deletion: %w", err)
	}
	resp, err := c.exchange(ctx, raw, req.SequenceNumber)
	if err != nil {
		return err
	}
	dr, ok := resp.(*pfcp.SessionDeletionResponse)
	if !ok {
		return fmt.Errorf("n4: session deletion: unexpected response %T", resp)
	}
	if dr.Cause.Value != pfcp.CauseRequestAccepted {
		return fmt.Errorf("n4: session deletion rejected: cause %d", dr.Cause.Value)
	}
	return nil
}

// --- transport ---

func (c *Client) nextSeq() uint32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seq++
	if c.seq >= 1<<24 {
		c.seq = 1
	}
	return c.seq
}

// exchange sends raw and waits for the response with the same
// sequence number, applying the TS 29.244 §6.4 (Reliable Delivery of
// PFCP Messages) retransmission rules: if no response arrives before
// timer T1 (cfg.RetransmitInterval) expires the request is
// retransmitted — with identical message content and the SAME
// sequence number — up to N1 (cfg.MaxRetries) times, after which the
// exchange fails and the caller is informed of the unsuccessful
// transfer.
//
// This retransmission loop is deliberately IN-PROCESS (plain
// time.Timer + context, NOT the etcd-backed persistent scheduler):
// the PFCP exchange only exists inside the SBI request or heartbeat
// fire that triggered it, and that caller dies with the pod anyway.
// Persisting a ~3-second transport retry across a pod restart would
// buy nothing — durable supervision lives at the procedure level
// (T3591/T3592 N1 retransmission, PFCP heartbeat), which IS armed on
// the persistent scheduler.
func (c *Client) exchange(ctx context.Context, raw []byte, seq uint32) (any, error) {
	c.mu.Lock()
	if !c.started || c.stopped {
		c.mu.Unlock()
		return nil, ErrNotStarted
	}
	ch := make(chan []byte, 1)
	c.pending[seq] = ch
	conn := c.conn
	c.mu.Unlock()

	defer func() {
		c.mu.Lock()
		delete(c.pending, seq)
		c.mu.Unlock()
	}()

	attempts := c.cfg.MaxRetries + 1
	for attempt := 1; attempt <= attempts; attempt++ {
		if _, err := conn.Write(raw); err != nil {
			return nil, fmt.Errorf("n4: send (attempt %d/%d): %w", attempt, attempts, err)
		}
		t1 := time.NewTimer(c.cfg.RetransmitInterval)
		select {
		case respRaw := <-ch:
			t1.Stop()
			msg, err := pfcp.DecodePFCPMessage(respRaw)
			if err != nil {
				return nil, fmt.Errorf("n4: decode response: %w", err)
			}
			return msg, nil
		case <-ctx.Done():
			t1.Stop()
			return nil, fmt.Errorf("n4: request seq=%d: %w", seq, ctx.Err())
		case <-t1.C:
			if attempt < attempts {
				c.logger.Warn("n4: no PFCP response before T1 — retransmitting (TS 29.244 §6.4)",
					"seq", seq, "attempt", attempt, "t1", c.cfg.RetransmitInterval)
			}
		}
	}
	return nil, fmt.Errorf("n4: request seq=%d: no response after %d attempts (T1=%v, N1=%d exhausted per TS 29.244 §6.4)",
		seq, attempts, c.cfg.RetransmitInterval, c.cfg.MaxRetries)
}

// readLoop demultiplexes responses to waiting exchanges by PFCP
// sequence number.
func (c *Client) readLoop() {
	defer close(c.done)
	buf := make([]byte, 65536)
	for {
		n, err := c.conn.Read(buf)
		if err != nil {
			c.mu.Lock()
			stopped := c.stopped
			c.mu.Unlock()
			if !stopped {
				c.logger.Error("n4: read", "err", err)
			}
			return
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		// UPF-initiated requests (Session Report, TS 29.244 §7.5.8)
		// are not correlated to a pending exchange — route them to the
		// report path before the seq lookup. Message type is octet 2
		// of the PFCP header (§7.2.2.1).
		if len(pkt) >= 2 && pkt[1] == pfcp.MessageTypeSessionReportRequest {
			go c.handleSessionReport(pkt)
			continue
		}
		seq := extractSeq(pkt)
		c.mu.Lock()
		ch := c.pending[seq]
		c.mu.Unlock()
		if ch != nil {
			select {
			case ch <- pkt:
			default:
			}
		} else {
			c.logger.Warn("n4: unmatched PFCP message", "seq", seq, "len", n)
		}
	}
}

// handleSessionReport decodes one inbound Session Report Request,
// invokes the handler, and answers with a Session Report Response
// (TS 29.244 §7.5.9) carrying the echoed sequence number. Idempotent
// by construction: a §6.4 retransmission from the UP function re-runs
// the handler, whose stale-report path no-ops on the persisted state.
func (c *Client) handleSessionReport(pkt []byte) {
	msg, err := pfcp.DecodePFCPMessage(pkt)
	if err != nil {
		c.logger.Warn("n4: session report decode failed", "err", err)
		return
	}
	req, ok := msg.(*pfcp.SessionReportRequest)
	if !ok {
		c.logger.Warn("n4: session report: unexpected message", "type", fmt.Sprintf("%T", msg))
		return
	}

	c.mu.Lock()
	handler := c.reportHandler
	conn := c.conn
	c.mu.Unlock()

	respSEID, cause := req.SEID, uint8(pfcp.CauseRequestRejected)
	if handler != nil {
		ctx, cancel := context.WithTimeout(context.Background(), config.OperatorDuration("SMF_INTERNAL_OPERATION_TIMEOUT"))
		defer cancel()
		respSEID, cause = handler(ctx, req)
	} else {
		c.logger.Warn("n4: Session Report Request but no handler wired", "seid", req.SEID)
	}

	resp := &pfcp.SessionReportResponse{
		SEID:           respSEID,
		SequenceNumber: req.SequenceNumber,
		Cause:          pfcp.Cause{Value: cause},
	}
	raw, err := resp.Encode()
	if err != nil {
		c.logger.Error("n4: encode session report response", "err", err)
		return
	}
	if _, err := conn.Write(raw); err != nil {
		c.logger.Warn("n4: send session report response", "err", err)
		return
	}
	c.logger.Info("n4: Session Report handled (TS 29.244 §7.5.8)",
		"seid", req.SEID, "dldr", req.ReportType.DLDR == 1, "cause", cause)
}

// extractSeq reads the sequence number from a raw PFCP header
// (TS 29.244 §7.2.2.2/§7.2.2.3: after the 8- or 16-byte prefix
// depending on the S flag).
func extractSeq(pkt []byte) uint32 {
	if len(pkt) < 8 {
		return 0
	}
	off := 4
	if pkt[0]&0x01 != 0 { // S flag — SEID present
		off = 12
	}
	if len(pkt) < off+3 {
		return 0
	}
	return uint32(pkt[off])<<16 | uint32(pkt[off+1])<<8 | uint32(pkt[off+2])
}

// imsiDigits strips the "imsi-" SUPI prefix so the UP function's
// fixed-width IMSI field (char[16]) receives the 15 bare digits.
func imsiDigits(supi string) string {
	return strings.TrimPrefix(supi, "imsi-")
}
