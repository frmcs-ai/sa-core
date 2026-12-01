// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package ngap

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// GnbContext is the per-gNB authoritative record persisted to UDSF.
// One record per gNB, keyed by GlobalRANNodeID (hex-encoded gNB-ID
// per TS 38.413 §9.3.1.6 and §9.3.1.7). On NG Setup success the
// record is created / updated; on SCTP disassociation the in-pod
// session is dropped but the UDSF record is retained so a peer AMF
// that subsequently accepts the gNB's reconnect can reuse the
// negotiated parameters.
//
// State is intentionally narrow for this slice — only the IEs the
// AMF actually consumes downstream are stored. Adding S-NSSAI /
// AIoT / additional-ULI lands when those procedures appear.
type GnbContext struct {
	// GlobalGnbIDHex is the stable identity: the gNB-ID bit string from
	// GlobalGNBID rendered as lowercase hex (TS 38.413 §9.3.1.7).
	// Used as the UDSF record ID, so it MUST be URL-path-safe.
	GlobalGnbIDHex string `json:"globalGnbIdHex"`

	// PLMN identifying the gNB (TS 38.413 §9.3.1.6 GlobalGNBID).
	// 3-octet BCD-coded MCC+MNC as it appears in the IE.
	PLMN []byte `json:"plmn,omitempty"`

	// RanNodeName is the optional human-readable label
	// (TS 38.413 §9.3.1.10 RANNodeName).
	RanNodeName string `json:"ranNodeName,omitempty"`

	// SupportedTAs are the TACs+broadcast-PLMNs the gNB advertises
	// (TS 38.413 §9.2.6.1 SupportedTAList — one entry per TAC).
	// Each entry's BroadcastPLMNs subset is reduced to the PLMN IDs
	// the AMF actually supports at NG Setup time; if the AMF later
	// expands its supported PLMN list, the gNB has to re-NG-Setup.
	SupportedTAs []SupportedTAItem `json:"supportedTAs,omitempty"`

	// DefaultPagingDRX as a stringified PagingDRX enum value
	// (TS 38.413 §9.3.1.8). Stored verbatim for paging decisions.
	DefaultPagingDRX string `json:"defaultPagingDRX,omitempty"`

	// NonThreeGPP is true when the NG Setup peer identified itself
	// with the GlobalRANNodeID choice globalN3IWF-ID (TS 38.413
	// §9.3.1.5 / Global N3IWF ID §9.3.1.57) — a non-3GPP interworking
	// node, not a gNB. GlobalGnbIDHex then carries the hex of the
	// 16-bit N3IWF ID bit string; the field keeps its name because it
	// is the UDSF record key every consumer already joins on. A
	// non-3GPP node has no paging channel — CM-IDLE downlink handling
	// switches to the NOTIFICATION procedure (TS 24.501 §5.6.3).
	NonThreeGPP bool `json:"non3gpp,omitempty"`

	// RegisteredAt is the first time this AMF set saw the gNB.
	RegisteredAt time.Time `json:"registeredAt"`

	// LastSetupAt is updated on every successful NG Setup (initial
	// or re-setup). NG re-setup is allowed any time per TS 38.413
	// §8.7.1.2 and we treat it as idempotent — overwrite the record.
	LastSetupAt time.Time `json:"lastSetupAt"`

	// --- ownership registry (implementation architecture) ---
	//
	// The two fields below are NOT 3GPP IEs and appear on no 3GPP
	// interface. They are internal deployment plumbing: the SCTP
	// association is the one pod-local fact in this AMF, so the UDSF
	// record advertises WHICH pod currently terminates it, letting a
	// peer replica forward a downlink NGAP PDU over the cluster-internal
	// /internal/n2/forward surface (see forward.go).

	// OwnerAddr is the "host:port" of the AMF pod terminating this
	// gNB's SCTP association — the pod's AMF_POD_ADDR (its probe/admin
	// listener, e.g. "10.x.y.z:8081"). Empty when the owning pod runs
	// without AMF_POD_ADDR (peer forwarding unconfigured — the legacy
	// single-pod posture).
	OwnerAddr string `json:"ownerAddr,omitempty"`

	// OwnerRefreshedAt is the liveness bound on OwnerAddr: stamped at
	// NG Setup and re-stamped periodically by the owning pod while the
	// association lives (lease-style — the UDSF record machinery has no
	// TTL, so staleness is a timestamp comparison). An owner not
	// refreshed within the reader's stale-after window is treated as
	// unreachable: the pod may be dead and its record orphaned.
	OwnerRefreshedAt time.Time `json:"ownerRefreshedAt,omitzero"`
}

// OwnerFresh reports whether the ownership advertisement is inside its
// liveness bound at time now. A record without OwnerAddr is never
// fresh.
func (g *GnbContext) OwnerFresh(now time.Time, staleAfter time.Duration) bool {
	if g == nil || g.OwnerAddr == "" || g.OwnerRefreshedAt.IsZero() {
		return false
	}
	return now.Sub(g.OwnerRefreshedAt) <= staleAfter
}

// SupportedTAItem is a flattened view of the codec's
// SupportedTAItem (TS 38.413 §9.2.6.1 Table 9.2.6.1-2).
type SupportedTAItem struct {
	// TAC — 3-octet Tracking Area Code (TS 23.003 §19.4.2.3).
	TAC []byte `json:"tac"`
	// BroadcastPLMNs the gNB broadcasts on this TAC.
	BroadcastPLMNs [][]byte `json:"broadcastPLMNs"`
}

// String renders the GnbContext for log lines.
func (g *GnbContext) String() string {
	label := g.RanNodeName
	if label == "" {
		label = g.GlobalGnbIDHex
	}
	return fmt.Sprintf("gnb=%s TAs=%d", label, len(g.SupportedTAs))
}

// FormatGlobalGnbIDHex encodes the gNB-ID bit string into a
// lowercase-hex stable string suitable for use as a UDSF record ID.
// Empty input returns "".
func FormatGlobalGnbIDHex(gnbID []byte) string {
	if len(gnbID) == 0 {
		return ""
	}
	return hex.EncodeToString(gnbID)
}

// --- UDSF binding ---

// GnbStore wraps a state.Client with the AMF's per-gNB realm/storage.
// Reads and writes go through PutRecord / GetRecord directly — NG
// Setup is a single request-response, no multi-event FSM, so the
// PersistentDispatcher's overhead is unnecessary for this path.
// (Per-UE state in a follow-up slice DOES use PersistentDispatcher.)
type GnbStore struct {
	client  *state.Client
	realm   string
	storage string
}

// NewGnbStore builds the binding. realm/storage are usually
// "amf"/"gnb-ctx".
func NewGnbStore(c *state.Client, realm, storage string) *GnbStore {
	return &GnbStore{client: c, realm: realm, storage: storage}
}

// Put persists the gNB context. Idempotent — successive NG Setup
// re-runs just overwrite. recordID is the GlobalGnbIDHex; callers must
// have populated it before Put.
func (s *GnbStore) Put(ctx context.Context, g *GnbContext) error {
	if g == nil {
		return errors.New("gnbctx: nil context")
	}
	if g.GlobalGnbIDHex == "" {
		return errors.New("gnbctx: GlobalGnbIDHex is empty")
	}
	body, err := json.Marshal(g)
	if err != nil {
		return fmt.Errorf("gnbctx: marshal: %w", err)
	}
	return s.client.PutRecord(ctx, s.realm, s.storage, recordIDFor(g.GlobalGnbIDHex), state.Record{
		Body:        body,
		ContentType: "application/json",
	})
}

// Get retrieves the gNB context. Returns ErrNotFound if no such gNB
// has registered before — callers SHOULD treat that as the initial
// NG-Setup case (create a new context rather than fail).
func (s *GnbStore) Get(ctx context.Context, globalGnbIDHex string) (*GnbContext, error) {
	if globalGnbIDHex == "" {
		return nil, errors.New("gnbctx: globalGnbIDHex is empty")
	}
	rec, err := s.client.GetRecord(ctx, s.realm, s.storage, recordIDFor(globalGnbIDHex))
	if err != nil {
		return nil, err
	}
	var g GnbContext
	if err := json.Unmarshal(rec.Body, &g); err != nil {
		return nil, fmt.Errorf("gnbctx: unmarshal: %w", err)
	}
	return &g, nil
}

// Delete removes the gNB context. Used on graceful shutdown signals
// (NG Reset / Deregister) once those land — unused in slice 1.
func (s *GnbStore) Delete(ctx context.Context, globalGnbIDHex string) error {
	if globalGnbIDHex == "" {
		return errors.New("gnbctx: globalGnbIDHex is empty")
	}
	return s.client.DeleteRecord(ctx, s.realm, s.storage, recordIDFor(globalGnbIDHex))
}

// recordIDFor builds a UDSF-safe ID from the gNB-ID hex string. The
// "gnb:" prefix prevents collisions if the realm/storage are ever
// shared with another keyspace.
func recordIDFor(globalGnbIDHex string) string {
	// hex is already alphanumeric, no escaping needed.
	return "gnb-" + strings.ToLower(globalGnbIDHex)
}
