// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// forward.go — cross-pod N2 downlink forwarding.
//
// IMPLEMENTATION ARCHITECTURE, NOT A 3GPP INTERFACE. Nothing in this
// file appears on any 3GPP reference point: the gNB still speaks plain
// NGAP over its single SCTP association (TS 38.412) and never sees any
// of this. The problem being solved is purely a deployment artifact of
// running the AMF as a multi-replica Deployment behind one SCTP
// LoadBalancer: an SCTP association terminates on exactly one pod — it
// is the ONE pod-local fact in this otherwise stateless CNF — while
// the trigger for a downlink send (an SBI N1N2 transfer, a timer fired
// on the scheduler leader, a handover whose target gNB associated with
// a peer replica) may land on any pod.
//
// Mechanism, in three parts:
//
//  1. Ownership registry — the authoritative UDSF gnb-ctx record
//     (gnbctx.go) carries OwnerAddr + OwnerRefreshedAt: which pod
//     terminates the gNB's association, stamped at NG Setup and
//     re-stamped periodically (lease-style liveness bound; a stale
//     owner is treated as unreachable, never forwarded to).
//
//  2. Forwarding surface — POST /internal/n2/forward on the pod's
//     probe/admin listener accepts {gnbGlobalIdHex, ngapPdu} and
//     writes the PDU verbatim to the pod's LOCAL association for that
//     gNB (404 when it doesn't own it — the caller re-reads the
//     registry once). Auth posture: same as the rest of the probe
//     surface (/debug/log, /debug/amf) — the port is cluster-internal
//     and never exposed via Service/Ingress; there is no additional
//     authentication, matching the repo's internal-surface convention.
//
//  3. Routing chokepoint — sendToGnb() is the single "send this NGAP
//     PDU to gNB X" used by every downlink path. Local association ⇒
//     direct write (byte-identical to the legacy single-pod path);
//     otherwise registry lookup ⇒ HTTP forward to the fresh owner;
//     no fresh owner ⇒ ErrGnbUnreachable and each caller keeps its
//     pre-existing failure behavior.
//
// With AMF_POD_ADDR unset (ConfigureForwarding never called) every
// path degrades to the legacy pod-local behavior byte-for-byte.
package ngap

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// ForwardPath is the cross-pod forwarding endpoint, mounted on the
// probe/admin listener (cluster-internal; see the package comment for
// the auth posture).
const ForwardPath = "/internal/n2/forward"

// ErrGnbUnreachable is returned by the routing chokepoint when a gNB
// has no local association and no fresh registry owner to forward to
// (forwarding unconfigured, owner record missing/stale, or the record
// points at this very pod whose association is gone).
var ErrGnbUnreachable = errors.New("ngap: gNB unreachable — no local association and no fresh peer owner")

// errPeerNotOwner — the forward target answered 404: it no longer owns
// the association. Internal; the chokepoint re-reads the registry once
// and either retries a moved owner or gives up with ErrGnbUnreachable.
var errPeerNotOwner = errors.New("ngap: forward peer does not own the gNB association")

// errPeerNoUEConn — the forward target owns the gNB but has no live
// per-UE binding (the UE went CM-IDLE there). Mapped back to
// ErrNoUEConn by the UE-associated senders so their callers keep the
// legacy paging fallback.
var errPeerNoUEConn = errors.New("ngap: forward peer has no live UE binding")

// ForwardingConfig enables cross-pod N2 forwarding on a Server.
type ForwardingConfig struct {
	// PodAddr is THIS pod's reachable "host:port" for ForwardPath —
	// the probe/admin listener address published to peers via the
	// gnb-ctx ownership fields (env AMF_POD_ADDR, e.g. "10.x.y.z:8081"
	// from a status.podIP fieldRef; see deploy/k8s/base/amf/amf.yaml).
	PodAddr string

	// RefreshPeriod is how often the owner re-stamps its gnb-ctx
	// records while associations live. Default 15s.
	RefreshPeriod time.Duration

	// StaleAfter is the liveness bound readers apply to
	// OwnerRefreshedAt: older ⇒ the owner may be dead ⇒ unreachable.
	// Default 45s (3 missed refreshes).
	StaleAfter time.Duration

	// Client performs the pod-to-pod POST. Default: 5s total timeout.
	Client *http.Client
}

// ConfigureForwarding enables cross-pod N2 forwarding. Must be called
// before Start (the ownership refresher is launched from Start).
// Calling it with an empty PodAddr is an error — "unconfigured" is
// expressed by not calling it at all.
func (s *Server) ConfigureForwarding(cfg ForwardingConfig) error {
	if cfg.PodAddr == "" {
		return errors.New("ngap: ForwardingConfig.PodAddr is empty")
	}
	if cfg.RefreshPeriod <= 0 {
		cfg.RefreshPeriod = config.OperatorDuration("AMF_NGAP_OWNER_REFRESH_PERIOD")
	}
	if cfg.StaleAfter <= 0 {
		cfg.StaleAfter = config.OperatorDuration("AMF_NGAP_OWNER_STALE_AFTER")
	}
	if cfg.Client == nil {
		cfg.Client = &http.Client{Timeout: config.OperatorDuration("HTTP_NOTIFY_TIMEOUT")}
	}
	s.fwdMu.Lock()
	s.fwd = &cfg
	s.fwdMu.Unlock()
	return nil
}

// forwarding returns the active config, nil when unconfigured.
func (s *Server) forwarding() *ForwardingConfig {
	s.fwdMu.RLock()
	defer s.fwdMu.RUnlock()
	return s.fwd
}

// forwardPodAddr is this pod's advertised owner address ("" when
// forwarding is unconfigured). Stamped into gnb-ctx records.
func (s *Server) forwardPodAddr() string {
	if cfg := s.forwarding(); cfg != nil {
		return cfg.PodAddr
	}
	return ""
}

// --- routing chokepoint ---

// sendToGnb is the single chokepoint every downlink path uses to move
// one NGAP PDU toward gNB X (identified by GlobalGnbIDHex):
//
//	local association  ⇒ direct write on it (byte-identical fast path,
//	                     the association's NG-Setup stream);
//	known remote owner ⇒ HTTP forward to that pod (implementation
//	                     architecture — see the package comment);
//	neither            ⇒ ErrGnbUnreachable; the caller applies its
//	                     pre-existing per-path failure behavior.
func (s *Server) sendToGnb(ctx context.Context, gnbGlobalIDHex string, pdu []byte) error {
	if a, ok := s.lookupGnbConnByID(gnbGlobalIDHex); ok {
		return a.conn.Send(pdu, a.stream)
	}
	return s.forwardToOwner(ctx, gnbGlobalIDHex, 0, pdu)
}

// canForwardTo reports whether the chokepoint could route a PDU to
// this (non-local) gNB via a fresh registry owner. Used by the
// handover-target admission check so the reject decision (and its
// cause) is taken before any state is persisted — same ordering as
// the legacy pod-local check.
func (s *Server) canForwardTo(g *GnbContext) bool {
	cfg := s.forwarding()
	if cfg == nil || g == nil {
		return false
	}
	return g.OwnerAddr != cfg.PodAddr && g.OwnerFresh(time.Now(), cfg.StaleAfter)
}

// forwardToOwner resolves the gNB's owning pod from the UDSF registry
// and POSTs the PDU to it. amfUeNgapID != 0 marks a UE-associated send
// that must land on the owner's live per-UE binding (its stream), not
// just the bare association. On a 404 ("not owner") the registry is
// re-read once — the association may have migrated between our read
// and the send.
func (s *Server) forwardToOwner(ctx context.Context, gnbGlobalIDHex string, amfUeNgapID int64, pdu []byte) error {
	cfg := s.forwarding()
	if cfg == nil || s.gnbGet == nil || gnbGlobalIDHex == "" {
		return ErrGnbUnreachable
	}
	g, err := s.gnbGet.Get(ctx, gnbGlobalIDHex)
	if err != nil {
		return fmt.Errorf("%w (registry read: %v)", ErrGnbUnreachable, err)
	}
	if !s.canForwardTo(g) {
		return ErrGnbUnreachable
	}
	err = s.postForward(ctx, cfg, g.OwnerAddr, gnbGlobalIDHex, amfUeNgapID, pdu)
	if !errors.Is(err, errPeerNotOwner) {
		return err
	}
	// The advertised owner denied ownership — re-read the registry once
	// (the gNB may have re-associated elsewhere since our first read).
	g2, err2 := s.gnbGet.Get(ctx, gnbGlobalIDHex)
	if err2 != nil || g2.OwnerAddr == g.OwnerAddr || !s.canForwardTo(g2) {
		return ErrGnbUnreachable
	}
	err = s.postForward(ctx, cfg, g2.OwnerAddr, gnbGlobalIDHex, amfUeNgapID, pdu)
	if errors.Is(err, errPeerNotOwner) {
		return ErrGnbUnreachable
	}
	return err
}

// forwardRequest is the pod-to-pod payload. Internal wire shape — not
// a 3GPP message; ngapPdu is the fully encoded NGAP PDU, written to
// the owner's association verbatim.
type forwardRequest struct {
	GnbGlobalIDHex string `json:"gnbGlobalIdHex"`
	// AMFUENGAPID, when non-zero, requires the owner's live per-UE
	// binding (conn + NAS stream); 0 = gNB-routed (non-UE-associated
	// PDUs like Paging, or UE-associated PDUs for UEs the owner has
	// no binding for by design, e.g. a Handover Request toward the
	// target gNB before the UE exists there).
	AMFUENGAPID int64  `json:"amfUeNgapId,omitempty"`
	NGAPPDU     []byte `json:"ngapPdu"` // base64 in JSON
}

func (s *Server) postForward(ctx context.Context, cfg *ForwardingConfig, ownerAddr, gnbGlobalIDHex string, amfUeNgapID int64, pdu []byte) error {
	body, err := json.Marshal(forwardRequest{
		GnbGlobalIDHex: gnbGlobalIDHex,
		AMFUENGAPID:    amfUeNgapID,
		NGAPPDU:        pdu,
	})
	if err != nil {
		return fmt.Errorf("ngap: marshal forward request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		"http://"+ownerAddr+ForwardPath, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("ngap: build forward request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := cfg.Client.Do(req)
	if err != nil {
		return fmt.Errorf("ngap: forward to %s: %w", ownerAddr, err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()
	switch resp.StatusCode {
	case http.StatusNoContent:
		s.log.Info("ngap: PDU forwarded to owning pod",
			"gnb", gnbGlobalIDHex, "owner", ownerAddr, "bytes", len(pdu),
			"amfUeNgapId", amfUeNgapID)
		return nil
	case http.StatusNotFound:
		return errPeerNotOwner
	case http.StatusConflict:
		return errPeerNoUEConn
	default:
		return fmt.Errorf("ngap: forward to %s: unexpected status %d", ownerAddr, resp.StatusCode)
	}
}

// --- receiving side ---

// N2ForwardHandler serves ForwardPath: it looks up the pod's LOCAL
// association for the named gNB and writes the PDU to it.
//
//	204 — written
//	404 — this pod does not own the gNB's association (caller re-reads
//	      the registry once)
//	409 — gNB owned, but no live per-UE binding for the requested
//	      AMF-UE-NGAP-ID (the UE is CM-IDLE here; caller falls back to
//	      its legacy no-connection behavior, e.g. paging)
//	503 — forwarding not configured on this pod
func (s *Server) N2ForwardHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.forwarding() == nil {
			http.Error(w, "n2 forwarding not configured", http.StatusServiceUnavailable)
			return
		}
		var req forwardRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			http.Error(w, "malformed forward request: "+err.Error(), http.StatusBadRequest)
			return
		}
		if req.GnbGlobalIDHex == "" || len(req.NGAPPDU) == 0 {
			http.Error(w, "gnbGlobalIdHex and ngapPdu are required", http.StatusBadRequest)
			return
		}
		a, ok := s.lookupGnbConnByID(req.GnbGlobalIDHex)
		if !ok {
			http.Error(w, "gNB association not owned by this pod", http.StatusNotFound)
			return
		}
		conn, stream := a.conn, a.stream
		if req.AMFUENGAPID != 0 {
			uc, ok := s.lookupUEConn(req.AMFUENGAPID)
			if !ok {
				http.Error(w, "no live UE binding on this pod", http.StatusConflict)
				return
			}
			conn, stream = uc.conn, uc.stream
		}
		if err := conn.Send(req.NGAPPDU, stream); err != nil {
			s.log.Error("ngap: forwarded PDU write failed",
				"gnb", req.GnbGlobalIDHex, "err", err)
			http.Error(w, "association write failed", http.StatusBadGateway)
			return
		}
		s.log.Info("ngap: forwarded PDU written to local association",
			"gnb", req.GnbGlobalIDHex, "bytes", len(req.NGAPPDU),
			"amfUeNgapId", req.AMFUENGAPID)
		w.WriteHeader(http.StatusNoContent)
	}
}

// --- ownership refresh (lease-style liveness) ---

// ownershipRefreshLoop re-stamps this pod's gnb-ctx ownership fields
// every RefreshPeriod while the associations live. Launched from Start
// when forwarding is configured; exits with the server context.
func (s *Server) ownershipRefreshLoop(ctx context.Context) {
	defer s.wg.Done()
	cfg := s.forwarding()
	ticker := time.NewTicker(cfg.RefreshPeriod)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.refreshOwnership(ctx)
		}
	}
}

// refreshOwnership read-modify-writes the ownership fields of every
// gNB currently associated with this pod. Records are per-gNB and only
// the owning pod writes its own, so there is no cross-pod write race.
func (s *Server) refreshOwnership(ctx context.Context) {
	cfg := s.forwarding()
	if cfg == nil || s.store == nil {
		return
	}
	s.gnbByPeerMu.RLock()
	ids := make([]string, 0, len(s.gnbByPeer))
	for _, id := range s.gnbByPeer {
		ids = append(ids, id)
	}
	s.gnbByPeerMu.RUnlock()

	now := time.Now().UTC()
	for _, id := range ids {
		g, err := s.store.Get(ctx, id)
		if err != nil {
			s.log.Warn("ngap: ownership refresh read failed", "gnb", id, "err", err)
			continue
		}
		g.OwnerAddr = cfg.PodAddr
		g.OwnerRefreshedAt = now
		if err := s.store.Put(ctx, g); err != nil {
			s.log.Warn("ngap: ownership refresh write failed", "gnb", id, "err", err)
		}
	}
}
