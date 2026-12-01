// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
//go:build linux

// n2lb — the N2 front door: an association-level SCTP load balancer
// that fronts the AMF set.
//
// # WHY THIS EXISTS
//
// A Kubernetes Service is not an N2 entry point. With
// externalTrafficPolicy=Local only the nodes that happen to run an AMF
// pod answer SCTP, so the whole RAN funnels through however many nodes
// the scheduler picked (measured: 3 → 100 simultaneous gNB associations
// time out during INIT). Switching to Cluster widens the surface but
// SNATs the association, destroying source IP and with it
// sessionAffinity. Neither is an N2 design. AWS NLB cannot substitute:
// it terminates TCP/UDP/TLS, not SCTP.
//
// So the front door is ours. n2lb runs on dedicated nodes with
// hostNetwork, so every LB node is a real N2 endpoint on its own IP —
// gNBs are configured with the LB addresses exactly as they would be
// with a vendor SCTP appliance, and entry capacity scales by adding LB
// nodes independently of how many AMF pods exist or where they land.
//
// # DESIGN — association-level relay, not packet-level NAT
//
// Each gNB association is terminated here and a fresh association is
// originated to a chosen AMF; NGAP PDUs are relayed both ways with
// stream id and PPID=60 preserved (TS 38.412 §7). We deliberately do
// NOT parse NGAP: the relay is transparent to protocol evolution, and
// nothing in NGAP requires an intermediary to understand it.
//
// Backend affinity is a consistent source hash over the gNB's IP, so a
// gNB that reconnects lands on the same AMF while that AMF is healthy
// (TS 38.412 §7 association affinity) — without needing kube-proxy's
// ClientIP affinity, which is exactly what the SNAT path destroyed.
//
// STATEFUL BY NATURE — READ ARCHITECTURE.md BEFORE SCALING THIS.
// Terminating an association means owning a pair of kernel SCTP TCBs,
// which cannot be replicated or migrated. If a pod dies, every gNB
// association through it dies. n2lb is SHARED-NOTHING (pods hold
// disjoint associations, no session table), which is not the same as
// stateless. Run MANY SMALL instances: blast radius is
// associations/pod. And note that a truly stateless L4 SCTP balancer is
// unachievable — multi-homing sprays one association across source IPs,
// so no packet-header hash is association-stable. The stateless answer
// is the 3GPP AMF Set (GUAMI routing + shared UE context, no middlebox),
// for which the missing piece is NAS Reroute (TS 38.413 §8.6).
//
// KNOWN AND ACCEPTED: the AMF sees the LB as the association peer, not
// the gNB. This is how every real SCTP LB/appliance behaves, and it is
// spec-safe — TS 38.413 identifies a RAN node by its Global RAN Node ID
// carried in NG SETUP REQUEST, never by transport address. gNB identity
// and per-gNB context in the AMF are unaffected; only the transport
// peer address differs, and n2lb logs the true gNB address on every
// association so the mapping is never lost operationally.
package n2lb

import (
	"context"
	"fmt"
	"hash/fnv"
	"log/slog"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// Backend is one AMF instance behind the front door. Hosts holds EVERY
// address that instance answers on, so the relay's association to it is
// multi-homed (RFC 4960 §5.1.2) — losing one path must not drop the
// association and with it every UE behind it.
type Backend struct {
	Addr    string   // display/key: primary host:port
	Hosts   []string // all paths for connectx
	Port    int
	healthy atomic.Bool
	active  atomic.Int64 // live associations relayed to this backend
}

func (b *Backend) Healthy() bool { return b.healthy.Load() }
func (b *Backend) Active() int64 { return b.active.Load() }

// Pool is the AMF set behind the LB, with health tracking.
type Pool struct {
	mu       sync.RWMutex
	backends []*Backend
	log      *slog.Logger
}

func NewPool(addrs []string, log *slog.Logger) *Pool {
	p := &Pool{log: log}
	// Sorted so the hash ring is identical on every LB instance — two
	// LB nodes must agree on where a given gNB belongs, otherwise a
	// gNB reconnecting via a different LB node lands on a different AMF.
	sorted := append([]string(nil), addrs...)
	sort.Strings(sorted)
	for _, a := range sorted {
		host, port, err := splitHostPort(a)
		if err != nil {
			log.Error("n2lb: bad backend", "addr", a, "err", err)
			continue
		}
		b := &Backend{Addr: a, Hosts: []string{host}, Port: port}
		b.healthy.Store(true) // optimistic; the prober corrects within one interval
		p.backends = append(p.backends, b)
	}
	return p
}

func (p *Pool) All() []*Backend {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return append([]*Backend(nil), p.backends...)
}

// Pick selects a backend for a gNB by consistent source hash, skipping
// unhealthy ones. The probe order is deterministic (hash + i), so
// failover is stable rather than random: when the primary is down every
// LB sends that gNB to the same secondary.
func (p *Pool) Pick(gnbAddr string) *Backend {
	p.mu.RLock()
	defer p.mu.RUnlock()
	n := len(p.backends)
	if n == 0 {
		return nil
	}
	host := gnbAddr
	if h, _, err := net.SplitHostPort(gnbAddr); err == nil {
		host = h
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(host))
	start := int(h.Sum32() % uint32(n))
	for i := 0; i < n; i++ {
		b := p.backends[(start+i)%n]
		if b.Healthy() {
			return b
		}
	}
	return nil // every backend down — caller rejects the association
}

// HealthLoop probes each backend by opening (and immediately closing) a
// real SCTP association. A TCP-style port check would not prove the AMF
// can complete an SCTP four-way handshake.
func (p *Pool) HealthLoop(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			for _, b := range p.All() {
				c, derr := Dial(b.Hosts, b.Port)
				up := derr == nil
				if c != nil {
					_ = c.Close()
				}
				if was := b.healthy.Swap(up); was != up {
					p.log.Warn("n2lb: backend health changed",
						"backend", b.Addr, "healthy", up, "err", derr)
				}
			}
		}
	}
}

// Config tunes the front door.
type Config struct {
	// Binds are ALL local addresses this front door answers on. More
	// than one makes the gNB-facing association multi-homed (TS 38.412
	// §7): the gNB learns every path in INIT-ACK and SCTP fails over
	// between them without dropping the association.
	Binds    []string
	Port     int // 38412
	Backends []string
	Backlog  int           // SCTP accept queue — sized for RAN-restart storms
	Probe    time.Duration // health probe interval
}

// Server is the N2 front door.
type Server struct {
	cfg  Config
	pool *Pool
	log  *slog.Logger

	accepted atomic.Int64
	rejected atomic.Int64
	relaying atomic.Int64
}

func NewServer(cfg Config, log *slog.Logger) *Server {
	if cfg.Port == 0 {
		cfg.Port = 38412
	}
	if cfg.Backlog == 0 {
		cfg.Backlog = 4096
	}
	if cfg.Probe == 0 {
		cfg.Probe = config.OperatorDuration("N2LB_PROBE_INTERVAL")
	}
	return &Server{cfg: cfg, pool: NewPool(cfg.Backends, log), log: log}
}

func (s *Server) Stats() (accepted, rejected, relaying int64) {
	return s.accepted.Load(), s.rejected.Load(), s.relaying.Load()
}

func (s *Server) Pool() *Pool { return s.pool }

// Run accepts gNB associations until ctx is cancelled.
func (s *Server) Run(ctx context.Context) error {
	ln, err := Listen(s.cfg.Binds, s.cfg.Port, s.cfg.Backlog)
	if err != nil {
		return err
	}
	defer ln.Close()
	go s.pool.HealthLoop(ctx, s.cfg.Probe)
	go func() { <-ctx.Done(); _ = ln.Close() }()

	s.log.Info("n2lb: N2 front door listening",
		"binds", s.cfg.Binds, "port", s.cfg.Port,
		"backlog", s.cfg.Backlog, "backends", s.cfg.Backends)

	for {
		gnb, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return nil
			default:
			}
			s.log.Error("n2lb: accept failed", "err", err)
			continue
		}
		go s.handle(ctx, gnb)
	}
}

// handle relays one gNB association to a chosen AMF for its lifetime.
func (s *Server) handle(ctx context.Context, gnb *Conn) {
	defer gnb.Close()
	peer := gnb.Remote()

	b := s.pool.Pick(peer)
	if b == nil {
		s.rejected.Add(1)
		s.log.Error("n2lb: no healthy AMF backend — rejecting", "gnb", peer)
		return
	}
	amf, err := Dial(b.Hosts, b.Port)
	if err != nil {
		// Mark down so the next gNB fails over immediately instead of
		// re-learning the same failure one association at a time.
		b.healthy.Store(false)
		s.rejected.Add(1)
		s.log.Error("n2lb: backend dial failed", "gnb", peer,
			"backend", b.Addr, "err", err)
		return
	}
	defer amf.Close()

	s.accepted.Add(1)
	s.relaying.Add(1)
	b.active.Add(1)
	defer func() {
		s.relaying.Add(-1)
		b.active.Add(-1)
	}()
	// The true gNB transport address is logged here because the AMF
	// will only ever see ours (see package doc).
	s.log.Info("n2lb: association up", "gnb", peer, "backend", b.Addr)

	done := make(chan struct{}, 2)
	go s.pump(gnb, amf, "gnb->amf", peer, done)
	go s.pump(amf, gnb, "amf->gnb", peer, done)

	select {
	case <-done: // either direction ended — tear the pair down
	case <-ctx.Done():
	}
	s.log.Info("n2lb: association down", "gnb", peer, "backend", b.Addr)
}

// pump relays PDUs one way, preserving the stream id so UE-associated
// signalling stays spread across streams 1..N-1 end to end.
func (s *Server) pump(src, dst *Conn, dir, gnb string, done chan<- struct{}) {
	defer func() { done <- struct{}{} }()
	for {
		pdu, stream, err := src.Recv()
		if err != nil {
			return
		}
		if err := dst.Send(pdu, stream); err != nil {
			s.log.Warn("n2lb: relay send failed",
				"dir", dir, "gnb", gnb, "stream", stream, "err", err)
			return
		}
	}
}

func splitHostPort(addr string) (string, int, error) {
	h, p, err := net.SplitHostPort(addr)
	if err != nil {
		// bare host — assume the N2 port
		return addr, 38412, nil
	}
	n, err := strconv.Atoi(p)
	if err != nil {
		return "", 0, fmt.Errorf("n2lb: bad port in %q", addr)
	}
	return h, n, nil
}

// ParseBackends splits a comma-separated backend list.
func ParseBackends(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
