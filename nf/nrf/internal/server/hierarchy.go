// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	disc "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nnrf_nfdiscovery"
	nrfm "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nnrf_nfmanagement"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// Hierarchical NRF — NRF-to-NRF discovery, TS 29.510 §6.1.6.
//
// # WHY A FLAT NRF DOES NOT REACH 500M
//
// The 600/s rung's binding surface was nrf:sbi-latency@0.46 — the NRF
// was the busiest NF in the core, ahead of the state tier. That is not
// an accident of this implementation; it is what one registry serving
// every NF's discovery looks like. Two things grow at once:
//
//   - the REGISTRY: every UPF, SMF, AMF, PCF in the whole network in
//     one table, so a query scans an estate-sized candidate set to
//     answer a question whose real answer is almost always local;
//   - the QUERY RATE: every NF in the network discovering against the
//     same instance.
//
// Sharding the NRF does not help, because the thing that has to be
// partitioned is the QUESTION, not the storage. A hierarchy does that:
// each region's NRF holds its own region's registry and answers from
// it, and only a query its own region cannot satisfy travels up.
// Cross-region discovery becomes the exception rather than the norm —
// which is also what the UPF-locality work already assumed.
//
// # THE THREE RULES THAT KEEP IT FROM BEING WORSE THAN FLAT
//
//  1. FORWARD ONLY ON AN EMPTY LOCAL RESULT. Forwarding whenever the
//     local answer might be incomplete would put the whole estate's
//     discovery rate back on the parent — the exact load the hierarchy
//     exists to remove — and would then need cross-NRF dedup on top. A
//     local hit is the right answer anyway: the consumer prefers a
//     local instance, and a region that can serve itself should.
//  2. BOUND THE HOPS. A misconfigured mesh (two NRFs each other's
//     upstream) turns one discovery into an unbounded recursion that
//     takes down every NRF in the loop. The depth travels in a request
//     header and is refused past MaxHops.
//  3. BOUND THE TIME. The consumer is blocked on this call. A slow or
//     dead parent must degrade to "no candidates", which the consumer
//     already handles, and never to a hung discovery — that would turn
//     one unreachable NRF into a stalled control plane.
//
// # WHY THE VALIDITY PERIOD SHRINKS
//
// A forwarded answer is not this NRF's to vouch for. The parent said
// how long its answer is good for; returning our own longer hint would
// let consumers cache a peer region's profile past the point the owning
// NRF was willing to stand behind it — and profile changes propagate by
// subscription (TS 29.510 §6.1.6.2), which this NRF is not on.

// HopHeader carries the forward depth between NRFs.
//
// Deliberately NOT a "3gpp-Sbi-" name: TS 29.510 defines the NRF
// hierarchy but no hop-count IE for it, and inventing a header inside
// the 3GPP namespace would misrepresent an implementation mechanism as
// a spec one. A peer that does not understand it forwards without a
// count, which the receiving side reads as hop 0 — one unnecessary hop,
// still bounded.
const HopHeader = "X-Mmt-Nrf-Hops"

// DefaultMaxHops bounds the recursion. Two covers region → national in
// the topology this is designed for, and is small enough that a cycle
// costs three queries rather than a control-plane outage.
var DefaultMaxHops = config.OperatorInt("NRF_HIERARCHY_MAX_HOPS")

// DefaultForwardTimeout caps one upstream query. The consumer is
// blocked on it, so this is a latency budget and not a retry budget:
// there are deliberately no retries. A parent slow enough to need one
// is a parent whose answer arrives after the consumer gave up.
var DefaultForwardTimeout = config.OperatorDuration("NRF_HIERARCHY_FORWARD_TIMEOUT")

// Upstream is one parent or peer NRF. An interface so the hierarchy is
// testable without a second NRF, and so a deployment can substitute a
// different transport (an SCP, say) without this file changing.
type Upstream interface {
	// Search runs the discovery query upstream and returns the
	// candidate profiles plus the validity period the upstream claimed.
	// hops is the depth to declare.
	Search(ctx context.Context, q url.Values, hops int) ([]nrfm.NFProfile, int, error)
}

// HTTPUpstream queries a parent NRF over Nnrf_NFDiscovery.
type HTTPUpstream struct {
	// BaseURL is the parent's SBI root, e.g. "http://nrf-national:8080".
	BaseURL string
	Client  *http.Client
}

// NewHTTPUpstream builds an upstream client with the forward budget
// applied at the transport as well as through the context, so a parent
// that accepts the connection and then stalls cannot outlive it.
func NewHTTPUpstream(baseURL string) *HTTPUpstream {
	return &HTTPUpstream{
		BaseURL: strings.TrimRight(baseURL, "/"),
		Client:  &http.Client{Timeout: DefaultForwardTimeout},
	}
}

// Search implements Upstream.
func (u *HTTPUpstream) Search(ctx context.Context, q url.Values, hops int) ([]nrfm.NFProfile, int, error) {
	endpoint := u.BaseURL + "/nnrf-disc/v1/nf-instances?" + q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set(HopHeader, strconv.Itoa(hops))
	req.Header.Set("Accept", "application/json")

	resp, err := u.Client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("upstream nrf: status %d", resp.StatusCode)
	}
	var out disc.SearchResult
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, 0, fmt.Errorf("upstream nrf: decode: %w", err)
	}
	return out.NfInstances, out.ValidityPeriod, nil
}

// errHopLimit means the query already travelled far enough. It is not
// an error to the consumer — the local (empty) answer stands — so the
// caller logs it and carries on.
var errHopLimit = errors.New("nrf: hop limit reached")

// forward escalates one discovery query to the upstream NRF.
//
// Returns (nil, 0, nil) when there is nothing to escalate to, so the
// caller's happy path is unconditional.
func (h *DiscHandlers) forward(r *http.Request, q url.Values) ([]nrfm.NFProfile, int, error) {
	if h.Upstream == nil {
		return nil, 0, nil
	}
	hops := incomingHops(r)
	if hops >= h.maxHops() {
		return nil, 0, errHopLimit
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.forwardTimeout())
	defer cancel()
	return h.Upstream.Search(ctx, q, hops+1)
}

// incomingHops reads the depth this request already travelled. Absent,
// malformed or negative is 0: the failure direction is "one extra hop",
// which MaxHops still bounds, rather than "refuse a legitimate
// first-hop query".
func incomingHops(r *http.Request) int {
	n, err := strconv.Atoi(strings.TrimSpace(r.Header.Get(HopHeader)))
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func (h *DiscHandlers) maxHops() int {
	if h.MaxHops > 0 {
		return h.MaxHops
	}
	return DefaultMaxHops
}

func (h *DiscHandlers) forwardTimeout() time.Duration {
	if h.ForwardTimeout > 0 {
		return h.ForwardTimeout
	}
	return DefaultForwardTimeout
}

// mergeValidity picks the validity period to advertise for a forwarded
// answer: the shorter of ours and the upstream's.
//
// A zero or negative upstream value means it did not say, and we do not
// invent a longer one on its behalf — but we cannot advertise 0 either,
// which consumers read as "do not cache" and which would put the whole
// discovery rate straight back on this NRF. Falling back to the local
// hint is the right reading of "unspecified".
func mergeValidity(local, upstream int) int {
	if upstream <= 0 {
		return local
	}
	if upstream < local {
		return upstream
	}
	return local
}
