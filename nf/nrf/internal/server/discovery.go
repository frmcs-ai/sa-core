// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	disc "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nnrf_nfdiscovery"
	nrfm "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nnrf_nfmanagement"
	"github.com/makemytechnology/mmt-studio-core/nf/nrf/internal/store"
)

// DiscHandlers implements the generated Nnrf_NFDiscovery
// ServerInterface against the same Postgres store the NFManagement
// handlers use. No shared state on the handler struct.
type DiscHandlers struct {
	store  *store.Postgres
	logger *slog.Logger

	// cache holds the DB result of discovery. Nil = every discovery
	// queries Postgres, which at 1,664 reg/s put the NRF at 1342% of
	// its latency SLO with every other resource idle and its 10-deep
	// connection pool queueing. See disccache.go.
	cache *discCache

	// ValidityPeriod is the operator-configured cache TTL hint returned
	// to the consumer (TS 29.510 §6.2.6.2.2).
	ValidityPeriod int

	// Upstream is the parent NRF in a hierarchy (TS 29.510 §6.1.6).
	// nil (the default) keeps this NRF flat and self-contained; see
	// hierarchy.go for why the hierarchy exists and what bounds it.
	Upstream Upstream

	// MaxHops and ForwardTimeout override the hierarchy defaults.
	MaxHops        int
	ForwardTimeout time.Duration
}

// NewDisc constructs a DiscHandlers from explicit operator policy. Neither
// validityPeriod nor the local cache lifetime has a universal 3GPP value.
func NewDisc(s *store.Postgres, logger *slog.Logger, validityPeriod int, cacheTTL time.Duration) *DiscHandlers {
	if logger == nil {
		logger = slog.Default()
	}
	return &DiscHandlers{
		store: s, logger: logger, ValidityPeriod: validityPeriod,
		// The cache TTL is a backstop, not the correctness mechanism -- every
		// profile mutation invalidates explicitly (see Cache/Invalidate
		// below), so a newly registered NF is discoverable at once
		// rather than after the TTL. The deployment selects the tradeoff
		// between missed-invalidation recovery and database query load.
		cache: newDiscCache(cacheTTL),
	}
}

// Cache exposes the discovery cache so the NFManagement handlers can
// invalidate it on profile mutations. Discovery and management are
// separate handler trees over ONE store; without this the cache would
// serve a deregistered NF until its TTL, and a freshly registered NF
// would be invisible for the same window.
func (h *DiscHandlers) Cache() *discCache { return h.cache }

// InvalidateDiscovery drops the cached candidate sets. Call after any
// NF profile change.
func (h *DiscHandlers) InvalidateDiscovery() { h.cache.invalidate() }

// DiscoveryCacheStats reports hits/misses/collapsed flights.
func (h *DiscHandlers) DiscoveryCacheStats() (hits, misses, flights uint64) {
	return h.cache.stats()
}

// DiscRouter mounts the generated NFDiscovery handler tree.
func DiscRouter(h *DiscHandlers) http.Handler {
	r := chi.NewRouter()
	return disc.HandlerFromMux(h, r)
}

// SearchNFInstances implements TS 29.510 §5.3.2.2.2 (NFDiscover).
//
// The mandatory query parameters target-nf-type and requester-nf-type
// narrow the candidate list. Optional filters (service-names,
// snssais, requester-plmn-list, target-plmn-list, dnn) further
// refine. The consumer applies TS 29.510 §6.3.7 selection rules
// (load, priority, locality) on the returned set.
//
// Slice-1 filters: target-nf-type (mandatory, via DB index),
// service-names (post-query), snssais (post-query). target-plmn-list
// is recorded for logging but does not narrow the result (we don't
// run cross-PLMN discovery yet). dnn is honored only as an SMF /
// UDR filter and is ignored otherwise.
func (h *DiscHandlers) SearchNFInstances(w http.ResponseWriter, r *http.Request, params disc.SearchNFInstancesParams) {
	if params.TargetNfType == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam,
			"target-nf-type is mandatory (TS 29.510 §5.3.2.2.2)")
		return
	}
	if params.RequesterNfType == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam,
			"requester-nf-type is mandatory (TS 29.510 §5.3.2.2.2)")
		return
	}
	limit := 0
	if params.Limit != nil {
		limit = *params.Limit
	}
	// Cached on (nfType, limit) -- the DB query's own arguments. The
	// service-name and S-NSSAI filters below run in Go on this result,
	// so they are applied per-request rather than multiplying the key
	// space. Concurrent misses for one key collapse to a single query.
	candidates, err := h.cache.get(r.Context(), string(params.TargetNfType), limit,
		func(ctx context.Context) ([]*nrfm.NFProfile, error) {
			return h.store.List(ctx, string(params.TargetNfType), limit)
		})
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, err.Error())
		return
	}

	// Optional post-query filters. Done in Go rather than SQL because
	// the JSON-membership predicates are awkward in pgx and the
	// candidate set is small (capped by limit).
	filtered := candidates
	if params.ServiceNames != nil && len(*params.ServiceNames) > 0 {
		filtered = filterByServiceNames(filtered, *params.ServiceNames)
	}
	if params.Snssais != nil && len(*params.Snssais) > 0 {
		filtered = filterBySnssais(filtered, *params.Snssais)
	}

	instances := derefProfiles(filtered)
	validity := h.ValidityPeriod

	// Hierarchy (TS 29.510 §6.1.6). Escalate ONLY when this NRF's own
	// region has no candidate at all — see hierarchy.go. An upstream
	// failure is not a discovery failure: the empty local answer stands,
	// and the consumer already knows what to do with no candidates.
	if len(instances) == 0 {
		up, upValidity, err := h.forward(r, r.URL.Query())
		switch {
		case err != nil:
			h.logger.Warn("nrf-disc: upstream escalation failed",
				"targetNfType", string(params.TargetNfType), "err", err)
		case len(up) > 0:
			instances = up
			validity = mergeValidity(h.ValidityPeriod, upValidity)
			h.logger.Info("nrf-disc: answered from upstream NRF",
				"targetNfType", string(params.TargetNfType),
				"count", len(up), "validity", validity)
		}
	}

	out := disc.SearchResult{
		ValidityPeriod: validity,
		NfInstances:    instances,
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "max-age="+itoa(validity))
	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(out); err != nil {
		h.logger.Error("nrf-disc: encode SearchResult", "err", err)
	}
}

// filterByServiceNames keeps profiles that expose at least one of
// the requested service names (TS 29.510 §6.1.6.3.11).
func filterByServiceNames(profiles []*nrfm.NFProfile, want []nrfm.ServiceName) []*nrfm.NFProfile {
	wantSet := make(map[nrfm.ServiceName]struct{}, len(want))
	for _, s := range want {
		wantSet[s] = struct{}{}
	}
	out := profiles[:0]
	for _, p := range profiles {
		if p.NfServices == nil {
			continue
		}
		for _, svc := range *p.NfServices {
			if _, ok := wantSet[svc.ServiceName]; ok {
				out = append(out, p)
				break
			}
		}
	}
	return out
}

// filterBySnssais keeps profiles whose sNssais list intersects with
// the requested set. S-NSSAI equality = (sst, sd) match per
// TS 23.003 §28.4. We compare via JSON round-trip so the
// profile-side and request-side struct types (both common.Snssai
// underneath) need not match by identity.
func filterBySnssais(profiles []*nrfm.NFProfile, want common.SnssaiList) []*nrfm.NFProfile {
	wantJSON := make(map[string]struct{}, len(want))
	for _, s := range want {
		blob, _ := json.Marshal(s)
		wantJSON[string(blob)] = struct{}{}
	}
	out := profiles[:0]
	for _, p := range profiles {
		if p.SNssais == nil {
			continue
		}
		hit := false
		for _, s := range *p.SNssais {
			blob, _ := json.Marshal(s)
			if _, ok := wantJSON[string(blob)]; ok {
				hit = true
				break
			}
		}
		if hit {
			out = append(out, p)
		}
	}
	return out
}

// derefProfiles flattens []*NFProfile → []NFProfile for the SearchResult.
func derefProfiles(in []*nrfm.NFProfile) []nrfm.NFProfile {
	out := make([]nrfm.NFProfile, len(in))
	for i, p := range in {
		out[i] = *p
	}
	return out
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [16]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

// writeProblem mirrors the NFManagement helper. Re-implemented on
// DiscHandlers to keep the struct independent of *Handlers.
func (h *DiscHandlers) writeProblem(w http.ResponseWriter, status int, cause, detail string) {
	// Re-use the NFManagement common pkg via the shared
	// nf/nrf/internal/server.writeProblem semantics by wrapping a
	// throwaway *Handlers — keeps the ProblemDetails shape
	// identical.
	(&Handlers{logger: h.logger}).writeProblem(w, status, cause, detail)
}
