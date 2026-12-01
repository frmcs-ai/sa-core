// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package server implements the NRF's NFManagement HTTP handlers.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nnrf_nfmanagement"
	"github.com/makemytechnology/mmt-studio-core/nf/nrf/internal/heartbeat"
	"github.com/makemytechnology/mmt-studio-core/nf/nrf/internal/store"
)

// Cause strings — TS 29.500 §5.2.7 + TS 29.510 §6.1.7.3 / §6.2.7.3.
const (
	causeNotFound         = "NF_INSTANCE_NOT_FOUND"
	causeBadParam         = "MANDATORY_IE_INCORRECT"
	causeUnsupportedPatch = "UNSUPPORTED_PATCH"
	causeInternal         = "INTERNAL_ERROR"
)

// Handlers implements the generated ServerInterface by delegating to
// a *store.Postgres. No state of its own.
type Handlers struct {
	store  *store.Postgres
	hb     *heartbeat.Supervisor
	logger *slog.Logger

	// onProfileChange invalidates the discovery cache. Discovery and
	// management are separate handler trees over ONE store, so a
	// mutation here is invisible to the cache over there unless it is
	// told. Without this a deregistered NF stays discoverable until the
	// TTL, and a freshly registered one is invisible for the same
	// window -- which at bring-up makes consumers fail discovery and
	// back off, reading exactly like a dependency outage.
	// nil = no cache attached (tests, or discovery disabled).
	onProfileChange func()
}

// SetProfileChangeHook installs the discovery-cache invalidator.
func (h *Handlers) SetProfileChangeHook(f func()) { h.onProfileChange = f }

// profileChanged fires the hook. Named rather than inlined so every
// mutation site reads identically and a new one is obvious if it omits
// the call.
func (h *Handlers) profileChanged() {
	if h.onProfileChange != nil {
		h.onProfileChange()
	}
}

// New constructs a Handlers. hb may be nil (heart-beat supervision
// disabled — a default-granting supervisor is substituted so the
// registration response still carries heartBeatTimer per
// TS 29.510 §5.2.2.3.2).
func New(s *store.Postgres, hb *heartbeat.Supervisor, logger *slog.Logger) *Handlers {
	if logger == nil {
		logger = slog.Default()
	}
	if hb == nil {
		hb = heartbeat.New(s, 0, logger)
	}
	h := &Handlers{store: s, hb: hb, logger: logger}
	// Supervision-driven SUSPENDED flips notify subscribers exactly
	// like handler-driven profile changes (TS 29.510 §5.2.2.3.2).
	hb.SetOnStatusChange(func(id uuid.UUID) {
		profile, err := s.Get(context.Background(), id)
		if err != nil {
			return
		}
		h.notify(string(profile.NfType), nfProfileChanged, profile)
	})
	return h
}

// Router mounts the generated NRF handler tree onto a chi.Router and
// returns it.
func Router(h *Handlers) http.Handler {
	r := chi.NewRouter()
	return gen.HandlerFromMux(h, r)
}

// --- ServerInterface ---

// RegisterNFInstance implements TS 29.510 §5.2.2.2.2 (PUT). The path
// {nfInstanceID} is the URL identity; the body's nfInstanceId MUST
// match (TS 29.510 §5.2.2.2.4 abnormal — "URI inconsistency").
func (h *Handlers) RegisterNFInstance(w http.ResponseWriter, r *http.Request, nfInstanceID common.NfInstanceId) {
	defer func() { _, _ = io.Copy(io.Discard, r.Body); _ = r.Body.Close() }()

	var profile gen.NFProfile
	if err := json.NewDecoder(r.Body).Decode(&profile); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "decode NFProfile: "+err.Error())
		return
	}
	if uuid.UUID(profile.NfInstanceId) != uuid.UUID(nfInstanceID) {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam,
			fmt.Sprintf("nfInstanceId mismatch: path=%s body=%s",
				uuid.UUID(nfInstanceID), uuid.UUID(profile.NfInstanceId)))
		return
	}
	if profile.NfType == "" || profile.NfStatus == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam,
			"nfType and nfStatus are mandatory (TS 29.510 §6.1.6.2.2)")
		return
	}

	// TS 29.510 §5.2.2.3.2: the heart-beat interval "is returned by
	// the NRF to the NF Service Consumer as a result of a successful
	// registration". Grant (accept in-bounds proposal, else the NRF's
	// preconfigured value — TS 29.510 §6.1.6.2.2), persist with the
	// profile, echo in the response.
	granted := h.hb.Grant(profile.HeartBeatTimer)
	profile.HeartBeatTimer = &granted

	created, err := h.store.Put(r.Context(), &profile)
	h.profileChanged() // registration: the new NF must be discoverable NOW
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, err.Error())
		return
	}
	// Supervision: (re-)arm the expiry timer. Also the recovery path —
	// a SUSPENDED NF re-registering lands here with nfStatus
	// REGISTERED replacing the row.
	h.hb.Rearm(r.Context(), uuid.UUID(profile.NfInstanceId), granted)
	w.Header().Set("Location", "/nnrf-nfm/v1/nf-instances/"+uuid.UUID(profile.NfInstanceId).String())
	status := http.StatusOK
	event := nfProfileChanged
	if created {
		status = http.StatusCreated
		event = nfRegistered
	}
	// TS 29.510 §5.2.2.6 NFStatusNotify — tell subscribers a profile
	// for this NF type appeared (or changed on full re-registration).
	h.notify(string(profile.NfType), event, &profile)
	h.writeJSON(w, status, &profile)
}

// UpdateNFInstance implements TS 29.510 §5.2.2.3.2 (PATCH +
// heartbeat). Empty body is rejected; non-whitelisted patch paths
// return UNSUPPORTED_PATCH.
//
// Heartbeat path: an empty-but-well-formed PATCH (e.g.
// [{"op":"test","path":"/nfStatus","value":"REGISTERED"}]) bumps
// last_heartbeat_at without touching any column. Our whitelist
// accepts replace on /nfStatus, /load, /capacity; any whitelisted
// replace ALSO bumps last_heartbeat_at as a side effect.
func (h *Handlers) UpdateNFInstance(w http.ResponseWriter, r *http.Request, nfInstanceID common.NfInstanceId) {
	defer func() { _, _ = io.Copy(io.Discard, r.Body); _ = r.Body.Close() }()

	var patches gen.UpdateNFInstanceApplicationJSONPatchPlusJSONBody
	if err := json.NewDecoder(r.Body).Decode(&patches); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "decode JSON-Patch: "+err.Error())
		return
	}
	if len(patches) == 0 {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "empty patch list")
		return
	}
	id := uuid.UUID(nfInstanceID)

	for _, p := range patches {
		switch p.Op {
		case "test":
			// Pure precondition — no mutation, counts as heartbeat.
			continue
		case "replace":
			if err := h.store.PatchField(r.Context(), id, p.Path, p.Value); err != nil {
				switch {
				case errors.Is(err, store.ErrNotFound):
					h.writeProblem(w, http.StatusNotFound, causeNotFound,
						"no NF instance "+id.String())
					return
				case errors.Is(err, store.ErrUnsupportedPatch):
					h.writeProblem(w, http.StatusBadRequest, causeUnsupportedPatch,
						"patch path "+p.Path+" not supported")
					return
				default:
					h.writeProblem(w, http.StatusInternalServerError, causeInternal, err.Error())
					return
				}
			}
		default:
			h.writeProblem(w, http.StatusBadRequest, causeUnsupportedPatch,
				"only 'replace' / 'test' patch ops supported, got "+string(p.Op))
			return
		}
	}
	// Every accepted PATCH is a profile update, i.e. a heart-beat
	// (TS 29.510 §5.2.2.3.2): bump last_heartbeat_at, revive a
	// SUSPENDED profile to REGISTERED, and re-arm the expiry timer
	// with the granted interval.
	interval, revived, err := h.store.Heartbeat(r.Context(), id)
	// Invalidate on ANY accepted PATCH, not only on revival. A PATCH
	// mutates profile fields — load, capacity, nfStatus — and the cache
	// holds WHOLE profiles, so a load update that did not revive
	// anything still makes the cached copy wrong. Consumers apply
	// TS 29.510 §6.3.7 selection on load and priority, so serving a
	// stale load value actively misdirects traffic.
	h.profileChanged()
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound,
				"no NF instance "+id.String())
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, err.Error())
		return
	}
	granted := h.hb.DefaultSeconds()
	if interval != nil {
		granted = *interval
	}
	h.hb.Rearm(r.Context(), id, granted)
	if revived {
		h.logger.Info("nrf: NF recovered from SUSPENDED via heart-beat", "nfInstanceId", id)
		if p, err := h.store.Get(r.Context(), id); err == nil {
			h.notify(string(p.NfType), nfProfileChanged, p)
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

// DeregisterNFInstance implements TS 29.510 §5.2.2.4.2.
func (h *Handlers) DeregisterNFInstance(w http.ResponseWriter, r *http.Request, nfInstanceID common.NfInstanceId) {
	id := uuid.UUID(nfInstanceID)
	// Load the profile before deleting so NFStatusNotify can match
	// subscribers by NF type (the row is gone after Delete).
	profile, _ := h.store.Get(r.Context(), id)
	defer h.profileChanged() // deregistration: stop offering a dead NF
	if err := h.store.Delete(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound,
				"no NF instance "+id.String())
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, err.Error())
		return
	}
	// Explicit deregistration: drop the heart-beat expiry timer.
	h.hb.CancelTimer(r.Context(), id)
	if profile != nil {
		h.notify(string(profile.NfType), nfDeregistered, profile)
	}
	w.WriteHeader(http.StatusNoContent)
}

// GetNFInstance implements TS 29.510 §5.2.2.5.2.
func (h *Handlers) GetNFInstance(w http.ResponseWriter, r *http.Request, nfInstanceID common.NfInstanceId) {
	id := uuid.UUID(nfInstanceID)
	p, err := h.store.Get(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound,
				"no NF instance "+id.String())
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, err.Error())
		return
	}
	h.writeJSON(w, http.StatusOK, p)
}

// GetNFInstances implements TS 29.510 §5.2.2.6.2 (NFListRetrieval).
// Returns the 3gppHal+json wrapper with `_links` map.
func (h *Handlers) GetNFInstances(w http.ResponseWriter, r *http.Request, params gen.GetNFInstancesParams) {
	var nfTypeFilter string
	if params.NfType != nil {
		nfTypeFilter = string(*params.NfType)
	}
	limit := 0
	if params.Limit != nil {
		limit = *params.Limit
	}
	profiles, err := h.store.List(r.Context(), nfTypeFilter, limit)
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, err.Error())
		return
	}
	base := strings.TrimRight(absoluteRoot(r), "/")
	links := make(map[string]map[string]string, len(profiles))
	for i, p := range profiles {
		id := uuid.UUID(p.NfInstanceId).String()
		href := base + "/nnrf-nfm/v1/nf-instances/" + id
		key := fmt.Sprintf("item:%d", i)
		links[key] = map[string]string{"href": href}
	}
	body := map[string]any{"_links": links}
	w.Header().Set("Content-Type", "application/3gppHal+json")
	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		h.logger.Error("nrf: encode list", "err", err)
	}
}

// absoluteRoot reconstructs the base URL of this server from the
// incoming request. Honours X-Forwarded-Proto/Host if a reverse proxy
// terminates TLS.
func absoluteRoot(r *http.Request) string {
	scheme := "http"
	if proto := r.Header.Get("X-Forwarded-Proto"); proto != "" {
		scheme = proto
	} else if r.TLS != nil {
		scheme = "https"
	}
	host := r.Host
	if fh := r.Header.Get("X-Forwarded-Host"); fh != "" {
		host = fh
	}
	return scheme + "://" + host
}

// --- response helpers ---

func (h *Handlers) writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		h.logger.Error("nrf: encode response", "err", err)
	}
}

func (h *Handlers) writeProblem(w http.ResponseWriter, status int, cause, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	pd := common.ProblemDetails{Status: &status}
	if cause != "" {
		c := cause
		pd.Cause = &c
	}
	if detail != "" {
		d := detail
		pd.Detail = &d
	}
	if err := json.NewEncoder(w).Encode(pd); err != nil {
		h.logger.Error("nrf: encode ProblemDetails", "err", err)
	}
}
