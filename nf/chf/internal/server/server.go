// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package server implements the CHF's Nchf_ConvergedCharging handlers
// (TS 32.291 §5.2.2.2 Create, §5.2.2.3 Update, §5.2.2.4 Release).
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nchf_convergedcharging"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
)

// Cause strings — TS 29.500 §5.2.7.2.
const (
	causeBadParam = "MANDATORY_IE_INCORRECT"
	causeNotFound = "CONTEXT_NOT_FOUND"
	causeInternal = "INTERNAL_ERROR"
)

// UDSF realm/storage for charging sessions + final CDR summaries.
const (
	realm      = "chf"
	storage    = "charging-data"
	storageCDR = "cdrs"
)

// Quota grant statuses (TS 32.291 §6.1.3.2 online-charging lifecycle).
const (
	quotaActive    = "active"
	quotaExhausted = "exhausted"
	quotaExpired   = "expired"
)

// StateClient is the narrow platform/state surface the CHF needs.
type StateClient interface {
	PutRecord(ctx context.Context, realm, storage, recordID string, r state.Record) error
	GetRecord(ctx context.Context, realm, storage, recordID string) (state.Record, error)
	DeleteRecord(ctx context.Context, realm, storage, recordID string) error
	// ListRecords bulk-reads every record under (realm, storage) — used by
	// the OAM charging read to enumerate live sessions + CDRs from UDSF.
	ListRecords(ctx context.Context, realm, storage string) ([]state.ListedRecord, error)
}

// ratingGroupState tracks the online-charging quota state of one rating
// group within a charging session (TS 32.291 §6.1.3.2): cumulative
// granted/used volume, the validity window of the current grant, and
// its status (active / exhausted / expired).
type ratingGroupState struct {
	Granted      int64  `json:"granted"`      // cumulative units granted
	Used         int64  `json:"used"`         // cumulative units reported used
	ValiditySecs int    `json:"validitySecs"` // validity of the current grant
	ExpiresAt    int64  `json:"expiresAt"`    // unix seconds; 0 = no active grant
	Status       string `json:"status"`
}

// remaining returns the still-usable units of the current grant.
func (rg *ratingGroupState) remaining() int64 {
	r := rg.Granted - rg.Used
	if r < 0 {
		return 0
	}
	return r
}

// ChargingSession is the UDSF-persisted charging state. Everything a
// peer CHF replica needs to update or release the session after this
// pod dies (the Phase-3 hinge pattern).
type ChargingSession struct {
	Ref        string                       `json:"ref"`
	SUPI       string                       `json:"supi"`
	Consumer   string                       `json:"consumer"` // node functionality
	Seq        int                          `json:"seq"`
	RatingGrps map[string]*ratingGroupState `json:"ratingGroups"` // key = rating group id (decimal)
	Created    time.Time                    `json:"created"`
}

// totalGranted sums the units granted across all rating groups — the
// running charge against the session credit ceiling.
func (s *ChargingSession) totalGranted() int64 {
	var t int64
	for _, rg := range s.RatingGrps {
		t += rg.Granted
	}
	return t
}

// CDR is the final charging-data record written at session release
// (TS 32.291 §6.1 charging data). It is retained in UDSF for audit /
// downstream export to the BSS mediation layer; CHF itself is
// BSS-agnostic.
type CDR struct {
	Ref        string                       `json:"ref"`
	SUPI       string                       `json:"supi"`
	Consumer   string                       `json:"consumer"`
	RatingGrps map[string]*ratingGroupState `json:"ratingGroups"`
	TotalUsed  int64                        `json:"totalUsed"`
	RatedCost  float64                      `json:"ratedCost"` // TotalUsed × unitCost
	Opened     time.Time                    `json:"opened"`
	Closed     time.Time                    `json:"closed"`
}

// Config tunes the CHF online-charging engine.
type Config struct {
	// GrantVolume is the units granted per rating group per quota
	// request. Default 1 GiB.
	GrantVolume int64
	// SessionCredit caps the total units grantable across the whole
	// charging session — the prepaid-balance analogue (real balances
	// are owned by the BSS). 0 = unlimited. Default 10 GiB.
	SessionCredit int64
	// ValiditySeconds is the validity window advertised with each grant.
	ValiditySeconds int
	// UnitCost is the monetary cost per unit, used only to rate the CDR.
	UnitCost float64
}

func (c *Config) applyDefaults() {
	if c.GrantVolume <= 0 {
		c.GrantVolume = 1 << 30 // 1 GiB
	}
	if c.SessionCredit == 0 {
		c.SessionCredit = 10 << 30 // 10 GiB
	}
	if c.ValiditySeconds <= 0 {
		c.ValiditySeconds = 3600
	}
}

// Handlers implements the Nchf_ConvergedCharging endpoints. Stateless:
// charging sessions live in UDSF.
type Handlers struct {
	st     StateClient
	cfg    Config
	logger *slog.Logger
}

// New constructs a Handlers with the given online-charging config.
func New(st StateClient, cfg Config, logger *slog.Logger) *Handlers {
	if logger == nil {
		logger = slog.Default()
	}
	cfg.applyDefaults()
	return &Handlers{st: st, cfg: cfg, logger: logger}
}

// Router mounts the Nchf_ConvergedCharging paths; the app mounts it
// under /nchf-convergedcharging/v3.
func Router(h *Handlers) http.Handler {
	r := chi.NewRouter()
	r.Post("/chargingdata", h.CreateChargingData)
	r.Post("/chargingdata/{chargingDataRef}/update", h.UpdateChargingData)
	r.Post("/chargingdata/{chargingDataRef}/release", h.ReleaseChargingData)
	return r
}

// OAMRouter mounts the CHF's read-only OAM/observability endpoints; the
// app mounts it under /api/chf. Not part of Nchf (TS 32.291) — it exists so
// the core-console can show charging activity a stateless CHF holds in UDSF.
func OAMRouter(h *Handlers) http.Handler {
	r := chi.NewRouter()
	r.Get("/charging", h.ListCharging)
	return r
}

// sessionSummary is a compact live-charging-session view for OAM.
type sessionSummary struct {
	Ref          string `json:"ref"`
	SUPI         string `json:"supi"`
	Consumer     string `json:"consumer"`
	RatingGroups int    `json:"ratingGroups"`
	Granted      int64  `json:"granted"`
	Used         int64  `json:"used"`
	Created      string `json:"created"`
}

// cdrSummary is a compact final-CDR view for OAM.
type cdrSummary struct {
	Ref       string  `json:"ref"`
	SUPI      string  `json:"supi"`
	Consumer  string  `json:"consumer"`
	TotalUsed int64   `json:"totalUsed"`
	RatedCost float64 `json:"ratedCost"`
	Closed    string  `json:"closed"`
}

// ListCharging is an OAM/observability read: the CHF's live charging
// sessions and released CDRs, summarised from the UDSF-persisted state.
func (h *Handlers) ListCharging(w http.ResponseWriter, r *http.Request) {
	sessions := make([]sessionSummary, 0, 16)
	if recs, err := h.st.ListRecords(r.Context(), realm, storage); err == nil {
		for _, rec := range recs {
			var s ChargingSession
			if json.Unmarshal(rec.Body, &s) != nil {
				continue
			}
			var used int64
			for _, rg := range s.RatingGrps {
				used += rg.Used
			}
			sessions = append(sessions, sessionSummary{
				Ref: s.Ref, SUPI: s.SUPI, Consumer: s.Consumer,
				RatingGroups: len(s.RatingGrps), Granted: s.totalGranted(),
				Used: used, Created: s.Created.Format(time.RFC3339),
			})
		}
	}

	cdrs := make([]cdrSummary, 0, 16)
	if recs, err := h.st.ListRecords(r.Context(), realm, storageCDR); err == nil {
		for _, rec := range recs {
			var c CDR
			if json.Unmarshal(rec.Body, &c) != nil {
				continue
			}
			cdrs = append(cdrs, cdrSummary{
				Ref: c.Ref, SUPI: c.SUPI, Consumer: c.Consumer,
				TotalUsed: c.TotalUsed, RatedCost: c.RatedCost,
				Closed: c.Closed.Format(time.RFC3339),
			})
		}
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{"sessions": sessions, "cdrs": cdrs})
}

// CreateChargingData implements TS 32.291 §5.2.2.2 — opens a charging
// session and grants initial online quota per rating group.
func (h *Handlers) CreateChargingData(w http.ResponseWriter, r *http.Request) {
	req, err := decodeRequest(w, r)
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, err.Error())
		return
	}

	ref := uuid.NewString()
	sess := &ChargingSession{
		Ref:        ref,
		Consumer:   string(req.NfConsumerIdentification.NodeFunctionality),
		Seq:        req.InvocationSequenceNumber,
		RatingGrps: map[string]*ratingGroupState{},
		Created:    time.Now().UTC(),
	}
	if req.SubscriberIdentifier != nil {
		sess.SUPI = *req.SubscriberIdentifier
	}

	resp := h.grantAndAccount(sess, req)

	if err := h.persist(r.Context(), sess); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "persist charging session: "+err.Error())
		return
	}
	h.logger.Info("chf: charging session created",
		"chargingDataRef", ref, "consumer", sess.Consumer, "ratingGroups", len(sess.RatingGrps))

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Location",
		fmt.Sprintf("%s/nchf-convergedcharging/v3/chargingdata/%s", apiRoot(r), ref))
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(resp)
}

// UpdateChargingData implements TS 32.291 §5.2.2.3 — accounts used
// units and grants further quota.
func (h *Handlers) UpdateChargingData(w http.ResponseWriter, r *http.Request) {
	ref := chi.URLParam(r, "chargingDataRef")
	req, err := decodeRequest(w, r)
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, err.Error())
		return
	}
	sess, err := h.load(r.Context(), ref)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "unknown chargingDataRef "+ref)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "load charging session: "+err.Error())
		return
	}

	resp := h.grantAndAccount(sess, req)

	if err := h.persist(r.Context(), sess); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "persist charging session: "+err.Error())
		return
	}
	h.logger.Info("chf: charging session updated", "chargingDataRef", ref)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

// ReleaseChargingData implements TS 32.291 §5.2.2.4 — final accounting,
// CDR generation, and session close.
func (h *Handlers) ReleaseChargingData(w http.ResponseWriter, r *http.Request) {
	ref := chi.URLParam(r, "chargingDataRef")

	sess, err := h.load(r.Context(), ref)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "unknown chargingDataRef "+ref)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "load charging session: "+err.Error())
		return
	}

	// Body (final usage) is optional; account it if present.
	if r.ContentLength != 0 {
		if req, derr := decodeRequest(w, r); derr == nil {
			h.accountUsed(sess, req)
		}
	}

	// Final accounting → CDR (TS 32.291 §6.1), retained in UDSF for
	// downstream export to the BSS mediation layer.
	if err := h.writeCDR(r.Context(), sess); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "write CDR: "+err.Error())
		return
	}
	if err := h.st.DeleteRecord(r.Context(), realm, storage, ref); err != nil && !errors.Is(err, state.ErrNotFound) {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, "delete charging session: "+err.Error())
		return
	}
	h.logger.Info("chf: charging session released",
		"chargingDataRef", ref, "ratingGroups", len(sess.RatingGrps))
	w.WriteHeader(http.StatusNoContent)
}

// writeCDR builds the final charging-data record from the closed
// session and persists it (realm=chf, storage=cdrs, keyed by ref).
func (h *Handlers) writeCDR(ctx context.Context, sess *ChargingSession) error {
	var total int64
	for _, rg := range sess.RatingGrps {
		total += rg.Used
	}
	cdr := CDR{
		Ref:        sess.Ref,
		SUPI:       sess.SUPI,
		Consumer:   sess.Consumer,
		RatingGrps: sess.RatingGrps,
		TotalUsed:  total,
		RatedCost:  float64(total) * h.cfg.UnitCost,
		Opened:     sess.Created,
		Closed:     time.Now().UTC(),
	}
	raw, err := json.Marshal(cdr)
	if err != nil {
		return err
	}
	return h.st.PutRecord(ctx, realm, storageCDR, sess.Ref, state.Record{
		Body:        raw,
		ContentType: "application/json",
	})
}

// grantAndAccount runs the online-charging cycle for one Create/Update
// (TS 32.291 §6.1.3.2): account the reported used units, then grant
// fresh quota per requested rating group up to the session credit
// ceiling, and build the ChargingDataResponse with per-RG result codes.
func (h *Handlers) grantAndAccount(sess *ChargingSession, req *gen.ChargingDataRequest) *gen.ChargingDataResponse {
	h.accountUsed(sess, req)

	now := time.Now().Unix()
	var info []gen.MultipleUnitInformation
	if req.MultipleUnitUsage != nil {
		for _, mu := range *req.MultipleUnitUsage {
			key := strconv.Itoa(mu.RatingGroup)
			rg := sess.RatingGrps[key]
			if rg == nil {
				rg = &ratingGroupState{}
				sess.RatingGrps[key] = rg
			}

			// Expire a stale grant so a re-grant is issued.
			if rg.ExpiresAt != 0 && now > rg.ExpiresAt {
				rg.Status = quotaExpired
			}

			grant, code := h.grant(sess, rg, mu.RequestedUnit)
			mui := gen.MultipleUnitInformation{RatingGroup: mu.RatingGroup, ResultCode: &code}
			if grant > 0 {
				vt := h.cfg.ValiditySeconds
				g := grant
				mui.GrantedUnit = &gen.GrantedUnit{TotalVolume: &g}
				mui.ValidityTime = &vt
			}
			info = append(info, mui)
		}
	}
	failover := gen.SessionFailover("FAILOVER_SUPPORTED")
	return &gen.ChargingDataResponse{
		InvocationSequenceNumber: req.InvocationSequenceNumber,
		InvocationTimeStamp:      time.Now().UTC(),
		SessionFailover:          &failover,
		MultipleUnitInformation:  &info,
	}
}

// grant issues quota for one rating group, bounded by the per-grant
// size, the caller's requested units, and the remaining session credit
// (the prepaid ceiling). It returns the granted units and the TS 32.291
// §6.1.6.3.14 result code: QUOTA_LIMIT_REACHED when the ceiling is hit,
// SUCCESS otherwise.
func (h *Handlers) grant(sess *ChargingSession, rg *ratingGroupState, requested *gen.RequestedUnit) (int64, gen.ResultCode) {
	remainingCredit := h.cfg.SessionCredit - sess.totalGranted()
	if remainingCredit <= 0 {
		rg.Status = quotaExhausted
		rg.ExpiresAt = 0
		return 0, gen.ResultCode("QUOTA_LIMIT_REACHED")
	}

	grant := h.cfg.GrantVolume
	if requested != nil && requested.TotalVolume != nil && *requested.TotalVolume > 0 && *requested.TotalVolume < grant {
		grant = *requested.TotalVolume
	}
	if grant > remainingCredit {
		grant = remainingCredit
	}

	rg.Granted += grant
	rg.ValiditySecs = h.cfg.ValiditySeconds
	rg.ExpiresAt = time.Now().Unix() + int64(h.cfg.ValiditySeconds)
	rg.Status = quotaActive
	return grant, gen.ResultCode("SUCCESS")
}

// accountUsed folds reported used volume into the per-rating-group
// running totals.
func (h *Handlers) accountUsed(sess *ChargingSession, req *gen.ChargingDataRequest) {
	if req.MultipleUnitUsage == nil {
		return
	}
	for _, mu := range *req.MultipleUnitUsage {
		if mu.UsedUnitContainer == nil {
			continue
		}
		key := strconv.Itoa(mu.RatingGroup)
		rg := sess.RatingGrps[key]
		if rg == nil {
			rg = &ratingGroupState{}
			sess.RatingGrps[key] = rg
		}
		for _, uu := range *mu.UsedUnitContainer {
			if uu.TotalVolume != nil {
				rg.Used += *uu.TotalVolume
			}
		}
	}
}

// --- persistence ---

func (h *Handlers) persist(ctx context.Context, sess *ChargingSession) error {
	raw, err := json.Marshal(sess)
	if err != nil {
		return err
	}
	return h.st.PutRecord(ctx, realm, storage, sess.Ref, state.Record{
		Body:        raw,
		ContentType: "application/json",
	})
}

func (h *Handlers) load(ctx context.Context, ref string) (*ChargingSession, error) {
	rec, err := h.st.GetRecord(ctx, realm, storage, ref)
	if err != nil {
		return nil, err
	}
	var sess ChargingSession
	if err := json.Unmarshal(rec.Body, &sess); err != nil {
		return nil, fmt.Errorf("decode charging session: %w", err)
	}
	return &sess, nil
}

// --- helpers ---

func decodeRequest(w http.ResponseWriter, r *http.Request) (*gen.ChargingDataRequest, error) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read body: %w", err)
	}
	var req gen.ChargingDataRequest
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, fmt.Errorf("ChargingDataRequest decode: %w", err)
	}
	return &req, nil
}

func apiRoot(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func (h *Handlers) writeProblem(w http.ResponseWriter, status int, cause, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	pd := common.ProblemDetails{Status: &status, Cause: &cause, Detail: &detail}
	_ = json.NewEncoder(w).Encode(pd)
}
