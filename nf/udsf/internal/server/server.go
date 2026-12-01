// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"

	"github.com/go-chi/chi/v5"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nudsf_datarepository"
	"github.com/makemytechnology/mmt-studio-core/nf/udsf/internal/store"
)

// Cause strings emitted in ProblemDetails per TS 29.598 §6.1.7.3.
const (
	causeRealmNotFound   = "REALM_NOT_FOUND"
	causeStorageNotFound = "STORAGE_NOT_FOUND"
	causeRecordNotFound  = "RECORD_NOT_FOUND"
	causeMandatoryParam  = "MANDATORY_IE_MISSING"
	causeBadParam        = "MANDATORY_IE_INCORRECT"
)

// Handlers implements the generated ServerInterface by delegating to
// a store.Storage. It is the single dependency-injection point: tests
// pass a mock Storage; production code passes *store.Valkey.
type Handlers struct {
	store  store.Storage
	logger *slog.Logger
}

// New constructs a Handlers with the given Storage. The logger
// defaults to slog.Default if nil.
func New(s store.Storage, logger *slog.Logger) *Handlers {
	if logger == nil {
		logger = slog.Default()
	}
	return &Handlers{store: s, logger: logger}
}

// Router wires the Handlers into a chi.Router. Mount the result under
// the Nudsf-DR base path ("/nudsf-dr/v1"):
//
//	r := chi.NewRouter()
//	r.Mount("/nudsf-dr/v1", server.Router(h))
func Router(h *Handlers) http.Handler {
	r := chi.NewRouter()
	// OAM/observability read (not a 3GPP Nudsf op) — a bulk list of the
	// records under a (realm, storage). Powers the core-console Charging
	// view (CHF charging sessions + CDRs are persisted here). Mounted
	// before the generated tree; chi routes /api statics ahead of the
	// {realmId} wildcard.
	r.Get("/api/udsf/records/{realmId}/{storageId}", h.ListRecords)
	return gen.HandlerFromMux(h, r)
}

// ListRecords is an OAM/observability read: every record body under
// (realmId, storageId), bodies returned verbatim. Not a 3GPP Nudsf op.
func (h *Handlers) ListRecords(w http.ResponseWriter, r *http.Request) {
	realmID := chi.URLParam(r, "realmId")
	storageID := chi.URLParam(r, "storageId")
	recs, err := h.store.ListRecords(r.Context(), realmID, storageID)
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, "", err.Error())
		return
	}
	type outRec struct {
		RecordID string          `json:"recordId"`
		Body     json.RawMessage `json:"body"`
	}
	out := make([]outRec, 0, len(recs))
	for _, e := range recs {
		out = append(out, outRec{RecordID: e.RecordID, Body: json.RawMessage(e.Body)})
	}
	h.writeJSON(w, http.StatusOK, map[string]any{"records": out})
}

// --- ServerInterface ---

// GetRecord implements TS 29.598 §5.2.2.2 + §6.1.3.3.3.1.
func (h *Handlers) GetRecord(w http.ResponseWriter, r *http.Request, realmId, storageId, recordId string) {
	body, meta, err := h.store.GetRecord(r.Context(), realmId, storageId, recordId)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeRecordNotFound, "record not found")
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, "", err.Error())
		return
	}
	resp := gen.RecordBody{Record: toGenRecord(body, meta)}
	h.writeJSON(w, http.StatusOK, resp)
}

// CreateOrUpdateRecord implements TS 29.598 §5.2.2.3 + §5.2.2.4 +
// §6.1.3.3.3.2.
func (h *Handlers) CreateOrUpdateRecord(w http.ResponseWriter, r *http.Request, realmId, storageId, recordId string) {
	defer func() { _, _ = io.Copy(io.Discard, r.Body); _ = r.Body.Close() }()

	var req gen.RecordBody
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "decode RecordBody: "+err.Error())
		return
	}
	body, meta, err := fromGenRecord(req.Record)
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, err.Error())
		return
	}

	// Distinguish create (201) vs update (204) by a single Get before
	// the Put. Two round-trips, but Phase-1 throughput is bounded by
	// far more than this; correctness > nanoseconds.
	existed := true
	if _, _, err := h.store.GetRecord(r.Context(), realmId, storageId, recordId); errors.Is(err, store.ErrNotFound) {
		existed = false
	}

	if err := h.store.PutRecord(r.Context(), realmId, storageId, recordId, body, meta); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, "", err.Error())
		return
	}

	if existed {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.Header().Set("Location", r.URL.Path)
	w.WriteHeader(http.StatusCreated)
}

// DeleteRecord implements TS 29.598 §5.2.2.5 + §6.1.3.3.3.3.
func (h *Handlers) DeleteRecord(w http.ResponseWriter, r *http.Request, realmId, storageId, recordId string) {
	err := h.store.DeleteRecord(r.Context(), realmId, storageId, recordId)
	switch {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, store.ErrNotFound):
		h.writeProblem(w, http.StatusNotFound, causeRecordNotFound, "record not found")
	default:
		h.writeProblem(w, http.StatusInternalServerError, "", err.Error())
	}
}

// --- translation between store types and generated SBI types ---

// toGenRecord builds the generated Record from the storage form.
// Block.value is base64-encoded per the curated YAML.
func toGenRecord(body []byte, meta store.Meta) gen.Record {
	rec := gen.Record{
		Meta: gen.RecordMeta{},
	}
	if len(meta.Tags) > 0 {
		// Generated map is *map[string][]string; copy to avoid
		// callers mutating the storage's internal slice references.
		tags := make(map[string][]string, len(meta.Tags))
		for k, v := range meta.Tags {
			cp := make([]string, len(v))
			copy(cp, v)
			tags[k] = cp
		}
		rec.Meta.Tags = &tags
	}
	if !meta.TTL.IsZero() {
		ttl := meta.TTL
		rec.Meta.Ttl = &ttl
	}
	if meta.SchemaID != "" {
		s := meta.SchemaID
		rec.Meta.SchemaId = &s
	}
	// oapi-codegen renders OpenAPI's "format: byte" as Go []byte and
	// handles the base64 round-trip itself during JSON marshal /
	// unmarshal — Block.Value is the raw bytes here.
	block := gen.Block{Value: append([]byte(nil), body...)}
	if meta.ContentType != "" {
		ct := meta.ContentType
		block.ContentType = &ct
	}
	blocks := []gen.Block{block}
	rec.Blocks = &blocks
	return rec
}

// fromGenRecord extracts (body, meta) from the generated Record.
// Phase-1 records have exactly one Block; multiple Blocks would
// require a multi-Block storage layout we haven't built yet.
func fromGenRecord(rec gen.Record) ([]byte, store.Meta, error) {
	meta := store.Meta{}
	if rec.Meta.Tags != nil {
		meta.Tags = make(map[string][]string, len(*rec.Meta.Tags))
		for k, v := range *rec.Meta.Tags {
			cp := make([]string, len(v))
			copy(cp, v)
			meta.Tags[k] = cp
		}
	}
	if rec.Meta.Ttl != nil {
		meta.TTL = *rec.Meta.Ttl
	}
	if rec.Meta.SchemaId != nil {
		meta.SchemaID = *rec.Meta.SchemaId
	}
	if rec.Blocks == nil || len(*rec.Blocks) == 0 {
		return nil, meta, errors.New("record has no blocks (Phase-1 requires exactly one)")
	}
	if len(*rec.Blocks) > 1 {
		return nil, meta, fmt.Errorf("record has %d blocks (Phase-1 supports exactly one)", len(*rec.Blocks))
	}
	block := (*rec.Blocks)[0]
	if block.Value == nil {
		return nil, meta, errors.New("block.value is required")
	}
	body := append([]byte(nil), block.Value...)
	if block.ContentType != nil {
		meta.ContentType = *block.ContentType
	}
	return body, meta, nil
}

// --- response helpers ---

// writeJSON writes an application/json response with the given status.
func (h *Handlers) writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		h.logger.Error("nf-udsf: encode response", "err", err)
	}
}

// writeProblem writes an application/problem+json response with the
// shape required by TS 29.500 §5.2.7. cause is one of the
// TS 29.598 §6.1.7.3 application-error strings (or empty to omit).
func (h *Handlers) writeProblem(w http.ResponseWriter, status int, cause, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)

	statusPtr := status
	pd := common.ProblemDetails{
		Status: &statusPtr,
	}
	if cause != "" {
		c := cause
		pd.Cause = &c
	}
	if detail != "" {
		d := detail
		pd.Detail = &d
	}
	if err := json.NewEncoder(w).Encode(pd); err != nil {
		h.logger.Error("nf-udsf: encode ProblemDetails", "err", err)
	}
}
