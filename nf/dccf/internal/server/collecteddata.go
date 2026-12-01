// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/state"
	"github.com/makemytechnology/mmt-studio-core/platform/telemetry"
)

// The DCCF is the "collect once" point of the AI-native data fabric:
// data sources (NFs, or the OTel→3GPP bridge) push OAM performance data
// here (TS 23.288 §6.2.3.2 — data collection from OAM performance data
// report), and consumers (the NWDAF AnLF) retrieve it via
// Ndccf_DataManagement_Fetch (TS 29.574 §4.2.2.5). One collection, many
// consumers.
//
// Storage model: a bounded, TTL'd window of the most recent samples per
// subject in UDSF (realm=dccf, storage=collected-data, recordId=subject),
// where a subject is an NF type ("AMF") or a slice ("slice_<snssai>") —
// so the same store serves per-NF and per-slice analytics. Ingest is a
// read-modify-write on that window; for aggregate telemetry a lost
// sample under a cross-replica race is harmless (the next supersedes
// it), so no locking is taken.
const storageCollected = "collected-data"

// collectedData is the UDSF-persisted per-NF-type sample window.
type collectedData struct {
	Samples []telemetry.LoadSample `json:"samples"`
}

// IngestCollectedData accepts one OAM load sample from a data source
// and appends it to the collected window for that NF type.
func (h *Handlers) IngestCollectedData(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "read body: "+err.Error())
		return
	}
	var s telemetry.LoadSample
	if err := json.Unmarshal(body, &s); err != nil {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "decode LoadSample: "+err.Error())
		return
	}
	subject := s.Subject()
	if subject == "" {
		h.writeProblem(w, http.StatusBadRequest, causeBadParam, "one of nfType / snssai is mandatory")
		return
	}
	s = s.Normalize()

	cur := h.loadCollected(r, subject)
	cur.Samples = append(cur.Samples, s)
	maxSamples := config.OperatorInt("DCCF_MAX_SAMPLES_PER_SUBJECT")
	if len(cur.Samples) > maxSamples {
		cur.Samples = cur.Samples[len(cur.Samples)-maxSamples:]
	}
	blob, err := json.Marshal(cur)
	if err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, err.Error())
		return
	}
	if err := h.st.PutRecord(r.Context(), realm, storageCollected, subject, state.Record{
		Body:        blob,
		ContentType: "application/json",
		TTL:         time.Now().UTC().Add(config.OperatorDuration("DCCF_COLLECTED_DATA_TTL")),
	}); err != nil {
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, err.Error())
		return
	}
	// MFAF fan-out trigger (TS 23.288 §5A.3.2): hand the datum to the
	// messaging framework so the MFAF delivers it to its configured
	// consumers. Async + best-effort — never fails the ingest (mfaf.go).
	h.forwardToMFAF(s)
	w.WriteHeader(http.StatusNoContent)
}

// FetchCollectedData implements Ndccf_DataManagement_Fetch (TS 29.574
// §4.2.2.5): a consumer retrieves the collected samples for an NF type.
func (h *Handlers) FetchCollectedData(w http.ResponseWriter, r *http.Request) {
	subject := chi.URLParam(r, "subject")
	rec, err := h.st.GetRecord(r.Context(), realm, storageCollected, subject)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			h.writeProblem(w, http.StatusNotFound, causeNotFound, "no collected data for "+subject)
			return
		}
		h.writeProblem(w, http.StatusInternalServerError, causeInternal, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(rec.Body)
}

// loadCollected reads the current window for an NF type, returning an
// empty window when none exists yet.
func (h *Handlers) loadCollected(r *http.Request, subject string) collectedData {
	rec, err := h.st.GetRecord(r.Context(), realm, storageCollected, subject)
	if err != nil {
		return collectedData{}
	}
	var cd collectedData
	if json.Unmarshal(rec.Body, &cd) != nil {
		return collectedData{}
	}
	return cd
}
