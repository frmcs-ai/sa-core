// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// DCCF → MFAF fan-out (TS 23.288 §5A.3.2 — data delivery via a
// messaging framework): when an MFAF is configured, every datum the
// DCCF ingests is also handed to the MFAF, which maps it onto its
// configured consumer notification endpoints
// (Nmfaf_3caDataManagement_Notify deliveries). 3GPP does not
// standardise how data enters the messaging framework (§5A.3.2: "the
// Messaging Framework is not standardized by 3GPP"); this repo's MFAF
// exposes its fan-out as POST /configurations/{transRefId}/notify, and
// the DCCF consumes exactly that surface, referencing an MFAF
// configuration created via Nmfaf_3daDataManagement (TS 29.576
// §4.2.2.2). Forwarding is asynchronous and best-effort: ingest never
// fails or waits because the MFAF leg is down.
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	mfafgen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nmfaf_3dadatamanagement"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/telemetry"
)

// MFAF forwards ingested data to the MFAF's fan-out resource.
type MFAF struct {
	endpoint string // MFAF SBI base URL, e.g. http://mfaf:8080
	transRef string // Nmfaf_3daDataManagement configuration (transRefId)
	cli      *http.Client
}

// NewMFAF builds the MFAF forwarder. endpoint is the MFAF's SBI base
// URL (the Nmfaf_3daDataManagement API root is appended); transRef
// names the MFAF configuration whose consumers receive the data.
func NewMFAF(endpoint, transRef string) *MFAF {
	return &MFAF{
		endpoint: strings.TrimRight(endpoint, "/"),
		transRef: transRef,
		cli:      &http.Client{Timeout: config.OperatorDuration("DCCF_MFAF_FORWARD_TIMEOUT")},
	}
}

// Forward hands one ingested sample to the MFAF as an MfafNotification
// (TS 29.576 §5.2.6.2 — the same envelope the MFAF stamps per-consumer
// on delivery). The MFAF fans it out to every notification endpoint in
// the transRef configuration.
func (m *MFAF) Forward(ctx context.Context, s telemetry.LoadSample) error {
	data := map[string]interface{}{}
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, &data); err != nil {
		return err
	}
	body, err := json.Marshal(mfafgen.MfafNotification{Data: &data})
	if err != nil {
		return err
	}
	uri := m.endpoint + "/nmfaf-3dadatamanagement/v1/configurations/" + m.transRef + "/notify"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, uri, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := m.cli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &mfafStatusError{status: resp.StatusCode}
	}
	return nil
}

type mfafStatusError struct{ status int }

func (e *mfafStatusError) Error() string {
	return "mfaf notify returned status " + strconv.Itoa(e.status)
}

// WithMFAF wires the MFAF fan-out trigger: every successfully ingested
// datum is also forwarded to the MFAF (TS 23.288 §5A.3.2). Returns the
// receiver for chaining.
func (h *Handlers) WithMFAF(m *MFAF) *Handlers {
	h.mfaf = m
	return h
}

// forwardToMFAF runs the fan-out leg asynchronously on its own context
// so ingest latency and success are independent of the MFAF.
func (h *Handlers) forwardToMFAF(s telemetry.LoadSample) {
	if h.mfaf == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), config.OperatorDuration("DCCF_MFAF_FORWARD_TIMEOUT"))
		defer cancel()
		if err := h.mfaf.Forward(ctx, s); err != nil {
			h.logger.Warn("dccf: MFAF forward failed", "subject", s.Subject(), "err", err)
			return
		}
		h.logger.Info("dccf: datum forwarded to MFAF", "subject", s.Subject())
	}()
}
