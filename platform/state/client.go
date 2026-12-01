// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package state

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nudsf_datarepository"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"

	"github.com/makemytechnology/mmt-studio-core/platform/sbihttp"
)

// ErrNotFound is returned by GetRecord when the UDSF answers 404 with
// cause = RECORD_NOT_FOUND (or REALM_NOT_FOUND / STORAGE_NOT_FOUND).
// NFs treat this as "no context yet" — the absence of a record on
// lookup is the normal state for the first message of a UE
// procedure.
var ErrNotFound = errors.New("state: record not found")

// ErrNotStarted is returned by record operations before Start has
// successfully run.
var ErrNotStarted = errors.New("state: client not started")

// HTTPError wraps any non-2xx UDSF response that's not a known
// sentinel (i.e. not 404). The ProblemDetails fields are populated
// when the UDSF returned a structured TS 29.500 §5.2.7 body.
type HTTPError struct {
	StatusCode int
	Cause      string
	Title      string
	Detail     string
	RawBody    []byte
}

func (e *HTTPError) Error() string {
	parts := []string{fmt.Sprintf("state: UDSF responded %d", e.StatusCode)}
	if e.Cause != "" {
		parts = append(parts, "cause="+e.Cause)
	}
	if e.Detail != "" {
		parts = append(parts, e.Detail)
	}
	return strings.Join(parts, ": ")
}

// Record is the NF-facing representation of a Nudsf record. Body is
// the opaque payload the NF wishes to externalise (any serialisation
// — JSON, protobuf, plain bytes — is fine). The Tags / TTL /
// SchemaID fields map to the spec's RecordMeta (TS 29.598 §6.1.6.2.3)
// and are persisted alongside the Body. All Meta fields are
// optional; the zero Record carries only an empty Body.
type Record struct {
	// Body is the serialised context. Stored verbatim. Empty Body
	// is allowed (a record with metadata only).
	Body []byte

	// ContentType is an advisory hint about how Body is encoded.
	// Carried through the generated Block.contentType field.
	ContentType string

	// Tags map tag-name → value-list. Used by the (Phase-2)
	// RecordCollection search resource; Phase-1 stores them verbatim.
	Tags map[string][]string

	// TTL is the wall-clock expiry. Zero value = no expiry.
	TTL time.Time

	// SchemaID names a MetaSchema the record's tags comply with.
	// Phase-1: opaque (no enforcement).
	SchemaID string
}

// Client is the substrate Nudsf client. Safe for concurrent use
// after Start returns.
type Client struct {
	cfg Config

	mu      sync.RWMutex
	httpCli *http.Client
	// transport is kept separately from httpCli.Transport because the
	// latter is the saturation wrapper; Stop needs the real one to
	// close idle connections.
	transport *http.Transport
	// h2c is non-nil when the client half of h2c applied. Its idle
	// connections are not reached by transport.CloseIdleConnections.
	h2c   *sbihttp.ClientTransport
	inner *gen.ClientWithResponses

	// pool is the saturation source for the connection pool. Built in
	// Start; nil until then, so Pool() must tolerate that.
	pool *saturation.PoolSource
}

// Pool returns the saturation source for this client's connection
// pool, or nil before a successful Start and after Stop. NFs register
// it so "which resource is binding" can name the state path (see
// platform/observability/saturation).
func (c *Client) Pool() *saturation.PoolSource {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.pool
}

// New builds a Client from cfg. The HTTP transport and gen.Client
// are constructed in Start so timeout / pool tuning reflects any
// Config edits between New and Start.
func New(cfg Config) (*Client, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &Client{cfg: cfg}, nil
}

// Name implements lifecycle.Component.
func (c *Client) Name() string { return "udsf" }

// Start initialises the HTTP transport and performs a reachability
// check before publishing the client. A failure here means the UDSF is
// down at boot; the NF should refuse readiness rather than serve traffic
// against a broken state path. Failed starts leave the Client exactly as
// New did so lifecycle startup retries can safely call Start again.
func (c *Client) Start(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.inner != nil {
		return errors.New("state: Start called twice")
	}
	// Connection pooling is load-bearing here, not a tuning nicety.
	// Without MaxIdleConnsPerHost, Go retains only 2 idle connections
	// per host (http.DefaultMaxIdleConnsPerHost); every UE-context op
	// past those opens a fresh TCP connection that is CLOSED on release
	// and parks an ephemeral port in TIME_WAIT for 60s. Under a 10K
	// registration storm the AMF exhausts ip_local_port_range and fails
	// with "connect: cannot assign requested address" — the measured
	// 10K control-plane wall (scale-tester docs/CP-RUNGS.md). Note that
	// ForceAttemptHTTP2 does NOT rescue this: it only upgrades HTTPS
	// origins, and SBI here is plaintext http://, so this is HTTP/1.1
	// where reuse depends entirely on the idle pool.
	//
	// KeepAlive on the dialer keeps pooled sockets alive across idle
	// gaps so they are reused rather than silently reaped mid-storm.
	dialer := &net.Dialer{
		Timeout:   c.cfg.DialTimeout,
		KeepAlive: config.OperatorDuration("STATE_CLIENT_KEEPALIVE"),
	}
	// A zero MaxIdleConnsPerHost silently reverts to Go's default of 2,
	// which is the outage described above — so a Config built in code
	// (tests, embedders) gets the safe floor too, not just env-built
	// ones. Callers who really want Go's default must set it explicitly
	// to a small positive number.
	maxIdlePerHost := c.cfg.MaxIdleConnsPerHost
	if maxIdlePerHost <= 0 {
		maxIdlePerHost = 512
	}
	maxIdle := c.cfg.MaxIdleConns
	if maxIdle <= 0 {
		maxIdle = 1024
	}
	transport := &http.Transport{
		DialContext:         dialer.DialContext,
		IdleConnTimeout:     c.cfg.IdleConnTimeout,
		ForceAttemptHTTP2:   true,
		MaxIdleConnsPerHost: maxIdlePerHost,
		MaxIdleConns:        maxIdle,
		MaxConnsPerHost:     c.cfg.MaxConnsPerHost,
	}
	// AMF -> UDSF is the hottest SBI pair in the estate, so it is the
	// one that gains most from multiplexing: under h2c the 512-deep
	// idle pool above collapses to a connection or two per UDSF pod.
	h2cTP := sbihttp.UpgradeTransport(transport, c.cfg.DialTimeout, transport.IdleConnTimeout)
	// Instrument the pool that caused the outage described above, so
	// the next time it binds it says so instead of being bisected for.
	// PoolSource.Queued counts requests parked waiting for a
	// connection, which rises before any utilisation gauge moves.
	// Capacity is MaxConnsPerHost; when that is 0 the pool is
	// unbounded and the source honestly reports queueing only.
	pool := saturation.NewPoolSource("udsf-pool", c.cfg.MaxConnsPerHost)
	httpCli := &http.Client{
		Timeout:   c.cfg.RequestTimeout,
		Transport: pool.Instrument(transport),
	}
	server := strings.TrimRight(c.cfg.Endpoint, "/") + "/nudsf-dr/" + c.cfg.APIVersion
	inner, err := gen.NewClientWithResponses(server, gen.WithHTTPClient(httpCli))
	if err != nil {
		transport.CloseIdleConnections()
		h2cTP.CloseIdleConnections()
		return fmt.Errorf("state: build gen client: %w", err)
	}
	if err := c.probe(ctx, httpCli); err != nil {
		transport.CloseIdleConnections()
		h2cTP.CloseIdleConnections()
		return err
	}

	// Commit the fully checked client atomically. In particular, do not set
	// inner before probe succeeds: lifecycle.Manager retries Start after a
	// transient dependency failure, and a half-published client would turn
	// that retry into the permanent "Start called twice" failure.
	c.httpCli = httpCli
	c.transport = transport
	c.h2c = h2cTP
	c.inner = inner
	c.pool = pool
	return nil
}

// Stop closes idle connections and unsets the client.
func (c *Client) Stop(_ context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.httpCli == nil {
		return nil
	}
	if c.transport != nil {
		c.transport.CloseIdleConnections()
		c.h2c.CloseIdleConnections()
	}
	c.httpCli = nil
	c.transport = nil
	c.h2c = nil
	c.inner = nil
	c.pool = nil
	return nil
}

// Check probes the UDSF root path. Returns nil if any well-formed
// HTTP response comes back; suitable for
// health.Registry.Register("udsf", c.Check).
func (c *Client) Check(ctx context.Context) error {
	c.mu.RLock()
	httpCli := c.httpCli
	c.mu.RUnlock()
	if httpCli == nil {
		return ErrNotStarted
	}
	return c.probe(ctx, httpCli)
}

func (c *Client) probe(ctx context.Context, httpCli *http.Client) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead,
		strings.TrimRight(c.cfg.Endpoint, "/")+"/nudsf-dr/"+c.cfg.APIVersion+"/", nil)
	if err != nil {
		return err
	}
	resp, err := httpCli.Do(req)
	if err != nil {
		return fmt.Errorf("state: probe: %w", err)
	}
	_ = resp.Body.Close()
	return nil
}

// ListedRecord is one record returned by ListRecords: the recordID and the
// stored body (verbatim JSON).
type ListedRecord struct {
	RecordID string          `json:"recordId"`
	Body     json.RawMessage `json:"body"`
}

// ListRecords is an OAM/observability bulk read of every record under
// (realm, storage). This is NOT a 3GPP Nudsf operation — it calls the UDSF's
// /api/udsf/records OAM route — used by the console to list a CHF's charging
// sessions + CDRs. Bodies are returned verbatim.
func (c *Client) ListRecords(ctx context.Context, realm, storage string) ([]ListedRecord, error) {
	c.mu.RLock()
	httpCli := c.httpCli
	c.mu.RUnlock()
	if httpCli == nil {
		return nil, ErrNotStarted
	}
	u := strings.TrimRight(c.cfg.Endpoint, "/") + "/nudsf-dr/" + c.cfg.APIVersion +
		"/api/udsf/records/" + url.PathEscape(realm) + "/" + url.PathEscape(storage)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := httpCli.Do(req)
	if err != nil {
		return nil, fmt.Errorf("state: list records: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, &HTTPError{StatusCode: resp.StatusCode}
	}
	var out struct {
		Records []ListedRecord `json:"records"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("state: decode records: %w", err)
	}
	return out.Records, nil
}

// PutRecord writes the record. Spec: TS 29.598 §5.2.2.3 (Create) /
// §5.2.2.4 (Update) + §6.1.3.3.3.2.
func (c *Client) PutRecord(ctx context.Context, realm, storage, recordID string, r Record) error {
	if err := validateIDs(realm, storage, recordID); err != nil {
		return err
	}
	inner, err := c.getInner()
	if err != nil {
		return err
	}
	body := gen.CreateOrUpdateRecordJSONRequestBody{Record: toGenRecord(r)}
	resp, err := inner.CreateOrUpdateRecordWithResponse(ctx, realm, storage, recordID, body)
	if err != nil {
		return fmt.Errorf("state: PUT: %w", err)
	}
	switch resp.HTTPResponse.StatusCode {
	case http.StatusOK, http.StatusCreated, http.StatusNoContent:
		return nil
	default:
		return errFromCreateResp(resp)
	}
}

// GetRecord retrieves the record. Spec: TS 29.598 §5.2.2.2 (Query) +
// §6.1.3.3.3.1. Returns ErrNotFound on 404.
func (c *Client) GetRecord(ctx context.Context, realm, storage, recordID string) (Record, error) {
	if err := validateIDs(realm, storage, recordID); err != nil {
		return Record{}, err
	}
	inner, err := c.getInner()
	if err != nil {
		return Record{}, err
	}
	resp, err := inner.GetRecordWithResponse(ctx, realm, storage, recordID)
	if err != nil {
		return Record{}, fmt.Errorf("state: GET: %w", err)
	}
	switch resp.HTTPResponse.StatusCode {
	case http.StatusOK:
		if resp.JSON200 == nil {
			return Record{}, fmt.Errorf("state: GET 200 but no RecordBody")
		}
		return fromGenRecord(resp.JSON200.Record)
	case http.StatusNotFound:
		return Record{}, ErrNotFound
	default:
		return Record{}, errFromGetResp(resp)
	}
}

// DeleteRecord removes the record. Spec: TS 29.598 §5.2.2.5 (Delete)
// + §6.1.3.3.3.3. Treats 404 as success — the caller's intent ("this
// record should not exist") is satisfied either way.
func (c *Client) DeleteRecord(ctx context.Context, realm, storage, recordID string) error {
	if err := validateIDs(realm, storage, recordID); err != nil {
		return err
	}
	inner, err := c.getInner()
	if err != nil {
		return err
	}
	resp, err := inner.DeleteRecordWithResponse(ctx, realm, storage, recordID)
	if err != nil {
		return fmt.Errorf("state: DELETE: %w", err)
	}
	switch resp.HTTPResponse.StatusCode {
	case http.StatusOK, http.StatusNoContent, http.StatusNotFound:
		return nil
	default:
		return errFromDeleteResp(resp)
	}
}

// --- internals ---

func (c *Client) getInner() (*gen.ClientWithResponses, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.inner == nil {
		return nil, ErrNotStarted
	}
	return c.inner, nil
}

// toGenRecord builds the generated Record from the NF-facing form.
// oapi-codegen handles base64 transparently for Block.Value ([]byte).
func toGenRecord(r Record) gen.Record {
	rec := gen.Record{Meta: gen.RecordMeta{}}
	if len(r.Tags) > 0 {
		tags := make(map[string][]string, len(r.Tags))
		for k, v := range r.Tags {
			cp := make([]string, len(v))
			copy(cp, v)
			tags[k] = cp
		}
		rec.Meta.Tags = &tags
	}
	if !r.TTL.IsZero() {
		ttl := r.TTL
		rec.Meta.Ttl = &ttl
	}
	if r.SchemaID != "" {
		s := r.SchemaID
		rec.Meta.SchemaId = &s
	}
	block := gen.Block{Value: append([]byte(nil), r.Body...)}
	if r.ContentType != "" {
		ct := r.ContentType
		block.ContentType = &ct
	}
	blocks := []gen.Block{block}
	rec.Blocks = &blocks
	return rec
}

// fromGenRecord extracts the NF-facing Record from the generated
// shape. Phase-1 requires exactly one Block; the YAML's minItems:1
// guard catches zero on the server side, but defend here too.
func fromGenRecord(rec gen.Record) (Record, error) {
	out := Record{}
	if rec.Meta.Tags != nil {
		out.Tags = make(map[string][]string, len(*rec.Meta.Tags))
		for k, v := range *rec.Meta.Tags {
			cp := make([]string, len(v))
			copy(cp, v)
			out.Tags[k] = cp
		}
	}
	if rec.Meta.Ttl != nil {
		out.TTL = *rec.Meta.Ttl
	}
	if rec.Meta.SchemaId != nil {
		out.SchemaID = *rec.Meta.SchemaId
	}
	if rec.Blocks == nil || len(*rec.Blocks) == 0 {
		return out, errors.New("state: record has no blocks")
	}
	if len(*rec.Blocks) > 1 {
		return out, fmt.Errorf("state: record has %d blocks (Phase-1 expects one)", len(*rec.Blocks))
	}
	block := (*rec.Blocks)[0]
	out.Body = append([]byte(nil), block.Value...)
	if block.ContentType != nil {
		out.ContentType = *block.ContentType
	}
	return out, nil
}

func validateIDs(realm, storage, recordID string) error {
	if realm == "" {
		return errors.New("state: realm is empty")
	}
	if storage == "" {
		return errors.New("state: storage is empty")
	}
	if recordID == "" {
		return errors.New("state: recordID is empty")
	}
	return nil
}

// errFromCreateResp unpacks a CreateOrUpdateRecord error response
// into an *HTTPError, populating ProblemDetails fields when present.
func errFromCreateResp(resp *gen.CreateOrUpdateRecordResponse) error {
	pd := resp.ApplicationproblemJSON400
	if pd == nil {
		pd = resp.ApplicationproblemJSONDefault
	}
	return buildHTTPError(resp.HTTPResponse.StatusCode, resp.Body, pd)
}

func errFromGetResp(resp *gen.GetRecordResponse) error {
	pd := resp.ApplicationproblemJSON404
	if pd == nil {
		pd = resp.ApplicationproblemJSONDefault
	}
	return buildHTTPError(resp.HTTPResponse.StatusCode, resp.Body, pd)
}

func errFromDeleteResp(resp *gen.DeleteRecordResponse) error {
	pd := resp.ApplicationproblemJSON404
	if pd == nil {
		pd = resp.ApplicationproblemJSONDefault
	}
	return buildHTTPError(resp.HTTPResponse.StatusCode, resp.Body, pd)
}

func buildHTTPError(status int, rawBody []byte, pd any) *HTTPError {
	e := &HTTPError{StatusCode: status, RawBody: rawBody}
	if pd == nil {
		// Try parsing the raw body as ProblemDetails-shaped JSON anyway.
		var parsed struct {
			Cause  *string `json:"cause"`
			Title  *string `json:"title"`
			Detail *string `json:"detail"`
		}
		if json.Unmarshal(rawBody, &parsed) == nil {
			if parsed.Cause != nil {
				e.Cause = *parsed.Cause
			}
			if parsed.Title != nil {
				e.Title = *parsed.Title
			}
			if parsed.Detail != nil {
				e.Detail = *parsed.Detail
			}
		}
		return e
	}
	// pd is one of the generated *ProblemDetails types — same shape.
	// Use reflection-free struct mirror via JSON round-trip; cheap
	// at the error path and keeps us decoupled from the externalRef
	// alias.
	blob, _ := json.Marshal(pd)
	var parsed struct {
		Cause  *string `json:"cause"`
		Title  *string `json:"title"`
		Detail *string `json:"detail"`
	}
	_ = json.Unmarshal(blob, &parsed)
	if parsed.Cause != nil {
		e.Cause = *parsed.Cause
	}
	if parsed.Title != nil {
		e.Title = *parsed.Title
	}
	if parsed.Detail != nil {
		e.Detail = *parsed.Detail
	}
	return e
}
