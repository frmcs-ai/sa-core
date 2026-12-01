// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package nsmf is the AMF's Nsmf_PDUSession client — the SM-context
// create path (TS 29.502 §5.2.2.2) it drives when a UE's UL NAS
// Transport carries a PDU Session Establishment Request.
package nsmf

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nsmf_pdusession"
	"github.com/makemytechnology/mmt-studio-core/infra/sbi"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/nfpool"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
)

// Config wires the client.
type Config struct {
	// Endpoint is the SMF SBI base URL (NRF-discovered or static).
	//
	// With NFPool set this is only the FALLBACK: it addresses requests
	// until discovery answers, and the pool rewrites the authority per
	// request thereafter. It may be omitted with NFPool configured; then
	// every operation requires an actual discovered instance.
	Endpoint       string
	RequestTimeout time.Duration

	// NFPool selects an SMF INSTANCE per request (TS 23.501 Annex E
	// Model B). Nil keeps the pre-existing behaviour of sending every
	// request to Endpoint — which, once Endpoint is a ClusterIP and the
	// transport is h2c, means one connection to one SMF pod for the
	// life of this AMF pod. Measured: 8 SMF replicas reached by 3, with
	// 98.8%% of the work on those 3.
	NFPool *nfpool.Pool
}

// Client is the AMF-side Nsmf_PDUSession client.
type Client struct {
	base    string
	httpCli *http.Client
	sbi     *saturation.SBITransport
	pool    *nfpool.Pool
}

// NFPool returns the instance pool, or nil when the client is running
// on a static endpoint.
func (c *Client) NFPool() *nfpool.Pool { return c.pool }

// New builds the client.
func New(cfg Config) (*Client, error) {
	if cfg.Endpoint == "" && cfg.NFPool == nil {
		return nil, errors.New("nsmf: Endpoint or NFPool required")
	}
	if cfg.Endpoint != "" && !strings.HasPrefix(cfg.Endpoint, "http://") && !strings.HasPrefix(cfg.Endpoint, "https://") {
		return nil, fmt.Errorf("nsmf: Endpoint must start with http(s):// (got %q)", cfg.Endpoint)
	}
	rt := cfg.RequestTimeout
	if rt <= 0 {
		rt = config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT")
	}
	// Pooled + instrumented (platform/observability/saturation.NewSBITransport):
	// this is the AMF's half of the PDU-establishment path, and Go's
	// DefaultTransport keeps 2 idle conns per host — the UDSF outage class.
	sbi := saturation.NewSBITransport("amf-nsmf", saturation.SBITransportConfig{})
	// Model B: the pool rewrites the authority per request, so the h2c
	// transport holds one multiplexed connection to EACH SMF instance
	// instead of one to a ClusterIP. Balance is a no-op while the pool
	// is empty, so the client still works before the NRF answers.
	rt2 := nfpool.Balance(cfg.NFPool, sbi.RoundTripper)
	return &Client{
		base:    strings.TrimRight(cfg.Endpoint, "/"),
		httpCli: &http.Client{Timeout: rt, Transport: rt2},
		sbi:     sbi,
		pool:    cfg.NFPool,
	}, nil
}

// Pool returns the client's connection-pool saturation source.
func (c *Client) Pool() *saturation.PoolSource { return c.sbi.Pool }

// newRequest resolves discovery-only clients before constructing the HTTP
// request. Registration can start before an SMF appears in NRF; a PDU-session
// operation cannot proceed until a real producer is available. This is local
// client lifecycle handling, not an alternate Nsmf wire contract.
func (c *Client) newRequest(ctx context.Context, path string, body io.Reader) (*http.Request, error) {
	base := c.base
	if base == "" {
		if c.pool == nil {
			return nil, errors.New("nsmf: no configured endpoint or discovery pool")
		}
		in, err := c.pool.SelectForContext(ctx)
		if err != nil {
			return nil, err
		}
		if in == nil {
			return nil, errors.New("nsmf: no discovered SMF instance available")
		}
		if in.ID == "" || (in.Scheme != "http" && in.Scheme != "https") {
			return nil, errors.New("nsmf: discovered SMF has no instance ID or valid HTTP scheme")
		}
		u, err := url.Parse(in.Scheme + "://" + in.Host)
		if err != nil || u.Host == "" || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
			return nil, errors.New("nsmf: discovered SMF has an invalid authority")
		}
		base = u.String()
		// Preserve this selection when the shared balancer executes. If the
		// instance disappears meanwhile, the pinned request fails closed.
		ctx = nfpool.WithInstance(ctx, in.ID)
	}
	return http.NewRequestWithContext(ctx, http.MethodPost, base+path, body)
}

// CreateParams carries what the AMF knows about the PDU session
// request from the UE's UL NAS Transport + its own UE context.
type CreateParams struct {
	SUPI         string
	PDUSessionID int
	DNN          string
	SNSSAI       *common.Snssai
	ServingNfID  uuid.UUID
	ServingPLMN  common.PlmnIdNid
	// N1SM is the raw 5GSM PDU Session Establishment Request lifted
	// from the UL NAS Transport payload container.
	N1SM []byte
	// SmContextStatusURI is the AMF callback the SMF notifies on
	// context status changes (TS 29.502 §6.1.3.2).
	SmContextStatusURI string

	// UELocation is the UE's location at establishment (TS 29.502
	// §6.1.6.2.2 ueLocation). nil omits the IE.
	//
	// WHY THE AMF HAS TO SEND IT. TS 23.501 §6.3.3 lists UE location
	// among the UPF-selection inputs, and the SMF is the NF that
	// selects — but the AMF is the only NF that KNOWS, because the
	// location arrives on N2 and never reaches the SMF by any other
	// path. Without this IE the SMF's locality preference exists and
	// can never fire, which is worse than not having it: the code
	// reads as if sessions are placed locally and they are not.
	UELocation *common.UserLocation
}

// CreateResult is what the SMF returned.
type CreateResult struct {
	// SmContextRef is the last path segment of the Location header —
	// the AMF stores it to address later modify/release.
	SmContextRef string
	Created      gen.SmContextCreatedData
}

// CreateError is a failed Create SM Context response carrying the N1 SM
// information the AMF must return to the UE. TS 29.502 V19.6.0 clause
// 5.2.2.2.1 defines the 4xx/5xx SmContextCreateError multipart contract.
type CreateError struct {
	Status int
	Cause  string
	N1SM   []byte
}

func (e *CreateError) Error() string {
	return fmt.Sprintf("nsmf: POST sm-contexts: status %d cause %s", e.Status, e.Cause)
}

// CreateSMContext POSTs a multipart/related Create SM Context request
// (TS 29.502 §5.2.2.2): SmContextCreateData JSON + the binary N1 SM
// message. Returns the SM context ref parsed from Location.
func (c *Client) CreateSMContext(ctx context.Context, p CreateParams) (*CreateResult, error) {
	supi := common.Supi(p.SUPI)
	psi := common.PduSessionId(p.PDUSessionID)
	ratType := common.RatType("NR")
	reqType := gen.INITIALREQUEST
	dnn := p.DNN
	create := gen.SmContextCreateData{
		Supi:               &supi,
		PduSessionId:       &psi,
		Dnn:                &dnn,
		SNssai:             p.SNSSAI,
		ServingNfId:        common.NfInstanceId(p.ServingNfID),
		ServingNetwork:     p.ServingPLMN,
		RequestType:        &reqType,
		AnType:             common.AccessType("3GPP_ACCESS"),
		RatType:            &ratType,
		SmContextStatusUri: common.Uri(p.SmContextStatusURI),
		N1SmMsg:            &common.RefToBinaryData{ContentId: "n1SmMsg"},
		UeLocation:         p.UELocation,
	}
	jsonBody, err := json.Marshal(create)
	if err != nil {
		return nil, fmt.Errorf("nsmf: encode create data: %w", err)
	}
	ct, body, err := sbi.BuildRelated(jsonBody, []sbi.BinaryPart{
		{ContentID: "n1SmMsg", ContentType: sbi.ContentType5GNAS, Body: p.N1SM},
	})
	if err != nil {
		return nil, fmt.Errorf("nsmf: build multipart: %w", err)
	}

	req, err := c.newRequest(ctx, "/nsmf-pdusession/v1/sm-contexts", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("nsmf: build request: %w", err)
	}
	req.Header.Set("Content-Type", ct)
	resp, err := c.httpCli.Do(req)
	if err != nil {
		return nil, fmt.Errorf("nsmf: POST sm-contexts: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		// A UE-requested establishment failure is not merely an HTTP
		// error: TS 29.502 clause 5.2.2.2.1 requires the SMF to return
		// SmContextCreateError with N1 SM information for the UE. Preserve
		// that codec payload so GMM can security-wrap and deliver it.
		rel, parseErr := sbi.ParseRelated(resp.Header.Get("Content-Type"),
			io.LimitReader(resp.Body, 4<<20))
		if parseErr == nil {
			var createErr gen.SmContextCreateError
			if jsonErr := json.Unmarshal(rel.JSON, &createErr); jsonErr == nil {
				cause := ""
				if createErr.Error.Cause != nil {
					cause = *createErr.Error.Cause
				}
				var n1 []byte
				if createErr.N1SmMsg != nil {
					n1 = append([]byte(nil), rel.Binary[createErr.N1SmMsg.ContentId]...)
				}
				return nil, &CreateError{Status: resp.StatusCode, Cause: cause, N1SM: n1}
			}
		}
		return nil, fmt.Errorf("nsmf: POST sm-contexts: unexpected status %d", resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	if loc == "" {
		return nil, fmt.Errorf("nsmf: 201 without Location header")
	}
	var created gen.SmContextCreatedData
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		return nil, fmt.Errorf("nsmf: decode created: %w", err)
	}
	return &CreateResult{
		SmContextRef: loc[strings.LastIndex(loc, "/")+1:],
		Created:      created,
	}, nil
}

// UpdateSMContextN1 relays an uplink 5GSM message the UE sent in a UL
// NAS Transport for an existing PDU session — the AMF is a transparent
// relay for the N1 SM container (TS 24.501 §5.4.5.2; TS 23.502
// §4.3.3.2): it forwards the raw NAS to the SMF's Update SM Context
// (TS 29.502 §5.2.2.3, n1SmMsg) keyed by the stored smContextRef and
// does NOT parse the 5GSM payload. This carries the UE-requested PDU
// SESSION MODIFICATION REQUEST (message type 201), the MODIFICATION
// COMPLETE / COMMAND REJECT closing a network-requested procedure, the
// RELEASE COMPLETE, and the secondary-auth AUTHENTICATION COMPLETE —
// the SMF owns 5GSM and dispatches by inner message type.
func (c *Client) UpdateSMContextN1(ctx context.Context, smContextRef string, n1SmMsg []byte) error {
	if smContextRef == "" {
		return errors.New("nsmf: smContextRef required")
	}
	if len(n1SmMsg) == 0 {
		return errors.New("nsmf: n1SmMsg required")
	}
	upd := gen.SmContextUpdateData{
		N1SmMsg: &common.RefToBinaryData{ContentId: "n1SmMsg"},
	}
	jsonBody, err := json.Marshal(upd)
	if err != nil {
		return fmt.Errorf("nsmf: encode update data: %w", err)
	}
	ct, body, err := sbi.BuildRelated(jsonBody, []sbi.BinaryPart{
		{ContentID: "n1SmMsg", ContentType: sbi.ContentType5GNAS, Body: n1SmMsg},
	})
	if err != nil {
		return fmt.Errorf("nsmf: build multipart: %w", err)
	}
	req, err := c.newRequest(ctx, "/nsmf-pdusession/v1/sm-contexts/"+smContextRef+"/modify", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("nsmf: build modify request: %w", err)
	}
	req.Header.Set("Content-Type", ct)
	resp, err := c.httpCli.Do(req)
	if err != nil {
		return fmt.Errorf("nsmf: POST modify (n1SmMsg): %w", err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK, http.StatusNoContent:
		return nil
	default:
		return fmt.Errorf("nsmf: POST modify (n1SmMsg): unexpected status %d", resp.StatusCode)
	}
}

// UpdateSMContextN2 drives Nsmf_PDUSession Update SM Context
// (TS 29.502 §5.2.2.3) with an N2 SM information blob. Used after an
// N2 handover to hand the SMF the target gNB's DL tunnel endpoint.
//
// Honesty note: TS 29.502 models the handover with hoState=COMPLETED
// and n2SmInfoType=HANDOVER_REQ_ACK; this repo's SMF does not accept
// that type on its modify surface (it takes PDU_RES_SETUP_RSP — a
// PDU Session Resource Setup Response Transfer whose DL tunnel it
// installs on the UPF). The AMF therefore re-encodes the target's
// Handover Request Acknowledge Transfer (TS 38.413 §9.3.4.11) into a
// §9.3.4.2 Setup Response Transfer before calling this — the N3
// path-switch effect on the UPF is identical.
func (c *Client) UpdateSMContextN2(ctx context.Context, smContextRef string, n2SmInfo []byte) error {
	return c.updateSMContextN2(ctx, smContextRef, n2SmInfo, gen.PDURESSETUPRSP)
}

// N2SmInfoType values of the PDU Session Resource Modify answer
// (TS 29.502 Table 6.1.6.3.12-1: "PDU_RES_MOD_RSP" = PDU Session
// Resource Modify Response Transfer, "PDU_RES_MOD_FAIL" = PDU Session
// Resource Modify Unsuccessful Transfer). Declared locally because
// the generated enum subset in codecs/gen/sbi/nsmf_pdusession covers
// only the values previously used; the type is an open string enum.
const (
	n2SmInfoTypePDUResModRsp  gen.N2SmInfoType = "PDU_RES_MOD_RSP"
	n2SmInfoTypePDUResModFail gen.N2SmInfoType = "PDU_RES_MOD_FAIL"
)

// UpdateSMContextN2Modify relays one PDU session's outcome of a PDU
// SESSION RESOURCE MODIFY RESPONSE to the SMF (TS 38.413 §8.2.3.2
// transparent transfer; TS 29.502 §5.2.2.3): the §9.3.4.4 Modify
// Response Transfer as n2SmInfoType=PDU_RES_MOD_RSP, or the §9.3.4.17
// Modify Unsuccessful Transfer as PDU_RES_MOD_FAIL when the session
// sat in the failed-to-modify list.
func (c *Client) UpdateSMContextN2Modify(ctx context.Context, smContextRef string, n2SmInfo []byte, failed bool) error {
	infoType := n2SmInfoTypePDUResModRsp
	if failed {
		infoType = n2SmInfoTypePDUResModFail
	}
	return c.updateSMContextN2(ctx, smContextRef, n2SmInfo, infoType)
}

// updateSMContextN2 POSTs the multipart Update SM Context with one N2
// SM information blob of the given n2SmInfoType (TS 29.502 §5.2.2.3 /
// §6.1.6.3.12).
func (c *Client) updateSMContextN2(ctx context.Context, smContextRef string, n2SmInfo []byte, infoType gen.N2SmInfoType) error {
	if smContextRef == "" {
		return errors.New("nsmf: smContextRef required")
	}
	if len(n2SmInfo) == 0 {
		return errors.New("nsmf: n2SmInfo required")
	}
	upd := gen.SmContextUpdateData{
		N2SmInfo:     &common.RefToBinaryData{ContentId: "n2SmInfo"},
		N2SmInfoType: &infoType,
	}
	jsonBody, err := json.Marshal(upd)
	if err != nil {
		return fmt.Errorf("nsmf: encode update data: %w", err)
	}
	ct, body, err := sbi.BuildRelated(jsonBody, []sbi.BinaryPart{
		{ContentID: "n2SmInfo", ContentType: sbi.ContentTypeNGAP, Body: n2SmInfo},
	})
	if err != nil {
		return fmt.Errorf("nsmf: build multipart: %w", err)
	}
	req, err := c.newRequest(ctx, "/nsmf-pdusession/v1/sm-contexts/"+smContextRef+"/modify", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("nsmf: build modify request: %w", err)
	}
	req.Header.Set("Content-Type", ct)
	resp, err := c.httpCli.Do(req)
	if err != nil {
		return fmt.Errorf("nsmf: POST modify: %w", err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK, http.StatusNoContent:
		return nil
	default:
		return fmt.Errorf("nsmf: POST modify: unexpected status %d", resp.StatusCode)
	}
}

// UpdateSMContextUpCnx drives Nsmf_PDUSession Update SM Context
// (TS 29.502 §5.2.2.3) with a bare upCnxState change — the user-plane
// connection-state leg of the connection-management procedures:
//
//	"DEACTIVATED" — AN Release (TS 23.502 §4.2.6 step 5): the SMF
//	  releases the N3 tunnel toward the (R)AN and tells the UPF to
//	  buffer downlink packets.
//	"ACTIVATING"  — Service Request UP re-activation (TS 23.502
//	  §4.2.3.2 step 4): the SMF re-issues the PDU Session Resource
//	  Setup Request via Namf N1N2.
//
// JSON-only body — no N1/N2 payload rides along.
func (c *Client) UpdateSMContextUpCnx(ctx context.Context, smContextRef, upCnxState string) error {
	if smContextRef == "" {
		return errors.New("nsmf: smContextRef required")
	}
	st := gen.UpCnxState(upCnxState)
	if !st.Valid() {
		return fmt.Errorf("nsmf: invalid upCnxState %q", upCnxState)
	}
	upd := gen.SmContextUpdateData{UpCnxState: &st}
	jsonBody, err := json.Marshal(upd)
	if err != nil {
		return fmt.Errorf("nsmf: encode update data: %w", err)
	}
	req, err := c.newRequest(ctx, "/nsmf-pdusession/v1/sm-contexts/"+smContextRef+"/modify", bytes.NewReader(jsonBody))
	if err != nil {
		return fmt.Errorf("nsmf: build modify request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpCli.Do(req)
	if err != nil {
		return fmt.Errorf("nsmf: POST modify (upCnxState): %w", err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK, http.StatusNoContent:
		return nil
	default:
		return fmt.Errorf("nsmf: POST modify (upCnxState): unexpected status %d", resp.StatusCode)
	}
}

// ReleaseSMContext drives Nsmf_PDUSession Release SM Context
// (TS 29.502 §5.2.2.4) for a context this AMF created. 404 is
// treated as success — release is idempotent from the AMF side.
func (c *Client) ReleaseSMContext(ctx context.Context, smContextRef string) error {
	req, err := c.newRequest(ctx, "/nsmf-pdusession/v1/sm-contexts/"+smContextRef+"/release", nil)
	if err != nil {
		return fmt.Errorf("nsmf: build release request: %w", err)
	}
	resp, err := c.httpCli.Do(req)
	if err != nil {
		return fmt.Errorf("nsmf: POST release: %w", err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNoContent, http.StatusOK, http.StatusNotFound:
		return nil
	default:
		return fmt.Errorf("nsmf: POST release: unexpected status %d", resp.StatusCode)
	}
}
