// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package nrfreg is the shared NRF client used by every NF in the
// project (TS 29.510 §5.2 Nnrf_NFManagement + §5.3 Nnrf_NFDiscovery).
//
// Two operational responsibilities:
//
//   - Register: PUT the NF's own NFProfile to the NRF on startup,
//     PATCH heartbeats periodically, DELETE on shutdown
//     (lifecycle.Component wrapper in registrar.go). Used by AMF,
//     AUSF, UDM, UDR.
//   - Discover: SearchNFInstances by target NF type to resolve peer
//     NF endpoints (e.g. AMF finding a serving AUSF) without
//     env-var URL plumbing.
//
// Plain net/http rather than the generated oapi-codegen client —
// the gen client wraps every response in typed switch structs that
// add noise for the small surface NFs need from the NRF.
package nrfreg

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// Config holds the NRF endpoint + HTTP timeouts.
type Config struct {
	Endpoint       string // e.g. "http://nrf.5gc.svc.cluster.local:8080"
	RequestTimeout time.Duration
}

// Client is the AMF-side Nnrf client. Safe for concurrent use.
type Client struct {
	cfg  Config
	http *http.Client
}

// New builds a Client. Endpoint MUST be non-empty.
func New(cfg Config) (*Client, error) {
	if cfg.Endpoint == "" {
		return nil, errors.New("nrfreg: Endpoint is empty")
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = config.OperatorDuration("NRF_CLIENT_REQUEST_TIMEOUT")
	}
	return &Client{cfg: cfg, http: &http.Client{Timeout: cfg.RequestTimeout}}, nil
}

// Profile is the minimal subset of TS 29.510 §6.1.6.2.2 NFProfile
// the AMF supplies on Register. The NRF will fill in defaults for
// the rest. The struct shape matches the generated gen.NFProfile
// JSON tags exactly — we serialise it ourselves to avoid pulling the
// gen package into this file.
type Profile struct {
	NfInstanceId   uuid.UUID  `json:"nfInstanceId"`
	NfType         string     `json:"nfType"`
	NfStatus       string     `json:"nfStatus"`
	HeartBeatTimer *int       `json:"heartBeatTimer,omitempty"`
	Fqdn           *string    `json:"fqdn,omitempty"`
	Ipv4Addresses  *[]string  `json:"ipv4Addresses,omitempty"`
	Capacity       *int       `json:"capacity,omitempty"`
	Load           *int       `json:"load,omitempty"`
	Priority       *int       `json:"priority,omitempty"`
	SNssais        *[]Snssai  `json:"sNssais,omitempty"`
	NfServices     *[]Service `json:"nfServices,omitempty"`
	PlmnList       *[]PlmnId  `json:"plmnList,omitempty"`
	// CustomInfo — TS 29.510 §6.1.6.2.2 customInfo, a free-form
	// object the NRF round-trips (JSONB). The UPF uses it to
	// advertise fleet metadata the slim profile shape lacks:
	// {"n4Addr", "ueCidr", "dnns", "snssais"} — see nf/upf registrar
	// and the SMF's upfpool.
	CustomInfo map[string]any `json:"customInfo,omitempty"`
}

// Snssai — TS 29.571 Snssai (sst mandatory, sd optional hex string).
type Snssai struct {
	Sst int    `json:"sst"`
	Sd  string `json:"sd,omitempty"`
}

// Service mirrors TS 29.510 §6.1.6.2.3 NFService.
type Service struct {
	ServiceInstanceId string           `json:"serviceInstanceId"`
	ServiceName       string           `json:"serviceName"`
	Versions          []ServiceVersion `json:"versions"`
	Scheme            string           `json:"scheme"`
	NfServiceStatus   string           `json:"nfServiceStatus"`
}

// ServiceVersion mirrors TS 29.510 §6.1.6.2.3 NFServiceVersion.
type ServiceVersion struct {
	ApiVersionInUri string `json:"apiVersionInUri"`
	ApiFullVersion  string `json:"apiFullVersion"`
}

// PlmnId — TS 29.571 PlmnId.
type PlmnId struct {
	Mcc string `json:"mcc"`
	Mnc string `json:"mnc"`
}

// Register puts the supplied profile. Returns true if the NRF
// reported "created" (201), false on "updated" (200).
func (c *Client) Register(ctx context.Context, p *Profile) (created bool, err error) {
	body, err := json.Marshal(p)
	if err != nil {
		return false, fmt.Errorf("nrfreg: marshal: %w", err)
	}
	url := strings.TrimRight(c.cfg.Endpoint, "/") +
		"/nnrf-nfm/v1/nf-instances/" + p.NfInstanceId.String()
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, url, bytes.NewReader(body))
	if err != nil {
		return false, fmt.Errorf("nrfreg: build PUT: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return false, fmt.Errorf("nrfreg: PUT: %w", err)
	}
	switch resp.StatusCode {
	case http.StatusCreated:
		resp.Body.Close()
		return true, nil
	case http.StatusOK:
		resp.Body.Close()
		return false, nil
	default:
		buf := make([]byte, 512)
		n, _ := resp.Body.Read(buf)
		resp.Body.Close()
		return false, fmt.Errorf("nrfreg: PUT status=%d body=%s", resp.StatusCode, string(buf[:n]))
	}
}

// Heartbeat sends a no-op PATCH (test op on /nfStatus). The NRF
// bumps last_heartbeat_at without otherwise touching the row.
func (c *Client) Heartbeat(ctx context.Context, nfInstanceID uuid.UUID) error {
	body := []byte(`[{"op":"test","path":"/nfStatus","value":"REGISTERED"}]`)
	url := strings.TrimRight(c.cfg.Endpoint, "/") +
		"/nnrf-nfm/v1/nf-instances/" + nfInstanceID.String()
	req, err := http.NewRequestWithContext(ctx, http.MethodPatch, url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("nrfreg: build PATCH: %w", err)
	}
	req.Header.Set("Content-Type", "application/json-patch+json")
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("nrfreg: PATCH: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("nrfreg: PATCH status=%d", resp.StatusCode)
	}
	return nil
}

// Deregister deletes the NF profile.
func (c *Client) Deregister(ctx context.Context, nfInstanceID uuid.UUID) error {
	url := strings.TrimRight(c.cfg.Endpoint, "/") +
		"/nnrf-nfm/v1/nf-instances/" + nfInstanceID.String()
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, url, nil)
	if err != nil {
		return fmt.Errorf("nrfreg: build DELETE: %w", err)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("nrfreg: DELETE: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusNotFound {
		return fmt.Errorf("nrfreg: DELETE status=%d", resp.StatusCode)
	}
	return nil
}

// DiscoverFirst returns the FIRST NF profile of the requested type
// from NRF's NFDiscovery service. Returns the parsed profile or
// ErrNoCandidate if the search returned an empty set. The
// requester-nf-type is supplied so the NRF can apply
// PLMN/locality/access-restriction filters.
func (c *Client) DiscoverFirst(ctx context.Context, targetNFType, requesterNFType string) (*DiscoveredProfile, error) {
	url := strings.TrimRight(c.cfg.Endpoint, "/") +
		"/nnrf-disc/v1/nf-instances?target-nf-type=" + targetNFType +
		"&requester-nf-type=" + requesterNFType
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("nrfreg: build GET: %w", err)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("nrfreg: GET: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("nrfreg: GET status=%d", resp.StatusCode)
	}
	var parsed struct {
		NfInstances []DiscoveredProfile `json:"nfInstances"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return nil, fmt.Errorf("nrfreg: decode SearchResult: %w", err)
	}
	if len(parsed.NfInstances) == 0 {
		return nil, ErrNoCandidate
	}
	return &parsed.NfInstances[0], nil
}

// ErrNoCandidate is returned by DiscoverFirst when SearchNFInstances
// produced an empty result set.
var ErrNoCandidate = errors.New("nrfreg: no candidate NF instance")

// DiscoveredProfile is what the AMF uses from a discovered NFProfile
// — just enough to construct an HTTP URL. The other fields (capacity,
// load, etc.) are decoded but ignored for now; richer selection
// (TS 29.510 §6.3.7) lands when multiple peer NFs exist.
type DiscoveredProfile struct {
	NfInstanceId  uuid.UUID `json:"nfInstanceId"`
	NfType        string    `json:"nfType"`
	NfStatus      string    `json:"nfStatus"`
	Fqdn          *string   `json:"fqdn,omitempty"`
	Ipv4Addresses *[]string `json:"ipv4Addresses,omitempty"`
	Capacity      *int      `json:"capacity,omitempty"`
	Load          *int      `json:"load,omitempty"`
	Priority      *int      `json:"priority,omitempty"`
	SNssais       *[]Snssai `json:"sNssais,omitempty"`
	// CustomInfo — round-tripped by the NRF; carries the UPF fleet
	// metadata (n4Addr/ueCidr/dnns/snssais) for SMF UPF selection.
	CustomInfo map[string]any `json:"customInfo,omitempty"`
}

// DiscoverAll returns EVERY registered NF profile of the requested
// type — the candidate set for consumer-side selection (TS 29.510
// §6.3.7). DiscoverFirst remains for the single-peer NFs; the SMF's
// UPF-fleet selection is the first real multi-candidate consumer.
func (c *Client) DiscoverAll(ctx context.Context, targetNFType, requesterNFType string) ([]DiscoveredProfile, error) {
	url := strings.TrimRight(c.cfg.Endpoint, "/") +
		"/nnrf-disc/v1/nf-instances?target-nf-type=" + targetNFType +
		"&requester-nf-type=" + requesterNFType
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("nrfreg: build GET: %w", err)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("nrfreg: GET: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("nrfreg: GET status=%d", resp.StatusCode)
	}
	var parsed struct {
		NfInstances []DiscoveredProfile `json:"nfInstances"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return nil, fmt.Errorf("nrfreg: decode SearchResult: %w", err)
	}
	return parsed.NfInstances, nil
}

// URL renders an "http://host:port" string from the profile. Order
// of preference (slice-1 simplification):
//
//  1. First ipv4Address + default port 8080. If the IP literal
//     already includes a ":port" suffix, the port is honoured.
//  2. fqdn. Same rule: if fqdn already includes a port (testcontainer
//     pattern), it is used as-is; otherwise default port 8080 is
//     appended.
//
// Production deployments derive the port from NFService.ipEndPoints;
// here we keep it simple because the NRF in this repo doesn't yet
// surface ipEndPoints in its slim Profile shape.
func (p *DiscoveredProfile) URL() string {
	const defaultPort = "8080"
	if p.Ipv4Addresses != nil && len(*p.Ipv4Addresses) > 0 {
		return "http://" + withPort((*p.Ipv4Addresses)[0], defaultPort)
	}
	if p.Fqdn != nil && *p.Fqdn != "" {
		return "http://" + withPort(*p.Fqdn, defaultPort)
	}
	return ""
}

func withPort(host, defaultPort string) string {
	if strings.Contains(host, ":") {
		return host
	}
	return host + ":" + defaultPort
}
