// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package client wraps the PCF's outbound SBI surface: the UDR
// (Nudr_DataRepository, TS 29.519). The PCF reads the operator's SM
// Policy Data from the UDR at SM Policy Association establishment
// (TS 29.519 §5.2.3.3.1 — GET on the Individual SM Policy Data
// resource).
package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nudr_datarepository"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// ErrNoPolicyData is returned when the UDR has no SM policy data for
// the SUPI.
var ErrNoPolicyData = errors.New("client/udr: no sm-policy-data for supi")

// UDRConfig holds the UDR endpoint + HTTP timeouts.
type UDRConfig struct {
	Endpoint       string
	RequestTimeout time.Duration
}

// UDR is the PCF-side Nudr_DataRepository client.
type UDR struct {
	cfg  UDRConfig
	http *http.Client
}

// UePolicySet and UePolicySection are the TS 29.519 clause 5.4.2.4
// attributes the PCF consumes. Bytes fields use the standard OpenAPI base64
// JSON representation and are decoded by encoding/json without reinterpretation.
type UePolicySet struct {
	UePolicySections map[string]UePolicySection `json:"uePolicySections,omitempty"`
}

type UePolicySection struct {
	UePolicySectionInfo []byte `json:"uePolicySectionInfo"`
	UPSI                []byte `json:"upsi,omitempty"`
}

// NewUDR builds a client.
func NewUDR(cfg UDRConfig) (*UDR, error) {
	if cfg.Endpoint == "" {
		return nil, errors.New("client/udr: Endpoint required")
	}
	if !strings.HasPrefix(cfg.Endpoint, "http://") && !strings.HasPrefix(cfg.Endpoint, "https://") {
		return nil, fmt.Errorf("client/udr: Endpoint must start with http(s):// (got %q)", cfg.Endpoint)
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT")
	}
	return &UDR{cfg: cfg, http: &http.Client{Timeout: cfg.RequestTimeout}}, nil
}

// GetSmPolicyData fetches the SM Policy Data for the SUPI (TS 29.519
// §5.2.3.3.1). Returns ErrNoPolicyData on 404. The UDR mounts the Nudr
// operations at the bare path (no "/nudr-dr/v1" prefix — matching how
// the UDM's SDM client already calls it).
func (u *UDR) GetSmPolicyData(ctx context.Context, supi string) (*gen.SmPolicyData, error) {
	endpoint := strings.TrimRight(u.cfg.Endpoint, "/") +
		"/policy-data/ues/" + url.PathEscape(supi) + "/sm-data"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("client/udr: build GET: %w", err)
	}
	resp, err := u.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("client/udr: GET sm-policy-data: %w", err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			return nil, fmt.Errorf("client/udr: read sm-policy-data: %w", err)
		}
		var out gen.SmPolicyData
		if err := json.Unmarshal(body, &out); err != nil {
			return nil, fmt.Errorf("client/udr: decode sm-policy-data: %w", err)
		}
		return &out, nil
	case http.StatusNotFound:
		return nil, ErrNoPolicyData
	default:
		return nil, fmt.Errorf("client/udr: GET sm-policy-data: status=%d", resp.StatusCode)
	}
}

// GetUePolicySet retrieves the subscriber UE Policy Set (TS 29.519 clause
// 5.2.4.3.2). The caller validates the supported policy-section subset.
func (u *UDR) GetUePolicySet(ctx context.Context, supi string) (*UePolicySet, error) {
	endpoint := strings.TrimRight(u.cfg.Endpoint, "/") +
		"/policy-data/ues/" + url.PathEscape(supi) + "/ue-policy-set"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("client/udr: build UE policy GET: %w", err)
	}
	resp, err := u.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("client/udr: GET ue-policy-set: %w", err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			return nil, fmt.Errorf("client/udr: read ue-policy-set: %w", err)
		}
		var out UePolicySet
		if err := json.Unmarshal(body, &out); err != nil {
			return nil, fmt.Errorf("client/udr: decode ue-policy-set: %w", err)
		}
		return &out, nil
	case http.StatusNotFound:
		return nil, ErrNoPolicyData
	default:
		return nil, fmt.Errorf("client/udr: GET ue-policy-set: status=%d", resp.StatusCode)
	}
}

// DnnPolicy is the subset of a UDR SmPolicyDnnData the PCF applies as
// an override on its configured decision: the charging method
// (online/offline) and the aggregate GBR caps.
type DnnPolicy struct {
	Online      *bool
	Offline     *bool
	GbrUl       string
	GbrDl       string
	HasOverride bool
}

// DnnPolicyFor resolves the per-(S-NSSAI, DNN) policy from a
// SmPolicyData document. sst/sd identify the slice; the S-NSSAI map key
// convention is the JSON of the Snssai, but operators also key by a
// simple "sst" or "sst-sd" string — this tries both and, failing that,
// the single entry when there is exactly one. Returns HasOverride=false
// when nothing matches.
func DnnPolicyFor(data *gen.SmPolicyData, sst int, sd, dnn string) DnnPolicy {
	if data == nil || len(data.SmPolicySnssaiData) == 0 {
		return DnnPolicy{}
	}
	sn := pickSnssaiData(data, sst, sd)
	if sn == nil || sn.SmPolicyDnnData == nil {
		return DnnPolicy{}
	}
	dnnData, ok := (*sn.SmPolicyDnnData)[dnn]
	if !ok {
		// Try the wildcard DNN some operators provision.
		if dnnData, ok = (*sn.SmPolicyDnnData)[""]; !ok {
			return DnnPolicy{}
		}
	}
	out := DnnPolicy{Online: dnnData.Online, Offline: dnnData.Offline, HasOverride: true}
	if dnnData.GbrUl != nil {
		out.GbrUl = string(*dnnData.GbrUl)
	}
	if dnnData.GbrDl != nil {
		out.GbrDl = string(*dnnData.GbrDl)
	}
	return out
}

func pickSnssaiData(data *gen.SmPolicyData, sst int, sd string) *gen.SmPolicySnssaiData {
	// Match by the S-NSSAI carried inside each entry.
	for k := range data.SmPolicySnssaiData {
		v := data.SmPolicySnssaiData[k]
		if v.Snssai.Sst == sst {
			if sd == "" || v.Snssai.Sd == nil || *v.Snssai.Sd == sd {
				return &v
			}
		}
	}
	// Single-entry fallback.
	if len(data.SmPolicySnssaiData) == 1 {
		for k := range data.SmPolicySnssaiData {
			v := data.SmPolicySnssaiData[k]
			return &v
		}
	}
	return nil
}
