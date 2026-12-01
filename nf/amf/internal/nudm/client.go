// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package nudm is the AMF-side Nudm_UEContextManagement surface
// (TS 29.503 §5.3): the client half registers this AMF as a UE's
// serving AMF for 3GPP access at registration completion, and the
// callback half (callback.go) consumes the UDM's
// DeregistrationNotification.
//
// The registration procedure uses:
//
//	PUT /nudm-uecm/v1/{ueId}/registrations/amf-3gpp-access
//	GET /nudm-sdm/v2/{ueId}/am-data
//
// Plain JSON over net/http is retained for the small operation surface; the
// generated SBI models still decode the standardized am-data resource.
package nudm

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	sdm "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nudm_sdm"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/subscription"
	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/nfpool"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
)

// DeregCallbackPath is the path (under the AMF's advertised SBI base)
// the callback router is mounted on; the per-registration
// deregCallbackUri is DeregCallbackPath + "/" + SUPI + "/" +
// AMF_UE_NGAP_ID. The context id scopes the callback to the exact UE
// context that registration created — see gmm.NudmClient. Kept in one
// place so the client-side URI construction and the app-side route
// mounting cannot drift.
const DeregCallbackPath = "/callbacks/nudm-uecm/deregistrations"

// Config holds the UDM endpoint, this AMF's registration identity and
// the callback base.
type Config struct {
	// Endpoint is the UDM SBI base URL (no trailing slash), e.g.
	// "http://udm.5gc.svc.cluster.local:8080".
	Endpoint string
	// RequestTimeout caps a single HTTP request. Default 5s.
	RequestTimeout time.Duration

	// AMFInstanceID is this AMF's NF instance id — the registration's
	// amfInstanceId (Table 6.2.6.2.2-1, mandatory).
	AMFInstanceID uuid.UUID
	// GUAMI components for the registration's guami attribute
	// (TS 29.571 §5.4.4.1): MCC/MNC decimal strings + the 3-byte AMF
	// Identifier (Region+Set+Pointer) as 6 hex chars, TS 23.003 §2.10.1.
	MCC, MNC string
	AMFIDHex string

	// CallbackBase is this AMF's externally reachable SBI base URL —
	// the deregCallbackUri handed to the UDM is
	// CallbackBase + DeregCallbackPath + "/" + SUPI.
	CallbackBase string

	// NFPool selects a UDM INSTANCE per request (TS 23.501 Annex E
	// Model B). Nil sends every request to Endpoint, which under h2c
	// means one connection to one producer pod for this process's
	// lifetime -- the concentration measured at 8-SMF-replicas-reached-
	// by-3 and a 3-replica UDR fleet at 99.7% on one pod.
	NFPool *nfpool.Pool
}

// Client is the AMF-side Nudm_UECM client. Safe for concurrent use.
type Client struct {
	cfg  Config
	http *http.Client
	sbi  *saturation.SBITransport
}

var dnnLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// New builds a Client.
func New(cfg Config) (*Client, error) {
	if cfg.Endpoint == "" && cfg.NFPool == nil {
		return nil, fmt.Errorf("nudm: Endpoint or NFPool is required")
	}
	if cfg.AMFInstanceID == uuid.Nil {
		return nil, fmt.Errorf("nudm: AMFInstanceID is nil")
	}
	if cfg.MCC == "" || cfg.MNC == "" || cfg.AMFIDHex == "" {
		return nil, fmt.Errorf("nudm: GUAMI (MCC/MNC/AMFIDHex) is required")
	}
	if cfg.CallbackBase == "" {
		return nil, fmt.Errorf("nudm: CallbackBase is empty")
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = config.OperatorDuration("SBI_CLIENT_REQUEST_TIMEOUT")
	}
	// Pooled + instrumented; DefaultTransport keeps 2 idle conns per host.
	sbi := saturation.NewSBITransport("amf-nudm", saturation.SBITransportConfig{})
	return &Client{
		cfg:  cfg,
		http: &http.Client{Timeout: cfg.RequestTimeout, Transport: nfpool.Balance(cfg.NFPool, sbi.RoundTripper)},
		sbi:  sbi,
	}, nil
}

func (c *Client) newRequest(ctx context.Context, method, path string, body io.Reader) (*http.Request, error) {
	ctx, base, err := nfpool.ResolveBaseURL(ctx, c.cfg.NFPool, c.cfg.Endpoint)
	if err != nil {
		return nil, err
	}
	return http.NewRequestWithContext(ctx, method, base+path, body)
}

// Pool returns the client's connection-pool saturation source.
func (c *Client) Pool() *saturation.PoolSource { return c.sbi.Pool }

// RegisterServingAMF PUTs the Amf3GppAccessRegistration (TS 29.503
// §5.3.2.2.2) for the SUPI: this AMF claims the serving-AMF role for
// 3GPP access and hands the UDM the per-registration deregCallbackUri
// for the §5.3.2.3.2 DeregistrationNotification. Implements
// gmm.NudmClient.
func (c *Client) RegisterServingAMF(ctx context.Context, supi string, amfUeNgapID int64) error {
	if supi == "" {
		return fmt.Errorf("nudm: supi is empty")
	}
	if amfUeNgapID == 0 {
		return fmt.Errorf("nudm: amfUeNgapID is zero")
	}
	body, err := json.Marshal(map[string]any{
		"amfInstanceId": c.cfg.AMFInstanceID.String(),
		"deregCallbackUri": strings.TrimRight(c.cfg.CallbackBase, "/") + DeregCallbackPath +
			"/" + supi + "/" + strconv.FormatInt(amfUeNgapID, 10),
		"guami": map[string]any{
			"plmnId": map[string]string{"mcc": c.cfg.MCC, "mnc": c.cfg.MNC},
			"amfId":  c.cfg.AMFIDHex,
		},
		"ratType": "NR",
	})
	if err != nil {
		return fmt.Errorf("nudm: marshal: %w", err)
	}
	path := "/nudm-uecm/v1/" + supi + "/registrations/amf-3gpp-access"
	req, err := c.newRequest(ctx, http.MethodPut, path, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("nudm: build PUT: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("nudm: PUT: %w", err)
	}
	defer resp.Body.Close()
	// §5.3.2.2.2: 201 on create, 204 on same-AMF update (200 with the
	// full representation is also spec-legal on update).
	switch resp.StatusCode {
	case http.StatusCreated, http.StatusNoContent, http.StatusOK:
		return nil
	default:
		return fmt.Errorf("nudm: PUT status=%d", resp.StatusCode)
	}
}

// GetAccessAndMobilitySubscriptionData retrieves the authoritative am-data
// resource through Nudm_SDM (local TS 29.503 V19.6.0 clause 5.2.2.2.3).
// It returns both subscribedUeAmbr and Nssai because TS 23.502 registration
// slice selection uses the UE's subscription data; neither value is invented
// by the AMF when UDM/UDR data is absent or malformed.
func (c *Client) GetAccessAndMobilitySubscriptionData(ctx context.Context, supi string) (subscription.AccessAndMobilityData, error) {
	var out subscription.AccessAndMobilityData
	if supi == "" {
		return out, fmt.Errorf("nudm: supi is empty")
	}
	path := "/nudm-sdm/v2/" + url.PathEscape(supi) + "/am-data"
	req, err := c.newRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return out, fmt.Errorf("nudm: build am-data GET: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return out, fmt.Errorf("nudm: am-data GET: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return out, fmt.Errorf("nudm: am-data GET status=%d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return out, fmt.Errorf("nudm: read am-data: %w", err)
	}
	var data sdm.AccessAndMobilitySubscriptionData
	if err := json.Unmarshal(body, &data); err != nil {
		return out, fmt.Errorf("nudm: decode am-data: %w", err)
	}
	if data.SubscribedUeAmbr == nil {
		return out, fmt.Errorf("nudm: am-data has no subscribedUeAmbr")
	}
	ul, err := bitRateBPS(data.SubscribedUeAmbr.Uplink)
	if err != nil {
		return out, fmt.Errorf("nudm: subscribedUeAmbr.uplink: %w", err)
	}
	dl, err := bitRateBPS(data.SubscribedUeAmbr.Downlink)
	if err != nil {
		return out, fmt.Errorf("nudm: subscribedUeAmbr.downlink: %w", err)
	}
	if data.Nssai == nil {
		return out, fmt.Errorf("nudm: am-data has no nssai")
	}
	defaults, err := subscriptionSNSSAIs(data.Nssai.DefaultSingleNssais)
	if err != nil {
		return out, fmt.Errorf("nudm: nssai.defaultSingleNssais: %w", err)
	}
	singles, err := subscriptionSNSSAIs(data.Nssai.SingleNssais)
	if err != nil {
		return out, fmt.Errorf("nudm: nssai.singleNssais: %w", err)
	}
	if len(singles) == 0 {
		return out, fmt.Errorf("nudm: nssai.singleNssais is empty")
	}
	for _, d := range defaults {
		if !containsSNSSAI(singles, d) {
			return out, fmt.Errorf("nudm: default S-NSSAI sst=%d sd=%q is not subscribed", d.SST, d.SD)
		}
	}
	out.UEAMBRUplinkBPS = ul
	out.UEAMBRDownlinkBPS = dl
	out.DefaultSNSSAIs = defaults
	out.SingleSNSSAIs = singles
	return out, nil
}

// GetSMFSelectionSubscriptionData retrieves the authoritative
// smf-select-data resource through Nudm_SDM (local TS 29.503 V19.6.0 clause
// 5.2.2.3). TS 23.502 V19.6.0 clause 4.3.2.2.1 requires the AMF's DNN/SMF
// selection to use this subscription data; no deployment-wide DNN is used.
func (c *Client) GetSMFSelectionSubscriptionData(ctx context.Context, supi string) (subscription.SMFSelectionData, error) {
	out := subscription.SMFSelectionData{DNNsBySNSSAI: make(map[subscription.SNSSAI][]subscription.DNNInfo)}
	if supi == "" {
		return out, fmt.Errorf("nudm: supi is empty")
	}
	path := "/nudm-sdm/v2/" + url.PathEscape(supi) + "/smf-select-data"
	req, err := c.newRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return out, fmt.Errorf("nudm: build smf-select-data GET: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return out, fmt.Errorf("nudm: smf-select-data GET: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return out, fmt.Errorf("nudm: smf-select-data GET status=%d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return out, fmt.Errorf("nudm: read smf-select-data: %w", err)
	}
	var data sdm.SmfSelectionSubscriptionData
	if err := json.Unmarshal(body, &data); err != nil {
		return out, fmt.Errorf("nudm: decode smf-select-data: %w", err)
	}
	if data.SubscribedSnssaiInfos == nil || len(*data.SubscribedSnssaiInfos) == 0 {
		return out, fmt.Errorf("nudm: smf-select-data has no subscribedSnssaiInfos")
	}
	for key, wireInfo := range *data.SubscribedSnssaiInfos {
		snssai, err := parseSNSSAIKey(key)
		if err != nil {
			return out, fmt.Errorf("nudm: subscribedSnssaiInfos[%q]: %w", key, err)
		}
		if _, duplicate := out.DNNsBySNSSAI[snssai]; duplicate {
			return out, fmt.Errorf("nudm: duplicate normalized S-NSSAI key %q", key)
		}
		if wireInfo.DnnInfos == nil || len(*wireInfo.DnnInfos) == 0 {
			return out, fmt.Errorf("nudm: subscribedSnssaiInfos[%q] has no dnnInfos", key)
		}
		seen := make(map[string]struct{})
		infos := make([]subscription.DNNInfo, 0, len(*wireInfo.DnnInfos))
		for i, wireDNN := range *wireInfo.DnnInfos {
			dnn := strings.ToLower(wireDNN.Dnn)
			if err := validateDNN(dnn); err != nil {
				return out, fmt.Errorf("nudm: subscribedSnssaiInfos[%q].dnnInfos[%d]: %w", key, i, err)
			}
			if _, duplicate := seen[dnn]; duplicate {
				return out, fmt.Errorf("nudm: subscribedSnssaiInfos[%q] repeats DNN %q", key, dnn)
			}
			seen[dnn] = struct{}{}
			infos = append(infos, subscription.DNNInfo{DNN: dnn,
				Default: wireDNN.DefaultDnnIndicator != nil && *wireDNN.DefaultDnnIndicator})
		}
		out.DNNsBySNSSAI[snssai] = infos
	}
	return out, nil
}

func parseSNSSAIKey(key string) (subscription.SNSSAI, error) {
	parts := strings.Split(key, "-")
	if len(parts) < 1 || len(parts) > 2 || parts[0] == "" {
		return subscription.SNSSAI{}, fmt.Errorf("invalid S-NSSAI key")
	}
	sst, err := strconv.Atoi(parts[0])
	if err != nil || sst < 1 || sst > 255 || strconv.Itoa(sst) != parts[0] {
		return subscription.SNSSAI{}, fmt.Errorf("SST %q is not canonical decimal 1..255", parts[0])
	}
	out := subscription.SNSSAI{SST: sst}
	if len(parts) == 2 {
		out.SD = strings.ToLower(parts[1])
		decoded, err := hex.DecodeString(out.SD)
		if err != nil || len(decoded) != 3 || out.SD == "ffffff" {
			return subscription.SNSSAI{}, fmt.Errorf("SD %q is not three non-reserved hexadecimal octets", parts[1])
		}
	}
	return out, nil
}

func validateDNN(dnn string) error {
	if dnn == "" || len(dnn) > 100 {
		return fmt.Errorf("DNN must contain 1..100 octets")
	}
	for _, label := range strings.Split(dnn, ".") {
		if !dnnLabel.MatchString(label) {
			return fmt.Errorf("DNN %q is not an APN-compatible name", dnn)
		}
	}
	return nil
}

// GetUEAggregateMaximumBitRate remains as a narrow compatibility view for
// callers that only consume UE-AMBR. It delegates to the same complete,
// validated am-data retrieval and therefore cannot bypass NSSAI validation.
func (c *Client) GetUEAggregateMaximumBitRate(ctx context.Context, supi string) (uint64, uint64, error) {
	data, err := c.GetAccessAndMobilitySubscriptionData(ctx, supi)
	if err != nil {
		return 0, 0, err
	}
	return data.UEAMBRUplinkBPS, data.UEAMBRDownlinkBPS, nil
}

func subscriptionSNSSAIs(in *[]common.Snssai) ([]subscription.SNSSAI, error) {
	if in == nil {
		return nil, nil
	}
	out := make([]subscription.SNSSAI, 0, len(*in))
	for i, wire := range *in {
		if wire.Sst < 0 || wire.Sst > 255 {
			return nil, fmt.Errorf("entry %d sst=%d is outside one octet", i, wire.Sst)
		}
		sn := subscription.SNSSAI{SST: wire.Sst}
		if wire.Sd != nil {
			sn.SD = strings.ToLower(*wire.Sd)
			decoded, err := hex.DecodeString(sn.SD)
			if err != nil || len(decoded) != 3 {
				return nil, fmt.Errorf("entry %d sd=%q is not exactly three hexadecimal octets", i, *wire.Sd)
			}
			// Local TS 23.003 V19.6.0 clause 28.4.2 reserves FFFFFF to
			// mean that no SD is associated with the SST; it is not an SD.
			if sn.SD == "ffffff" {
				return nil, fmt.Errorf("entry %d sd=FFFFFF is the reserved no-SD value", i)
			}
		}
		if containsSNSSAI(out, sn) {
			return nil, fmt.Errorf("entry %d duplicates sst=%d sd=%q", i, sn.SST, sn.SD)
		}
		out = append(out, sn)
	}
	return out, nil
}

func containsSNSSAI(list []subscription.SNSSAI, want subscription.SNSSAI) bool {
	for _, got := range list {
		if got.SST == want.SST && got.SD == want.SD {
			return true
		}
	}
	return false
}

// bitRateBPS parses the TS 29.571 BitRate lexical form exactly (no
// floating-point rounding) and enforces the NGAP BitRate upper bound.
func bitRateBPS(s string) (uint64, error) {
	parts := strings.Fields(s)
	if len(parts) != 2 {
		return 0, fmt.Errorf("invalid BitRate %q", s)
	}
	scale := int64(0)
	switch parts[1] {
	case "bps":
		scale = 1
	case "Kbps":
		scale = 1_000
	case "Mbps":
		scale = 1_000_000
	case "Gbps":
		scale = 1_000_000_000
	case "Tbps":
		scale = 1_000_000_000_000
	default:
		return 0, fmt.Errorf("unsupported BitRate unit %q", parts[1])
	}
	r, ok := new(big.Rat).SetString(parts[0])
	if !ok || r.Sign() <= 0 {
		return 0, fmt.Errorf("invalid BitRate value %q", parts[0])
	}
	r.Mul(r, big.NewRat(scale, 1))
	if !r.IsInt() || !r.Num().IsUint64() {
		return 0, fmt.Errorf("BitRate %q is not a positive whole number of bps", s)
	}
	bps := r.Num().Uint64()
	if bps > 4_000_000_000_000 {
		return 0, fmt.Errorf("BitRate %q exceeds NGAP maximum", s)
	}
	return bps, nil
}
