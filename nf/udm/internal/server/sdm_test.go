// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package server_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	sdmgen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nudm_sdm"
	"github.com/makemytechnology/mmt-studio-core/nf/udm/internal/client"
	"github.com/makemytechnology/mmt-studio-core/nf/udm/internal/server"
)

// fakeSDMStore satisfies server.SDMStore.
type fakeSDMStore struct {
	body    []byte // am-data body
	smfBody []byte // smf-selection body
	smBody  []byte // sm-data body
	err     error
	got     string // records the SUPI queried
}

func (f *fakeSDMStore) GetAmData(_ context.Context, supi string) ([]byte, error) {
	f.got = supi
	return f.body, f.err
}

func (f *fakeSDMStore) GetSmfSelData(_ context.Context, supi string) ([]byte, error) {
	f.got = supi
	return f.smfBody, f.err
}

func (f *fakeSDMStore) GetSmData(_ context.Context, supi string) ([]byte, error) {
	f.got = supi
	return f.smBody, f.err
}

func newSDMServer(t *testing.T, s server.SDMStore) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(server.SDMRouter(server.NewSDM(s, nil)))
	t.Cleanup(srv.Close)
	return srv
}

func TestSDM_GetAmData_ForwardsUDRBody(t *testing.T) {
	// The UDR's AM-data JSON — forwarded verbatim by the UDM.
	raw := []byte(`{"subscribedUeAmbr":{"uplink":"1 Gbps","downlink":"2 Gbps"},"nssai":{"defaultSingleNssais":[{"sst":1}],"singleNssais":[{"sst":1,"sd":"000001"}]}}`)
	fake := &fakeSDMStore{body: raw}
	srv := newSDMServer(t, fake)

	const supi = "imsi-001010000000001"
	resp, err := http.Get(srv.URL + "/" + supi + "/am-data")
	if err != nil {
		t.Fatalf("GET am-data: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d, want 200", resp.StatusCode)
	}
	if fake.got != supi {
		t.Errorf("store queried %q, want %q", fake.got, supi)
	}
	var out sdmgen.AccessAndMobilitySubscriptionData
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.SubscribedUeAmbr == nil || out.SubscribedUeAmbr.Uplink != "1 Gbps" {
		t.Errorf("subscribedUeAmbr not forwarded: %+v", out.SubscribedUeAmbr)
	}
	if out.Nssai == nil || out.Nssai.DefaultSingleNssais == nil || len(*out.Nssai.DefaultSingleNssais) != 1 {
		t.Errorf("nssai not forwarded: %+v", out.Nssai)
	}
}

func TestSDM_GetSmData_ForwardsUDRBody(t *testing.T) {
	raw := []byte(`[{"singleNssai":{"sst":1,"sd":"000001"},"dnnConfigurations":` +
		`{"internet":{"pduSessionTypes":{"defaultSessionType":"IPV4"},"sscModes":{"defaultSscMode":"SSC_MODE_1"},` +
		`"sessionAmbr":{"uplink":"1 Gbps","downlink":"2 Gbps"}}}}]`)
	fake := &fakeSDMStore{smBody: raw}
	srv := newSDMServer(t, fake)

	const supi = "imsi-001010000000001"
	resp, err := http.Get(srv.URL + "/" + supi + "/sm-data")
	if err != nil {
		t.Fatalf("GET sm-data: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d, want 200", resp.StatusCode)
	}
	if fake.got != supi {
		t.Errorf("store queried %q, want %q", fake.got, supi)
	}
	var out []sdmgen.SessionManagementSubscriptionData
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(out) != 1 || out[0].SingleNssai.Sst != 1 {
		t.Fatalf("sm-data not forwarded: %+v", out)
	}
	if out[0].DnnConfigurations == nil {
		t.Fatal("dnnConfigurations not forwarded")
	}
	cfg, ok := (*out[0].DnnConfigurations)["internet"]
	if !ok || string(cfg.PduSessionTypes.DefaultSessionType) != "IPV4" {
		t.Errorf("DNN config not forwarded: %+v", out[0].DnnConfigurations)
	}
}

func TestSDM_GetAmData_NotFound(t *testing.T) {
	fake := &fakeSDMStore{err: client.ErrNotFound}
	srv := newSDMServer(t, fake)
	resp, err := http.Get(srv.URL + "/imsi-001010000000999/am-data")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status=%d, want 404", resp.StatusCode)
	}
}

func TestSDM_GetSmfSelData_ForwardsUDRBody(t *testing.T) {
	raw := []byte(`{"subscribedSnssaiInfos":{"1-000001":{"dnnInfos":[{"dnn":"internet","defaultDnnIndicator":true},{"dnn":"ims"}]}}}`)
	fake := &fakeSDMStore{smfBody: raw}
	srv := newSDMServer(t, fake)

	const supi = "imsi-001010000000001"
	resp, err := http.Get(srv.URL + "/" + supi + "/smf-select-data")
	if err != nil {
		t.Fatalf("GET smf-select-data: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d, want 200", resp.StatusCode)
	}
	if fake.got != supi {
		t.Errorf("store queried %q, want %q", fake.got, supi)
	}
	var out sdmgen.SmfSelectionSubscriptionData
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.SubscribedSnssaiInfos == nil {
		t.Fatal("subscribedSnssaiInfos not forwarded")
	}
	info, ok := (*out.SubscribedSnssaiInfos)["1-000001"]
	if !ok || info.DnnInfos == nil || len(*info.DnnInfos) != 2 {
		t.Fatalf("dnnInfos not forwarded: %+v", out.SubscribedSnssaiInfos)
	}
	if (*info.DnnInfos)[0].Dnn != "internet" || (*info.DnnInfos)[0].DefaultDnnIndicator == nil || !*(*info.DnnInfos)[0].DefaultDnnIndicator {
		t.Errorf("default DNN not forwarded: %+v", (*info.DnnInfos)[0])
	}
}
