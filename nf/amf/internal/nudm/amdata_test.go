// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package nudm

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/google/uuid"
	"github.com/makemytechnology/mmt-studio-core/nf/amf/internal/subscription"
)

func newAMDataClient(t *testing.T, body string) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/nudm-sdm/v2/imsi-001010000000001/am-data" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	cli, err := New(Config{
		Endpoint:      srv.URL,
		AMFInstanceID: uuid.MustParse("6c455a20-0000-4000-8000-000000000001"),
		MCC:           "001",
		MNC:           "01",
		AMFIDHex:      "000040",
		CallbackBase:  "http://amf.test",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// httptest.Server speaks HTTP/1.1; production uses the instrumented h2c
	// transport constructed by New.
	cli.http = srv.Client()
	return cli
}

func TestGetAccessAndMobilitySubscriptionData_CompleteFixture(t *testing.T) {
	cli := newAMDataClient(t, `{
		"subscribedUeAmbr":{"uplink":"1 Gbps","downlink":"2 Gbps"},
		"nssai":{
			"defaultSingleNssais":[{"sst":1,"sd":"010203"}],
			"singleNssais":[{"sst":1,"sd":"010203"},{"sst":2}]
		}
	}`)
	got, err := cli.GetAccessAndMobilitySubscriptionData(context.Background(), "imsi-001010000000001")
	if err != nil {
		t.Fatalf("GetAccessAndMobilitySubscriptionData: %v", err)
	}
	want := subscription.AccessAndMobilityData{
		UEAMBRUplinkBPS:   1_000_000_000,
		UEAMBRDownlinkBPS: 2_000_000_000,
		DefaultSNSSAIs:    []subscription.SNSSAI{{SST: 1, SD: "010203"}},
		SingleSNSSAIs: []subscription.SNSSAI{
			{SST: 1, SD: "010203"},
			{SST: 2},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("am-data = %+v, want %+v", got, want)
	}
}

func TestGetAccessAndMobilitySubscriptionData_RejectsInvalidNSSAI(t *testing.T) {
	cases := []struct {
		name  string
		nssai string
	}{
		{"missing Nssai", "null"},
		{"empty subscription", `{}`},
		{"non-hex SD", `{"singleNssais":[{"sst":1,"sd":"xyzxyz"}]}`},
		{"short SD", `{"singleNssais":[{"sst":1,"sd":"0102"}]}`},
		{"reserved no-SD", `{"singleNssais":[{"sst":1,"sd":"FFFFFF"}]}`},
		{"default not subscribed", `{"defaultSingleNssais":[{"sst":1,"sd":"010203"}],"singleNssais":[{"sst":1}]}`},
		{"duplicate subscription", `{"singleNssais":[{"sst":1},{"sst":1}]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cli := newAMDataClient(t, `{"subscribedUeAmbr":{"uplink":"1 Gbps","downlink":"1 Gbps"},"nssai":`+tc.nssai+`}`)
			if _, err := cli.GetAccessAndMobilitySubscriptionData(context.Background(), "imsi-001010000000001"); err == nil {
				t.Fatal("invalid subscription NSSAI was accepted")
			}
		})
	}
}
