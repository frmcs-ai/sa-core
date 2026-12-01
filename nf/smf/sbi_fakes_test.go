// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package smf_test

import (
	"bytes"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/makemytechnology/mmt-studio-core/infra/sbi"
	"github.com/makemytechnology/mmt-studio-core/platform/sbihttp"
)

// These peers stand in for 3GPP network functions, so TS 29.500
// V19.6.0 §5.2.1 applies to the harness just as it does to production:
// the request/response exchange must be HTTP/2, with no HTTP/1.1
// fallback concealing a non-conformant peer.
func TestFakeSBIPeersAcceptMandatoryHTTP2(t *testing.T) {
	amf, _ := startFakeAMF(t)
	chf, _ := startFakeCHF(t)
	udm := newFakeUDM("imsi-001010000000001")
	defer udm.srv.Close()

	transport := &http.Transport{}
	h2c := sbihttp.UpgradeTransport(transport, time.Second, 5*time.Second)
	defer h2c.CloseIdleConnections()
	cli := &http.Client{Transport: transport, Timeout: 2 * time.Second}

	amfContentType, amfBody, err := sbi.BuildRelated([]byte(`{"pduSessionId":5}`), nil)
	if err != nil {
		t.Fatalf("build Namf request: %v", err)
	}
	tests := []struct {
		name        string
		method      string
		url         string
		contentType string
		body        []byte
	}{
		{
			name:        "Namf_Communication",
			method:      http.MethodPost,
			url:         amf.URL + "/namf-comm/v1/ue-contexts/imsi-001010000000001/n1-n2-messages",
			contentType: amfContentType,
			body:        amfBody,
		},
		{
			name:        "Nchf_ConvergedCharging",
			method:      http.MethodPost,
			url:         chf.URL + "/nchf-convergedcharging/v3/chargingdata",
			contentType: "application/json",
			body:        []byte(`{}`),
		},
		{
			name:   "Nudm_SDM",
			method: http.MethodGet,
			url:    udm.srv.URL + "/nudm-sdm/v2/imsi-001010000000001/sm-data",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req, err := http.NewRequest(tt.method, tt.url, bytes.NewReader(tt.body))
			if err != nil {
				t.Fatalf("build request: %v", err)
			}
			if tt.contentType != "" {
				req.Header.Set("Content-Type", tt.contentType)
			}
			resp, err := cli.Do(req)
			if err != nil {
				t.Fatalf("request: %v", err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode >= http.StatusBadRequest {
				t.Fatalf("status = %d, want successful fake NF response", resp.StatusCode)
			}
			if resp.ProtoMajor != 2 {
				t.Fatalf("response protocol = %s, want HTTP/2", resp.Proto)
			}
		})
	}
}
