// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package client

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestGetUePolicySetUsesStandardResourceAndDecodesBytes(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet ||
			r.URL.EscapedPath() != "/policy-data/ues/imsi-310260000000001/ue-policy-set" {
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.EscapedPath())
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"uePolicySections":{"section":{"uePolicySectionInfo":"AQID","upsi":"ECAwQFA="}}}`))
	}))
	defer server.Close()

	client, err := NewUDR(UDRConfig{Endpoint: server.URL, RequestTimeout: time.Second})
	if err != nil {
		t.Fatalf("NewUDR: %v", err)
	}
	data, err := client.GetUePolicySet(context.Background(), "imsi-310260000000001")
	if err != nil {
		t.Fatalf("GetUePolicySet: %v", err)
	}
	section := data.UePolicySections["section"]
	if string(section.UePolicySectionInfo) != string([]byte{1, 2, 3}) || len(section.UPSI) != 5 {
		t.Fatalf("decoded section=%+v", section)
	}
}

func TestGetUePolicySetReportsConfirmedAbsence(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	client, err := NewUDR(UDRConfig{Endpoint: server.URL, RequestTimeout: time.Second})
	if err != nil {
		t.Fatalf("NewUDR: %v", err)
	}
	if _, err := client.GetUePolicySet(context.Background(), "imsi-310260000000001"); !errors.Is(err, ErrNoPolicyData) {
		t.Fatalf("404 error=%v, want ErrNoPolicyData", err)
	}
}
