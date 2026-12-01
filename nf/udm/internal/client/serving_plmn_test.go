// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package client

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	gen "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/nudr_datarepository"
)

func TestSubscriptionQueriesUseConfiguredServingPLMN(t *testing.T) {
	const plmn = "310260"
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		paths = append(paths, r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		body := `{}`
		if strings.HasSuffix(r.URL.Path, "/sm-data") {
			body = `[]`
		}
		_, _ = w.Write([]byte(body))
	}))
	defer server.Close()

	inner, err := gen.NewClientWithResponses(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	client := &UDR{cfg: Config{ServingPLMN: plmn}, inner: inner}

	if _, err := client.GetAmData(context.Background(), "imsi-310260000000001"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.GetSmfSelData(context.Background(), "imsi-310260000000001"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.GetSmData(context.Background(), "imsi-310260000000001"); err != nil {
		t.Fatal(err)
	}
	if len(paths) != 3 {
		t.Fatalf("query paths = %v, want three", paths)
	}
	for _, path := range paths {
		if !strings.Contains(path, "/"+plmn+"/provisioned-data/") {
			t.Fatalf("query path %q omitted configured serving PLMN", path)
		}
	}
}

func TestConfigRejectsMissingOrMalformedServingPLMN(t *testing.T) {
	for _, plmn := range []string{"", "001", "0010A", "0010100"} {
		cfg := Config{Endpoint: "http://udr.example", ServingPLMN: plmn,
			RequestTimeout: time.Second, DialTimeout: time.Second}
		if err := cfg.Validate(); err == nil {
			t.Fatalf("Validate accepted ServingPLMN %q", plmn)
		}
	}
}
