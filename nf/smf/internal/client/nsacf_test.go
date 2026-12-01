// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package client

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	common "github.com/makemytechnology/mmt-studio-core/codecs/gen/sbi/common"
	"github.com/makemytechnology/mmt-studio-core/platform/sbihttp"
)

// TS 29.500 V19.6.0 §5.2.1 requires HTTP/2 on every service-based
// interface. This asserts the Nnsacf client uses the shared prior-
// knowledge h2c transport and does not silently regress to net/http's
// HTTP/1.1 default.
func TestNSACFUsesMandatoryHTTP2Transport(t *testing.T) {
	var protoMajor atomic.Int32
	srv := httptest.NewServer(sbihttp.H2C(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		protoMajor.Store(int32(r.ProtoMajor))
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if r.URL.Path != "/nnsacf-nsac/v1/slices/pdus" {
			t.Errorf("path = %s, want NumOfPDUsUpdate resource", r.URL.Path)
		}
		if got := r.Header.Get("Content-Type"); got != "application/json" {
			t.Errorf("Content-Type = %q, want application/json", got)
		}
		w.WriteHeader(http.StatusNoContent)
	})))
	defer srv.Close()

	c, err := NewNSACF(NSACFConfig{
		Endpoint:        srv.URL,
		RequestTimeout:  2 * time.Second,
		DialTimeout:     time.Second,
		IdleConnTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewNSACF: %v", err)
	}
	if c.Pool() != nil {
		t.Fatal("Pool before Start is non-nil")
	}
	if _, err := c.UpdateNumOfPDUs(context.Background(), "imsi-001010000000001", 5, common.Snssai{Sst: 1}, true); !errors.Is(err, ErrNSACFNotStarted) {
		t.Fatalf("Update before Start error = %v, want ErrNSACFNotStarted", err)
	}

	if err := c.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if c.Pool() == nil {
		t.Fatal("Pool after Start is nil")
	}
	if err := c.Start(context.Background()); err == nil {
		t.Fatal("second Start succeeded")
	}

	admitted, err := c.UpdateNumOfPDUs(context.Background(), "imsi-001010000000001", 5, common.Snssai{Sst: 1}, true)
	if err != nil {
		t.Fatalf("UpdateNumOfPDUs: %v", err)
	}
	if !admitted {
		t.Fatal("UpdateNumOfPDUs admitted = false, want true")
	}
	if got := protoMajor.Load(); got != 2 {
		t.Fatalf("NSACF peer saw HTTP/%d, want HTTP/2", got)
	}

	if err := c.Stop(context.Background()); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if err := c.Stop(context.Background()); err != nil {
		t.Fatalf("second Stop: %v", err)
	}
	if _, err := c.UpdateNumOfPDUs(context.Background(), "imsi-001010000000001", 5, common.Snssai{Sst: 1}, false); !errors.Is(err, ErrNSACFNotStarted) {
		t.Fatalf("Update after Stop error = %v, want ErrNSACFNotStarted", err)
	}
}

func TestNSACFConfigRequiresBoundedSBITransport(t *testing.T) {
	tests := []struct {
		name string
		cfg  NSACFConfig
	}{
		{name: "endpoint", cfg: NSACFConfig{RequestTimeout: time.Second, DialTimeout: time.Second}},
		{name: "scheme", cfg: NSACFConfig{Endpoint: "127.0.0.1:8080", RequestTimeout: time.Second, DialTimeout: time.Second}},
		{name: "request timeout", cfg: NSACFConfig{Endpoint: "http://127.0.0.1:8080", DialTimeout: time.Second}},
		{name: "dial timeout", cfg: NSACFConfig{Endpoint: "http://127.0.0.1:8080", RequestTimeout: time.Second}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := NewNSACF(tt.cfg); err == nil {
				t.Fatal("NewNSACF succeeded for invalid transport config")
			}
		})
	}
}
