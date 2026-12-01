// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package logger

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestRedactionProtectsMessageAndErrorText(t *testing.T) {
	output := &bytes.Buffer{}
	log := New(Config{Level: slog.LevelDebug, Service: "upf", Salt: "test-salt", Out: output})
	log.Error("UPF session deleted: 001010000000001/2",
		"err", errors.New("lookup failed imsi=001010000000001"))

	rendered := output.String()
	if strings.Contains(rendered, "001010000000001") {
		t.Fatalf("subscriber identifier leaked in rendered record: %s", rendered)
	}
	if count := strings.Count(rendered, "red:v1:"); count < 2 {
		t.Fatalf("expected message and error tokens, found %d in %s", count, rendered)
	}
}

func TestRedactionTokenUses128Bits(t *testing.T) {
	log, output := newTestLogger(t, PIIRedacted)
	log.Info("attach", "supi", "imsi-001010000000001")
	record := parseLine(t, output)
	token, _ := record["supi"].(string)
	hexToken := strings.TrimPrefix(token, "red:v1:")
	if len(hexToken) != 32 {
		t.Fatalf("token=%q, want versioned 128-bit token", token)
	}
}

func TestStructuredIdentityIsAutomatic(t *testing.T) {
	output := &bytes.Buffer{}
	log := New(Config{
		Level: slog.LevelInfo, Service: "amf", InstanceID: "amf-7",
		Version: "v1.2.3", Environment: "staging", Salt: "test-salt", Out: output,
	})
	log.Info("started")
	record := parseLine(t, output)
	for key, want := range map[string]string{
		"log_schema": "mmt.5gc.log/v1", "service": "amf",
		"service_instance": "amf-7", "component": "amf",
		"service_version": "v1.2.3", "deployment_environment": "staging",
	} {
		if got := record[key]; got != want {
			t.Errorf("%s=%v, want %q", key, got, want)
		}
	}
}

func TestStrictEnvironmentPolicy(t *testing.T) {
	for _, key := range []string{
		"LOG_LEVEL", "LOG_FORMAT", "LOG_PII", "LOG_BUFFER", "LOG_PII_SALT",
		"LOG_ADMIN_TOKEN", "LOG_ADMIN_TOKEN_FILE", "LOG_ADMIN_INSECURE",
		"OTEL_DEPLOYMENT_ENVIRONMENT",
	} {
		t.Setenv(key, "")
	}
	t.Setenv("LOG_STRICT", "true")
	if _, err := LoadConfigFromEnv("amf"); err == nil {
		t.Fatal("incomplete strict policy should fail")
	}

	t.Setenv("LOG_LEVEL", "info")
	t.Setenv("LOG_FORMAT", "json")
	t.Setenv("LOG_PII", "redacted")
	t.Setenv("LOG_BUFFER", "4096")
	t.Setenv("LOG_PII_SALT", "operator-secret-salt")
	t.Setenv("LOG_ADMIN_TOKEN", "operator-admin-token")
	cfg, err := LoadConfigFromEnv("amf")
	if err != nil {
		t.Fatalf("complete strict policy failed: %v", err)
	}
	if !cfg.Strict || cfg.Service != "amf" {
		t.Fatalf("strict identity not retained: %+v", cfg)
	}

	t.Setenv("LOG_LEVEL", "verbose")
	if _, err := LoadConfigFromEnv("amf"); err == nil {
		t.Fatal("invalid explicit level should fail")
	}
	t.Setenv("LOG_LEVEL", "info")
	t.Setenv("LOG_PII", "full")
	if _, err := LoadConfigFromEnv("amf"); err == nil {
		t.Fatal("strict mode must reject full PII")
	}
}

func TestExpiringLevelOverrideRestoresPrevious(t *testing.T) {
	_, controller := NewWithControl(Config{
		Level: slog.LevelInfo, Service: "amf", Salt: "test-salt",
		Out: io.Discard, AdminToken: "test-token",
	})
	if !controller.SetLevelFor("debug", 20*time.Millisecond) {
		t.Fatal("SetLevelFor failed")
	}
	if controller.Level() != slog.LevelDebug {
		t.Fatalf("level=%v, want debug", controller.Level())
	}
	deadline := time.Now().Add(time.Second)
	for controller.Level() != slog.LevelInfo && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if controller.Level() != slog.LevelInfo {
		t.Fatalf("expired level=%v, want info", controller.Level())
	}
}

type captureTransport func(*http.Request) (*http.Response, error)

func (transport captureTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return transport(request)
}

func TestTraceTransportPropagatesRequestID(t *testing.T) {
	var captured string
	transport := TraceTransport{Base: captureTransport(func(request *http.Request) (*http.Response, error) {
		captured = request.Header.Get(TraceHeader)
		return &http.Response{
			StatusCode: http.StatusNoContent,
			Body:       http.NoBody,
			Header:     make(http.Header),
			Request:    request,
		}, nil
	})}
	ctx := WithRequestID(context.Background(), "request-abc")
	request, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://peer.example", nil)
	if _, err := transport.RoundTrip(request); err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	if captured != "request-abc" {
		t.Fatalf("propagated request id=%q, want request-abc", captured)
	}
}
