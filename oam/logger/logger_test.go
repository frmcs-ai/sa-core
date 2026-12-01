// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package logger

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"testing"
)

func newTestLogger(t *testing.T, mode PIIMode) (*slog.Logger, *bytes.Buffer) {
	t.Helper()
	buf := &bytes.Buffer{}
	log := New(Config{
		Level:  slog.LevelDebug,
		Format: FormatJSON,
		PII:    mode,
		Salt:   "test-salt",
		Out:    buf,
	})
	return log, buf
}

func parseLine(t *testing.T, buf *bytes.Buffer) map[string]any {
	t.Helper()
	// Each test typically emits exactly one record; take the first
	// non-empty line.
	for _, line := range strings.Split(buf.String(), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("invalid JSON line %q: %v", line, err)
		}
		return m
	}
	t.Fatal("no JSON records emitted")
	return nil
}

func TestJSONOutput_Basic(t *testing.T) {
	log, buf := newTestLogger(t, PIIRedacted)
	log.Info("attach", "ue_count", 3, "ran", "nr")
	m := parseLine(t, buf)
	if m["msg"] != "attach" {
		t.Errorf("msg=%v, want attach", m["msg"])
	}
	if m["ran"] != "nr" {
		t.Errorf("ran=%v, want nr", m["ran"])
	}
	// JSON numbers decode as float64.
	if m["ue_count"].(float64) != 3 {
		t.Errorf("ue_count=%v, want 3", m["ue_count"])
	}
}

func TestRedact_SUPI_ByDefault(t *testing.T) {
	log, buf := newTestLogger(t, PIIRedacted)
	log.Info("attach", "supi", "imsi-001010000000001")
	m := parseLine(t, buf)
	got, _ := m["supi"].(string)
	if got == "imsi-001010000000001" {
		t.Fatal("SUPI leaked verbatim in PIIRedacted mode")
	}
	if !strings.HasPrefix(got, "red:") {
		t.Errorf("SUPI should be tokenized with 'red:' prefix, got %q", got)
	}
}

func TestRedact_MultipleIdentifierKeys(t *testing.T) {
	log, buf := newTestLogger(t, PIIRedacted)
	log.Info("event",
		"imsi", "001010000000001",
		"imei", "490154203237518",
		"msisdn", "15555550100",
		"guti", "00101-7fa0-c8-1234abcd",
	)
	m := parseLine(t, buf)
	for _, k := range []string{"imsi", "imei", "msisdn", "guti"} {
		v, _ := m[k].(string)
		if !strings.HasPrefix(v, "red:") {
			t.Errorf("%s should be redacted, got %q", k, v)
		}
	}
}

func TestRedact_CaseInsensitiveKey(t *testing.T) {
	log, buf := newTestLogger(t, PIIRedacted)
	log.Info("event", "SUPI", "imsi-001010000000001")
	m := parseLine(t, buf)
	v, _ := m["SUPI"].(string)
	if !strings.HasPrefix(v, "red:") {
		t.Errorf("SUPI (uppercase key) should be redacted, got %q", v)
	}
}

func TestRedact_DeterministicForSameSalt(t *testing.T) {
	log, buf := newTestLogger(t, PIIRedacted)
	log.Info("a", "supi", "imsi-001010000000001")
	log.Info("b", "supi", "imsi-001010000000001")
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 lines, got %d", len(lines))
	}
	var a, b map[string]any
	_ = json.Unmarshal([]byte(lines[0]), &a)
	_ = json.Unmarshal([]byte(lines[1]), &b)
	if a["supi"] != b["supi"] {
		t.Errorf("tokens differ for same value: %v vs %v", a["supi"], b["supi"])
	}
}

func TestRedact_NonSensitiveUntouched(t *testing.T) {
	log, buf := newTestLogger(t, PIIRedacted)
	log.Info("event", "user", "alice", "supi", "imsi-001010000000001")
	m := parseLine(t, buf)
	if m["user"] != "alice" {
		t.Errorf("non-sensitive 'user' should not be redacted, got %v", m["user"])
	}
}

func TestPIIFull_LeavesIdentifiersVerbatim(t *testing.T) {
	log, buf := newTestLogger(t, PIIFull)
	log.Info("attach", "supi", "imsi-001010000000001")
	m := parseLine(t, buf)
	if m["supi"] != "imsi-001010000000001" {
		t.Errorf("supi=%v, want verbatim in PIIFull mode", m["supi"])
	}
}

func TestTraceCorrelation_Attached(t *testing.T) {
	log, buf := newTestLogger(t, PIIRedacted)
	ctx := WithTrace(context.Background(), "trace-abc-123")
	log.InfoContext(ctx, "event")
	m := parseLine(t, buf)
	if m["trace_id"] != "trace-abc-123" {
		t.Errorf("trace_id=%v, want trace-abc-123", m["trace_id"])
	}
}

func TestTraceCorrelation_AbsentByDefault(t *testing.T) {
	log, buf := newTestLogger(t, PIIRedacted)
	log.Info("event")
	m := parseLine(t, buf)
	if _, ok := m["trace_id"]; ok {
		t.Error("trace_id should not appear when context carries none")
	}
}

func TestTraceFromContext_Empty(t *testing.T) {
	if _, ok := TraceFromContext(nil); ok {
		t.Error("nil ctx should not return a trace")
	}
	if _, ok := TraceFromContext(context.Background()); ok {
		t.Error("empty ctx should not return a trace")
	}
	ctx := WithTrace(context.Background(), "")
	if _, ok := TraceFromContext(ctx); ok {
		t.Error("empty trace value should be treated as absent")
	}
}

func TestRedact_InsideGroup(t *testing.T) {
	log, buf := newTestLogger(t, PIIRedacted)
	log.Info("event", slog.Group("ue",
		"supi", "imsi-001010000000001",
		"name", "alice",
	))
	m := parseLine(t, buf)
	ue, ok := m["ue"].(map[string]any)
	if !ok {
		t.Fatalf("ue group missing or wrong shape: %v", m["ue"])
	}
	supi, _ := ue["supi"].(string)
	if !strings.HasPrefix(supi, "red:") {
		t.Errorf("SUPI inside group should be redacted, got %q", supi)
	}
	if ue["name"] != "alice" {
		t.Errorf("non-sensitive 'name' inside group should be untouched")
	}
}

func TestRedact_NestedGroup(t *testing.T) {
	log, buf := newTestLogger(t, PIIRedacted)
	log.Info("event",
		slog.Group("session",
			slog.Group("subscriber",
				"imsi", "001010000000001",
			),
		),
	)
	m := parseLine(t, buf)
	sess := m["session"].(map[string]any)
	sub := sess["subscriber"].(map[string]any)
	v, _ := sub["imsi"].(string)
	if !strings.HasPrefix(v, "red:") {
		t.Errorf("IMSI in nested group should be redacted, got %q", v)
	}
}

func TestRedact_WithAttrs(t *testing.T) {
	log, buf := newTestLogger(t, PIIRedacted)
	sub := log.With("imsi", "001010000000001")
	sub.Info("attach")
	m := parseLine(t, buf)
	v, _ := m["imsi"].(string)
	if !strings.HasPrefix(v, "red:") {
		t.Errorf("IMSI bound via With() should be redacted, got %q", v)
	}
}

func TestLevel_FilteringHonoured(t *testing.T) {
	buf := &bytes.Buffer{}
	log := New(Config{Level: slog.LevelWarn, Format: FormatJSON, PII: PIIRedacted, Out: buf})
	log.Info("filtered")
	log.Warn("passed")
	out := buf.String()
	if strings.Contains(out, "filtered") {
		t.Error("Info record should be filtered when Level=Warn")
	}
	if !strings.Contains(out, "passed") {
		t.Error("Warn record should pass when Level=Warn")
	}
}

func TestConfigFromEnv_Defaults(t *testing.T) {
	t.Setenv("LOG_LEVEL", "")
	t.Setenv("LOG_FORMAT", "")
	t.Setenv("LOG_PII", "")
	t.Setenv("LOG_PII_SALT", "")
	t.Setenv("LOG_SOURCE", "")
	cfg := ConfigFromEnv()
	if cfg.Level != slog.LevelInfo {
		t.Errorf("default Level=%v, want Info", cfg.Level)
	}
	if cfg.Format != FormatJSON {
		t.Errorf("default Format=%v, want json", cfg.Format)
	}
	if cfg.PII != PIIRedacted {
		t.Errorf("default PII=%v, want redacted", cfg.PII)
	}
	if cfg.AddSource {
		t.Error("default AddSource should be false")
	}
}

func TestConfigFromEnv_Parsed(t *testing.T) {
	t.Setenv("LOG_LEVEL", "debug")
	t.Setenv("LOG_FORMAT", "text")
	t.Setenv("LOG_PII", "full")
	t.Setenv("LOG_SOURCE", "true")
	cfg := ConfigFromEnv()
	if cfg.Level != slog.LevelDebug {
		t.Errorf("Level=%v, want Debug", cfg.Level)
	}
	if cfg.Format != FormatText {
		t.Errorf("Format=%v, want text", cfg.Format)
	}
	if cfg.PII != PIIFull {
		t.Errorf("PII=%v, want full", cfg.PII)
	}
	if !cfg.AddSource {
		t.Error("AddSource should be true")
	}
}

func TestValidate_RejectsBogusEnumValues(t *testing.T) {
	if err := (Config{PII: 99}).Validate(); err == nil {
		t.Error("bogus PIIMode should fail Validate")
	}
	if err := (Config{Format: 99}).Validate(); err == nil {
		t.Error("bogus Format should fail Validate")
	}
	if err := (Config{}).Validate(); err != nil {
		t.Errorf("default Config should validate, got %v", err)
	}
}

func TestDiscard_DropsRecords(t *testing.T) {
	log := Discard()
	log.Error("boom", "supi", "imsi-001010000000001")
	// No panic, no visible output — that's the contract.
}

func TestFormatText(t *testing.T) {
	buf := &bytes.Buffer{}
	log := New(Config{Level: slog.LevelInfo, Format: FormatText, PII: PIIRedacted, Out: buf})
	log.Info("event", "supi", "imsi-001010000000001")
	out := buf.String()
	if strings.Contains(out, "imsi-001010000000001") {
		t.Error("text format should still redact SUPI")
	}
	if !strings.Contains(out, "red:") {
		t.Errorf("text format should emit redacted token, got %q", out)
	}
}

func TestPIIMode_String(t *testing.T) {
	if PIIRedacted.String() != "redacted" {
		t.Error("PIIRedacted.String() should be 'redacted'")
	}
	if PIIFull.String() != "full" {
		t.Error("PIIFull.String() should be 'full'")
	}
}

// compile-time check: New must return something usable as a *slog.Logger.
var _ *slog.Logger = New(Config{Out: io.Discard})
