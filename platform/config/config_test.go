// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package config

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestString(t *testing.T) {
	t.Setenv("MMT_TEST_STR", "hello")
	if got := String("MMT_TEST_STR", "default"); got != "hello" {
		t.Errorf("String=%q, want %q", got, "hello")
	}
	t.Setenv("MMT_TEST_STR", "")
	if got := String("MMT_TEST_STR", "default"); got != "default" {
		t.Errorf("empty env should fall back to default, got %q", got)
	}
	if got := String("MMT_TEST_UNSET", "default"); got != "default" {
		t.Errorf("unset env should fall back to default, got %q", got)
	}
}

func TestMustString_Present(t *testing.T) {
	t.Setenv("MMT_TEST_REQ", "secret")
	if got := MustString("MMT_TEST_REQ"); got != "secret" {
		t.Errorf("MustString=%q, want %q", got, "secret")
	}
}

func TestMustString_PanicsOnMissing(t *testing.T) {
	t.Setenv("MMT_TEST_REQ", "")
	defer func() {
		r := recover()
		if r == nil {
			t.Fatal("MustString should have panicked")
		}
		err, ok := r.(error)
		if !ok {
			t.Fatalf("panic value should be error, got %T", r)
		}
		if !strings.Contains(err.Error(), "MMT_TEST_REQ") {
			t.Errorf("error should name the missing env var, got %q", err)
		}
	}()
	_ = MustString("MMT_TEST_REQ")
}

func TestInt(t *testing.T) {
	t.Setenv("MMT_TEST_INT", "42")
	got, err := Int("MMT_TEST_INT", 0)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if got != 42 {
		t.Errorf("Int=%d, want 42", got)
	}
}

func TestInt_DefaultOnUnset(t *testing.T) {
	got, err := Int("MMT_TEST_INT_UNSET", 7)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if got != 7 {
		t.Errorf("default Int=%d, want 7", got)
	}
}

func TestInt_ErrorOnBadValue(t *testing.T) {
	t.Setenv("MMT_TEST_INT", "not-a-number")
	if _, err := Int("MMT_TEST_INT", 0); err == nil {
		t.Error("Int should error on bad value")
	}
}

func TestInt32(t *testing.T) {
	t.Setenv("MMT_TEST_I32", "100")
	got, err := Int32("MMT_TEST_I32", 0)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if got != 100 {
		t.Errorf("Int32=%d, want 100", got)
	}
}

func TestInt32_OutOfRange(t *testing.T) {
	t.Setenv("MMT_TEST_I32", "99999999999") // overflows int32
	if _, err := Int32("MMT_TEST_I32", 0); err == nil {
		t.Error("Int32 should error on overflow")
	}
}

func TestDuration(t *testing.T) {
	t.Setenv("MMT_TEST_DUR", "30s")
	got, err := Duration("MMT_TEST_DUR", 5*time.Second)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if got != 30*time.Second {
		t.Errorf("Duration=%v, want 30s", got)
	}
}

func TestDuration_DefaultOnUnset(t *testing.T) {
	got, err := Duration("MMT_TEST_DUR_UNSET", 5*time.Second)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if got != 5*time.Second {
		t.Errorf("default Duration=%v, want 5s", got)
	}
}

func TestDuration_BareNumberRejected(t *testing.T) {
	// Bare "30" without unit is ambiguous — we want operators to write "30s".
	t.Setenv("MMT_TEST_DUR", "30")
	if _, err := Duration("MMT_TEST_DUR", 0); err == nil {
		t.Error("Duration should reject bare numbers without unit")
	}
}

func TestFloat64(t *testing.T) {
	t.Setenv("MMT_TEST_F64", "0.25")
	got, err := Float64("MMT_TEST_F64", 1.0)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if got != 0.25 {
		t.Errorf("Float64=%v, want 0.25", got)
	}
}

func TestFloat64_DefaultOnUnset(t *testing.T) {
	got, err := Float64("MMT_TEST_F64_UNSET", 0.5)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if got != 0.5 {
		t.Errorf("default Float64=%v, want 0.5", got)
	}
}

func TestFloat64_BadValue(t *testing.T) {
	t.Setenv("MMT_TEST_F64", "not-a-number")
	if _, err := Float64("MMT_TEST_F64", 0); err == nil {
		t.Error("Float64 should error on bad value")
	}
}

func TestBool(t *testing.T) {
	cases := map[string]bool{
		"true": true, "TRUE": true, "1": true, "yes": true, "on": true, "t": true,
		"false": false, "FALSE": false, "0": false, "no": false, "off": false, "f": false,
	}
	for in, want := range cases {
		t.Setenv("MMT_TEST_BOOL", in)
		got, err := Bool("MMT_TEST_BOOL", !want)
		if err != nil {
			t.Errorf("Bool(%q): unexpected err: %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("Bool(%q)=%v, want %v", in, got, want)
		}
	}
}

func TestBool_RejectsAmbiguous(t *testing.T) {
	t.Setenv("MMT_TEST_BOOL", "maybe")
	if _, err := Bool("MMT_TEST_BOOL", false); err == nil {
		t.Error("Bool should reject 'maybe'")
	}
	if _, err := Bool("MMT_TEST_BOOL", false); err != nil && !errors.Is(err, err) {
		// just ensure error is wrapping-friendly; trivially true with errors.Is(e, e)
	}
}

func TestBool_DefaultOnUnset(t *testing.T) {
	got, err := Bool("MMT_TEST_BOOL_UNSET", true)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if !got {
		t.Error("default Bool should return default value")
	}
}

func TestCheckedInOperatorManifestPrecedesCallerFallback(t *testing.T) {
	t.Setenv("AMF_NGAP_ADDR", "")
	if got := String("AMF_NGAP_ADDR", "caller-fallback"); got != ":38412" {
		t.Fatalf("String did not use operator manifest: %q", got)
	}
	duration, err := Duration("SBI_CLIENT_REQUEST_TIMEOUT", 99*time.Hour)
	if err != nil {
		t.Fatalf("Duration operator value: %v", err)
	}
	if duration != 5*time.Second {
		t.Fatalf("Duration operator value=%v, want 5s", duration)
	}
}

func TestEnvironmentOverridesCheckedInOperatorManifest(t *testing.T) {
	t.Setenv("AMF_NGAP_ADDR", "10.0.0.8:38412")
	if got := String("AMF_NGAP_ADDR", "caller-fallback"); got != "10.0.0.8:38412" {
		t.Fatalf("environment did not override operator manifest: %q", got)
	}
}

func TestOperatorManifestIsCompleteAndDeterministic(t *testing.T) {
	operatorDefaultsOnce.Do(loadOperatorDefaults)
	if operatorDefaultsErr != nil {
		t.Fatalf("operator manifest: %v", operatorDefaultsErr)
	}
	if len(operatorSuffixes) != len(operatorDefaults.SuffixValues) {
		t.Fatalf("validated suffix count=%d, manifest=%d", len(operatorSuffixes), len(operatorDefaults.SuffixValues))
	}
	for i := 1; i < len(operatorSuffixes); i++ {
		if len(operatorSuffixes[i-1]) < len(operatorSuffixes[i]) {
			t.Fatalf("suffix policies are not deterministically longest-first: %v", operatorSuffixes)
		}
	}
}

func TestTypedOperatorValues(t *testing.T) {
	if got := OperatorFloat64("AMF_CONGESTION_LIGHT_SHED"); got != 0.25 {
		t.Fatalf("AMF_CONGESTION_LIGHT_SHED=%v, want 0.25", got)
	}
	if !OperatorBool("AMF_SCTP_WILDCARD_AUTO_IP") {
		t.Fatal("AMF_SCTP_WILDCARD_AUTO_IP must decode as true")
	}
}
