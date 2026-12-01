// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package main

import (
	"io"
	"log/slog"
	"testing"
)

func registrarTestEnv(t *testing.T) {
	t.Helper()
	t.Setenv("UPF_NRF_ENDPOINT", "http://nrf.test")
	t.Setenv("UPF_NAME", "upf-qualification")
	t.Setenv("UPF_N3_IP", "10.20.30.40")
	t.Setenv("UPF_N4_ADVERTISE", "10.20.30.40:8805")
	t.Setenv("UPF_UE_CIDR", "10.250.0.0/24")
	t.Setenv("UPF_DNNS", "qualification.example")
	t.Setenv("UPF_SNSSAIS", "7-ABC123")
	t.Setenv("UPF_NF_PRIORITY", "")
	// Explicit deployment data: buildRegistrar deliberately has no
	// operator-value fallback for the mandatory NRF heartbeat.
	t.Setenv("UPF_NRF_HEARTBEAT_SECONDS", "30")
}

func TestBuildRegistrarRequiresEveryAdvertisedSelectionValue(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, variable := range []string{
		"UPF_NAME", "UPF_N3_IP", "UPF_N4_ADVERTISE", "UPF_UE_CIDR", "UPF_DNNS", "UPF_SNSSAIS",
	} {
		t.Run(variable, func(t *testing.T) {
			registrarTestEnv(t)
			t.Setenv(variable, "")
			if _, err := buildRegistrar(logger); err == nil {
				t.Fatalf("buildRegistrar accepted empty %s", variable)
			}
		})
	}
}

func TestBuildRegistrarRejectsInventedOrMalformedSelectionData(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	for name, entry := range map[string][2]string{
		"uppercase DNN":   {"UPF_DNNS", "Internet"},
		"duplicate DNN":   {"UPF_DNNS", "one.example,one.example"},
		"zero SST":        {"UPF_SNSSAIS", "0-010203"},
		"reserved SD":     {"UPF_SNSSAIS", "1-FFFFFF"},
		"duplicate slice": {"UPF_SNSSAIS", "1-010203,1-010203"},
	} {
		t.Run(name, func(t *testing.T) {
			registrarTestEnv(t)
			t.Setenv(entry[0], entry[1])
			if _, err := buildRegistrar(logger); err == nil {
				t.Fatalf("buildRegistrar accepted %s", name)
			}
		})
	}
}

func TestBuildRegistrarAcceptsExplicitValidatedProfile(t *testing.T) {
	registrarTestEnv(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	registrar, err := buildRegistrar(logger)
	if err != nil {
		t.Fatalf("buildRegistrar: %v", err)
	}
	if registrar == nil {
		t.Fatal("buildRegistrar returned nil for an enabled explicit profile")
	}
}
