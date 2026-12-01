// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package nrfreg

import (
	"io"
	"log/slog"
	"testing"

	"github.com/google/uuid"
)

func TestQuickRegistrarRequiresDeploymentOwnedProfileValues(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	t.Setenv("NRF_REG_HEARTBEAT_SECONDS", "30")
	t.Setenv("NRF_REG_CAPACITY", "100")
	for name, missingVariable := range map[string]string{
		"heartbeat": "NRF_REG_HEARTBEAT_SECONDS",
		"capacity":  "NRF_REG_CAPACITY",
		"fqdn":      "",
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("NRF_REG_HEARTBEAT_SECONDS", "30")
			t.Setenv("NRF_REG_CAPACITY", "100")
			if missingVariable != "" {
				t.Setenv(missingVariable, "")
			}
			fqdn := "nf.qualification.svc.cluster.local"
			if name == "fqdn" {
				fqdn = ""
			}
			if _, err := QuickRegistrar("http://nrf.test", uuid.New(), "UDR", fqdn, nil, logger); err == nil {
				t.Fatalf("QuickRegistrar accepted missing %s", name)
			}
		})
	}
}

func TestQuickRegistrarUsesExactConfiguredHeartbeatAndCapacity(t *testing.T) {
	t.Setenv("NRF_REG_HEARTBEAT_SECONDS", "47")
	t.Setenv("NRF_REG_CAPACITY", "321")
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	r, err := QuickRegistrar("http://nrf.test", uuid.New(), "UDR",
		"udr.qualification.svc.cluster.local", nil, logger)
	if err != nil {
		t.Fatalf("QuickRegistrar: %v", err)
	}
	if r.profile.HeartBeatTimer == nil || *r.profile.HeartBeatTimer != 47 {
		t.Fatalf("heartbeat = %v", r.profile.HeartBeatTimer)
	}
	if r.profile.Capacity == nil || *r.profile.Capacity != 321 {
		t.Fatalf("capacity = %v", r.profile.Capacity)
	}
}
