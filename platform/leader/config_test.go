// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package leader

import (
	"strings"
	"testing"
	"time"
)

func TestValidate(t *testing.T) {
	cases := []struct {
		name string
		c    Config
		want string
	}{
		{"no endpoints", Config{DialTimeout: time.Second, SessionTTL: 5, OperationTimeout: time.Second}, "Endpoint"},
		{"zero dial", Config{Endpoints: []string{"x"}, SessionTTL: 5, OperationTimeout: time.Second}, "DialTimeout"},
		{"TTL=0", Config{Endpoints: []string{"x"}, DialTimeout: time.Second, OperationTimeout: time.Second}, "SessionTTL"},
		{"zero op", Config{Endpoints: []string{"x"}, DialTimeout: time.Second, SessionTTL: 5}, "OperationTimeout"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.c.Validate()
			if err == nil {
				t.Fatal("expected error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q should mention %q", err, tc.want)
			}
		})
	}
}

func TestValidate_Accepts(t *testing.T) {
	c := Config{
		Endpoints:        []string{"etcd-0:2379", "etcd-1:2379"},
		DialTimeout:      5 * time.Second,
		SessionTTL:       30,
		OperationTimeout: 5 * time.Second,
	}
	if err := c.Validate(); err != nil {
		t.Errorf("valid Config rejected: %v", err)
	}
}

func TestConfigFromEnv(t *testing.T) {
	t.Setenv("ETCD_ENDPOINTS", "etcd-0:2379,etcd-1:2379, etcd-2:2379")
	t.Setenv("ETCD_DIAL_TIMEOUT", "3s")
	t.Setenv("ETCD_SESSION_TTL", "15")
	t.Setenv("ETCD_OPERATION_TIMEOUT", "2s")

	cfg, err := ConfigFromEnv()
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if len(cfg.Endpoints) != 3 {
		t.Errorf("Endpoints count=%d, want 3", len(cfg.Endpoints))
	}
	if cfg.Endpoints[2] != "etcd-2:2379" {
		t.Errorf("Endpoints[2]=%q, want trimmed 'etcd-2:2379'", cfg.Endpoints[2])
	}
	if cfg.SessionTTL != 15 {
		t.Errorf("SessionTTL=%d, want 15", cfg.SessionTTL)
	}
	if cfg.DialTimeout != 3*time.Second {
		t.Errorf("DialTimeout=%v, want 3s", cfg.DialTimeout)
	}
}

func TestConfigFromEnv_Defaults(t *testing.T) {
	t.Setenv("ETCD_ENDPOINTS", "etcd-0:2379")
	cfg, err := ConfigFromEnv()
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if cfg.DialTimeout != 5*time.Second {
		t.Errorf("default DialTimeout=%v, want 5s", cfg.DialTimeout)
	}
	if cfg.SessionTTL != 30 {
		t.Errorf("default SessionTTL=%d, want 30", cfg.SessionTTL)
	}
	if cfg.OperationTimeout != 5*time.Second {
		t.Errorf("default OperationTimeout=%v, want 5s", cfg.OperationTimeout)
	}
}
