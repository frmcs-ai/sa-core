// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package db

import (
	"strings"
	"testing"
	"time"
)

func TestValidate_RequiresDSN(t *testing.T) {
	c := Config{MaxConns: 1, ConnectTimeout: time.Second}
	if err := c.Validate(); err == nil {
		t.Error("Validate should require DSN")
	}
}

func TestValidate_RejectsBadPool(t *testing.T) {
	base := Config{DSN: "postgres://x", ConnectTimeout: time.Second}
	cases := []struct {
		name string
		mut  func(*Config)
		want string
	}{
		{"MaxConns=0", func(c *Config) { c.MaxConns = 0 }, "MaxConns"},
		{"MinConns negative", func(c *Config) { c.MaxConns = 5; c.MinConns = -1 }, "MinConns"},
		{"MinConns > MaxConns", func(c *Config) { c.MaxConns = 2; c.MinConns = 5 }, "MinConns"},
		{"ConnectTimeout=0", func(c *Config) { c.MaxConns = 5; c.ConnectTimeout = 0 }, "ConnectTimeout"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := base
			tc.mut(&c)
			err := c.Validate()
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
		DSN:            "postgres://user@host/db",
		MaxConns:       10,
		MinConns:       2,
		ConnectTimeout: 5 * time.Second,
	}
	if err := c.Validate(); err != nil {
		t.Errorf("valid Config rejected: %v", err)
	}
}

func TestConfigFromEnv(t *testing.T) {
	t.Setenv("PG_DSN", "postgres://x:y@localhost:5432/z?sslmode=disable")
	t.Setenv("PG_MAX_CONNS", "20")
	t.Setenv("PG_MIN_CONNS", "5")
	t.Setenv("PG_CONNECT_TIMEOUT", "2s")
	t.Setenv("PG_HEALTHCHECK_PERIOD", "10s")

	cfg, err := ConfigFromEnv()
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if cfg.MaxConns != 20 {
		t.Errorf("MaxConns=%d, want 20", cfg.MaxConns)
	}
	if cfg.MinConns != 5 {
		t.Errorf("MinConns=%d, want 5", cfg.MinConns)
	}
	if cfg.ConnectTimeout != 2*time.Second {
		t.Errorf("ConnectTimeout=%v, want 2s", cfg.ConnectTimeout)
	}
	if cfg.HealthCheckPeriod != 10*time.Second {
		t.Errorf("HealthCheckPeriod=%v, want 10s", cfg.HealthCheckPeriod)
	}
}

func TestConfigFromEnv_Defaults(t *testing.T) {
	t.Setenv("PG_DSN", "postgres://x:y@localhost:5432/z?sslmode=disable")
	cfg, err := ConfigFromEnv()
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if cfg.MaxConns != 10 {
		t.Errorf("default MaxConns=%d, want 10", cfg.MaxConns)
	}
	if cfg.MinConns != 2 {
		t.Errorf("default MinConns=%d, want 2", cfg.MinConns)
	}
	if cfg.ConnectTimeout != 5*time.Second {
		t.Errorf("default ConnectTimeout=%v, want 5s", cfg.ConnectTimeout)
	}
}

func TestConfigFromEnv_PanicsWithoutDSN(t *testing.T) {
	t.Setenv("PG_DSN", "")
	defer func() {
		if recover() == nil {
			t.Error("ConfigFromEnv should panic without PG_DSN")
		}
	}()
	_, _ = ConfigFromEnv()
}
