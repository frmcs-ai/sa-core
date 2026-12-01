// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package crud is the config shim for the ported UPF. The private
// repo read UPF tuning from a SQLite infra_config table; in this
// repo the UPF is a 12-factor CNF, so GetInfraConfig builds the same
// map[string]any from environment variables. Value types match what
// upf.go's iv()/sv() helpers expect: int64 for numeric keys, string
// for string keys. Absent env vars are omitted; required deployment values
// are rejected by upf.Manager.Init rather than replaced with product policy.
package crud

import (
	"os"
	"strconv"
	"strings"
)

// intKeyEnv maps infra_config int keys → env var names.
var intKeyEnv = map[string]string{
	"upf_max_sessions":      "UPF_MAX_SESSIONS",
	"upf_dpdk_mem_mb":       "UPF_DPDK_MEM_MB",
	"upf_mbuf_pool_size":    "UPF_MBUF_POOL_SIZE",
	"upf_rx_ring_size":      "UPF_RX_RING_SIZE",
	"upf_tx_ring_size":      "UPF_TX_RING_SIZE",
	"tun_txqueuelen":        "UPF_TUN_TXQUEUELEN",
	"gtpu_rcvbuf_mb":        "UPF_GTPU_RCVBUF_MB",
	"gtpu_sndbuf_mb":        "UPF_GTPU_SNDBUF_MB",
	"sysctl_netdev_backlog": "UPF_SYSCTL_NETDEV_BACKLOG",
}

// strKeyEnv maps infra_config string keys → env var names.
var strKeyEnv = map[string]string{
	"upf_mode":       "UPF_MODE",
	"dpdk_log_level": "UPF_DPDK_LOG_LEVEL",
	"pmd_n3_device":  "UPF_PMD_N3_DEVICE",
	"pmd_n6_device":  "UPF_PMD_N6_DEVICE",
}

// GetInfraConfig assembles the UPF tuning map from the environment.
func GetInfraConfig() (map[string]any, error) {
	cfg := make(map[string]any, len(intKeyEnv)+len(strKeyEnv))
	for key, env := range intKeyEnv {
		if raw := strings.TrimSpace(os.Getenv(env)); raw != "" {
			if n, err := strconv.ParseInt(raw, 10, 64); err == nil {
				cfg[key] = n
			}
		}
	}
	for key, env := range strKeyEnv {
		if raw := strings.TrimSpace(os.Getenv(env)); raw != "" {
			cfg[key] = raw
		}
	}
	return cfg, nil
}
