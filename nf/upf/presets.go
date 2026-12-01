// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// UPF performance tuning presets.
// Port of nf/upf/tuning_presets.py.
package upf

import (
	_ "embed"
	"encoding/json"
	"fmt"
)

// TuningPreset defines a named set of UPF performance tuning parameters.
type TuningPreset struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	// DPDK EAL
	MbufPoolSize uint32 `json:"mbuf_pool_size"`
	RxRingSize   uint16 `json:"rx_ring_size"`
	TxRingSize   uint16 `json:"tx_ring_size"`
	// Socket tuning
	TunQueueLen   int64 `json:"tun_queue_len"`
	GTPURcvBuf    int64 `json:"gtpu_rcv_buf"`
	GTPUSndBuf    int64 `json:"gtpu_snd_buf"`
	NetdevBacklog int64 `json:"netdev_backlog"`
}

type tuningPresetFile struct {
	Recommendation struct {
		LargeBareMetalMinRAMGB int64 `json:"large_bare_metal_min_ram_gb"`
		MediumVMMinRAMGB       int64 `json:"medium_vm_min_ram_gb"`
		SmallVMMinRAMGB        int64 `json:"small_vm_min_ram_gb"`
	} `json:"recommendation"`
	Presets []TuningPreset `json:"presets"`
}

//go:embed tuning_presets.json
var tuningPresetJSON []byte

var tuningPresetConfig, TuningPresets = mustLoadTuningPresets(tuningPresetJSON)

func mustLoadTuningPresets(data []byte) (tuningPresetFile, map[string]TuningPreset) {
	var cfg tuningPresetFile
	if err := json.Unmarshal(data, &cfg); err != nil {
		panic(fmt.Errorf("upf tuning presets: %w", err))
	}
	if cfg.Recommendation.SmallVMMinRAMGB <= 0 ||
		cfg.Recommendation.MediumVMMinRAMGB <= cfg.Recommendation.SmallVMMinRAMGB ||
		cfg.Recommendation.LargeBareMetalMinRAMGB <= cfg.Recommendation.MediumVMMinRAMGB {
		panic("upf tuning presets: RAM recommendation thresholds are invalid")
	}
	byID := make(map[string]TuningPreset, len(cfg.Presets))
	for _, preset := range cfg.Presets {
		if preset.ID == "" || preset.MbufPoolSize == 0 || preset.RxRingSize == 0 ||
			preset.TxRingSize == 0 || preset.TunQueueLen <= 0 || preset.GTPURcvBuf <= 0 ||
			preset.GTPUSndBuf <= 0 || preset.NetdevBacklog <= 0 {
			panic(fmt.Sprintf("upf tuning presets: invalid preset %q", preset.ID))
		}
		if _, duplicate := byID[preset.ID]; duplicate {
			panic(fmt.Sprintf("upf tuning presets: duplicate preset %q", preset.ID))
		}
		byID[preset.ID] = preset
	}
	return cfg, byID
}

// RecommendPreset selects the best tuning preset based on environment info.
func RecommendPreset(env map[string]any) string {
	isVM := sv(env, "virtualization") != ""
	ramGB := iv(env, "ram_gb")
	if !isVM && ramGB >= tuningPresetConfig.Recommendation.LargeBareMetalMinRAMGB {
		return "large_bare_metal"
	}
	if ramGB >= tuningPresetConfig.Recommendation.MediumVMMinRAMGB {
		return "medium_vm"
	}
	if ramGB >= tuningPresetConfig.Recommendation.SmallVMMinRAMGB {
		return "small_vm"
	}
	return "minimal"
}

// GetPreset returns a preset by ID, or nil if not found.
func GetPreset(id string) *TuningPreset {
	if p, ok := TuningPresets[id]; ok {
		return &p
	}
	return nil
}

// ListPresets returns all public presets.
func ListPresets() []TuningPreset {
	out := make([]TuningPreset, 0, len(TuningPresets))
	for _, p := range TuningPresets {
		out = append(out, p)
	}
	return out
}
