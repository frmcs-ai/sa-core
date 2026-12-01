// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package telemetry

import "time"

// LoadSample is one NF load observation — the canonical unit the DCCF
// collects once and the NWDAF's AnLF turns into NF load analytics
// (TS 23.288 §6.5). It is deliberately aggregate (no subscriber id):
// the "OAM performance data" of TS 23.288 §6.2.3.2, expressed as a
// small JSON document.
type LoadSample struct {
	// NFType is the 3GPP NF type this sample is about (AMF, SMF, ...).
	// Empty for a slice-level sample (see SNSSAI / Subject).
	NFType string `json:"nfType,omitempty"`
	// NFInstanceID is the reporting NF instance (UUID); optional.
	NFInstanceID string `json:"nfInstanceId,omitempty"`
	// SNSSAI names the network slice the sample is about ("sst" or
	// "sst-sd"), for per-slice analytics. Optional.
	SNSSAI string `json:"snssai,omitempty"`
	// LoadLevel is the NF load as a percentage, 0..100 — the
	// nfLoadLevelAverage the NWDAF reports (TS 29.520 NfLoadLevelInformation).
	LoadLevel int `json:"loadLevel"`
	// CPUUsage / MemUsage are fractional utilisations (0..1); optional
	// context for the analytics.
	CPUUsage float64 `json:"cpuUsage,omitempty"`
	MemUsage float64 `json:"memUsage,omitempty"`
	// DropRate is the fraction of dropped flows/packets (0..1) — a
	// network-health signal, e.g. from eBPF/Hubble flow telemetry.
	DropRate float64 `json:"dropRate,omitempty"`
	// DataVolumeKbit is the useful traffic (kbit) handled over the
	// sample interval — the numerator of the Energy Efficiency KPI
	// (UsefulOutput5GC, TS 28.554 §6.7.4.1).
	DataVolumeKbit float64 `json:"dataVolumeKbit,omitempty"`
	// EnergyJoule is the energy (J) consumed over the sample interval —
	// the denominator of the EE KPI (EC5GC, TS 28.554 §6.7.4.1).
	EnergyJoule float64 `json:"energyJoule,omitempty"`
	// Timestamp is when the observation was taken (UTC).
	Timestamp time.Time `json:"timestamp"`
}

// SliceSubject is the collected-data subject key for a network slice.
// Keeping the prefix here means the DCCF (which keys the store) and the
// NWDAF (which queries it) agree on one convention.
func SliceSubject(snssai string) string { return "slice_" + snssai }

// Subject is the key the DCCF collects a sample under: the NF type for
// NF-level telemetry, else the slice subject for slice-level telemetry.
// Empty when neither is set.
func (s LoadSample) Subject() string {
	if s.NFType != "" {
		return s.NFType
	}
	if s.SNSSAI != "" {
		return SliceSubject(s.SNSSAI)
	}
	return ""
}

// Normalize clamps out-of-range fields to their valid domains so a
// misbehaving reporter cannot poison the analytics: LoadLevel to
// [0,100], CPU/Mem to [0,1].
func (s LoadSample) Normalize() LoadSample {
	s.LoadLevel = clampInt(s.LoadLevel, 0, 100)
	s.CPUUsage = clampFloat(s.CPUUsage, 0, 1)
	s.MemUsage = clampFloat(s.MemUsage, 0, 1)
	s.DropRate = clampFloat(s.DropRate, 0, 1)
	if s.DataVolumeKbit < 0 {
		s.DataVolumeKbit = 0
	}
	if s.EnergyJoule < 0 {
		s.EnergyJoule = 0
	}
	return s
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func clampFloat(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
