// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package positioning

// PRS (Positioning Reference Signal) configuration — TS 38.211
// §7.4.1.7. The gNB broadcasts PRS so the UE can take the DL-TDOA /
// DL-AoD measurements the engine later trilaterates. The LMF owns the
// PRS configuration (it would hand it to the gNB over NRPPa and to the
// UE as LPP assistance data — both the documented radio boundary), so
// here PRS resources are provisioned reference data, not runtime state:
// validated at construction against the §7.4.1.7 constraints and held
// read-only in the Registry alongside the gNB geometry.

// prsValidPeriodicities are the allowed PRS periodicities in slots
// (TS 38.211 §7.4.1.7.4, Table 7.4.1.7.4-1).
var prsValidPeriodicities = map[int]bool{
	4: true, 5: true, 8: true, 10: true, 16: true, 20: true, 32: true,
	40: true, 64: true, 80: true, 160: true, 320: true, 640: true,
	1280: true, 2560: true, 5120: true, 10240: true,
}

// prsValidCombSizes are the allowed comb sizes K_PRS (TS 38.211
// §7.4.1.7.3). prsValidSymbols are the allowed L_PRS symbol counts.
var (
	prsValidCombSizes = map[int]bool{2: true, 4: true, 6: true, 12: true}
	prsValidSymbols   = map[int]bool{2: true, 4: true, 6: true, 12: true}
)

// PRSResource is one validated PRS resource configuration for a gNB
// (TS 38.211 §7.4.1.7).
type PRSResource struct {
	ResourceID     int
	GnbID          string
	FrequencyLayer int
	PeriodicityMS  int // periodicity in slots (see prsValidPeriodicities)
	NumRB          int // PRS bandwidth in resource blocks, 24..272
	NumSymbols     int // L_PRS symbols per resource
	CombSize       int // K_PRS comb size
	SequenceID     int // n_ID^PRS, 0..4095 (TS 38.211 §7.4.1.7.2)
}

// NewPRSResource builds a PRS resource, clamping each parameter to the
// nearest valid value per TS 38.211 §7.4.1.7 rather than rejecting
// (operator-friendly: an out-of-range field falls back to a safe
// default). The comb-size / symbol invariant K_PRS·L_PRS ≤ 12
// (§7.4.1.7.3 resource-element mapping) is enforced by shrinking
// NumSymbols. SequenceID is derived deterministically from the gNB id
// and resource id so it is stable across replicas.
func NewPRSResource(gnbID string, resourceID, frequencyLayer, periodicityMS, numRB, numSymbols, combSize int) PRSResource {
	if !prsValidPeriodicities[periodicityMS] {
		periodicityMS = 20
	}
	if !prsValidCombSizes[combSize] {
		combSize = 2
	}
	if !prsValidSymbols[numSymbols] {
		numSymbols = 2
	}
	if numSymbols*combSize > 12 { // K_PRS·L_PRS ≤ 12
		numSymbols = 12 / combSize
	}
	if numRB < 24 {
		numRB = 24
	}
	if numRB > 272 {
		numRB = 272
	}
	return PRSResource{
		ResourceID:     resourceID,
		GnbID:          gnbID,
		FrequencyLayer: frequencyLayer,
		PeriodicityMS:  periodicityMS,
		NumRB:          numRB,
		NumSymbols:     numSymbols,
		CombSize:       combSize,
		SequenceID:     (hashString(gnbID)*1000 + resourceID) % 4096,
	}
}

// PRSResources returns the provisioned PRS resources for a gNB (nil if
// none). Read-only reference data, safe for concurrent use.
func (r *Registry) PRSResources(gnbID string) []PRSResource {
	return r.prs[gnbID]
}

// hashString is a small deterministic string hash (matches the
// reference) used to derive a stable PRS sequence id from the gNB id.
func hashString(s string) int {
	h := 0
	for _, c := range s {
		h = h*31 + int(c)
	}
	if h < 0 {
		h = -h
	}
	return h
}
