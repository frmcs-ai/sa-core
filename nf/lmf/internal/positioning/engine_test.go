// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package positioning

import (
	"math"
	"testing"
)

// A small synthetic cell layout around a city block. Distances are a
// few hundred metres so spherical-vs-planar error stays sub-metre.
var (
	gnbA = GnbSite{ID: "gnbA", Lat: 12.9716, Lon: 77.5946, Alt: 920}
	gnbB = GnbSite{ID: "gnbB", Lat: 12.9756, Lon: 77.5946}
	gnbC = GnbSite{ID: "gnbC", Lat: 12.9736, Lon: 77.5986}
)

func testRegistry() *Registry { return NewRegistry([]GnbSite{gnbA, gnbB, gnbC}) }

// truthRange is the true gNB→UE distance used to synthesise a perfect
// RTT/RSTD measurement, so trilateration must recover the UE point.
func truthRange(s GnbSite, ueLat, ueLon float64) float64 {
	return haversineDistance(s.Lat, s.Lon, ueLat, ueLon)
}

func TestMultiRTT_RecoversKnownPoint(t *testing.T) {
	reg := testRegistry()
	ueLat, ueLon := 12.9736, 77.5966 // truth
	rtt := func(s GnbSite) RTTMeas {
		d := truthRange(s, ueLat, ueLon)
		return RTTMeas{GnbID: s.ID, RTTns: d * 2 / speedOfLight * 1e9}
	}
	fix, err := reg.Compute(Request{RTT: []RTTMeas{rtt(gnbA), rtt(gnbB), rtt(gnbC)}})
	if err != nil {
		t.Fatalf("Compute: %v", err)
	}
	if fix.Method != MethodMultiRTT {
		t.Fatalf("method = %q, want multi_rtt", fix.Method)
	}
	if d := haversineDistance(fix.Lat, fix.Lon, ueLat, ueLon); d > 2.0 {
		t.Errorf("recovered point off by %.2fm (lat=%.6f lon=%.6f)", d, fix.Lat, fix.Lon)
	}
}

func TestTDOA_CentroidNearTruth(t *testing.T) {
	reg := testRegistry()
	// Equal RSTD → equal weights → centroid of the three gNBs.
	m := []TDOAMeas{
		{GnbID: "gnbA", RSTDns: 100},
		{GnbID: "gnbB", RSTDns: 100},
		{GnbID: "gnbC", RSTDns: 100},
	}
	fix, err := reg.Compute(Request{Method: MethodDLTDOA, TDOA: m})
	if err != nil {
		t.Fatalf("Compute: %v", err)
	}
	wantLat := (gnbA.Lat + gnbB.Lat + gnbC.Lat) / 3
	wantLon := (gnbA.Lon + gnbB.Lon + gnbC.Lon) / 3
	if math.Abs(fix.Lat-wantLat) > 1e-6 || math.Abs(fix.Lon-wantLon) > 1e-6 {
		t.Errorf("centroid = (%.6f,%.6f), want (%.6f,%.6f)", fix.Lat, fix.Lon, wantLat, wantLon)
	}
}

func TestECID_ProjectsAlongBeam(t *testing.T) {
	// One gNB with an antenna pointing due east (90°), 8 beams.
	site := GnbSite{ID: "g", Lat: 12.9716, Lon: 77.5946,
		Antenna: &Antenna{AzimuthDeg: 90, BeamwidthDeg: 120, NumBeams: 8}}
	reg := NewRegistry([]GnbSite{site})
	ta := 1000e-9 // 1 µs one-way-ish; range = ta*c/2
	beam := 4     // ~centre beam → ~boresight
	fix, err := reg.Compute(Request{ServingGnbID: "g", TimingAdvance: &ta, BeamIndex: &beam})
	if err != nil {
		t.Fatalf("Compute: %v", err)
	}
	if fix.Method != MethodECID {
		t.Fatalf("method = %q, want ecid", fix.Method)
	}
	// The fix must lie roughly east of the gNB (greater longitude,
	// near-equal latitude).
	if fix.Lon <= site.Lon {
		t.Errorf("expected projection east of gNB: fix.Lon=%.6f site.Lon=%.6f", fix.Lon, site.Lon)
	}
	if math.Abs(fix.Lat-site.Lat) > 1e-3 {
		t.Errorf("expected near-equal latitude for an easterly beam: fix.Lat=%.6f", fix.Lat)
	}
	rangeM := ta * speedOfLight / 2
	if d := haversineDistance(site.Lat, site.Lon, fix.Lat, fix.Lon); math.Abs(d-rangeM) > 5 {
		t.Errorf("projected range %.1fm, want ~%.1fm", d, rangeM)
	}
}

func TestAoA_IntersectsBearings(t *testing.T) {
	// gnbA due-east ray + gnbC due-north ray cross at a known corner.
	reg := testRegistry()
	fix, err := reg.Compute(Request{
		Method: MethodULAoA,
		AoA: []AoAMeas{
			{GnbID: "gnbA", AzimuthDeg: 90}, // east from A
			{GnbID: "gnbC", AzimuthDeg: 0},  // north from C
		},
	})
	if err != nil {
		t.Fatalf("Compute: %v", err)
	}
	// Intersection of A's east ray and C's north ray ≈ (A.lat, C.lon).
	if math.Abs(fix.Lat-gnbA.Lat) > 5e-4 {
		t.Errorf("intersection lat=%.6f, want ~%.6f", fix.Lat, gnbA.Lat)
	}
	if math.Abs(fix.Lon-gnbC.Lon) > 5e-4 {
		t.Errorf("intersection lon=%.6f, want ~%.6f", fix.Lon, gnbC.Lon)
	}
}

func TestAGNSS_TakenAtFaceValue(t *testing.T) {
	reg := testRegistry()
	fix, err := reg.Compute(Request{GNSS: &GNSSFix{Lat: 1.23, Lon: 4.56, Alt: 78, AccuracyM: 5}})
	if err != nil {
		t.Fatalf("Compute: %v", err)
	}
	if fix.Method != MethodAGNSS || fix.Lat != 1.23 || fix.Lon != 4.56 {
		t.Errorf("A-GNSS fix not passed through: %+v", fix)
	}
	if fix.Alt == nil || *fix.Alt != 78 || fix.UncertaintyM != 5 {
		t.Errorf("A-GNSS alt/unc wrong: %+v", fix)
	}
}

func TestHybrid_FusionBeatsEitherAlone(t *testing.T) {
	site := GnbSite{ID: "g", Lat: 12.9716, Lon: 77.5946}
	reg := NewRegistry([]GnbSite{site})
	// GNSS fix a little off, E-CID anchored at the gNB. Fused
	// uncertainty must be smaller than either input's.
	gnssAcc := 12.0
	fix, err := reg.Compute(Request{
		Method:       MethodHybrid,
		ServingGnbID: "g",
		GNSS:         &GNSSFix{Lat: 12.9718, Lon: 77.5948, AccuracyM: gnssAcc},
	})
	if err != nil {
		t.Fatalf("Compute: %v", err)
	}
	if fix.Method != MethodHybrid {
		t.Fatalf("method = %q, want hybrid_gnss_ecid", fix.Method)
	}
	if fix.UncertaintyM >= gnssAcc {
		t.Errorf("fused uncertainty %.2f not better than GNSS alone %.2f", fix.UncertaintyM, gnssAcc)
	}
}

func TestSelectMethod_RichestFirst(t *testing.T) {
	reg := testRegistry()
	cases := []struct {
		name string
		req  Request
		want string
	}{
		{"gnss+rtt→hybrid", Request{GNSS: &GNSSFix{}, RTT: []RTTMeas{{}}}, MethodHybrid},
		{"gnss→agnss", Request{GNSS: &GNSSFix{}}, MethodAGNSS},
		{"3rtt→multirtt", Request{RTT: []RTTMeas{{}, {}, {}}}, MethodMultiRTT},
		{"3tdoa→tdoa", Request{TDOA: []TDOAMeas{{}, {}, {}}}, MethodDLTDOA},
		{"aod→dlaod", Request{AoD: []AoDMeas{{}}}, MethodDLAoD},
		{"aoa→ulaoa", Request{AoA: []AoAMeas{{}}}, MethodULAoA},
		{"nothing→ecid", Request{}, MethodECID},
	}
	for _, c := range cases {
		if got := reg.SelectMethod(c.req); got != c.want {
			t.Errorf("%s: SelectMethod = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestECID_NoGeometry_CoarseFix(t *testing.T) {
	reg := NewRegistry(nil)
	fix, err := reg.Compute(Request{})
	if err != nil {
		t.Fatalf("Compute: %v", err)
	}
	if fix.UncertaintyM < 100 || fix.Confidence > 60 {
		t.Errorf("expected coarse low-confidence fix, got %+v", fix)
	}
}
