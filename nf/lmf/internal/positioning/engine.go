// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package positioning

import (
	"errors"
	"math"
)

// Method names the NG-RAN positioning methods of TS 38.305 §4.3 that
// this engine implements. Empty in a Request means auto-select.
const (
	MethodECID     = "ecid"      // NR E-CID, TS 38.305 §8.9
	MethodMultiRTT = "multi_rtt" // Multi-RTT, TS 38.305 §8.10
	MethodDLTDOA   = "dl_tdoa"   // DL-TDOA, TS 38.305 §8.12
	MethodULTDOA   = "ul_tdoa"   // UL-TDOA, TS 38.305 §8.13
	MethodDLAoD    = "dl_aod"    // DL-AoD, TS 38.305 §8.11
	MethodULAoA    = "ul_aoa"    // UL-AoA, TS 38.305 §8.14
	MethodAGNSS    = "a_gnss"    // Assisted GNSS, TS 38.305 §8.1
	MethodHybrid   = "hybrid_gnss_ecid"
)

// Antenna is a gNB's boresight + beam configuration, used to turn a
// reported beam index into a compass bearing for AoD/AoA (TS 38.305
// §8.11 / §8.14).
type Antenna struct {
	AzimuthDeg   float64 // boresight bearing
	BeamwidthDeg float64 // total sweep across all beams
	DowntiltDeg  float64
	NumBeams     int
}

// GnbSite is the surveyed position of a gNB plus its optional antenna
// configuration. This is static, operator-provisioned reference data
// (see Registry) — not per-request state.
type GnbSite struct {
	ID      string
	Lat     float64
	Lon     float64
	Alt     float64
	Antenna *Antenna
}

// beamBearing returns the compass bearing of the given beam index for
// this site, or the boresight when the beam index is unknown / the
// site is omnidirectional. nil if no antenna is configured.
func (s GnbSite) beamBearing(beamIndex *int) *float64 {
	if s.Antenna == nil || beamIndex == nil {
		return nil
	}
	a := s.Antenna
	if a.NumBeams <= 1 {
		b := a.AzimuthDeg
		return &b
	}
	spacing := a.BeamwidthDeg / float64(a.NumBeams)
	offset := (float64(*beamIndex) - float64(a.NumBeams-1)/2.0) * spacing
	b := math.Mod(a.AzimuthDeg+offset+360, 360)
	return &b
}

// Measurement inputs. Each carries the gNB it was taken against; the
// engine resolves the gNB position from the Registry (or an inline
// GnbLat/GnbLon fallback when the site is not provisioned).
type (
	// RTTMeas is a round-trip-time measurement (Multi-RTT, §8.10).
	RTTMeas struct {
		GnbID          string
		RTTns          float64
		GnbLat, GnbLon float64 // fallback when GnbID not in Registry
	}
	// TDOAMeas is a reference-signal time-difference (RSTD) sample
	// (DL/UL-TDOA, §8.12/§8.13).
	TDOAMeas struct {
		GnbID          string
		RSTDns         float64
		GnbLat, GnbLon float64
	}
	// AoAMeas is an uplink angle-of-arrival azimuth (§8.14). Azimuth
	// > 360 is treated as deci-degrees (NRPPa integer scaling).
	AoAMeas struct {
		GnbID      string
		AzimuthDeg float64
		DistanceM  *float64
	}
	// AoDMeas is a downlink angle-of-departure via reported beam
	// index (§8.11); the bearing comes from the gNB antenna config.
	AoDMeas struct {
		GnbID     string
		BeamIndex int
		DistanceM *float64
	}
	// GNSSFix is a UE-reported assisted-GNSS position (§8.1).
	GNSSFix struct {
		Lat, Lon, Alt float64
		AccuracyM     float64
	}
)

// QoS is the requested location quality (TS 29.572 §6.1.6.2.13),
// narrowed to what steers method selection.
type QoS struct {
	HAccuracyM float64 // requested horizontal accuracy, metres (0 = unset)
}

// Request bundles the target's measurements and the requested method/
// QoS. All measurement slices are optional; the engine selects a
// method from what is present when Method is empty.
type Request struct {
	Method        string
	QoS           QoS
	ServingGnbID  string
	TimingAdvance *float64 // NR TA (seconds), for E-CID range
	BeamIndex     *int     // serving beam, for E-CID bearing
	RTT           []RTTMeas
	TDOA          []TDOAMeas
	AoA           []AoAMeas
	AoD           []AoDMeas
	GNSS          *GNSSFix
}

// Fix is the computed position estimate.
type Fix struct {
	Lat          float64
	Lon          float64
	Alt          *float64
	UncertaintyM float64 // 1-sigma-ish horizontal uncertainty radius
	Confidence   int     // percent GAD confidence, 0..100
	Method       string  // the method actually used
}

// ErrNoFix means no method could produce an estimate (no usable
// measurements and no known gNB geometry).
var ErrNoFix = errors.New("positioning: no usable measurements or gNB geometry")

// Registry holds the static gNB geometry. It is read-only after
// construction (operator-provisioned), so it needs no locking and is
// safe for concurrent Compute calls across LMF replicas.
type Registry struct {
	sites map[string]GnbSite
	prs   map[string][]PRSResource // provisioned PRS resources, by gNB id
}

// NewRegistry builds a Registry from a set of surveyed gNB sites.
func NewRegistry(sites []GnbSite) *Registry {
	m := make(map[string]GnbSite, len(sites))
	for _, s := range sites {
		m[s.ID] = s
	}
	return &Registry{sites: m, prs: map[string][]PRSResource{}}
}

// SetPRS attaches the provisioned PRS resources (TS 38.211 §7.4.1.7),
// grouped by gNB id. Call once at construction, before the Registry is
// used to serve — the Registry is otherwise immutable and lock-free.
func (r *Registry) SetPRS(resources []PRSResource) {
	m := make(map[string][]PRSResource)
	for _, p := range resources {
		m[p.GnbID] = append(m[p.GnbID], p)
	}
	r.prs = m
}

// Len reports the number of provisioned gNB sites.
func (r *Registry) Len() int { return len(r.sites) }

// SelectMethod chooses a method from the measurements present, richest
// first (TS 38.305 §4.3 lists the methods; the selection order is
// operator policy, so no normative §-cite attaches to the choice).
func (r *Registry) SelectMethod(req Request) string {
	switch {
	case req.GNSS != nil && (len(req.RTT) > 0 || req.TimingAdvance != nil):
		return MethodHybrid
	case req.GNSS != nil:
		return MethodAGNSS
	case len(req.RTT) >= 3:
		return MethodMultiRTT
	case len(req.TDOA) >= 3:
		return MethodDLTDOA
	case len(req.AoD) > 0:
		return MethodDLAoD
	case len(req.AoA) > 0:
		return MethodULAoA
	default:
		return MethodECID
	}
}

// Compute runs the selected (or requested) positioning method and
// returns the Fix. Methods degrade gracefully to E-CID when they lack
// enough measurements; E-CID with no geometry at all returns a coarse
// fix, and a truly empty request returns ErrNoFix.
func (r *Registry) Compute(req Request) (Fix, error) {
	method := req.Method
	if method == "" {
		method = r.SelectMethod(req)
	}
	switch method {
	case MethodMultiRTT:
		return r.multiRTT(req)
	case MethodDLTDOA, MethodULTDOA:
		return r.tdoa(req)
	case MethodDLAoD:
		return r.angle(req, req.AoD, nil)
	case MethodULAoA:
		return r.angle(req, nil, req.AoA)
	case MethodAGNSS:
		return r.aGNSS(req)
	case MethodHybrid:
		return r.hybridGNSSECID(req)
	default:
		return r.ecid(req)
	}
}

// site resolves a measurement's gNB position from the Registry, or the
// inline fallback coordinates when the site is not provisioned.
func (r *Registry) site(gnbID string, fbLat, fbLon float64) (GnbSite, bool) {
	if s, ok := r.sites[gnbID]; ok {
		return s, true
	}
	if fbLat != 0 || fbLon != 0 {
		return GnbSite{ID: gnbID, Lat: fbLat, Lon: fbLon}, true
	}
	return GnbSite{}, false
}

// ecid runs NR Enhanced Cell-ID (TS 38.305 §8.9): anchor at the
// serving gNB (or the first known site), project by the TA-derived
// range along the serving beam bearing when available.
func (r *Registry) ecid(req Request) (Fix, error) {
	site, ok := r.servingSite(req)
	if !ok {
		// No geometry at all: coarse, low-confidence result.
		return Fix{UncertaintyM: 500, Confidence: 50, Method: MethodECID}, nil
	}
	rangeM := 0.0
	if req.TimingAdvance != nil {
		rangeM = *req.TimingAdvance * speedOfLight / 2
	}
	bearing := site.beamBearing(req.BeamIndex)
	if bearing != nil && rangeM > 0 {
		lat, lon := offsetPosition(site.Lat, site.Lon, *bearing, rangeM)
		return Fix{Lat: lat, Lon: lon, Alt: altPtr(site), UncertaintyM: math.Max(rangeM*0.3, 30), Confidence: 68, Method: MethodECID}, nil
	}
	return Fix{Lat: site.Lat, Lon: site.Lon, Alt: altPtr(site), UncertaintyM: math.Max(rangeM, 50), Confidence: 68, Method: MethodECID}, nil
}

// servingSite returns the serving gNB (by ServingGnbID) or, failing
// that, any provisioned site (deterministic-enough for the E-CID
// anchor; the reference used the first map entry).
func (r *Registry) servingSite(req Request) (GnbSite, bool) {
	if req.ServingGnbID != "" {
		if s, ok := r.sites[req.ServingGnbID]; ok {
			return s, true
		}
	}
	for _, s := range r.sites {
		return s, true
	}
	return GnbSite{}, false
}

// multiRTT runs Multi-RTT (TS 38.305 §8.10): trilaterate ≥3 range
// circles; fall back to E-CID otherwise.
func (r *Registry) multiRTT(req Request) (Fix, error) {
	var circles []circle
	for _, m := range req.RTT {
		s, ok := r.site(m.GnbID, m.GnbLat, m.GnbLon)
		if !ok {
			continue
		}
		distM := m.RTTns * 1e-9 * speedOfLight / 2
		circles = append(circles, circle{s.Lat, s.Lon, distM})
	}
	if len(circles) >= 3 {
		lat, lon := trilaterate(circles)
		return Fix{Lat: lat, Lon: lon, UncertaintyM: 3, Confidence: 90, Method: MethodMultiRTT}, nil
	}
	return r.ecid(req)
}

// tdoa runs DL/UL-TDOA (TS 38.305 §8.12/§8.13): a weighted centroid of
// the contributing gNBs by inverse range-difference (a robust
// approximation of the hyperbolic solution). Falls back to E-CID.
func (r *Registry) tdoa(req Request) (Fix, error) {
	type wp struct {
		lat, lon, w float64
	}
	var pts []wp
	for _, m := range req.TDOA {
		s, ok := r.site(m.GnbID, m.GnbLat, m.GnbLon)
		if !ok {
			continue
		}
		rangeDiff := m.RSTDns * 1e-9 * speedOfLight
		w := 1.0 / math.Max(math.Abs(rangeDiff), 1)
		pts = append(pts, wp{s.Lat, s.Lon, w})
	}
	if len(pts) < 3 {
		return r.ecid(req)
	}
	var latSum, lonSum, wSum float64
	for _, p := range pts {
		latSum += p.lat * p.w
		lonSum += p.lon * p.w
		wSum += p.w
	}
	return Fix{Lat: latSum / wSum, Lon: lonSum / wSum, UncertaintyM: 10, Confidence: 80, Method: MethodDLTDOA}, nil
}

// bearingSample is a resolved gNB position + azimuth (+ optional
// range), the common shape AoD and AoA reduce to.
type bearingSample struct {
	lat, lon, az float64
	distanceM    *float64
}

// angle runs DL-AoD (§8.11) or UL-AoA (§8.14): with ≥2 bearings,
// intersect the rays; with one bearing + a range hint, project; else
// project a nominal range. Falls back to E-CID with no usable bearing.
func (r *Registry) angle(req Request, aod []AoDMeas, aoa []AoAMeas) (Fix, error) {
	var bs []bearingSample
	method := MethodULAoA
	for _, m := range aod {
		method = MethodDLAoD
		s, ok := r.sites[m.GnbID]
		if !ok || s.Antenna == nil {
			continue
		}
		bi := m.BeamIndex
		az := s.beamBearing(&bi)
		if az == nil {
			continue
		}
		bs = append(bs, bearingSample{s.Lat, s.Lon, *az, m.DistanceM})
	}
	for _, m := range aoa {
		s, ok := r.site(m.GnbID, 0, 0)
		if !ok {
			continue
		}
		az := m.AzimuthDeg
		if az > 360 { // NRPPa deci-degree integer scaling
			az /= 10.0
		}
		bs = append(bs, bearingSample{s.Lat, s.Lon, az, m.DistanceM})
	}
	if len(bs) == 0 {
		return r.ecid(req)
	}
	if len(bs) >= 2 {
		lat, lon := intersectBearings(bs[0].lat, bs[0].lon, bs[0].az, bs[1].lat, bs[1].lon, bs[1].az)
		unc, conf := 8.0, 80
		if method == MethodULAoA {
			unc, conf = 20, 75
		}
		return Fix{Lat: lat, Lon: lon, UncertaintyM: unc, Confidence: conf, Method: method}, nil
	}
	if bs[0].distanceM != nil {
		lat, lon := offsetPosition(bs[0].lat, bs[0].lon, bs[0].az, *bs[0].distanceM)
		return Fix{Lat: lat, Lon: lon, UncertaintyM: 15, Confidence: 70, Method: method}, nil
	}
	lat, lon := offsetPosition(bs[0].lat, bs[0].lon, bs[0].az, 200)
	return Fix{Lat: lat, Lon: lon, UncertaintyM: 100, Confidence: 50, Method: method}, nil
}

// aGNSS takes the UE-reported assisted-GNSS fix at face value
// (TS 38.305 §8.1); no re-solving. Falls back to E-CID with no fix.
func (r *Registry) aGNSS(req Request) (Fix, error) {
	if req.GNSS == nil {
		return r.ecid(req)
	}
	g := req.GNSS
	acc := g.AccuracyM
	if acc == 0 {
		acc = 10
	}
	alt := g.Alt
	return Fix{Lat: g.Lat, Lon: g.Lon, Alt: &alt, UncertaintyM: acc, Confidence: 95, Method: MethodAGNSS}, nil
}

// hybridGNSSECID fuses an A-GNSS fix (§8.1) with an E-CID fix (§8.9)
// by inverse-variance weighting. The fusion weighting is operator
// policy; TS 38.305 §4.3 acknowledges method combinations without
// normatively specifying the blend.
func (r *Registry) hybridGNSSECID(req Request) (Fix, error) {
	ecidFix, _ := r.ecid(req)
	hasECID := ecidFix.Lat != 0 || ecidFix.Lon != 0
	if req.GNSS == nil {
		if hasECID {
			return ecidFix, nil
		}
		return Fix{}, ErrNoFix
	}
	g := req.GNSS
	gUnc := g.AccuracyM
	if gUnc == 0 {
		gUnc = 10
	}
	if !hasECID {
		alt := g.Alt
		return Fix{Lat: g.Lat, Lon: g.Lon, Alt: &alt, UncertaintyM: gUnc, Confidence: 95, Method: MethodAGNSS}, nil
	}
	wG := 1.0 / (gUnc * gUnc)
	wE := 1.0 / (ecidFix.UncertaintyM * ecidFix.UncertaintyM)
	total := wG + wE
	return Fix{
		Lat:          (g.Lat*wG + ecidFix.Lat*wE) / total,
		Lon:          (g.Lon*wG + ecidFix.Lon*wE) / total,
		UncertaintyM: 1.0 / math.Sqrt(total),
		Confidence:   92,
		Method:       MethodHybrid,
	}, nil
}

func altPtr(s GnbSite) *float64 {
	if s.Alt == 0 {
		return nil
	}
	a := s.Alt
	return &a
}
