// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package positioning is the LMF's location-computation engine — the
// geometry that turns radio measurements (RTT, RSTD, AoA/AoD bearings,
// timing advance, GNSS fixes) plus a gNB geometry registry into a
// position estimate, per the NG-RAN positioning methods of TS 38.305
// §8. It is a pure, deterministic, stateless compute core: no I/O, no
// clock in the math, no per-request server state — any LMF replica
// computes the same Fix from the same inputs.
//
// The wire transports that *deliver* the measurements — NRPPa to the
// NG-RAN (TS 38.455) and LPP to the UE (TS 37.355) — are outside this
// package (and outside the SBI boundary); the caller supplies already-
// decoded measurements in a Request. This mirrors how the reference
// implementation is structured and keeps the radio-protocol codecs a
// separate, later concern.
package positioning

import "math"

// Speed of light (m/s), TS 38.305 uses c for RTT/RSTD range mapping.
const speedOfLight = 299_792_458.0

// metresPerDegLat is the length of one degree of latitude (WGS-84
// mean). Longitude scaling is latitude-dependent (cos φ).
const metresPerDegLat = 111_320.0

func metresPerDegLon(latDeg float64) float64 {
	return metresPerDegLat * math.Cos(math.Pi*latDeg/180)
}

// circle is a gNB position with a measured range radius (metres).
type circle struct {
	lat, lon, radiusM float64
}

// trilaterate solves for the point that best fits ≥3 range circles via
// the standard linearised least-squares formulation (subtract the
// reference circle's equation from each other circle to eliminate the
// quadratic term). Used by Multi-RTT (TS 38.305 §8.10).
//
// With origin at circle 0 in a local ENU frame:
//
//	x² + y² = r0²                       (circle 0)
//	(x-xi)² + (y-yi)² = ri²             (circle i)
//	→ 2·xi·x + 2·yi·y = r0² − ri² + xi² + yi²
func trilaterate(circles []circle) (lat, lon float64) {
	if len(circles) < 3 {
		return circles[0].lat, circles[0].lon
	}
	refLat, refLon := circles[0].lat, circles[0].lon
	mLat := metresPerDegLat
	mLon := metresPerDegLon(refLat)
	r0 := circles[0].radiusM

	var a [][2]float64
	var b []float64
	for i := 1; i < len(circles); i++ {
		xi := (circles[i].lon - refLon) * mLon
		yi := (circles[i].lat - refLat) * mLat
		ri := circles[i].radiusM
		a = append(a, [2]float64{2 * xi, 2 * yi})
		b = append(b, r0*r0-ri*ri+xi*xi+yi*yi)
	}
	if len(a) >= 2 {
		a11, a12 := a[0][0], a[0][1]
		a21, a22 := a[1][0], a[1][1]
		b1, b2 := b[0], b[1]
		det := a11*a22 - a12*a21
		if math.Abs(det) > 1e-10 {
			x := (b1*a22 - b2*a12) / det
			y := (a11*b2 - a21*b1) / det
			return refLat + y/mLat, refLon + x/mLon
		}
	}
	return refLat, refLon
}

// offsetPosition returns the point reached by travelling distanceM
// metres from (lat,lon) along the given compass bearing (degrees),
// on a spherical earth. Used by E-CID (TS 38.305 §8.9) and single-gNB
// AoD/AoA projection.
func offsetPosition(lat, lon, bearingDeg, distanceM float64) (float64, float64) {
	const rEarth = 6_371_000.0
	d := distanceM / rEarth
	brng := bearingDeg * math.Pi / 180
	lat1 := lat * math.Pi / 180
	lon1 := lon * math.Pi / 180

	lat2 := math.Asin(math.Sin(lat1)*math.Cos(d) + math.Cos(lat1)*math.Sin(d)*math.Cos(brng))
	lon2 := lon1 + math.Atan2(math.Sin(brng)*math.Sin(d)*math.Cos(lat1),
		math.Cos(d)-math.Sin(lat1)*math.Sin(lat2))
	return lat2 * 180 / math.Pi, lon2 * 180 / math.Pi
}

// intersectBearings returns the intersection of two azimuth rays cast
// from p1 and p2. Used by DL-AoD (TS 38.305 §8.11) and UL-AoA (§8.14)
// with ≥2 gNBs. Parallel rays fall back to the midpoint.
func intersectBearings(lat1, lon1, az1, lat2, lon2, az2 float64) (float64, float64) {
	a1 := az1 * math.Pi / 180
	a2 := az2 * math.Pi / 180
	refLat := (lat1 + lat2) / 2
	mLat := metresPerDegLat
	mLon := metresPerDegLon(refLat)

	x1 := (lon1 - lon2) * mLon
	y1 := (lat1 - lat2) * mLat
	dx1, dy1 := math.Sin(a1), math.Cos(a1)
	dx2, dy2 := math.Sin(a2), math.Cos(a2)

	denom := dx1*dy2 - dy1*dx2
	if math.Abs(denom) < 1e-10 {
		return (lat1 + lat2) / 2, (lon1 + lon2) / 2
	}
	t1 := (-x1*dy2 + y1*dx2) / denom
	ix := x1 + t1*dx1
	iy := y1 + t1*dy1
	return lat2 + iy/mLat, lon2 + ix/mLon
}

// haversineDistance is the great-circle distance (metres) between two
// WGS-84 points — used by tests to score computed fixes against ground
// truth, and available for uncertainty heuristics.
func haversineDistance(lat1, lon1, lat2, lon2 float64) float64 {
	const rEarth = 6_371_000.0
	dlat := (lat2 - lat1) * math.Pi / 180
	dlon := (lon2 - lon1) * math.Pi / 180
	a := math.Sin(dlat/2)*math.Sin(dlat/2) +
		math.Cos(lat1*math.Pi/180)*math.Cos(lat2*math.Pi/180)*
			math.Sin(dlon/2)*math.Sin(dlon/2)
	return rEarth * 2 * math.Atan2(math.Sqrt(a), math.Sqrt(1-a))
}
