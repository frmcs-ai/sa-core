// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package timers

import (
	"testing"
	"time"
)

// Smoke tests for the GPRS Timer 3 single-octet encoder per
// TS 24.008 §10.5.7.4a Table 10.5.163a. The unit bits (8..6) and
// value bits (5..1) are documented in gprstimer.go.

func TestEncodeGPRSTimer3_Deactivated(t *testing.T) {
	if got := EncodeGPRSTimer3Deactivated(); got != 0xE0 {
		t.Errorf("deactivated=%#02x, want 0xE0 (unit 111, value 00000)", got)
	}
}

// Encoding picks the SMALLEST unit that divides the duration with
// value <= 31. The unit bits (8..6) and value bits (5..1) combine
// into one octet:
//
//	encoded = (unit_code << 5) | (value & 0x1F)
//
// Unit codes (TS 24.008 §10.5.7.4a Table 10.5.163a) — note these are
// numeric ids 0..7, NOT in ascending duration order:
//
//	0 = 10 minutes
//	1 = 1 hour
//	2 = 10 hours
//	3 = 2 seconds
//	4 = 30 seconds
//	5 = 1 minute
//	6 = 320 hours
//	7 = deactivated
//
// So 5 minutes = 10*30s = 0x80 | 10 = 0x8A (NOT 0xA5 / 1-minute-5-units,
// because 30-second units fit first).
func TestEncodeGPRSTimer3_KnownDurations(t *testing.T) {
	cases := []struct {
		name string
		d    time.Duration
		want byte
	}{
		// 6s: 3 × 2-second units. unit_id=3 → (3<<5)|3 = 0x63.
		{"6s = 3 * 2s", 6 * time.Second, 0x63},
		// 5min = 300s. 300/2=150 >31 → 300/30=10 ≤31. unit_id=4 → (4<<5)|10 = 0x8A.
		{"5min = 10 * 30s", 5 * time.Minute, 0x8A},
		// 30min = 1800s. 1800/2=900, 1800/30=60, 1800/60=30 ≤31. unit_id=5 → (5<<5)|30 = 0xBE.
		{"30min = 30 * 1min", 30 * time.Minute, 0xBE},
		// 2hr = 120min. /2=3600>31, /30=240>31, /60=120>31, /600=12 ≤31. unit_id=0 → (0<<5)|12 = 0x0C.
		{"2hr = 12 * 10min", 2 * time.Hour, 0x0C},
		// 30hr: /600=180>31, /3600=30 ≤31. unit_id=1 → (1<<5)|30 = 0x3E.
		{"30hr = 30 * 1hr", 30 * time.Hour, 0x3E},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := EncodeGPRSTimer3(c.d); got != c.want {
				t.Errorf("EncodeGPRSTimer3(%v)=%#02x, want %#02x", c.d, got, c.want)
			}
		})
	}
}

func TestEncodeGPRSTimer3_ZeroIsDeactivated(t *testing.T) {
	if got := EncodeGPRSTimer3(0); got != 0xE0 {
		t.Errorf("EncodeGPRSTimer3(0)=%#02x, want 0xE0 (deactivated)", got)
	}
}

// Sanity: at least one timer constant from TS 24.501 §10.2 Table 10.2.2 exists
// and has the spec-mandated default.
func TestTimerConstants_PresentAndDocumented(t *testing.T) {
	// T3550 = 6s per TS 24.501 §10.2 Table 10.2.2.
	if T3550 != 6*time.Second {
		t.Errorf("T3550=%v, want 6s per TS 24.501 §10.2 Table 10.2.2", T3550)
	}
	if T3560 != 6*time.Second {
		t.Errorf("T3560=%v, want 6s per TS 24.501 §10.2 Table 10.2.2", T3560)
	}
}
