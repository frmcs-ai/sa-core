// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package congestion

import (
	"testing"
	"time"
)

func TestController_NoneAdmitsEverything(t *testing.T) {
	c := New()
	for i := 0; i < 1000; i++ {
		if _, reject := c.ShouldReject(); reject {
			t.Fatal("CongestionNone must admit every attempt")
		}
	}
}

// Shedding must be proportional, not all-or-nothing: at light
// congestion most UEs still get in, which is the point of intervening
// early.
func TestController_ShedsRoughlyTheConfiguredFraction(t *testing.T) {
	for _, tc := range []struct {
		level CongestionLevel
		want  float64
	}{
		{CongestionLight, 0.25},
		{CongestionHeavy, 0.80},
	} {
		c := New()
		c.SetLevel(tc.level)
		rejected := 0
		const n = 20000
		for i := 0; i < n; i++ {
			if _, r := c.ShouldReject(); r {
				rejected++
			}
		}
		got := float64(rejected) / n
		if got < tc.want-0.05 || got > tc.want+0.05 {
			t.Errorf("level %v shed %.2f, want ~%.2f", tc.level, got, tc.want)
		}
	}
}

// THE property that makes this work. If every rejected UE got the same
// back-off they would all return in the same instant and the storm
// would repeat one timer later — a thundering herd rebuilt on purpose.
// TS 24.501 §5.3.10 requires the network to randomise.
func TestController_BackoffIsRandomisedNotConstant(t *testing.T) {
	c := New()
	c.SetLevel(CongestionHeavy)
	seen := map[time.Duration]int{}
	for i := 0; i < 500; i++ {
		if d, r := c.ShouldReject(); r {
			seen[d]++
		}
	}
	if len(seen) < 50 {
		t.Fatalf("only %d distinct back-off values across 500 rejects — "+
			"the herd would return together", len(seen))
	}
}

// ...but bounded: a back-off must stay in a band an operator can reason
// about, not wander to zero or to hours.
func TestController_BackoffStaysInItsBand(t *testing.T) {
	c := New()
	c.SetLevel(CongestionHeavy)
	base := 5 * time.Minute
	for i := 0; i < 500; i++ {
		d, r := c.ShouldReject()
		if !r {
			continue
		}
		if d < base/2 || d > base*3/2 {
			t.Fatalf("back-off %s outside [0.5x, 1.5x] of %s", d, base)
		}
	}
}

// The GPRS Timer 2 encoding is where an off-by-one becomes an early
// return: under-stating a back-off brings the UE back before the core
// has drained, which is the failure the mechanism exists to prevent.
func TestEncodeGPRSTimer2_UnitSelection(t *testing.T) {
	for _, tc := range []struct {
		in       time.Duration
		wantUnit uint8
		wantVal  uint8
	}{
		{2 * time.Second, 0 << 5, 1},   // 2s units
		{62 * time.Second, 0 << 5, 31}, // top of the 2s range
		{2 * time.Minute, 1 << 5, 2},   // 1-minute units
		{31 * time.Minute, 1 << 5, 31}, // top of the minute range
		{2 * time.Hour, 2 << 5, 20},    // decihours (6 min each)
		{0, 7 << 5, 0},                 // deactivated
	} {
		got := EncodeGPRSTimer2(tc.in)
		if unit := got & 0xE0; unit != tc.wantUnit {
			t.Errorf("%s: unit = %#02x, want %#02x", tc.in, unit, tc.wantUnit)
		}
		if v := got & 0x1F; v != tc.wantVal {
			t.Errorf("%s: value = %d, want %d", tc.in, v, tc.wantVal)
		}
	}
}

// Rounding must never go DOWN across a unit boundary. 90 seconds does
// not fit the 2-second range, and rounding it to 62s would return the
// UE 28 seconds early; 2 minutes is the safe direction.
func TestEncodeGPRSTimer2_RoundsUpNeverDown(t *testing.T) {
	got := EncodeGPRSTimer2(90 * time.Second)
	if unit := got & 0xE0; unit != 1<<5 {
		t.Fatalf("90s took unit %#02x, want 1-minute units", unit)
	}
	if v := got & 0x1F; v != 2 {
		t.Fatalf("90s encoded as %d minutes, want 2 (round UP)", v)
	}
}

// A value past the largest representable back-off must SATURATE rather
// than wrap — a wrapped count would encode a huge back-off as a tiny
// one and release the whole herd at once.
func TestEncodeGPRSTimer2_SaturatesInsteadOfWrapping(t *testing.T) {
	got := EncodeGPRSTimer2(1000 * time.Hour)
	if unit := got & 0xE0; unit != 2<<5 {
		t.Fatalf("huge value took unit %#02x, want decihours", unit)
	}
	if v := got & 0x1F; v != 31 {
		t.Fatalf("huge value encoded as %d, want the 31 maximum", v)
	}
}

// SetLevel must be observable — the AMF drives it from its saturation
// surfaces, so a level that does not take effect is a silent no-op.
func TestController_SetLevelTakesEffect(t *testing.T) {
	c := New()
	if c.Level() != CongestionNone {
		t.Fatal("default level must be None")
	}
	c.SetLevel(CongestionHeavy)
	if c.Level() != CongestionHeavy {
		t.Fatal("SetLevel did not take effect")
	}
}
