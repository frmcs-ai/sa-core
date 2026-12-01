// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package smf

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/makemytechnology/mmt-studio-core/nf/smf/internal/ipam"
	"github.com/makemytechnology/mmt-studio-core/platform/observability/saturation"
)

// nilPool is an SBI client whose Pool() is nil (pre-Start shape).
type nilPool struct{}

func (*nilPool) Pool() *saturation.PoolSource { return nil }

func noPG() *pgxpool.Pool { return nil }

// The IPAM observer must bracket Allocate through the package-level
// hook — one registration covers every anchor's allocator. Allocate
// with no DB pool fails fast; the bracket must still fire and leave
// in-flight at zero.
func TestSMFSaturationBracketsIPAM(t *testing.T) {
	sat := newSMFSaturation()
	t.Cleanup(func() { ipam.SetObserver(nil) })

	a, err := ipam.New(noPG, "10.45.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Allocate(context.Background(), "internet", "upf-a", "imsi-1", 1); err == nil {
		t.Fatal("Allocate with no pool should fail")
	}
	if got := sat.ipamInFlight.Sample().Used; got != 0 {
		t.Fatalf("ipam in-flight after a failed Allocate = %v, want 0 (bracket leaked)", got)
	}
	if sat.ipamInFlight.Peak() != 1 {
		t.Fatalf("ipam in-flight peak = %d, want 1 (bracket never fired)", sat.ipamInFlight.Peak())
	}
	// A no-pool Allocate is sub-microsecond, so its latency sample
	// legitimately rounds to 0 — the peak above is the proof the
	// bracket fired; the latency ring is exercised in the dispatch test.
}

// Nil-tolerant registration: optional clients (CHF/UDM) are nil in
// many deployments and every client's Pool() is nil before Start. The
// registry must render all of them without panicking.
func TestSMFSaturationNilClientsTolerated(t *testing.T) {
	sat := newSMFSaturation()
	t.Cleanup(func() { ipam.SetObserver(nil) })
	sat.addSBIPool("namf-pool", nil)
	sat.addSBIPool("nchf-pool", &nilPool{})
	sat.addPGPool("pg-pool", nil)
	sat.addPFCPWindow("n4-pending", func() int { return 3 })

	rep := sat.reg.Snapshot()
	txt := rep.Text()
	for _, want := range []string{"namf-pool", "nchf-pool", "pg-pool", "n4-pending",
		"nsmf-dispatch", "smcontext-latency", "ipam-latency"} {
		if !strings.Contains(txt, want) {
			t.Errorf("report missing %q:\n%s", want, txt)
		}
	}
	for _, s := range rep.Sources {
		if s.Name == "n4-pending" && s.Queued != 3 {
			t.Errorf("n4-pending queued = %v, want 3", s.Queued)
		}
	}
}

// The Nsmf dispatch bracket: in-flight returns to zero and a latency
// sample lands in the ring.
func TestSMFSaturationDispatchBracket(t *testing.T) {
	sat := newSMFSaturation()
	t.Cleanup(func() { ipam.SetObserver(nil) })
	start := time.Now()
	end := sat.dispatch.Begin()
	if got := sat.dispatch.Sample().Used; got != 1 {
		t.Fatalf("in-flight = %v, want 1", got)
	}
	time.Sleep(2 * time.Millisecond) // a measurable procedure
	end()
	sat.latency.ObserveSince(start)
	if got := sat.dispatch.Sample().Used; got != 0 {
		t.Fatalf("in-flight after end = %v, want 0", got)
	}
	if sat.latency.Quantile() <= 0 {
		t.Fatalf("no latency sample recorded")
	}
}
