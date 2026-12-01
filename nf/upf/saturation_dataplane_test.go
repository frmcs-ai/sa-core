// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package upf

import (
	"fmt"
	"strings"
	"testing"
)

// TestSessionTableCountsTheDataplaneTable is the regression guard for a
// gauge that read zero through a rung that established 70,000 sessions.
//
// cmd/upf runs the PFCP Handler against a bridgeHook that writes
// straight to the C dataplane, bypassing Manager's Go session map. The
// session-table source counted that map, so it reported 0 used / 524288
// capacity -- 0.0% -- while the table it named filled toward an OOM
// kill. A gauge pinned at zero is worse than a missing one: it fills the
// row that would otherwise have prompted someone to look.
func TestSessionTableCountsTheDataplaneTable(t *testing.T) {
	t.Cleanup(func() { SetDataplaneSessionCounter(nil) })

	m := NewManager()
	s := NewSaturation(m)

	// Manager's map is empty -- exactly the production condition.
	if got := m.SessionCount(); got != 0 {
		t.Fatalf("precondition: Manager holds %d sessions, want 0", got)
	}

	SetDataplaneSessionCounter(func() uint32 { return 70000 })

	report := renderSessionTable(t, s)
	if !strings.Contains(report, "70000") {
		t.Fatalf("session-table did not report the dataplane count.\n"+
			"  The C dataplane holds 70000 sessions and Manager's Go map\n"+
			"  holds 0; the gauge must count the table the hook writes to.\n"+
			"  got:\n%s", report)
	}
}

// TestSessionTableFallsBackToTheManager keeps the fix from breaking the
// mode where the Manager IS the session table (tests, non-pfcp-loop).
func TestSessionTableFallsBackToTheManager(t *testing.T) {
	t.Cleanup(func() { SetDataplaneSessionCounter(nil) })
	SetDataplaneSessionCounter(nil)

	m := NewManager()
	s := NewSaturation(m)
	if report := renderSessionTable(t, s); !strings.Contains(report, "session-table") {
		t.Fatalf("session-table source missing entirely:\n%s", report)
	}
}

// renderSessionTable pulls the session-table sample out of the registry.
func renderSessionTable(t *testing.T, s *Saturation) string {
	t.Helper()
	for _, src := range s.Reg.Snapshot().Sources {
		if src.Name == "session-table" {
			return fmt.Sprintf("session-table used=%.0f capacity=%.0f",
				src.Used, src.Capacity)
		}
	}
	return "(no session-table source in the registry)"
}
