// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package upf

import (
	"strings"
	"testing"
	"time"
)

// The CommitSession observer must bracket the hook call, and the
// session-table source must report Used/Capacity from the Manager.
func TestUPFSaturationSessionTableAndCommit(t *testing.T) {
	m := &Manager{sessions: map[sessionKey]*Session{}}
	m.maxSessions = 16384
	sat := NewSaturation(m)
	t.Cleanup(func() { SetCommitObserver(nil) })

	rep := sat.Reg.Snapshot()
	txt := rep.Text()
	for _, want := range []string{"session-table", "session-commit", "commit-latency", "goroutines"} {
		if !strings.Contains(txt, want) {
			t.Errorf("report missing %q:\n%s", want, txt)
		}
	}
	for _, s := range rep.Sources {
		if s.Name == "session-table" {
			if s.Capacity != 16384 || s.Used != 0 || !s.Bounded {
				t.Errorf("session-table = used %v / cap %v bounded %v, want 0/16384/true",
					s.Used, s.Capacity, s.Bounded)
			}
		}
	}

	// Drive the observer the way bridgeHook.CommitSession does.
	obs := commitObserver.Load()
	if obs == nil {
		t.Fatal("commit observer not installed")
	}
	end := (*obs)()
	if got := sat.commitInFlight.Sample().Used; got != 1 {
		t.Fatalf("commit in-flight = %v, want 1", got)
	}
	time.Sleep(2 * time.Millisecond)
	end()
	if got := sat.commitInFlight.Sample().Used; got != 0 {
		t.Fatalf("commit in-flight after end = %v, want 0", got)
	}
	if sat.commitLatency.Quantile() <= 0 {
		t.Fatal("no commit latency sample recorded")
	}
}

// MaxSessions is 0 before Init and the source must say "unbounded"
// rather than divide by zero.
func TestUPFSaturationBeforeInit(t *testing.T) {
	m := &Manager{sessions: map[sessionKey]*Session{}}
	sat := NewSaturation(m)
	t.Cleanup(func() { SetCommitObserver(nil) })
	for _, s := range sat.Reg.Snapshot().Sources {
		if s.Name == "session-table" && s.Bounded {
			t.Fatalf("session-table bounded before Init (capacity %v)", s.Capacity)
		}
	}
}
