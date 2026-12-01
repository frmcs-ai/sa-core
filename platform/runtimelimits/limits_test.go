// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package runtimelimits

import (
	"io"
	"log/slog"
	"os"
	"runtime"
	"runtime/debug"
	"testing"
)

func discard() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// An operator who set the value explicitly has made a decision, and a
// default must not overrule it.
func TestExplicitEnvIsNotOverridden(t *testing.T) {
	t.Setenv("GOMEMLIMIT", "512MiB")
	t.Setenv("GOMAXPROCS", "3")

	// Capture what the runtime has, apply, and confirm nothing moved.
	beforeProcs := runtime.GOMAXPROCS(0)
	beforeMem := debug.SetMemoryLimit(-1) // -1 reads without setting
	Apply(discard())
	if got := runtime.GOMAXPROCS(0); got != beforeProcs {
		t.Fatalf("GOMAXPROCS changed %d -> %d despite an explicit env", beforeProcs, got)
	}
	if got := debug.SetMemoryLimit(-1); got != beforeMem {
		t.Fatalf("GOMEMLIMIT changed %d -> %d despite an explicit env", beforeMem, got)
	}
}

// Off a container — a developer laptop, a CI runner — there is nothing
// to read and the runtime must be left exactly as it was.
func TestNoCgroupLeavesTheRuntimeAlone(t *testing.T) {
	os.Unsetenv("GOMEMLIMIT")
	os.Unsetenv("GOMAXPROCS")
	beforeProcs := runtime.GOMAXPROCS(0)
	beforeMem := debug.SetMemoryLimit(-1)

	Apply(discard())

	// On a machine WITH cgroups this may legitimately change, so the
	// assertion is conditional on there being no readable limit — which
	// is the case this test is about.
	if _, ok := cgroupMemoryLimit(); !ok {
		if got := debug.SetMemoryLimit(-1); got != beforeMem {
			t.Fatalf("GOMEMLIMIT changed %d -> %d with no cgroup to read", beforeMem, got)
		}
	}
	if _, ok := cgroupCPUQuota(); !ok {
		if got := runtime.GOMAXPROCS(0); got != beforeProcs {
			t.Fatalf("GOMAXPROCS changed %d -> %d with no cgroup to read", beforeProcs, got)
		}
	}
}

func TestApplyIsSafeToCallTwice(t *testing.T) {
	os.Unsetenv("GOMEMLIMIT")
	os.Unsetenv("GOMAXPROCS")
	Apply(discard())
	first := runtime.GOMAXPROCS(0)
	Apply(discard())
	if got := runtime.GOMAXPROCS(0); got != first {
		t.Fatalf("second Apply moved GOMAXPROCS %d -> %d", first, got)
	}
}

// The headroom must be a real gap: GOMEMLIMIT is a SOFT limit, so
// setting it AT the container limit means the GC only starts trying
// when it is already too late to avoid the OOM kill.
func TestHeadroomLeavesRoomBelowTheContainerLimit(t *testing.T) {
	if MemoryHeadroom >= 1.0 {
		t.Fatalf("MemoryHeadroom = %v — at or above the container limit is no headroom at all",
			MemoryHeadroom)
	}
	if MemoryHeadroom < 0.5 {
		t.Fatalf("MemoryHeadroom = %v — wastes more than half the container", MemoryHeadroom)
	}
}

// Parsing is where this silently goes wrong, so the sentinels that mean
// "unlimited" must not be read as tiny limits.
func TestUnlimitedSentinelsAreNotLimits(t *testing.T) {
	dir := t.TempDir()
	// A v2 "max" must not parse as a number.
	p := dir + "/cpu.max"
	if err := os.WriteFile(p, []byte("max 100000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	line, ok := readFile(p)
	if !ok || line != "max 100000" {
		t.Fatalf("readFile = %q, %v", line, ok)
	}
	// readFirstField on it yields "max", which the caller must reject
	// rather than ParseInt into 0.
	f, _ := readFirstField(p)
	if f != "max" {
		t.Fatalf("readFirstField = %q, want max", f)
	}
}

func TestReadersTolerateAbsentFiles(t *testing.T) {
	if _, ok := readFile("/definitely/not/here"); ok {
		t.Fatal("readFile claimed success on a missing path")
	}
	if _, ok := readFirstField("/definitely/not/here"); ok {
		t.Fatal("readFirstField claimed success on a missing path")
	}
}
