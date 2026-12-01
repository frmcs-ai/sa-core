// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// cgroup.go — container memory as a saturation source.
//
// # WHY THE GO HEAP IS NOT ENOUGH
//
// process.go already reports "heap": Go in-use bytes against GOMEMLIMIT,
// and says of it that memory is the one resource whose exhaustion is not
// gradual -- the container is OOM-killed, the symptom is a restart, and
// a restart reads as a fault rather than as a capacity finding unless
// something was watching the approach.
//
// It was watching the wrong number.
//
// The kernel does not kill a cgroup for exceeding GOMEMLIMIT. It kills
// it for exceeding memory.max, and memory.max counts EVERYTHING in the
// container: the Go heap, goroutine stacks, the binary, the page cache
// -- and any memory allocated outside Go entirely.
//
// The UPF made the gap concrete. Its PFCP session state lives in the C
// dataplane (cmd/upf installs a ManagerHook that drives the DPDK bridge
// directly), so session growth allocates in C, where the Go runtime
// cannot see it. During a 400/s PDU rung the pod was OOM-killed at its
// 4Gi limit while /saturation reported:
//
//	* heap    30027168 / 482344960   6.2%  ok      <- binding resource
//	  session-table    0 / 524288    0.0%  ok
//
// Six percent of a heap ceiling that governs a minority of the pod's
// memory, and a session gauge reading zero because it counted a Go map
// that this mode never writes to. Every gauge said "ok" and the kernel
// killed the pod anyway -- taking its whole session table with it and
// dropping a 150,000-session run from 97.68% to 68.9%.
//
// # THE DOUBLE-BOOKING
//
// runtimelimits sets GOMEMLIMIT to 90% of the cgroup limit, and its
// comment says the remaining 10% absorbs "stacks, the binary, cgo, and
// the kernel's page cache". That is a fair allowance for INCIDENTAL
// cgo. It is not an allowance for a dataplane whose tables scale with
// session count: there, Go is licensed to grow into the very space the
// C side needs, and both sides believe they are within budget right up
// to the kill.
//
// This source does not fix the double-booking -- see UPFDataplaneReserve
// in cmd/upf for that. It makes the approach VISIBLE, which is the part
// that was missing: container-memory is the only gauge in the registry
// whose denominator is the number the kernel enforces.
package saturation

import (
	"os"
	"strconv"
	"strings"
)

// NewContainerMemorySource reports the cgroup's current usage against
// the limit the kernel will actually enforce.
//
// Outside a container (no cgroup limit) it reports Capacity 0 -- "no
// known ceiling" -- rather than inventing a denominator. That matches
// NewMemorySource's handling of an absent GOMEMLIMIT, and keeps a
// developer laptop from showing a meaningless percentage.
func NewContainerMemorySource() Source {
	limit, haveLimit := cgroupMemoryLimit()
	return SourceFunc{
		SourceName: "container-memory",
		Fn: func() Sample {
			var used float64
			if v, ok := cgroupMemoryUsage(); ok {
				used = float64(v)
			}
			var cap float64
			if haveLimit {
				cap = float64(limit)
			}
			return Sample{Used: used, Capacity: cap, Unit: "bytes"}
		},
	}
}

// cgroupMemoryUsage reads current charged bytes, v2 first.
//
// v2's memory.current includes the page cache, which is reclaimable and
// therefore overstates pressure slightly. We report it anyway: it is
// the figure memory.max is compared against, so it is the figure that
// decides whether the pod lives.
func cgroupMemoryUsage() (int64, bool) {
	if v, ok := readFirstField("/sys/fs/cgroup/memory.current"); ok {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n >= 0 {
			return n, true
		}
	}
	if v, ok := readFirstField("/sys/fs/cgroup/memory/memory.usage_in_bytes"); ok {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n >= 0 {
			return n, true
		}
	}
	return 0, false
}

// cgroupMemoryLimit mirrors platform/runtimelimits. Duplicated rather
// than exported across packages: runtimelimits runs once at startup and
// must not grow a dependency on the observability tree, which imports
// far more than a process-limits helper should pull in.
func cgroupMemoryLimit() (int64, bool) {
	if v, ok := readFirstField("/sys/fs/cgroup/memory.max"); ok {
		if v == "max" {
			return 0, false
		}
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			return n, true
		}
	}
	if v, ok := readFirstField("/sys/fs/cgroup/memory/memory.limit_in_bytes"); ok {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			// v1 reports "no limit" as a page-size-scaled near-max
			// int64. A petabyte or more is that sentinel.
			if n >= 1<<50 {
				return 0, false
			}
			return n, true
		}
	}
	return 0, false
}

func readFirstField(path string) (string, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	fields := strings.Fields(string(b))
	if len(fields) == 0 {
		return "", false
	}
	return fields[0], true
}
