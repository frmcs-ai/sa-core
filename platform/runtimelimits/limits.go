// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package runtimelimits teaches the Go runtime what container it is in.
//
// # WHY THIS IS NOT A MANIFEST CHANGE
//
// Go sizes itself from the machine, not from the cgroup. Two
// consequences, both of which this estate had:
//
//   - GOMEMLIMIT unset means the GC targets GOGC alone, so a pod can
//     grow past its memory limit and be OOM-killed instead of
//     collected. The manifests set it per NF — as a STRING, in a base
//     ConfigMap, while the memory limit lives in an overlay patch. The
//     production overlay raised the AMF to 2Gi and left GOMEMLIMIT at
//     920MiB, so the GC ran against 46% of the container for the whole
//     rung, and the saturation gauge — which uses GOMEMLIMIT as its
//     denominator — reported memory pressure that did not exist. A
//     wrong denominator is worse than no gauge, because it is believed.
//
//   - GOMAXPROCS unset means P count comes from sched_getaffinity. That
//     is right under Guaranteed QoS with an integer CPU (the kubelet's
//     static CPU manager hands out an exclusive cpuset) and wrong the
//     moment a pod is Burstable, where affinity is the whole node and a
//     4-CPU pod runs 64 Ps. The production overlay already warns that a
//     stray milli-CPU silently demotes a pod to Burstable — so one
//     misconfiguration produced two faults, and the second was silent.
//
// Reading the cgroup removes the whole class: there is nothing to keep
// in step, so nothing can drift. An explicit GOMEMLIMIT or GOMAXPROCS
// in the environment still wins — an operator who has decided
// something should not be second-guessed by a default.
package runtimelimits

import (
	"log/slog"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
)

// MemoryHeadroom is the fraction of the container's memory limit given
// to GOMEMLIMIT.
//
// It is a SOFT limit: Go will exceed it rather than fail an allocation,
// so the gap absorbs everything the Go heap does not account for —
// stacks, the binary, cgo, and the kernel's page cache for this cgroup.
// 90% matches what the manifests were doing by hand.
const MemoryHeadroom = 0.90

// Apply sizes the runtime from the container's cgroup. Safe to call
// once, early in main, on any platform: anything it cannot read it
// leaves alone.
func Apply(log *slog.Logger) {
	if log == nil {
		log = slog.Default()
	}
	applyMemory(log, 0)
	applyCPU(log)
}

// ApplyWithMemoryCeiling is Apply, but never lets GOMEMLIMIT exceed
// ceiling bytes (0 means "no extra cap" and is exactly Apply).
//
// # WHY A PROCESS WOULD WANT LESS THAN ITS CONTAINER
//
// MemoryHeadroom hands Go 90% of the cgroup on the reasoning that the
// remaining 10% covers stacks, the binary, cgo and page cache. That
// holds when Go owns essentially all of the container's memory.
//
// It does not hold for a process whose real working set lives OUTSIDE
// the Go heap. The UPF keeps its PFCP session state in the C dataplane,
// so session growth allocates where the Go runtime cannot see it —
// while GOMEMLIMIT still tells Go it may grow into that same space.
// Both sides then believe they are within budget, and the kernel
// resolves the disagreement by OOM-killing the pod. Measured during a
// 400/s PDU rung: Go heap 30MB of a 460MB ceiling, every saturation
// gauge "ok", pod killed at its 4Gi limit.
//
// Passing a ceiling makes the split explicit: Go is bounded well above
// its observed working set, and the remainder of the container belongs
// to the dataplane rather than being jointly promised to both.
func ApplyWithMemoryCeiling(log *slog.Logger, ceiling int64) {
	if log == nil {
		log = slog.Default()
	}
	applyMemory(log, ceiling)
	applyCPU(log)
}

// ContainerMemoryLimit reports the cgroup memory limit in bytes, and
// whether one is set. Exported for callers that must size an allocation
// against the limit the KERNEL enforces rather than against GOMEMLIMIT —
// see cmd/upf, whose session tables are allocated outside the Go heap.
func ContainerMemoryLimit() (int64, bool) { return cgroupMemoryLimit() }

func applyMemory(log *slog.Logger, ceiling int64) {
	// An explicit setting is a decision. Go has already applied it.
	if v, ok := os.LookupEnv("GOMEMLIMIT"); ok && strings.TrimSpace(v) != "" {
		log.Info("runtimelimits: GOMEMLIMIT set explicitly — leaving it alone", "value", v)
		return
	}
	limit, ok := cgroupMemoryLimit()
	if !ok {
		// No cgroup limit, but a caller-declared ceiling is still a
		// real decision — honour it. Otherwise a process that knows
		// its own bound silently loses it off-container.
		if ceiling > 0 {
			debug.SetMemoryLimit(ceiling)
			log.Info("runtimelimits: GOMEMLIMIT from the caller's ceiling (no cgroup limit)",
				"gomemlimitBytes", ceiling)
		}
		return
	}
	target := int64(float64(limit) * MemoryHeadroom)
	capped := false
	if ceiling > 0 && ceiling < target {
		target, capped = ceiling, true
	}
	debug.SetMemoryLimit(target)
	log.Info("runtimelimits: GOMEMLIMIT derived from the cgroup",
		"containerLimitBytes", limit, "gomemlimitBytes", target,
		"cappedByCallerCeiling", capped)
}

func applyCPU(log *slog.Logger) {
	if v, ok := os.LookupEnv("GOMAXPROCS"); ok && strings.TrimSpace(v) != "" {
		log.Info("runtimelimits: GOMAXPROCS set explicitly — leaving it alone", "value", v)
		return
	}
	quota, ok := cgroupCPUQuota()
	if !ok {
		return
	}
	// Round UP: a 2.5-CPU quota should get 3 Ps, not 2. Under-providing
	// Ps caps throughput below the quota the pod is paying for.
	procs := int(quota)
	if float64(procs) < quota {
		procs++
	}
	if procs < 1 {
		procs = 1
	}
	// Never RAISE it above what affinity already allows: under the
	// pinned posture the cpuset is the tighter and more accurate bound,
	// and exceeding it only adds context switching.
	if avail := runtime.NumCPU(); procs > avail {
		procs = avail
	}
	if procs == runtime.GOMAXPROCS(0) {
		return
	}
	prev := runtime.GOMAXPROCS(procs)
	log.Info("runtimelimits: GOMAXPROCS derived from the cgroup",
		"cpuQuota", quota, "from", prev, "to", procs)
}

// cgroupMemoryLimit reads the container's memory ceiling, v2 first.
// "max" (v2) and the enormous sentinel (v1) both mean unlimited, which
// is not a limit to derive anything from.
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
			// cgroup v1 reports "no limit" as a value near max int64,
			// scaled by the page size. Anything at or above a petabyte
			// is that sentinel and not a real container.
			if n >= 1<<50 {
				return 0, false
			}
			return n, true
		}
	}
	return 0, false
}

// cgroupCPUQuota returns the CPU allowance in cores, v2 first.
func cgroupCPUQuota() (float64, bool) {
	// v2: "<quota> <period>", or "max <period>" for unlimited.
	if line, ok := readFile("/sys/fs/cgroup/cpu.max"); ok {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] != "max" {
			q, err1 := strconv.ParseFloat(fields[0], 64)
			p, err2 := strconv.ParseFloat(fields[1], 64)
			if err1 == nil && err2 == nil && p > 0 && q > 0 {
				return q / p, true
			}
		}
		return 0, false
	}
	// v1: quota and period in separate files; quota -1 means unlimited.
	qs, ok1 := readFirstField("/sys/fs/cgroup/cpu/cpu.cfs_quota_us")
	ps, ok2 := readFirstField("/sys/fs/cgroup/cpu/cpu.cfs_period_us")
	if !ok1 || !ok2 {
		return 0, false
	}
	q, err1 := strconv.ParseFloat(qs, 64)
	p, err2 := strconv.ParseFloat(ps, 64)
	if err1 != nil || err2 != nil || q <= 0 || p <= 0 {
		return 0, false
	}
	return q / p, true
}

func readFile(path string) (string, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(b)), true
}

func readFirstField(path string) (string, bool) {
	s, ok := readFile(path)
	if !ok {
		return "", false
	}
	if f := strings.Fields(s); len(f) > 0 {
		return f[0], true
	}
	return "", false
}
