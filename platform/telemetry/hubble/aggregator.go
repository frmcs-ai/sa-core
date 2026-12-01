// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package hubble

import (
	"context"
	"errors"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/config"
	"github.com/makemytechnology/mmt-studio-core/platform/telemetry"
)

// Verdict is the eBPF datapath decision on a flow (Cilium/Hubble
// Flow.verdict).
type Verdict int

const (
	// VerdictForwarded — the flow was allowed through the datapath.
	VerdictForwarded Verdict = iota
	// VerdictDropped — the flow was dropped (policy/error/overload).
	VerdictDropped
)

// Flow is the minimal eBPF flow observation the aggregator needs. It is
// the projection of a Hubble Flow onto (which NF, allowed or dropped)
// — the FlowSource resolves the observing NF from the Cilium
// workload/pod identity.
type Flow struct {
	// NFType is the 3GPP NF type the flow was observed at (resolved
	// from the Cilium workload identity, e.g. the pod's app label).
	NFType string
	// Verdict is the datapath decision.
	Verdict Verdict
}

// FlowSource streams eBPF flow observations until the context is
// cancelled. The production implementation is a Hubble Relay gRPC
// client (Cilium observer API); tests use an in-memory channel.
type FlowSource interface {
	Observe(ctx context.Context) (<-chan Flow, error)
}

// Aggregator windows a flow stream and, per window, emits one
// per-NF-type LoadSample to the Sink: LoadLevel scales with flow
// intensity (relative to FlowsForFullLoad), DropRate = dropped/total.
type Aggregator struct {
	Source           FlowSource
	Sink             telemetry.Sink
	Window           time.Duration // aggregation window (default 15s)
	FlowsForFullLoad int           // flows/window mapped to 100% load (default 1000)
	Now              func() time.Time
}

func (a *Aggregator) window() time.Duration {
	if a.Window <= 0 {
		return config.OperatorDuration("HUBBLE_AGGREGATION_INTERVAL")
	}
	return a.Window
}

func (a *Aggregator) fullLoad() int {
	if a.FlowsForFullLoad <= 0 {
		return 1000
	}
	return a.FlowsForFullLoad
}

func (a *Aggregator) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now().UTC()
}

// Run consumes the flow stream, flushing aggregated samples to the Sink
// every Window until ctx is cancelled or the stream closes. Flush
// errors are returned (caller decides whether to restart).
func (a *Aggregator) Run(ctx context.Context) error {
	if a.Source == nil || a.Sink == nil {
		return errors.New("hubble: Aggregator requires Source and Sink")
	}
	flows, err := a.Source.Observe(ctx)
	if err != nil {
		return err
	}
	ticker := time.NewTicker(a.window())
	defer ticker.Stop()

	var batch []Flow
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		samples := Aggregate(batch, a.fullLoad(), a.now())
		batch = batch[:0]
		for _, s := range samples {
			if err := a.Sink.Submit(ctx, s); err != nil {
				return err
			}
		}
		return nil
	}

	for {
		select {
		case <-ctx.Done():
			return flush()
		case f, ok := <-flows:
			if !ok {
				return flush()
			}
			batch = append(batch, f)
		case <-ticker.C:
			if err := flush(); err != nil {
				return err
			}
		}
	}
}

// Aggregate maps a window of flows to one LoadSample per NF type. Pure:
// LoadLevel = min(100, 100 * total/fullLoad), DropRate = dropped/total.
// Exposed for direct testing.
func Aggregate(flows []Flow, fullLoad int, at time.Time) []telemetry.LoadSample {
	type counts struct{ total, dropped int }
	byNF := map[string]*counts{}
	for _, f := range flows {
		if f.NFType == "" {
			continue
		}
		c := byNF[f.NFType]
		if c == nil {
			c = &counts{}
			byNF[f.NFType] = c
		}
		c.total++
		if f.Verdict == VerdictDropped {
			c.dropped++
		}
	}
	if fullLoad <= 0 {
		fullLoad = 1000
	}
	out := make([]telemetry.LoadSample, 0, len(byNF))
	for nf, c := range byNF {
		load := 100 * c.total / fullLoad
		if load > 100 {
			load = 100
		}
		s := telemetry.LoadSample{
			NFType:    nf,
			LoadLevel: load,
			DropRate:  float64(c.dropped) / float64(c.total),
			Timestamp: at,
		}
		out = append(out, s.Normalize())
	}
	return out
}
