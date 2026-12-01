// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package hubble

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// RelayFlowSource is the production FlowSource: it dials a Hubble Relay
// gRPC endpoint (Cilium's flow-observability aggregator) and streams
// L3–L7 flow observations, mapping each to a Flow for the Aggregator.
//
// The one piece it does NOT vendor is Cilium's generated Observer proto
// client (the cilium module is enormous); that is injected as Open,
// which binds observer.NewObserverClient(cc).GetFlows(...) to the
// minimal FlowReceiver below. Everything else — dial, the stream-
// consume loop, reconnect-with-backoff, verdict + workload→NF mapping —
// is here and unit-tested. See docs/telemetry-analytics.md for the
// ~15-line Cilium binding.
type RelayFlowSource struct {
	// Endpoint is the Hubble Relay address (host:port, e.g.
	// hubble-relay.kube-system:80).
	Endpoint string
	// Open binds the Cilium Observer client to a connection and starts
	// the GetFlows server-stream. Required.
	Open StreamOpener
	// WorkloadNF maps a Cilium workload/pod identity to a 3GPP NF type
	// ("amf" pod → "AMF"). Flows whose workload maps to "" are dropped.
	// Required.
	WorkloadNF func(workload string) string
	// DialOptions overrides the default (insecure) gRPC dial options.
	DialOptions []grpc.DialOption
	// ReconnectBackoff is the wait before re-opening a broken stream
	// (default 2s).
	ReconnectBackoff time.Duration
}

// RawFlow is the minimal projection of a Cilium Flow the adapter needs:
// the observing workload and whether the datapath dropped it.
type RawFlow struct {
	SourceWorkload string
	Dropped        bool
}

// FlowReceiver is a gRPC server-stream of raw flows — satisfied by a
// thin wrapper over Cilium's observer.Observer_GetFlowsClient. Recv
// returns io.EOF when the stream ends.
type FlowReceiver interface {
	Recv() (RawFlow, error)
}

// StreamOpener opens a flow stream on a connection (the Cilium
// Observer GetFlows call, wrapped to yield RawFlow).
type StreamOpener func(ctx context.Context, cc grpc.ClientConnInterface) (FlowReceiver, error)

// Observe implements FlowSource: dial the relay and stream flows until
// ctx is cancelled, transparently reconnecting a broken stream.
func (r *RelayFlowSource) Observe(ctx context.Context) (<-chan Flow, error) {
	if r.Open == nil || r.WorkloadNF == nil {
		return nil, errors.New("hubble: RelayFlowSource requires Open and WorkloadNF")
	}
	opts := r.DialOptions
	if opts == nil {
		opts = []grpc.DialOption{grpc.WithTransportCredentials(insecure.NewCredentials())}
	}
	cc, err := grpc.NewClient(r.Endpoint, opts...)
	if err != nil {
		return nil, fmt.Errorf("hubble: dial relay %s: %w", r.Endpoint, err)
	}

	out := make(chan Flow)
	go func() {
		defer close(out)
		defer cc.Close()
		backoff := r.ReconnectBackoff
		if backoff <= 0 {
			backoff = config.OperatorDuration("HUBBLE_RELAY_BACKOFF")
		}
		for {
			if err := r.stream(ctx, cc, out); err != nil && ctx.Err() == nil {
				// Broken stream — wait and re-open, unless shutting down.
				select {
				case <-ctx.Done():
					return
				case <-time.After(backoff):
					continue
				}
			}
			if ctx.Err() != nil {
				return
			}
		}
	}()
	return out, nil
}

// stream runs one GetFlows stream to completion (EOF/error/ctx).
func (r *RelayFlowSource) stream(ctx context.Context, cc grpc.ClientConnInterface, out chan<- Flow) error {
	recv, err := r.Open(ctx, cc)
	if err != nil {
		return err
	}
	for {
		raw, err := recv.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		nf := r.WorkloadNF(raw.SourceWorkload)
		if nf == "" {
			continue // not a 5GC NF we track
		}
		verdict := VerdictForwarded
		if raw.Dropped {
			verdict = VerdictDropped
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case out <- Flow{NFType: nf, Verdict: verdict}:
		}
	}
}
