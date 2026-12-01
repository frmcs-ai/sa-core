// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package hubble

import (
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
)

// fakeReceiver emits a fixed set of raw flows then io.EOF. If errAt >=
// 0, the Recv at that index returns a transient error once (to exercise
// reconnect).
type fakeReceiver struct {
	flows []RawFlow
	i     int
	errAt int
}

func (f *fakeReceiver) Recv() (RawFlow, error) {
	if f.errAt >= 0 && f.i == f.errAt {
		f.errAt = -1
		return RawFlow{}, errors.New("stream reset")
	}
	if f.i >= len(f.flows) {
		return RawFlow{}, io.EOF
	}
	r := f.flows[f.i]
	f.i++
	return r, nil
}

func nfResolver(w string) string {
	switch w {
	case "amf":
		return "AMF"
	case "smf":
		return "SMF"
	default:
		return "" // unmapped → dropped
	}
}

func TestRelayFlowSource_MapsAndFilters(t *testing.T) {
	flows := []RawFlow{
		{SourceWorkload: "amf", Dropped: false},
		{SourceWorkload: "amf", Dropped: true},
		{SourceWorkload: "unknown", Dropped: false}, // filtered (no NF)
		{SourceWorkload: "smf", Dropped: false},
	}
	var opened int
	var mu sync.Mutex
	src := &RelayFlowSource{
		Endpoint:   "passthrough:///fake",
		WorkloadNF: nfResolver,
		Open: func(_ context.Context, _ grpc.ClientConnInterface) (FlowReceiver, error) {
			mu.Lock()
			opened++
			first := opened == 1
			mu.Unlock()
			if first {
				return &fakeReceiver{flows: flows, errAt: -1}, nil
			}
			// subsequent re-opens: nothing more to emit
			return &fakeReceiver{errAt: -1}, nil
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	ch, err := src.Observe(ctx)
	if err != nil {
		t.Fatalf("Observe: %v", err)
	}

	got := []Flow{}
	for len(got) < 3 { // 3 mapped flows (unknown filtered out)
		select {
		case f := <-ch:
			got = append(got, f)
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out; got %d flows", len(got))
		}
	}
	cancel()

	if got[0].NFType != "AMF" || got[0].Verdict != VerdictForwarded {
		t.Errorf("flow[0] = %+v, want AMF/forwarded", got[0])
	}
	if got[1].NFType != "AMF" || got[1].Verdict != VerdictDropped {
		t.Errorf("flow[1] = %+v, want AMF/dropped", got[1])
	}
	if got[2].NFType != "SMF" {
		t.Errorf("flow[2] = %+v, want SMF (unknown workload must be filtered)", got[2])
	}
}

func TestRelayFlowSource_Reconnects(t *testing.T) {
	// First stream errors after 1 flow; the source must re-open and
	// deliver the second stream's flow.
	var opened int
	var mu sync.Mutex
	src := &RelayFlowSource{
		Endpoint:         "passthrough:///fake",
		WorkloadNF:       nfResolver,
		ReconnectBackoff: 5 * time.Millisecond,
		Open: func(_ context.Context, _ grpc.ClientConnInterface) (FlowReceiver, error) {
			mu.Lock()
			opened++
			n := opened
			mu.Unlock()
			switch n {
			case 1:
				return &fakeReceiver{flows: []RawFlow{{SourceWorkload: "amf"}}, errAt: 1}, nil // 1 flow then error
			case 2:
				return &fakeReceiver{flows: []RawFlow{{SourceWorkload: "smf"}}, errAt: -1}, nil
			default:
				return &fakeReceiver{errAt: -1}, nil
			}
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch, err := src.Observe(ctx)
	if err != nil {
		t.Fatalf("Observe: %v", err)
	}
	var got []Flow
	for len(got) < 2 {
		select {
		case f := <-ch:
			got = append(got, f)
		case <-time.After(2 * time.Second):
			t.Fatalf("reconnect: timed out; got %d", len(got))
		}
	}
	if got[0].NFType != "AMF" || got[1].NFType != "SMF" {
		t.Errorf("post-reconnect flows = %+v, want [AMF, SMF]", got)
	}
}

func TestRelayFlowSource_Validation(t *testing.T) {
	if _, err := (&RelayFlowSource{Endpoint: "x"}).Observe(context.Background()); err == nil {
		t.Error("expected error without Open/WorkloadNF")
	}
}
