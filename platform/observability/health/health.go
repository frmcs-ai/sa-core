// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package health serves /healthz and /readyz.
//
// # WHAT READINESS MEANS HERE, AND WHY IT IS NARROW
//
// Readiness controls SERVICE ENDPOINT MEMBERSHIP. A NotReady pod is not
// a degraded pod — it is removed from its Service, so callers cannot
// reach it AT ALL. That makes readiness the wrong place to express
// "a thing I depend on is unhealthy": the NF stops being able to say so.
//
// This distinction cost the 10k-cp rung a whole run. Every SMF replica
// went NotReady when the UPF was rolled, the SMF vanished from its
// Service, and the AMF then failed every PDU session on
// "dial tcp <smf clusterIP>: i/o timeout" while the SMF pods sat
// completely idle. The SMF could not even return an error, because
// nothing could reach it.
//
// So the registry has two classes:
//
//	Register            CRITICAL. This NF cannot serve ANY request
//	                    without it — its own listeners, its own backing
//	                    store. Failure ⇒ 503 ⇒ out of the endpoints,
//	                    which is correct, because a caller routed here
//	                    would get nothing useful anyway.
//
//	RegisterDependency  OBSERVED. A peer NF, or anything reached over
//	                    SBI. Reported in the body and surfaced to
//	                    alerting, but it NEVER gates readiness. If the
//	                    UDM is down the AUSF should return 5xx to its
//	                    callers — not disappear and turn one NF's fault
//	                    into three NFs' outage.
//
// The rule of thumb: if the answer to "should this NF leave service
// discovery?" is not an unambiguous yes, it is a dependency.
//
// # A CHECK CANNOT HANG THE PROBE
//
// CheckFunc is documented as respecting ctx, and the SMF's N4 check
// simply did not: it ran a PFCP exchange carrying its own ~9s
// retransmission budget. The old implementation ran every check in a
// goroutine and then `wg.Wait()`ed for all of them, so ONE
// ctx-ignoring check blocked the handler forever no matter what
// timeout the context carried. The kubelet's 1s probe timed out, and —
// worse — the next probe 5s later started ANOTHER 9s exchange, so they
// accumulated faster than they drained and the pod could not recover
// without a restart.
//
// Two structural defences, so the contract is enforced rather than
// merely documented:
//
//  1. The probe waits at most Budget. Checks that have not answered by
//     then are reported as timed out and ABANDONED — their goroutine
//     may still be running, but it no longer holds the response.
//  2. SINGLE-FLIGHT per check. A check still in flight from an earlier
//     probe is not started again; the new probe reports it as still
//     running. This is what stops the pile-up.
package health

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// CheckFunc reports the health of a single named dependency. Returns
// nil if healthy; an error describing the problem otherwise.
//
// CheckFunc SHOULD respect ctx. It is no longer trusted to: see the
// package doc — the probe abandons a check that overruns Budget and
// refuses to start a second copy of one already in flight.
type CheckFunc func(ctx context.Context) error

// DefaultBudget is how long /readyz will wait for its checks.
//
// Deliberately under the 1s Kubernetes probe default, so the handler
// answers — with a truthful "this check timed out" — instead of being
// killed mid-flight and leaving the kubelet to guess.
var DefaultBudget = config.OperatorDuration("HEALTH_CHECK_BUDGET")

// entry is one registered check plus its in-flight state.
type entry struct {
	check    CheckFunc
	critical bool
	// inFlight is set while a probe-launched invocation has not
	// returned. Single-flight: the next probe reports "still running"
	// rather than launching another. Without this, a check slower than
	// the probe PERIOD accumulates one goroutine (and one network
	// exchange) per probe forever.
	inFlight atomic.Bool
	// since records when the in-flight invocation started, so the body
	// can say HOW long it has been stuck.
	since atomic.Int64
}

// Registry holds the named readiness checks. Liveness is binary (the
// process answers or it doesn't) so there is no liveness registry —
// see LiveHandler.
//
// Registry is safe for concurrent Register / Unregister / probe.
type Registry struct {
	mu      sync.RWMutex
	entries map[string]*entry

	// Budget caps how long a probe waits. Zero ⇒ DefaultBudget.
	Budget time.Duration
}

// New creates an empty Registry.
func New() *Registry { return &Registry{entries: map[string]*entry{}} }

// Register installs a CRITICAL check: its failure makes the NF
// NotReady and therefore removes it from its Service endpoints.
//
// Reserve this for what the NF cannot serve a single request without —
// in practice its own backing store (the datastore it owns a direct
// connection to). A peer NF reached over SBI is a dependency, not a
// critical check; see RegisterDependency.
func (r *Registry) Register(name string, check CheckFunc) {
	r.put(name, check, true)
}

// RegisterDependency installs an OBSERVED check. It appears in the
// /readyz body and in Snapshot, and it never affects the HTTP status.
//
// This is where peers belong. An NF whose peer is down should answer
// its callers with an error — it cannot do that from outside the
// Service endpoints.
func (r *Registry) RegisterDependency(name string, check CheckFunc) {
	r.put(name, check, false)
}

func (r *Registry) put(name string, check CheckFunc, critical bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	// Preserve in-flight state across a re-Register of the same name
	// (reconfiguration must not reset the single-flight guard).
	if e, ok := r.entries[name]; ok {
		e.check, e.critical = check, critical
		return
	}
	r.entries[name] = &entry{check: check, critical: critical}
}

// Unregister removes a check. No-op if absent.
func (r *Registry) Unregister(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.entries, name)
}

// Names returns the registered names in stable (sorted) order.
func (r *Registry) Names() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, 0, len(r.entries))
	for n := range r.entries {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// status is the per-check entry in the JSON response body.
type status struct {
	Name string `json:"name"`
	OK   bool   `json:"ok"`
	// Critical distinguishes "this is why we are 503" from "this is
	// FYI". Without it an operator reading a 200 body with a failing
	// row cannot tell whether the endpoint membership is at risk.
	Critical bool   `json:"critical"`
	Detail   string `json:"detail,omitempty"`
}

// response is the /readyz body shape.
type response struct {
	OK     bool     `json:"ok"`
	Checks []status `json:"checks"`
}

// ReadyHandler returns the /readyz handler:
//
//   - 200 if every CRITICAL check passed (failing dependencies are
//     reported in the body but do not change the status)
//   - 503 if any critical check failed or timed out
//
// The handler always answers within Budget.
func (r *Registry) ReadyHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		results := r.run(req.Context())
		body := response{OK: true, Checks: results}
		for _, c := range results {
			if c.Critical && !c.OK {
				body.OK = false
				break
			}
		}
		w.Header().Set("Content-Type", "application/json")
		if body.OK {
			w.WriteHeader(http.StatusOK)
		} else {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		_ = json.NewEncoder(w).Encode(body)
	})
}

// Snapshot runs the checks and returns the results without serving
// HTTP — for callers that want dependency state for alerting or for a
// /saturation-style surface.
func (r *Registry) Snapshot(ctx context.Context) []status { return r.run(ctx) }

// run executes the checks and returns within Budget no matter what the
// checks do.
func (r *Registry) run(ctx context.Context) []status {
	r.mu.RLock()
	snap := make(map[string]*entry, len(r.entries))
	for n, e := range r.entries {
		snap[n] = e
	}
	budget := r.Budget
	r.mu.RUnlock()
	if budget <= 0 {
		budget = DefaultBudget
	}
	if len(snap) == 0 {
		return nil
	}

	// The check context is derived from the REQUEST but bounded by our
	// own budget, so a well-behaved check is cancelled promptly. It is
	// NOT the mechanism we rely on — see below.
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), budget)

	type result struct {
		name string
		err  error
	}
	done := make(chan result, len(snap))
	started := make(map[string]bool, len(snap))

	for name, e := range snap {
		// SINGLE-FLIGHT. A check still running from an earlier probe is
		// not started again — that accumulation is what made the SMF
		// unrecoverable without a restart.
		if !e.inFlight.CompareAndSwap(false, true) {
			continue
		}
		e.since.Store(time.Now().UnixNano())
		started[name] = true
		go func(name string, e *entry) {
			err := e.check(cctx)
			e.inFlight.Store(false)
			// Buffered channel: this send never blocks, so an
			// overrunning check's goroutine can still exit after the
			// probe has already answered and moved on.
			done <- result{name, err}
		}(name, e)
	}

	errs := make(map[string]error, len(snap))
	answered := make(map[string]bool, len(snap))
	deadline := time.NewTimer(budget)
	defer deadline.Stop()

	for len(answered) < len(started) {
		select {
		case res := <-done:
			answered[res.name] = true
			if res.err != nil {
				errs[res.name] = res.err
			}
		case <-deadline.C:
			// Abandon whatever has not answered. Their goroutines keep
			// running and will exit on their own; the response does not
			// wait for them. Cancelling here would be pointless for a
			// check that ignores ctx — which is exactly the case this
			// path exists for.
			cancel()
			goto report
		}
	}

report:
	cancel()
	out := make([]status, 0, len(snap))
	for name, e := range snap {
		s := status{Name: name, OK: true, Critical: e.critical}
		switch {
		case !started[name]:
			stuck := time.Since(time.Unix(0, e.since.Load())).Round(time.Millisecond)
			s.OK, s.Detail = false, fmt.Sprintf("still running from an earlier probe (%s)", stuck)
		case !answered[name]:
			s.OK, s.Detail = false, fmt.Sprintf("timed out after %s", budget)
		case errs[name] != nil:
			s.OK, s.Detail = false, errs[name].Error()
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// LiveHandler returns the /healthz handler. Always 200 — the process
// being able to answer is itself the proof of liveness.
func LiveHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true,"alive":true}` + "\n"))
	})
}

// WithTimeout wraps a CheckFunc with its own timeout. Mostly redundant
// now that the probe enforces a budget, but still useful to give one
// slow-but-well-behaved check a tighter bound than the rest.
func WithTimeout(d time.Duration, c CheckFunc) CheckFunc {
	return func(ctx context.Context) error {
		ctx, cancel := context.WithTimeout(ctx, d)
		defer cancel()
		return c(ctx)
	}
}
