// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package gmm

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

func pmValue(t *testing.T, reg *prometheus.Registry, name string) float64 {
	t.Helper()
	fams, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	for _, f := range fams {
		if !strings.Contains(f.GetName(), name) {
			continue
		}
		var sum float64
		for _, m := range f.GetMetric() {
			switch {
			case m.GetCounter() != nil:
				sum += m.GetCounter().GetValue()
			case m.GetGauge() != nil:
				sum += m.GetGauge().GetValue()
			case m.GetHistogram() != nil:
				sum += float64(m.GetHistogram().GetSampleCount())
			}
		}
		return sum
	}
	return 0
}

func newPMDispatcher(t *testing.T) (*Dispatcher, *prometheus.Registry) {
	t.Helper()
	reg := prometheus.NewRegistry()
	d := &Dispatcher{}
	d.SetPM(NewRegistrationPM(reg))
	return d, reg
}

// THE REGRESSION THIS FILE EXISTS FOR.
//
// The first version observed a dedicated UECtx.RegStartedAt field. Every
// gmm state transition builds a NEW UECtx and copies fields forward
// explicitly, and nothing ever assigned RegStartedAt -- so it stayed
// zero and obsRegSuccess took its early return on EVERY registration.
//
// Live on the 1M rung that produced: registered_subscribers climbing to
// 709,872 while attempts_total read 3 and success_total read 0. The
// gauge worked, the counters were dead, and the preflight check passed
// throughout because it greps for the CONSTRUCTOR call, which was there.
//
// Asserting "the counters move" is the only check that catches this.
func TestSuccessMovesTheCountersNotJustTheGauge(t *testing.T) {
	d, reg := newPMDispatcher(t)
	u := &UECtx{InitiatedAt: time.Now().UTC().Add(-250 * time.Millisecond)}

	d.obsRegSuccess(u)

	if got := pmValue(t, reg, "registered_subscribers"); got != 1 {
		t.Fatalf("registered_subscribers=%v want 1", got)
	}
	if got := pmValue(t, reg, "registration_attempts_total"); got != 1 {
		t.Fatalf("attempts_total=%v want 1 — the counters are dead again", got)
	}
	if got := pmValue(t, reg, "registration_success_total"); got != 1 {
		t.Fatalf("success_total=%v want 1 — the counters are dead again", got)
	}
	if got := pmValue(t, reg, "registration_duration_seconds"); got != 1 {
		t.Fatalf("duration observations=%v want 1", got)
	}
}

// InitiatedAt is set by handleInitialRegistration and carried by every
// UECtx constructor. If a future refactor drops it from one of them the
// duration silently stops being observed, so pin the dependency.
func TestSuccessWithoutInitiatedAtStillCountsTheSubscriber(t *testing.T) {
	d, reg := newPMDispatcher(t)

	d.obsRegSuccess(&UECtx{}) // zero InitiatedAt

	if got := pmValue(t, reg, "registered_subscribers"); got != 1 {
		t.Fatalf("registered_subscribers=%v want 1", got)
	}
	// No start time means no honest duration, so the procedure is not
	// observed -- but the level must still be right.
	if got := pmValue(t, reg, "registration_duration_seconds"); got != 0 {
		t.Fatalf("duration observed without a start time: %v", got)
	}
}

func TestFailureIsCountedUnderIts5GMMCause(t *testing.T) {
	d, reg := newPMDispatcher(t)
	u := &UECtx{InitiatedAt: time.Now().UTC().Add(-100 * time.Millisecond)}

	d.obsRegFailure(u, "22") // Congestion

	if got := pmValue(t, reg, "registration_success_total"); got != 0 {
		t.Fatalf("a rejected registration counted as success (%v)", got)
	}
	if got := pmValue(t, reg, "registration_failures_total"); got != 1 {
		t.Fatalf("failures_total=%v want 1", got)
	}
	if got := pmValue(t, reg, "registered_subscribers"); got != 0 {
		t.Fatalf("a REJECTED registration raised the registered level (%v)", got)
	}
}

// An unbounded cause label at 1M subscribers is 1M series, and the
// scrape itself becomes the outage.
func TestUnknownCauseIsFolded(t *testing.T) {
	d, reg := newPMDispatcher(t)
	u := &UECtx{InitiatedAt: time.Now().UTC()}

	d.obsRegFailure(u, "imsi-001015500000123")

	if got := pmValue(t, reg, "registration_failures_total"); got != 1 {
		t.Fatalf("failures_total=%v want 1 (folded, not dropped)", got)
	}
	fams, _ := reg.Gather()
	for _, f := range fams {
		if !strings.Contains(f.GetName(), "registration_failures_total") {
			continue
		}
		for _, m := range f.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "cause" && strings.Contains(l.GetValue(), "imsi-") {
					t.Fatalf("unbounded cause label admitted: %q", l.GetValue())
				}
			}
		}
	}
}

// A Dispatcher with no PM must not panic: that is what makes SetPM
// optional rather than a landmine on the registration path.
func TestNilPMIsSafe(t *testing.T) {
	d := &Dispatcher{}
	d.obsRegSuccess(&UECtx{InitiatedAt: time.Now()})
	d.obsRegFailure(&UECtx{}, "22")
	d.obsDeregistered()
}

// The service-request and paging counters must MOVE, not merely exist.
// This estate has shipped defined-but-never-recorded metrics twice (the
// registration PM constructor nobody called; the anchor leg with
// count=0 through every rung), and the SR/paging rung is the first
// consumer of these — a dead gauge here would misattribute the dominant
// procedure at scale.
func TestServiceRequestAndPagingCountersMove(t *testing.T) {
	reg := prometheus.NewRegistry()
	d := &Dispatcher{}
	d.SetPM(NewRegistrationPM(reg))

	d.obsServiceRequest(time.Now().Add(-10*time.Millisecond), "")
	d.obsServiceRequest(time.Now(), "security")
	d.obsPagingSent()
	d.obsPagingSent()

	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]float64{}
	for _, mf := range mfs {
		for _, m := range mf.GetMetric() {
			v := m.GetCounter().GetValue()
			got[mf.GetName()] += v
		}
	}
	if got["mmt_amf_service_request_attempts_total"] != 2 {
		t.Fatalf("sr attempts = %v, want 2", got["mmt_amf_service_request_attempts_total"])
	}
	if got["mmt_amf_service_request_success_total"] != 1 {
		t.Fatalf("sr success = %v, want 1", got["mmt_amf_service_request_success_total"])
	}
	if got["mmt_amf_paging_sent_total"] != 2 {
		t.Fatalf("paging sent = %v, want 2", got["mmt_amf_paging_sent_total"])
	}
}

// serviceRequestCause must stay total over the errors dispatch writes —
// an unmapped error landing in "internal" is fine, an error string
// RENAMED without this map noticing would silently re-bucket a failure
// class.
func TestServiceRequestCauseMapping(t *testing.T) {
	cases := map[string]string{
		"gmm: load UE ctx: boom":                "load-ctx",
		"gmm: decode UE ctx: boom":              "load-ctx",
		"gmm: UE state=IDLE, want REGISTERED":   "state",
		"gmm: unwrap ServiceRequest: mac":       "security",
		"gmm: inner is not ServiceRequest (7e)": "security",
		"gmm: persist advance counters: etcd":   "persist",
		"anything else":                         "internal",
	}
	for msg, want := range cases {
		if got := serviceRequestCause(errors.New(msg)); got != want {
			t.Errorf("%q -> %q, want %q", msg, got, want)
		}
	}
	if got := serviceRequestCause(nil); got != "" {
		t.Errorf("nil error -> %q, want success", got)
	}
}
