// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package pm

import (
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

func find(t *testing.T, reg *prometheus.Registry, name string) *dto.MetricFamily {
	t.Helper()
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	for _, mf := range mfs {
		if mf.GetName() == name {
			return mf
		}
	}
	return nil
}

func TestProcedureRecordsAttemptSuccessAndLatency(t *testing.T) {
	reg := prometheus.NewRegistry()
	p := NewProcedure(reg, "amf", "registration", "5.1.1.1 RM.RegReqNbr")

	done := p.Attempt()
	time.Sleep(2 * time.Millisecond)
	done("") // success

	if mf := find(t, reg, "mmt_amf_registration_attempts_total"); mf == nil ||
		mf.Metric[0].GetCounter().GetValue() != 1 {
		t.Fatal("attempt not counted")
	}
	if mf := find(t, reg, "mmt_amf_registration_success_total"); mf == nil ||
		mf.Metric[0].GetCounter().GetValue() != 1 {
		t.Fatal("success not counted")
	}
	h := find(t, reg, "mmt_amf_registration_duration_seconds")
	if h == nil || h.Metric[0].GetHistogram().GetSampleCount() != 1 {
		t.Fatal("latency not observed")
	}
	if h.Metric[0].GetHistogram().GetSampleSum() <= 0 {
		t.Fatal("latency observed as zero — the clock is not being read")
	}
}

// A success counter alone cannot distinguish "nothing arriving" from
// "everything failing". The failure path must carry the cause.
func TestFailureIsCountedByCause(t *testing.T) {
	reg := prometheus.NewRegistry()
	p := NewProcedure(reg, "amf", "registration", "5.1.1.1")
	RegisterCauses("5GMM_PLMN_NOT_ALLOWED")

	p.Attempt()("5GMM_PLMN_NOT_ALLOWED")
	mf := find(t, reg, "mmt_amf_registration_failures_total")
	if mf == nil || len(mf.Metric) != 1 {
		t.Fatal("failure not recorded")
	}
	if got := mf.Metric[0].Label[0].GetValue(); got != "5GMM_PLMN_NOT_ALLOWED" {
		t.Fatalf("cause label = %q", got)
	}
	if find(t, reg, "mmt_amf_registration_success_total").Metric[0].
		GetCounter().GetValue() != 0 {
		t.Fatal("a failure was also counted as a success")
	}
}

// CARDINALITY IS WHERE A METRICS SYSTEM DIES. At 1M subscribers an
// unbounded cause label is 1M series and the scrape becomes the outage.
func TestUnknownCauseCollapsesToOther(t *testing.T) {
	reg := prometheus.NewRegistry()
	p := NewProcedure(reg, "smf", "pdu_session_establishment", "5.2.1")

	for _, junk := range []string{
		"imsi-001010000000001", "supi-abc", "\x00garbage", "totally-made-up",
	} {
		p.Attempt()(junk)
	}
	mf := find(t, reg, "mmt_smf_pdu_session_establishment_failures_total")
	if mf == nil {
		t.Fatal("no failures recorded")
	}
	if len(mf.Metric) != 1 {
		t.Fatalf("%d series from 4 distinct junk causes — cardinality is unbounded",
			len(mf.Metric))
	}
	if got := mf.Metric[0].Label[0].GetValue(); got != "other" {
		t.Fatalf("junk cause kept as %q", got)
	}
}

// Numeric 5GMM/5GSM causes are bounded by the spec (0-255) and are far
// more useful than "other" when reading a reject storm.
func TestNumericCausesSurvive(t *testing.T) {
	reg := prometheus.NewRegistry()
	p := NewProcedure(reg, "amf", "registration", "5.1.1.1")
	p.Attempt()("22")
	p.Attempt()("111")
	mf := find(t, reg, "mmt_amf_registration_failures_total")
	if len(mf.Metric) != 2 {
		t.Fatalf("numeric causes collapsed: %d series", len(mf.Metric))
	}
	p.Attempt()("999") // out of range -> other
	if len(find(t, reg, "mmt_amf_registration_failures_total").Metric) != 3 {
		t.Fatal("expected an 'other' series for the out-of-range cause")
	}
}

// The completion func must be idempotent: a deferred done() plus an
// explicit done() on an error path must not double-count.
func TestCompletionIsIdempotent(t *testing.T) {
	reg := prometheus.NewRegistry()
	p := NewProcedure(reg, "amf", "registration", "5.1.1.1")
	done := p.Attempt()
	done("")
	done("some-cause")
	done("")
	if v := find(t, reg, "mmt_amf_registration_success_total").
		Metric[0].GetCounter().GetValue(); v != 1 {
		t.Fatalf("success counted %v times", v)
	}
	if find(t, reg, "mmt_amf_registration_failures_total") != nil {
		t.Fatal("a second call recorded a failure after success")
	}
}

// The HELP text is the ONLY link back to 3GPP, because Prometheus names
// cannot contain dots. If it is lost, the spec mapping is lost.
func TestHelpCarriesTheSpecReference(t *testing.T) {
	reg := prometheus.NewRegistry()
	NewProcedure(reg, "amf", "registration", "5.1.1.1 RM.RegReqNbr")
	mf := find(t, reg, "mmt_amf_registration_attempts_total")
	if !strings.Contains(mf.GetHelp(), "TS 28.552") ||
		!strings.Contains(mf.GetHelp(), "RM.RegReqNbr") {
		t.Fatalf("HELP lost the spec reference: %q", mf.GetHelp())
	}
}

func TestPopulationTracksLevel(t *testing.T) {
	reg := prometheus.NewRegistry()
	pop := NewPopulation(reg, "amf", "registered_subscribers",
		"5.1.1.2 RM.RegisteredSubNbrMean")
	pop.Inc()
	pop.Inc()
	pop.Dec()
	pop.Set(42)
	if v := find(t, reg, "mmt_amf_registered_subscribers").
		Metric[0].GetGauge().GetValue(); v != 42 {
		t.Fatalf("gauge = %v, want 42", v)
	}
}

// Nil receivers must be safe: an NF that has not wired PM yet should
// degrade to no telemetry, never to a panic on the request path.
func TestNilReceiversAreSafe(t *testing.T) {
	var p *Procedure
	p.Attempt()("x")
	p.Succeeded(time.Second)
	p.Failed(time.Second, "y")
	var pop *Population
	pop.Set(1)
	pop.Inc()
	pop.Dec()
}
