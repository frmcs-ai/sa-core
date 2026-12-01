// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

package gmm

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/makemytechnology/mmt-studio-core/platform/observability/pm"
)

// RegistrationPM is the AMF's TS 28.552 registration measurement set.
//
// # WHY THE AMF NEEDED THIS FIRST
//
// On the 1M rung the estate served 118 registrations/s against 1000/s
// offered, and answering "what IS the registration rate?" required
// `valkey-cli DBSIZE` on the UDSF's backing store plus a Postgres row
// count — neither of which is a registration count. The saturation
// surface correctly named the AMF as stalled (gmm-latency 3.014s vs a
// 250ms SLO) but could not say how many registrations had SUCCEEDED,
// how many were REJECTED, or with what cause.
//
// These four measurements answer that from the AMF itself.
type RegistrationPM struct {
	// Registration is the full Initial Registration procedure:
	// Request -> Authentication -> Security Mode -> Accept -> Complete.
	// Latency is end-to-end across all of it, which is the number an
	// operator's SLA is written against — not the per-message handler
	// time, which stayed fast throughout the etcd stall.
	Registration *pm.Procedure
	// Registered is the live count of UEs in 5GMM-REGISTERED.
	Registered *pm.Population

	// ServiceRequest is the idle->connected resume (TS 24.501 §5.6.1):
	// SERVICE REQUEST -> Service Accept + UP re-activation. Counted
	// BEFORE the procedure is ever driven at scale, because this cycle
	// proved the alternative: an unmeasured procedure's cost gets
	// attributed to whatever IS measured (n4 wore the index's 1.5s for
	// three rungs). At 500M this is the DOMINANT procedure (~3.9M/s vs
	// ~108K/s registration), so its counters are not optional.
	ServiceRequest *pm.Procedure
	// PagingSent counts NGAP Paging transmissions (TS 38.413 §8.5) —
	// incremented when T3513 supervision is armed, i.e. once per paging
	// decision, not per gNB the PDU fans out to. Success has no
	// same-procedure observation: a page that works comes back as a
	// SERVICE REQUEST (type 2), so the operator-level paging success
	// ratio is sr_success/paging_sent read across the two series.
	PagingSent prometheus.Counter
}

// 5GMM cause values the AMF emits on Registration Reject (TS 24.501
// §9.11.3.2). Declared so the cause label stays bounded: at 1M
// subscribers an unbounded label is 1M series and the scrape becomes
// the outage.
var registrationCauses = []string{
	"3",   // Illegal UE
	"6",   // Illegal ME
	"7",   // 5GS services not allowed
	"9",   // UE identity cannot be derived by the network
	"10",  // Implicitly de-registered
	"11",  // PLMN not allowed
	"12",  // Tracking area not allowed
	"13",  // Roaming not allowed in this tracking area
	"15",  // No suitable cells in tracking area
	"20",  // MAC failure
	"21",  // Synch failure
	"22",  // Congestion
	"23",  // UE security capabilities mismatch
	"27",  // N1 mode not allowed
	"90",  // Payload was not forwarded
	"111", // Protocol error, unspecified
}

// Service-request failure causes. Deliberately COARSE and bounded —
// these name the failing STEP of DispatchServiceRequest, which is what
// a rung needs to attribute a breach; per-UE detail belongs in logs.
var serviceRequestCauses = []string{
	"resolve",  // 5G-S-TMSI not in the index (stale TMSI, wrong AMF)
	"load-ctx", // UE context not in the UDSF
	"state",    // UE not 5GMM-REGISTERED
	"security", // MAC failure / unwrap failure
	"persist",  // counter-advance write failed
	"internal", // everything else
}

// NewRegistrationPM builds and registers the AMF's registration
// measurements against reg.
func NewRegistrationPM(reg prometheus.Registerer) *RegistrationPM {
	pm.RegisterCauses(registrationCauses...)
	pm.RegisterCauses(serviceRequestCauses...)
	return &RegistrationPM{
		Registration: pm.NewProcedure(reg, "amf", "registration",
			"5.1.1.1 RM.RegReqNbr/RegSuccNbr/RegFailNbr"),
		Registered: pm.NewPopulation(reg, "amf", "registered_subscribers",
			"5.1.1.2 RM.RegisteredSubNbrMean"),
		ServiceRequest: pm.NewProcedure(reg, "amf", "service_request",
			"5.2.6 MM.ServiceReqNbr"),
		PagingSent: func() prometheus.Counter {
			c := prometheus.NewCounter(prometheus.CounterOpts{
				Name: "mmt_amf_paging_sent_total",
				Help: "NGAP Paging decisions (TS 38.413 §8.5); pair with service_request type-2 successes for the paging success ratio.",
			})
			reg.MustRegister(c)
			return c
		}(),
	}
}

// SetPM attaches the measurement set. Safe to omit — every call site is
// nil-guarded, so an AMF without PM simply emits no registration
// telemetry.
func (d *Dispatcher) SetPM(p *RegistrationPM) { d.pm = p }

// obsRegSuccess records a completed registration. Called when the UE
// reaches 5GMM-REGISTERED.
//
// A zero InitiatedAt means the procedure began before this build, or
// on a path that does not stamp it (e.g. a context recovered from the
// UDSF after a restart). Recording that would report a latency measured
// from the zero clock — decades — which would poison the histogram far
// more than a missing observation does, so it is skipped and only the
// population gauge moves.
func (d *Dispatcher) obsRegSuccess(u *UECtx) {
	if d.pm == nil {
		return
	}
	d.pm.Registered.Inc()
	// InitiatedAt, NOT a private RegStartedAt. The first version of this
	// added a dedicated field to UECtx -- and every state transition
	// builds a NEW UECtx and copies fields forward explicitly, so a
	// field nothing assigns stays zero forever. It did: on the 1M rung
	// the population gauge climbed to 709,872 while attempts_total sat
	// at 3 and success_total at 0, because this early-return fired on
	// every single registration.
	//
	// InitiatedAt already means "when this registration began", is set
	// in handleInitialRegistration, and is carried by all four
	// constructors. Reusing it means there is no second field to forget.
	if u == nil || u.InitiatedAt.IsZero() {
		return
	}
	d.pm.Registration.Succeeded(time.Since(u.InitiatedAt))
}

// obsRegFailure records a rejected registration with its 5GMM cause.
func (d *Dispatcher) obsRegFailure(u *UECtx, cause string) {
	if d.pm == nil {
		return
	}
	var dur time.Duration
	if u != nil && !u.InitiatedAt.IsZero() {
		dur = time.Since(u.InitiatedAt)
	}
	d.pm.Registration.Failed(dur, cause)
}

// obsDeregistered decrements the registered-subscriber level.
func (d *Dispatcher) obsDeregistered() {
	if d.pm != nil {
		d.pm.Registered.Dec()
	}
}

// obsServiceRequest records one SERVICE REQUEST outcome. cause "" means
// success. Nil-safe like every other observation here.
func (d *Dispatcher) obsServiceRequest(start time.Time, cause string) {
	if d.pm == nil {
		return
	}
	if cause == "" {
		d.pm.ServiceRequest.Succeeded(time.Since(start))
		return
	}
	d.pm.ServiceRequest.Failed(time.Since(start), cause)
}

// obsPagingSent counts one paging decision.
func (d *Dispatcher) obsPagingSent() {
	if d.pm != nil {
		d.pm.PagingSent.Inc()
	}
}
