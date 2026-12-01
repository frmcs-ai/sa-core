// Copyright (c) 2026 MakeMyTechnology. All rights reserved.
//
// Package timers — 3GPP timer definitions + central timer manager.
//
// All durations are time.Duration (the Python reference used seconds
// as floats — here they are typed so callers cannot accidentally pass
// nanoseconds or milliseconds to a seconds-expecting API).
//
// 3GPP references on each constant match the Python port (timer_defs.py).
package timers

import (
	"fmt"
	"time"

	"github.com/makemytechnology/mmt-studio-core/platform/config"
)

// ── 5G NAS timers (TS 24.501 §10.2) ─────────────────────────────────────
//
// All values below are PDF-verified against
// specs/3gpp/ts_124501v190602p.pdf (TS 24.501
// v19.6.2). The spec splits these across two tables:
//
//   Table 10.2.1 (p.1131) — UE side
//   Table 10.2.2 (p.1133) — AMF side
//
// We define both tables here because the AMF (a) broadcasts some
// UE-side values (T3502, T3512) inside Registration Accept /
// Configuration Update, and (b) writes the complete set into the
// NTN timer-audit snapshot. Timers the AMF actually arms are in
// the "AMF side" block; UE-side constants are reference only and
// MUST NOT be re-used as AMF guard timers.
//
// Retry counts (N-values): the PDF documents each via normative
// "This retransmission is repeated four times" text in the
// abnormal-cases subsections. Retry count = 4 across the board for
// AMF-side timers; see NASMaxRetransmit below.

// TS 24.501 §10.2, Tables 10.2.1 and 10.2.2.
const (
	// ─── Table 10.2.2: AMF side ────────────────────────────────────────
	// (PDF line refs relative to `pdftotext -layout`.)
	//
	// T3513 — NOTE 4: "The value of this timer is network dependent"
	//         (PDF p.1136). No spec-mandated default; 10 s is our
	//         operational choice. Retransmit triggered by PAGING
	//         procedure per §5.6.2.2 / §5.6.2.3.
	// T3522 — 6 s (Table 10.2.2 row @ PDF L74951). Retransmit: 4
	//         (PDF L36158 "retransmission is repeated four times").
	//         Cause of start: transmission of MT DEREGISTRATION
	//         REQUEST (§5.5.2.3.2).
	T3522 = 6 * time.Second

	// T3550 — 6 s (Table 10.2.2 row @ PDF L74961). Retransmit: 4
	//         (PDF L28357 / L34437). Cause of start: transmission of
	//         REGISTRATION ACCEPT (§5.5.1.2.4 / §5.5.1.3.4).
	T3550 = 6 * time.Second

	// T3555 — 6 s (Table 10.2.2 row @ PDF L74971). Retransmit: 4
	//         (PDF L21042). Cause of start: transmission of
	//         CONFIGURATION UPDATE COMMAND with ACK bit set
	//         (§5.4.4.2).
	T3555 = 6 * time.Second

	// T3560 — 6 s (Table 10.2.2 row @ PDF L74981). Retransmit: 4
	//         (PDF L17829). Cause of start: transmission of
	//         AUTHENTICATION REQUEST (§5.4.1.3.2) OR SECURITY MODE
	//         COMMAND (§5.4.2.2) — the spec reuses the same timer
	//         for both legs; distinct OnExpiry events in our FSM
	//         keep the action-side distinguishable.
	T3560 = 6 * time.Second

	// T3570 — 6 s (Table 10.2.2 row @ PDF L91-of-table-dump).
	//         Retransmit: 4 (PDF L19413). Cause of start:
	//         transmission of IDENTITY REQUEST (§5.4.3.2).
	T3570 = 6 * time.Second

	// T3565 — 6 s (Table 10.2.2 row @ PDF L75003). Retransmit: 4
	//         (PDF L39983 "This retransmission is repeated four
	//         times"). Cause of start: transmission of NOTIFICATION
	//         (§5.6.3.2); abnormal cases §5.6.3.4.
	T3565 = 6 * time.Second

	// ─── §5.3.7: mobile reachable / implicit de-registration ──────────
	//
	// Neither timer has a spec-mandated absolute value; both defaults
	// are defined relative to T3512 (PDF L14184 / L14200):
	//
	//   "by default, the mobile reachable timer is 4 minutes greater
	//    than the value of timer T3512"
	//   "The default value of the implicit de-registration timer over
	//    3GPP access is 4 minutes greater than the value of timer
	//    T3512."
	//
	// Lifecycle per TS 24.501 §5.3.7: mobile reachable starts when the
	// AMF releases the NAS signalling connection, stops when one is
	// established; on its expiry the AMF starts the implicit
	// de-registration timer; on THAT expiry the AMF implicitly
	// de-registers the UE.
	MobileReachableDelta = 4 * time.Minute
	MobileReachable      = T3512 + MobileReachableDelta
	ImplicitDeregDelta   = 4 * time.Minute
	ImplicitDereg        = T3512 + ImplicitDeregDelta

	// ─── Table 10.2.1: UE side — reference only, do NOT use as AMF guard ─
	//
	// When the codebase re-used these as AMF guards it was wrong
	// (e.g. T3516 "AMF waits for Auth Response" — spec T3516 is UE
	// side; AMF's real auth guard is T3560 above). These entries
	// are kept so we can (a) broadcast them to the UE where the
	// spec mandates the network to echo the value, and (b) decode
	// UE-side behaviour in traces for debugging.
	T3502 = 720 * time.Second   // §5.5.1.2.5 — UE retry after Registration Reject (12 min)
	T3510 = 15 * time.Second    // §5.5.1.2.2 — UE retransmits REGISTRATION REQUEST
	T3511 = 10 * time.Second    // §5.5.1.2.7 — UE retry after Registration failure
	T3512 = 21600 * time.Second // §5.3.1    — UE periodic registration update (6 h, NAS 0x26)
	T3516 = 30 * time.Second    // §5.4.1.3.7 c) — UE authentication-replay protection (MAC-failure timer)
	T3517 = 15 * time.Second    // §5.6.1.5 — UE service request retransmit
	T3519 = 60 * time.Second    // §5.4.1.2 — UE RAND / RES* anti-replay storage
	T3520 = 15 * time.Second    // §5.4.2.3 — UE waits for Security Mode Command result
	T3521 = 15 * time.Second    // §5.5.2.2.2 — UE MO De-registration — waits for DEREG ACCEPT
)

// T3513 is network-dependent in TS 24.501 Table 10.2.2 and therefore
// comes from the checked-in operator manifest rather than a Go literal.
var T3513 = config.OperatorDuration("AMF_T3513")

// ── 5G SM — SMF (TS 24.501 Table 10.3.2) ────────────────────────────────

// TS 24.501 §10.3.2, 5GSM network-side timers.
const (
	T3590 = 15 * time.Second
	T3591 = 16 * time.Second
	T3592 = 16 * time.Second
	T3593 = 60 * time.Second
)

// 5G SM — UE side (TS 24.501 Table 10.3.1) — reference only.
// TS 24.501 §10.3.1, 5GSM UE-side timers.
const (
	T3580 = 16 * time.Second
	T3581 = 16 * time.Second
	T3582 = 16 * time.Second
	T3583 = 60 * time.Second
)

// ── SMS CP/RP — SMSF network side (TS 24.011) ───────────────────────────
//
// PDF-verified against specs/3gpp/sms/ts_124011v190000p__SMS-CP-RP.pdf
// (TS 24.011 v19.0.0). §10.1 gives ranges, not point values (PDF
// L2738-L2742):
//
//   TR1M: > 35 s and < 45 s
//   TRAM: > 25 s and < 35 s
//   TR2M: > 12 s and < 20 s
//
// We pick the mid-point of each range. This Rel-19 revision names the
// RP-layer timers once (TR1M/TR2M/TRAM) and applies them to the SMR
// entity on both the MS and network side of the radio interface
// (§6.2.2 covers SMR-states at the network side; §10.1 places the
// requirement on "the timers described in the present document"
// without a per-side split).
//
// TC1* (CP-layer CP-DATA retransmit guard, §10.2: "Timer TC1*
// typically varies with the length of the CP-DATA") has no
// spec-mandated value — it must merely be "sufficiently great to allow
// the lower layers to transmit the CP-DATA". 10 s is our operational
// choice for NAS-transported SMS. Max CP retransmissions "shall be
// either 1, 2 or 3" — we use 3.

var (
	TR1M               = config.OperatorDuration("SMSF_TR1M")
	TR2M               = config.OperatorDuration("SMSF_TR2M")
	TRAM               = config.OperatorDuration("SMSF_TRAM")
	TC1Star            = config.OperatorDuration("SMSF_TC1_STAR")
	SMSCPMaxRetransmit = config.OperatorInt("SMSF_CP_MAX_RETRANSMIT")
)

// ── NRF NF Heart-Beat (TS 29.510 §5.2.2.3.2) ────────────────────────────
//
// "The time interval at which the NRF shall be contacted is
// deployment-specific, and it is returned by the NRF to the NF Service
// Consumer as a result of a successful registration." No spec default;
// 10 s is our operational choice (fast SUSPENDED detection in a
// single-cluster lab). The NRF marks a profile SUSPENDED when the NF
// "has not updated its profile for a configurable amount of time
// (longer than the heart-beat interval)" — we use MissFactor missed
// intervals.
var (
	NFHeartbeatDefault    = time.Duration(config.OperatorInt("NRF_HEARTBEAT_SECONDS")) * time.Second
	NFHeartbeatMissFactor = config.OperatorInt("NRF_HEARTBEAT_MISS_FACTOR")
)

// ── IKEv2 — N3IWF (RFC 7296) ────────────────────────────────────────────
//
// RFC 7296 §2.1: a retransmission "MUST be [retransmitted] ... until a
// response is received" and "times out an attempt after some number of
// retransmissions"; intervals "SHOULD increase exponentially". No
// mandated values — base/backoff/count are our operational choices.
// RFC 7296 §2.4: liveness check ("informal messages" / empty
// INFORMATIONAL exchange) after an implementation-defined idle period.
var (
	IKERetransmitBase = config.OperatorDuration("N3IWF_IKE_RETRANSMIT_BASE")
	IKEMaxRetransmit  = config.OperatorInt("N3IWF_IKE_MAX_RETRANSMIT")
	IKEDPDInterval    = config.OperatorDuration("N3IWF_IKE_DPD_INTERVAL")
)

// ── EPC NAS — MME (TS 24.301) ───────────────────────────────────────────

// TS 24.301 §10.2, EPS mobility/session-management timers.
const (
	T3412 = 3240 * time.Second
	T3410 = 15 * time.Second
	T3413 = 10 * time.Second
	T3450 = 6 * time.Second
	T3460 = 6 * time.Second
	T3470 = 6 * time.Second
	T3485 = 8 * time.Second
	T3486 = 8 * time.Second
	T3489 = 4 * time.Second
	T3495 = 8 * time.Second
)

// ── NGAP (TS 38.413) ────────────────────────────────────────────────────
//
// PDF reference: specs/3gpp/
// ts_138413v190200p.pdf (TS 38.413 v19.2.0). Unlike TS 24.501 which
// has a numbered timer table, TS 38.413 does not define named timers
// for AMF-side procedure guards — §8.3.x describes the procedures
// themselves but leaves guard-timer values entirely to the
// implementation. The values below are ours; no normative citation
// exists for them. Python reference used matching values.
var (
	TWaitUECtxRelease = config.OperatorDuration("AMF_NGAP_UE_CONTEXT_RELEASE_GUARD")
	THandoverPrep     = config.OperatorDuration("AMF_NGAP_HANDOVER_PREPARATION_GUARD")
	TRelocOverall     = config.OperatorDuration("AMF_NGAP_RELOCATION_GUARD")
	TNGSetup          = config.OperatorDuration("AMF_NGAP_SETUP_GUARD")
	// TWaitICSResponse — guard on InitialContextSetupResponse
	// (§8.3.1). 30 s gives a loaded gNB headroom to process parallel
	// ICS Requests during burst registration without the AMF
	// prematurely giving up. Matches Python reference.
	TWaitICSResponse = config.OperatorDuration("AMF_NGAP_INITIAL_CONTEXT_SETUP_GUARD")
)

// ── S1AP (TS 36.413) ────────────────────────────────────────────────────

var (
	TS1WaitUECtxRelease = config.OperatorDuration("S1AP_UE_CONTEXT_RELEASE_GUARD")
	TS1HandoverPrep     = config.OperatorDuration("S1AP_HANDOVER_PREPARATION_GUARD")
	TS1RelocOverall     = config.OperatorDuration("S1AP_RELOCATION_GUARD")
)

// ── PFCP (TS 29.244) ────────────────────────────────────────────────────

var (
	TPFCPHeartbeat  = config.OperatorDuration("PFCP_HEARTBEAT_INTERVAL")
	TPFCPRetransmit = config.OperatorDuration("PFCP_RETRANSMIT_INTERVAL")
	NPFCPRetries    = config.OperatorInt("PFCP_MAX_RETRIES")
)

// ── IMS / SIP (TS 24.229 / RFC 3261) ────────────────────────────────────

// RFC 3261 §17.1.1.2 and §17.1.2.2 define T1, T2, Timer B and Timer F.
const (
	TSIPT1     = 500 * time.Millisecond
	TSIPT2     = 4 * time.Second
	TSIPTimerB = 32 * time.Second
	TSIPTimerF = 32 * time.Second
)

var (
	TIMSRegExpire = config.OperatorDuration("IMS_REGISTRATION_EXPIRY")
	TIMSSubExpire = config.OperatorDuration("IMS_SUBSCRIPTION_EXPIRY")
)

// TS 24.011 §10.1 specifies open bounds for the SMS RP timers.
const (
	smsTR1MLower = 35 * time.Second
	smsTR1MUpper = 45 * time.Second
	smsTR2MLower = 12 * time.Second
	smsTR2MUpper = 20 * time.Second
	smsTRAMLower = 25 * time.Second
	smsTRAMUpper = 35 * time.Second
)

func init() {
	requirePositiveDuration("AMF_T3513", T3513)
	requireOpenDurationRange("SMSF_TR1M", TR1M, smsTR1MLower, smsTR1MUpper)
	requireOpenDurationRange("SMSF_TR2M", TR2M, smsTR2MLower, smsTR2MUpper)
	requireOpenDurationRange("SMSF_TRAM", TRAM, smsTRAMLower, smsTRAMUpper)
	requirePositiveDuration("SMSF_TC1_STAR", TC1Star)
	if SMSCPMaxRetransmit < 1 || SMSCPMaxRetransmit > 3 {
		panic(fmt.Errorf("timers: SMSF_CP_MAX_RETRANSMIT=%d is outside TS 24.011 §5.3.2.1 range 1..3", SMSCPMaxRetransmit))
	}
	requirePositiveDuration("NRF_HEARTBEAT_SECONDS", NFHeartbeatDefault)
	requirePositiveInt("NRF_HEARTBEAT_MISS_FACTOR", NFHeartbeatMissFactor)
	requirePositiveDuration("N3IWF_IKE_RETRANSMIT_BASE", IKERetransmitBase)
	requirePositiveInt("N3IWF_IKE_MAX_RETRANSMIT", IKEMaxRetransmit)
	requirePositiveDuration("N3IWF_IKE_DPD_INTERVAL", IKEDPDInterval)
	for name, duration := range map[string]time.Duration{
		"AMF_NGAP_UE_CONTEXT_RELEASE_GUARD":    TWaitUECtxRelease,
		"AMF_NGAP_HANDOVER_PREPARATION_GUARD":  THandoverPrep,
		"AMF_NGAP_RELOCATION_GUARD":            TRelocOverall,
		"AMF_NGAP_SETUP_GUARD":                 TNGSetup,
		"AMF_NGAP_INITIAL_CONTEXT_SETUP_GUARD": TWaitICSResponse,
		"S1AP_UE_CONTEXT_RELEASE_GUARD":        TS1WaitUECtxRelease,
		"S1AP_HANDOVER_PREPARATION_GUARD":      TS1HandoverPrep,
		"S1AP_RELOCATION_GUARD":                TS1RelocOverall,
		"PFCP_HEARTBEAT_INTERVAL":              TPFCPHeartbeat,
		"PFCP_RETRANSMIT_INTERVAL":             TPFCPRetransmit,
		"IMS_REGISTRATION_EXPIRY":              TIMSRegExpire,
		"IMS_SUBSCRIPTION_EXPIRY":              TIMSSubExpire,
	} {
		requirePositiveDuration(name, duration)
	}
	requirePositiveInt("PFCP_MAX_RETRIES", NPFCPRetries)
}

func requirePositiveDuration(name string, value time.Duration) {
	if value <= 0 {
		panic(fmt.Errorf("timers: %s must be positive, got %s", name, value))
	}
}

func requirePositiveInt(name string, value int) {
	if value <= 0 {
		panic(fmt.Errorf("timers: %s must be positive, got %d", name, value))
	}
}

func requireOpenDurationRange(name string, value, lower, upper time.Duration) {
	if value <= lower || value >= upper {
		panic(fmt.Errorf("timers: %s=%s must be greater than %s and less than %s", name, value, lower, upper))
	}
}

// ── Retransmission defaults ─────────────────────────────────────────────

const (
	NASMaxRetransmit = 4
	EPSMaxRetransmit = 4
)
