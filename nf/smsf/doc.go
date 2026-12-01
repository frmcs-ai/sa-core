// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package smsf is the MMT Studio Core SMSF — the Short Message Service
// Function (TS 23.540, TS 29.540).
//
// Status: **live (slice 1)** — Nsmsf_SMService Activate / Deactivate /
// UplinkSMS (TS 29.540 §5.2.2) are implemented in internal/server and
// wired through app.go. app_test.go exercises the full UE-context
// lifecycle including replica failover.
//
// # Surface
//
//   - Nsmsf_SMService Activate (TS 29.540 §5.2.2.2) — the AMF PUTs the
//     UE Context for SMS to activate the service. **Implemented.**
//   - Nsmsf_SMService Deactivate (§5.2.2.3) — DELETE the UE Context.
//     **Implemented.**
//   - Nsmsf_SMService UplinkSMS (§5.2.2.4) — the sendsms custom
//     operation. The MO relay payload is decoded through the NAS-SMS
//     stack (RP-DATA → SMS-SUBMIT → TP-User-Data, TS 24.011 §8.2 /
//     TS 23.040 §9.2.2.2, GSM7/8bit/UCS2) in internal/nassms to extract
//     the destination MSISDN + text; the delivered message is stored in
//     UDSF (storage=sms-log). **Implemented.**
//   - MT-SMS delivery (send-mt-sms), the CP-layer ACK/ERROR
//     generation, and UDM registration are later slices.
//
// # State posture
//
// The UE SM context lives in UDSF (realm=smsf, storage=sm-contexts)
// keyed by SUPI, so any SMSF replica can serve the Deactivate /
// UplinkSMS for a context a killed peer activated (the Phase-3 hinge
// pattern).
package smsf
