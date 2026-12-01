// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package ausf is the 3GPP Authentication Server Function NF.
//
// Phase-1 surface: Nausf_UEAuthentication per TS 29.509 §5.1 +
// TS 33.501 §6.1.3 (5G-AKA only; EAP-AKA' and EAP-TLS deferred).
//
// 5G-AKA flow this NF executes (TS 33.501 §6.1.3.2.0):
//
//	┌───────────┐   1. /ue-authentications (POST, SUPI+SnName)
//	│   AMF     │ ────────────────────────────────►   ┌────────┐
//	│  (SEAF)   │ ◄──────────────────────────────────  │  AUSF  │
//	└───────────┘   3. UEAuthCtx{ RAND, AUTN, HXRES* } │        │
//	                                                   │ (this) │
//	                  2. GenerateAuthData → AV         │        │
//	                                                   │        │
//	                       ┌────────┐  ◄──────────────┤        │
//	                       │  UDM   │                  │        │
//	                       └────────┘  ─────────────►│        │
//	                                                   │        │
//	┌───────────┐   4. PUT /5g-aka-confirmation(RES*)  │        │
//	│   AMF     │ ────────────────────────────────►   │        │
//	│  (SEAF)   │ ◄──────────────────────────────────  │        │
//	└───────────┘   5. ConfirmationDataResponse        └────────┘
//	                   { AUTHENTICATION_SUCCESS,
//	                     KSEAF, SUPI }
//
// AUSF state between (3) and (4) — the AuthCtx — lives in UDSF via
// platform/state with TTL = 30 s, so a pod restart or replica
// failover doesn't lose in-flight authentications. The TTL is the
// structural timeout: after 30 s the record expires and any late
// RES* gets a 404. No FSM library is needed for this two-step flow;
// the spec defines exactly two transitions and an implicit timeout.
//
// The AUSF is identity-agnostic: it forwards supiOrSuci (SUPI or SUCI)
// verbatim to the UDM, whose SIDF de-conceals a SUCI (TS 33.501
// §6.12.2). On a sync failure it forwards the UE's ResynchronizationInfo
// (RAND + AUTS) to the UDM, which recovers SQN_MS and re-mints
// (TS 33.102 §6.3.5).
//
// Simplifications:
//   - EAP-AKA' and EAP-TLS auth methods are rejected (501); 5G-AKA only.
package ausf
