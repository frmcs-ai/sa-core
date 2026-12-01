// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package smf is the MMT Studio Core SMF — the Session Management
// Function (TS 23.501 §6.2.2, TS 29.502).
//
// Slice-1 surface: the AMF-facing SM-context path of Nsmf_PDUSession
// (TS 29.502 §5.2.2.2 Create, §5.2.2.3 Update, §5.2.2.4 Release),
// driving the non-roaming PDU session establishment flow of
// TS 23.502 §4.3.2.2.1 over 3GPP access, PDU session type IPv4:
//
//   - SM policy association with the PCF (Npcf_SMPolicyControl,
//     TS 29.512 §4.2.2.2) for Session-AMBR + authorized default QoS,
//     plus dynamic PCC rules bound to dedicated QoS flows
//     (TS 23.503 §6.1.3.2.4): QFI 2..63 allocation persisted in the
//     SM context, NAS QoS rules / QoS flow descriptions IEs
//     (TS 24.501 §9.11.4.13/§9.11.4.12) under T3591, and N4 per-flow
//     PDR/QER pairs with SDF filters + QFI.
//   - UE IPv4 allocation from a Postgres-backed ledger
//     (TS 23.501 §5.8.2.2) — race-safe across replicas.
//   - N4/PFCP toward the UPF (TS 29.244): association at Start,
//     session establishment with UPF-chosen N3 F-TEID, downlink
//     activation after the AN answers, deletion at release.
//   - N1 (PDU Session Establishment Accept, TS 24.501 §8.3.2) and
//     N2 (PDU Session Resource Setup Request Transfer, TS 38.413
//     §9.3.4.1) delivered to the AMF via Namf_Communication
//     N1N2MessageTransfer (TS 29.518 §5.2.2.3.1).
//
// Home-routed roaming (/pdu-sessions), EPS interworking, I-SMF,
// Nsmf_EventExposure, and the N2 leg of dedicated QoS flows (NGAP PDU
// Session Resource Modify toward the gNB — dedicated flows are not
// yet advertised to the RAN) are later slices.
//
// # State posture
//
// Zero authoritative in-memory state. The SM context — UE IP, CP/UP
// SEIDs, N3 tunnel, SM policy id, UP connection state, dedicated
// QoS-flow map (rule → QFI + N4 IDs) — lives in
// UDSF (realm=smf, storage=sm-contexts); the IP ledger lives in
// Postgres. Any SMF replica can Update or Release a session created
// by a killed peer: the Phase-3 hinge pattern rolled forward
// (implementation-plan Phase 4). The UPF holds the session's UP
// state by design — its statelessness boundary is N4, and the SMF
// can re-drive N4 from the UDSF record.
package smf
