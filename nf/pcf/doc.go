// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package pcf is the MMT Studio Core PCF — the Policy Control
// Function (TS 23.501 §6.2.4, TS 29.512).
//
// Npcf_SMPolicyControl surface: Create + Update + Delete
// (TS 29.512 §4.2.2.2, §4.2.4, §4.2.5) plus UpdateNotify (§4.2.3).
// The SMF establishes an SM Policy Association at PDU session setup;
// the PCF answers with the policy decision (session rules: authorized
// Session-AMBR + default QoS) evaluated from an operator-authored
// YAML policy overlaid with UDR operator SM policy data, and
// terminates the association at session release. An AF app-session
// event on Npcf_PolicyAuthorization (TS 29.514) that session-binds to
// an association (TS 29.513 §6.2 — SUPI + DNN/S-NSSAI when provided)
// re-derives the decision and, when it changed, POSTs UpdateNotify to
// the SMF's registered "{notificationUri}/update" (TS 29.512
// §4.2.3.2). Dynamic PCC rules are real: media subcomponents carrying
// flow descriptions (TS 29.514 §5.6.2.8) and static YAML rules are
// projected into the decision's pccRules/qosDecs maps (TS 29.512
// §5.6.2.6/§5.6.2.8), with removal signalled as NULL map entries
// (§4.2.6.2.2). Future slices: AM policy (TS 29.507), the TS 29.513
// media-type QoS negotiation (the media-type → 5QI mapping is a fixed
// table today), qosChars / usage-monitoring / traffic-control
// decisions, and flow descriptions from the shipped nf/af (it sends
// bandwidth-only media components).
//
// # State posture
//
// Zero authoritative in-memory state. Each SM Policy Association is
// persisted to UDSF (realm=pcf, storage=sm-policies) at Create and
// deleted at Delete — alongside a per-SUPI session-binding index
// (storage=sm-policy-bindings) that lets an AF app-session find the
// association and a per-SUPI app-session index
// (storage=app-session-index) that lets PCC-rule derivation enumerate
// the UE's app sessions — so any PCF replica can serve the Update,
// Delete or an AF-triggered re-evaluation for an association created
// by a killed peer — the same Phase-3 hinge pattern as the AMF.
//
// The policy YAML itself is deployment configuration (mounted
// ConfigMap), not state: reloading it is a rollout, not a failover.
// The PCF also serves Npcf_UEPolicyControl (TS 29.525) — the UE
// policy (URSP) association Create/Update/Delete, UDSF realm=pcf
// storage=ue-policies.
package pcf
