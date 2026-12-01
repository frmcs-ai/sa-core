// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package n3iwf is the MMT Studio Core N3IWF — the Non-3GPP
// InterWorking Function (TS 23.501 §4.2.8.2, TS 24.502) that lets an
// untrusted non-3GPP UE reach the 5G core over an IPsec/IKEv2 tunnel.
//
// Protocol stack (bottom-up):
//
//   - NWu — IKEv2 (RFC 7296) on UDP/500 + NAT-T on UDP/4500, carrying
//     EAP-5G (TS 24.502 §7.3) so the UE authenticates to the AMF via
//     NAS-over-EAP. On success an IPsec child SA (ESP, RFC 4303) is
//     set up and the UE is handed an inner IP (TS 24.502 §7.3.2.2).
//     Implemented in ikev2/, eap5g/, esp/, ipool/, handler/.
//   - N2 — NGAP (TS 38.413) over SCTP to the AMF: NG Setup on bring-up
//     then per-UE Initial UE Message / Downlink NAS relay. n2/.
//   - N3 — GTP-U (TS 29.281) on UDP/2152 toward the UPF; each UE PDU
//     session is an ESP↔GTP-U bridge in the user-plane registry.
//     gtpu/, userplane/.
//
// The top-level files here (app.go, transport.go) assemble those
// packages into a runnable NF: the NWu UDP transport, the optional
// N2/AMF bridge, and the probe/metrics HTTP surface, driven by
// platform/lifecycle.
//
// # State posture — Pattern A (stateful-by-nature)
//
// Unlike the SBI control-plane NFs, the N3IWF holds live
// cryptographic state — IKE/IPsec Security Associations and per-UE
// ESP↔GTP-U bridges — in pod-local memory (ctx.Manager), persisted
// nowhere. This is the same statelessness boundary the UPF uses
// (nf/upf/DESIGN.md §4): the SA is a live keyed tunnel that cannot be
// migrated to a peer mid-flight, so on restart the N3IWF comes up
// empty and UEs re-run IKE_AUTH. There is deliberately no UDSF or
// Postgres wiring in this NF.
package n3iwf
