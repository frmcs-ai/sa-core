<!-- Copyright (c) 2026 MakeMyTechnology. All rights reserved. -->

# N3IWF — Design Document

The Non-3GPP InterWorking Function (TS 23.501 §4.2.8.2, TS 24.502)
lets an **untrusted** non-3GPP UE reach the 5G core over an
IKEv2/IPsec tunnel. It is, alongside the UPF, one of the two
**stateful-by-nature** NFs: it terminates live keyed security
associations that cannot be migrated mid-flight.

## 1. Protocol stack (one process)

```
        untrusted non-3GPP UE
                 │  NWu: IKEv2 (RFC 7296) UDP/500 + NAT-T UDP/4500
                 │       carrying EAP-5G (TS 24.502 §7.3)
  ┌──────────────▼──────────────────────────────────────┐
  │  transport.go   NWu UDP demux (IKE vs ESP-in-UDP)    │
  │  ikev2/         IKE_SA_INIT, IKE_AUTH, CREATE_CHILD  │
  │  eap5g/         EAP-5G encw of NAS (5G-Start/NAS)    │
  │  esp/           ESP (RFC 4303) child-SA crypto       │
  │  ipool/         UE inner-IP pool (CP CFG_REPLY)      │
  │  ctx/           pod-local SA + UE context store      │
  │  handler/       the IKE state machine + dispatch     │
  └───────┬───────────────────────────────┬─────────────┘
          │ N2: NGAP/SCTP (TS 38.413)      │ N3: GTP-U UDP/2152
          │  to the AMF                    │  to the UPF (TS 29.281)
  ┌───────▼────────┐              ┌────────▼───────────┐
  │  n2/ Manager    │              │  gtpu/ + userplane/ │
  │  NG Setup +     │              │  per-UE ESP↔GTP-U   │
  │  NAS relay      │              │  bridge registry    │
  └────────────────┘              └────────────────────┘
```

- **NWu (south).** `transport.go` binds UDP/500 (IKE) and UDP/4500
  (NAT-T, RFC 7296 §3.1); on 4500 it demuxes IKE (leading 4 zero
  octets) from ESP-in-UDP (non-zero SPI, RFC 4303 §2). The `handler`
  runs the IKE state machine: IKE_SA_INIT → IKE_AUTH (EAP-5G carrying
  the UE's NAS registration) → CREATE_CHILD_SA, then hands the UE an
  inner IP (TS 24.502 §7.3.2.2).
- **N2 (north).** `n2.Manager` dials the AMF over SCTP, runs NG Setup
  (TS 38.413 §9.2.6.1) on bring-up, and relays NAS between the UE's
  EAP-5G envelope and the AMF. Configured via `N3IWF_AMF_ADDR`; empty
  runs the N3IWF IKE-only.
- **N3 (user plane).** Each UE PDU session is an ESP↔GTP-U bridge in
  `userplane.Registry`; `gtpu` encaps toward the UPF on UDP/2152.

## 2. Statelessness — Pattern A

The N3IWF persists **nothing**. IKE/IPsec SAs, negotiated keys, and
the per-UE ESP↔GTP-U bridges live only in pod-local memory
(`ctx.Manager`, the process-wide `ctx.Default`). This is the same
boundary the UPF uses (nf/upf/DESIGN.md §4): an SA is a live keyed
tunnel bound to this pod's sockets — it cannot be checkpointed to
UDSF and resumed on a peer without the UE re-running the Diffie-Hellman
exchange. So the deployment is **1 replica, `strategy: Recreate`**; on
restart the N3IWF comes up empty and UEs re-run IKE_AUTH. There is
deliberately no UDSF or Postgres wiring in this NF.

The north-star test `TestApp_LiveIKESAInit_EndToEnd` proves the
assembled NF actually serves IKE: it drives a real IKE_SA_INIT
datagram through the bound socket and asserts a well-formed
IKE_SA_INIT response (non-zero responder SPI, RFC 7296 §3.1) plus the
resulting live SA in `ctx.Default`.

## 3. Assembly

`app.go` wires the packages above into a `platform/lifecycle`-managed
NF: the NWu UDP transport (one lifecycle component), the optional
N2/AMF bridge (dialed at construction; a bad NG Setup config is a
startup error, a merely-unreachable AMF only warns), and the
probe/metrics HTTP surface. `N3IWF_IP` is the advertised IDr identity
(the external VIP/FQDN); `N3IWF_BIND_IP` is the local bind (all
interfaces in K8s, since the VIP is delivered by the LoadBalancer).

## 4. Deploy

`deploy/k8s/base/n3iwf/` — a Deployment (replicas 1, Recreate), a
MetalLB LoadBalancer exposing NWu UDP/500 + UDP/4500 to untrusted UEs
(`externalTrafficPolicy: Local` to preserve the UE source IP for
NAT-T), and a ClusterIP for N3 GTP-U + metrics. Built from the shared
`deploy/docker/Dockerfile` (`--build-arg NF=n3iwf`, pure-Go static).
