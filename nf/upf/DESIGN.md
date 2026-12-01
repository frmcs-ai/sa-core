<!-- Copyright (c) 2026 MakeMyTechnology. All rights reserved. -->

# UPF — Design Document

The User Plane Function is the one **stateful-by-nature** NF in the core.
It terminates N3 (GTP-U from the gNB), N6 (the data network), and N4
(PFCP from the SMF), and forwards user-plane packets according to the
PDR/FAR/QER/URR rules the SMF installs. Its statelessness boundary is
**Pattern A** (see [docs/stateless-architecture.md](../../docs/stateless-architecture.md)
§7): the UPF holds all session state in fast-path memory and persists
nothing — on restart it comes up empty and the (stateless) SMF
re-establishes every session over N4. The control plane stays fungible;
the UPF is the deliberate exception.

## 1. Two planes, one process

```
  ┌──────────────── control plane (Go) ─────────────────┐
  │  pfcp/        PFCP (N4) server — TS 29.244 §7        │
  │  cgo_bridge*  the Go↔C boundary (rule install/remove)│
  │  net_setup    TUN / DPDK port + IP attach            │
  │  modify_batch batched Session-Modification apply     │
  └───────────────────────┬─────────────────────────────┘
                           │ cgo (libupf_dp.so)
  ┌───────────────────────▼───────── data plane (C) ────┐
  │  upf_session_table  rte_hash session/PDR/FAR/QER/URR │
  │  upf_classifier     PDI match → PDR (precedence)     │
  │  upf_sdf_parser     SDF filter (5-tuple) compile     │
  │  upf_gtpu           GTP-U encap/decap (N3, TS 29.281)│
  │  upf_qos_meter      QER rate limiting (srTCM/trTCM)  │
  │  upf_report         URR usage reports + DLDR triggers│
  │  upf_slice          per-S-NSSAI counters/isolation   │
  │  upf_dpi            application detection (PFD)       │
  │  upf_ptp            (g)PTP timestamping for TSC/TSN   │
  │  upf_pkt_io[_dpdk]  RX/TX — socket mode or DPDK PMD   │
  └──────────────────────────────────────────────────────┘
```

- **Control plane (Go).** `pfcp/` is the N4 PFCP server: association
  (§7.4), heartbeat (§7.4.2), node report (§7.4.5), PFD management
  (§7.4.3), and the per-session Establishment / Modification / Deletion
  (§7.5). `cgo_bridge*.go` translates the installed rules into calls on
  the C dataplane's `upf_dp_api`. `pfcp/nwtt.go` hosts the **NW-TT**
  (network-side TSN translator, TS 23.501 §5.28) — DS-TT port
  allocation, PMIC/UMIC (TS 24.539) port/node management, and (g)PTP
  time distribution via `edge/tsn/{gptp,ttmgmt}`.
- **Data plane (C, `dataplane/`).** A shared library (`libupf_dp.so`)
  linked against DPDK. The session table is an `rte_hash` keyed by TEID
  (uplink) and UE-IP (downlink); each session carries its PDRs/FARs/
  QERs/URRs. Packet I/O runs in one of two modes (below). The C side is
  byte-for-byte the vendored dataplane; the Go control plane adds the
  UP-allocated N3 F-TEID on `CH=1` (TS 29.244 §7.5.3 Created PDR), which
  the SMF's N4 client expects.

## 2. Packet I/O modes

`upf_pkt_io.c` (socket) and `upf_pkt_io_dpdk.c` (PMD) implement one
interface:

| Mode | RX/TX | Needs | Used by |
|------|-------|-------|---------|
| **socket** | AF_PACKET / TUN | no hugepages, no root for EAL init | dev + the cgo e2e tests (`--no-huge`) |
| **DPDK PMD** | poll-mode driver, hugepages, `NET_ADMIN`/`IPC_LOCK` | hugepages, SR-IOV/Multus | production pod |

The EAL always initialises (drivers from `UPF_DPDK_DRIVER_DIR`); only
the port binding + IP attach differ. The build-tagged e2e tests run the
real EAL + session table in socket mode without root.

## 3. Per-session rule model (TS 29.244 §7.5 / §8.2)

The SMF installs, per PDU session:

- **PDR** (Packet Detection Rule, §8.2.4) — a PDI (source interface +
  F-TEID or UE-IP + optional SDF filter) at a precedence, pointing at a
  FAR (+ optional QER/URR). `upf_classifier` picks the highest-precedence
  matching PDR.
- **FAR** (Forwarding Action Rule, §8.2.26) — forward/drop/buffer +
  outer-header creation (GTP-U encap for downlink, §8.2.56) or removal
  (uplink, §8.2.64).
- **QER** (QoS Enforcement Rule, §8.2.40) — MBR/GBR rate limiting in
  `upf_qos_meter`.
- **URR** (Usage Reporting Rule, §8.2.39) — volume/time thresholds;
  `upf_report` emits Usage Reports and the Downlink Data Notification
  (DLDR) trigger.

## 4. Statelessness (Pattern A)

The UPF persists **nothing**: PDR/FAR/QER/URR, meters, counters, and the
`rte_hash` session table live only in fast-path memory. This is correct
because the N4 interface is the recovery boundary — a restarted UPF
reports its recovery timestamp; the SMF (whose SM context lives in UDSF)
detects it and re-establishes every session. The north-star test
`TestSMF_Failover_RealUPF` proves the complementary direction: killing
an SMF pod and re-driving the *same* live UPF session from a peer SMF
(UDSF-held SM context) leaves the UPF session count 0→1→1→0.

## 5. ULCL / N9 support — what works, what is gated

The SMF inserts Uplink Classifiers (TS 23.501 §5.6.4.2, TS 29.244
§5.17.2) by making the anchor UPF a collapsed ULCL+PSA1 (§5.17.2
NOTE 2) and establishing a second PFCP session on a per-DNAI local UPF
(PSA2). Layer-by-layer honesty:

**PFCP layer (Go) — fully supported** (`handler_ulcl_test.go`):
- Create PDR with `CH=1` inside Session *Modification* allocates a
  second tunnel endpoint (the anchor's N9) for an existing session and
  returns it in the §7.5.5 Created PDR — same allocator as
  establishment.
- The N9 TEID is registered as a `teid_hash` demux key alongside the
  N3 TEID — two tunnels into one session is the same mechanism as two
  sessions with distinct TEIDs.
- FAR Outer Header Creation (§8.2.56) toward an **arbitrary GTP-U
  peer** — including another UPF's N9 endpoint — is decoded and handed
  to the dataplane exactly like the gNB tunnel (`upf_far_t.ohc_*`).

**C fast path (socket backend, `upf_pkt_io.c`) — both former gaps
are closed** and proven with real packets end-to-end by
`nf/smf/internal/n4/e2e_upf_ulcl_test.go` (build tag `upf_e2e`):

1. **UL FAR Outer Header Creation is applied.** When the matched UL
   FAR carries `ohc_type==1`, `process_ul_packet` GTP-U-encapsulates
   toward the FAR's peer (the local PSA2's N9 endpoint) instead of
   writing to TUN — the §8.2.56 rule-driven path, checked before the
   UE-to-UE hairpin heuristic. The flow's QFI from the N3 ingress
   PDU Session Container is preserved across N9 (TS 38.415 §5.5.2.1)
   so PSA2 classifies the same QoS flow. Packets stay inside the 5GS,
   so NW-TT PTP egress processing (§5.27.1.2.2) is deliberately
   skipped on this leg.
2. **GTP-U ingress dispatches on a per-demux-key direction flag.**
   `teid_map_entry_t.direction` records the owning PDR's PDI Source
   Interface (§8.2.10) at registration: ACCESS → UL(0), CORE → DL(1).
   The flag flows CP→UP through `RegisterTEID(..., direction)` (Go
   ManagerHook → UPFBridge → `upf_dp_register_teid`). N9 ingress on a
   CORE-source key (the PSA2→ULCL return leg) runs the DL pipeline —
   classify direction=1 matches the CORE-source PDR, and the session
   DL FAR re-encapsulates toward the gNB.

   The PSA2-side pieces work unchanged: its DL leg (TUN → classify →
   FAR with OHC toward the ULCL's N9) is exactly the gNB-tunnel path.

**DPDK PMD backend (`upf_pkt_io_dpdk.c`) — one remaining gap.** The
PMD path stores the direction flag but does not yet run the DL
pipeline from GTP-U ingress; N9 DL ingress is dropped EXPLICITLY
(logged + counted in `ul_dropped`) rather than silently misclassified
as UL. The UL-breakout OHC leg is likewise still socket-only. Until
that lands, deploy ULCL anchors in socket mode.

The two-UPF topology still cannot run inside one `go test` binary
(the C dataplane is a process-wide singleton — one EAL, one TUN, one
GTP-U socket); the `upf_e2e` ULCL test therefore drives ONE real
anchor UPF and emulates the gNB and PSA2 as loopback GTP-U sockets,
asserting both legs move real packets.

## 6. Building & testing the dataplane

```sh
# 1. Build DPDK once (vendored under libs/dpdk-25.11).
# 2. Build the C dataplane:
make -C nf/upf/dataplane DPDK_DIR=$PWD/libs/dpdk-25.11        # → libupf_dp.so

# 3. Run the cgo/DPDK e2e tests (real EAL + session table, socket mode):
export PKG_CONFIG_PATH=$PWD/libs/dpdk-25.11/build/meson-uninstalled
export CGO_ENABLED=1 UPF_DPDK_DRIVER_DIR=$PWD/libs/dpdk-25.11/build/drivers
export UPF_EAL_EXTRA_ARGS="--no-huge --file-prefix=e2e"
go test -tags upf_e2e -run TestN4_SMF_to_UPF     ./nf/smf/internal/n4/   # N4 lifecycle
go test -tags upf_e2e -run TestSMF_Failover_RealUPF ./nf/smf/           # Pattern A failover
```

The `upf_e2e` build tag keeps the default `go test ./...` cgo-free; the
production image is built from `deploy/docker/Dockerfile.upf`.
