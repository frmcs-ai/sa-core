# n2lb — opt-in N2 SCTP front door

**Do not deploy this by default.** It was removed from
`deploy/k8s/base/kustomization.yaml` deliberately. N2 does not need a
load balancer, and using one as the default is a net negative at scale.

Read `docs/N2-SCALING-ARCHITECTURE.md` for the full argument. The short
version:

- **Inside an AMF set** every replica shares region+set and reads any
  UE's context from UDSF, so all members are interchangeable. A plain
  `LoadBalancer` Service is always the correct answer — there is no
  per-UE decision for a smart middlebox to make.
- **Across AMF sets** the *gNB* selects, on the served-GUAMI list and
  Relative AMF Capacity each AMF advertises in NG Setup (TS 23.501
  §6.3.5), refreshed by AMF Configuration Update. NAS Reroute
  (TS 38.413 §8.6.3) corrects a wrong choice.

3GPP has no LB on N2. It is a direct gNB↔AMF reference point.

## Why it is actively harmful as a default

| | Direct (default) | Through an SCTP relay |
|---|---|---|
| SCTP associations | G × A | **2 × G × A** — one leg each side |
| NGAP messages | kernel-routed | copied through relay userspace |
| Multi-homing (RFC 4960 §5.1.2) | gNB↔AMF end to end | terminated at the relay; the gNB's paths protect the *relay*, not the AMF |
| Failure domain | one AMF | **all of N2** |
| Source IP | real | rewritten unless the relay is transparent |

Associations scale with **gNBs, not UEs**, which is why the direct mesh
is comfortable: 10M UEs at ~2000/gNB ≈ 5000 gNBs; against 32 AMFs that
is ~160k associations, ~5k per AMF. The relay makes it 320k and adds a
throughput ceiling on every NGAP message.

## When it IS still the right answer

Narrow, real cases — all of them interop or transitional, none of them
about scale:

1. **A gNB that can only be configured with one AMF address.** Some
   third-party RAN configs take a single N2 peer and cannot be given a
   set list. The relay is a shim so that gNB still reaches the set.
2. **Migration windows.** Re-addressing a live RAN estate takes change
   windows; the relay holds the old address stable while gNBs are
   re-pointed at real per-set addresses.
3. **An N2 address you do not control** (a fixed peering address in a
   partner's IP plan) that must fan out to a set behind it.

If your reason is not on this list, you probably want the direct
architecture instead.

## What it is not

Not a security edge. If you need N2 IPsec/SEG termination, that is a
separate function — do not conflate it with load balancing.

## Deploying it anyway

```bash
kubectl apply -k deploy/k8s/interop/n2lb
```

It runs as a DaemonSet on nodes labelled `frmcs.io/n2-entry`, so entry
capacity scales by labelling nodes rather than by AMF pod placement.
Harmless if no node carries the label — the DaemonSet schedules
nowhere. Point the affected gNBs at the labelled nodes' addresses; every
other gNB should keep talking to the AMF set's Service directly.

The implementation itself is sound (multi-homed `sctp_bindx`/
`connectx`, netpoll, pooled buffers, stream-id preserving, real-SCTP
health probes) — see `nf/n2lb/ARCHITECTURE.md`. This README is about
*when* to use it, not whether it works.
