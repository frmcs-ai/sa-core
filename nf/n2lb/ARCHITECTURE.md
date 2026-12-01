# n2lb — statefulness, multi-pod, multi-cluster

> **STATUS: opt-in interop shim, NOT part of the default deployment.**
> Removed from `deploy/k8s/base/kustomization.yaml`; lives at
> `deploy/k8s/interop/n2lb`. N2 needs no load balancer — inside an AMF
> set every replica is interchangeable, and across sets the gNB does
> the selecting, with NAS Reroute correcting misses. See
> `docs/N2-SCALING-ARCHITECTURE.md` for the argument and
> `deploy/k8s/interop/n2lb/README.md` for the narrow cases where this
> component is still the right answer.
>
> The analysis below is what led to that decision — it is retained
> because it is the evidence, and because it is what you need if you
> are one of those narrow cases.

Written after the scale audit. The uncomfortable conclusion first.

## n2lb is STATEFUL, and it cannot be made stateless

n2lb terminates the gNB association and originates a second one to the
AMF. The state that binds those two halves is a pair of **kernel SCTP
TCBs** (verification tags, TSNs, stream state, path state) plus our
mapping between them. Kernel TCBs cannot be serialised, replicated, or
migrated. Therefore:

> **If an n2lb pod dies, every gNB association through it dies with it.**
> Each affected gNB must re-establish NG, and the AMF tears down the
> NG-AP context for those RAN nodes.

That is the honest blast radius: `associations_per_pod = total / n_pods`.
It is not "a bit of state we could externalise later" — it is the
inherent cost of being a proxy. Any claim that n2lb is stateless would be
false.

## Why a *truly* stateless SCTP L4 balancer is not achievable

The obvious fix — don't terminate, just forward packets (Maglev/Katran
style, consistent-hash + DSR, no per-flow state) — does not survive
SCTP's own semantics:

1. **Multi-homing breaks 5-tuple and source-IP hashing.** An N2
   association deliberately spans several source addresses (TS 38.412 §7,
   RFC 4960 §5.1.2). Packets belonging to *one* association arrive from
   *different* source IPs. Any stateless hash over the packet header
   therefore sprays one association across several AMFs. The very
   property we added in the audit fix is what forbids stateless L4
   hashing.
2. **The only association-stable key is the verification tag**, and the
   vtag is (a) direction-specific and (b) learned only by observing the
   INIT/INIT-ACK exchange. Observing a handshake to learn a key *is*
   state — you have merely moved the session table, not removed it.
3. **Anything payload-derived (Global RAN Node ID) requires NGAP
   parsing** and is absent from most packets, so it cannot key a
   per-packet forwarding decision.

A distributed session table (shared store or consistent-hash ring over
vtags) is possible, but it is a stateful design wearing a stateless
costume, and it adds a lookup to every packet.

**Conclusion: at L4, SCTP load balancing is stateful. The question is
where the state lives and how small its blast radius is.**

## The 3GPP-native answer: the AMF Set — no LB in the path at all

The spec already solved this, and not with a load balancer:

- The RAN is configured with (or discovers) **multiple AMF endpoints of
  an AMF Set** and holds NG associations to several of them
  (TS 23.501 §5.21.1).
- A UE's NAS is routed to the owning AMF by **GUAMI / 5G-S-TMSI**, not
  by transport.
- UE context is **shared**, so any AMF in the set can serve any UE.
- On AMF failure the gNB simply uses another association in the set; the
  new AMF loads context from shared storage.

This is genuinely stateless *at the network level*: no shared middlebox,
no session table, no blast radius beyond the failed AMF itself. It also
scales to 10M–100M by construction, because adding capacity means adding
AMFs and endpoints — there is no single tier every association must
traverse.

**What mmt-5gc already has:** an AMF set with etcd-leased distinct GUAMI
pointers, and UE context in UDSF (`state.GetRecord("amf","ue-ctx",…)`) —
so any AMF instance can already load any UE's context. Those are the two
hard prerequisites and they exist.

**What is missing:** NAS **Reroute / AMF Reallocation** (TS 38.413 §8.6 —
`INITIAL UE MESSAGE` → `REROUTE NAS REQUEST`). Without it the gNB cannot
be told "this UE belongs to another AMF in the set", so GUAMI-based
routing is not closed end to end. This is the single highest-value item
for LB-free scaling and it is **not implemented**.

## So where does n2lb belong?

As an **optional entry aggregator**, not as the scaling strategy:

- **Useful when** the RAN cannot be configured with N AMF endpoints
  (legacy/vendor constraints), when you want a stable N2 address
  independent of AMF placement, or — as here — when a *test* rig must
  offer a large association storm from a small number of addresses.
- **Not the answer for 10M–100M.** Every association it fronts is a
  liability it owns.

## Multi-pod: shared-nothing, not stateless

The DaemonSet is **shared-nothing**: pods hold disjoint associations,
share no session table, and coordinate only by agreeing on the backend
hash ring (which is why `NewPool` sorts — every instance must compute the
same ring, or a gNB reconnecting via a different LB node lands on a
different AMF).

Scaling out therefore buys two things — capacity, and *smaller blast
radius per failure*:

| LB pods | associations/pod (1M RAN) | lost per pod failure |
|---|---|---|
| 10  | 100,000 | 10% |
| 100 | 10,000  | 1%  |
| 1000| 1,000   | 0.1%|

Blast radius is the real reason to run many small front doors rather than
a few large ones.

**Graceful drain (not yet implemented):** on SIGTERM n2lb should stop
accepting, keep relaying existing associations, and let the RAN migrate
on its own schedule — instead of dropping everything at once. Since TCBs
cannot migrate, drain is the *only* lever, and it needs a
`terminationGracePeriodSeconds` far longer than the default 30s.

## Multi-cluster

Two workable shapes:

1. **Independent N2 regions (preferred).** Each cluster is its own AMF
   Set with its own GUAMI region; gNBs home to endpoints in ≥2 clusters.
   No cross-cluster SCTP, no shared LB. Failure of a cluster costs the
   associations homed there, and the RAN re-homes.
2. **Cross-cluster context sharing** — required only if a UE must be
   served by a *different* cluster than the one holding its context. That
   makes **UDSF replication the gate**, not the LB: cross-region UE
   context reads sit on the registration path, so replication lag becomes
   registration latency. Prefer (1) and pin a UE's cluster by GUAMI.

Anycast for the N2 address across clusters is attractive but must be
treated carefully: a route change mid-association re-points packets at a
different node with no TCB, which resets the association. Anycast is
acceptable for *placing new* associations, not for keeping existing ones.

## Recommendation

1. **Ship NAS Reroute (TS 38.413 §8.6)** and treat the AMF Set as the
   primary scaling path. That is the stateless answer, and it is the one
   3GPP intends.
2. Keep n2lb as an entry aggregator for constrained RANs and for the test
   rig; run **many small** instances for blast radius.
3. Add graceful drain + a long termination grace period before any
   production use.
4. Multi-cluster by GUAMI region, with UDSF replication only where a UE
   genuinely must cross regions.
