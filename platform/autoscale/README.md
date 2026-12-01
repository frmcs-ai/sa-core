# Policy-bounded autoscaling

Turns per-NF saturation into scaling decisions that are **bounded**,
**explainable**, and — the part that matters most — **willing to refuse**.

## Why not just an HPA

`deploy/k8s/overlays/ha-multinode/hpa.yaml` scales the AMF on CPU at
70%. At the 10,000-UE rung the AMF's CPU was **idle** while
registrations failed, because the binding resource was its UDSF
connection pool. That HPA would have done nothing. And had CPU been
high, it would have added replicas that each opened more connections to
the same saturated store — deepening the queue rather than draining it.

So the input here is not CPU, and not even a bare saturation ratio. It
is saturation **plus the name of the binding resource**, because the
right action depends entirely on what is running out:

| binding | replicas help? |
|---|---|
| `nas-dispatch`, `gmm-latency`, `ngap-associations` | yes — the set shares the work out |
| `udsf-pool` | **no — they make it worse** |
| `goroutines` | no — that is usually a leak, not load |

An autoscaler that cannot tell these apart is not safe on a core
network. This one refuses rather than guesses, and says why.

## The bounds

| bound | enforced by | example |
|---|---|---|
| count | `Min` / `Max` | 3..8 replicas |
| **protocol** | `HardMax` | an AMF set holds ≤ **64** members — the AMF Pointer is 6 bits (TS 23.003 §2.10.1) |
| rate | `StepUp` / `StepDown`, cooldowns | +2/−1, 3 min up / 15 min down |
| sustain | `SustainWindow` | 90 s, every sample agreeing |
| judgement | per-resource `Rules` | refuse, escalate, or scale |

`HardMax` is kept separate from `Max` on purpose. An operator can raise
`Max`; nobody can raise the pointer space. A refusal at the hard bound
is marked `hard: true` and suggests **adding a set**, not a bigger one —
otherwise someone spends an outage hunting for a config knob that
cannot exist.

## Two rules worth stating on their own

**Refuse to scale up when a shared downstream is binding.** This is the
10K failure, encoded. The refusal carries a `Suggest` — "scale or shard
the UDSF" — because *refused* alone is not actionable.

**Refuse to scale down while work is queued.** Utilisation can fall
because requests are *blocked*, not because the NF is idle: a request
parked waiting for a connection is not using one. Scaling down on that
reading removes capacity from something already stuck. Queued work is a
veto on shrinking, regardless of how low utilisation looks.

## Advisory by default

`ModeAdvisory` evaluates, reports, and changes nothing. That is the
default and it is deliberate: nobody hands replica control of a core
network to a new component on day one.

Advisory mode is not a placebo — it is how the policy earns enforce.
Run it for a week against real load and read:

```
mmt_autoscale_desired_replicas{target="amf"}   # what it would set
mmt_autoscale_current_replicas{target="amf"}   # what is deployed
mmt_autoscale_decisions_total{direction=...}   # how often, which way
mmt_autoscale_refusals_total{binding=...,hard=...}
```

The gap between desired and current *is* the recommendation. And a
rising `refusals_total` is the more valuable signal: it means load
wanted capacity that replicas cannot provide, which is a real capacity
problem pointing somewhere else.

## Operator view

```bash
curl -s localhost:8081/autoscale
curl -s localhost:8081/autoscale?format=json
```

Shows the policy in force and the last decision **including refusals**,
so "why is this not scaling?" is one command, not a dashboard hunt.

## Enabling it on the AMF

```
AMF_AUTOSCALE=advisory      # off (default) | advisory | enforce
AMF_AUTOSCALE_MIN=3
AMF_AUTOSCALE_MAX=8         # capped at 64 with a warning
AMF_AUTOSCALE_INTERVAL=15s
AMF_REPLICAS=3              # the set's size, for the advisory baseline
```

**`enforce` currently fails fast on the AMF, on purpose.** Applying a
decision means an in-cluster API client and a ServiceAccount with patch
rights on scale subresources — a deployment decision, not a library
one. Silently degrading `enforce` to advisory would leave an operator
believing their core scales itself when it does not, so it refuses to
start instead. Until an actuator is wired, drive scaling externally
from `mmt_autoscale_desired_replicas` (a Prometheus Adapter plus an
External-metric HPA is the shortest path).

## Testing

The governor is a **pure function** of (samples, policy, state, now) —
no clock reads, no cluster calls. Every rule above is covered without a
Kubernetes cluster, which matters because these rules encode failure
modes that are inconvenient to reproduce live. `Decision` records its
inputs, so any decision is reproducible from what was logged.
