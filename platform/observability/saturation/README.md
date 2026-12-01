# Per-NF saturation metrics

Answers one question per NF instance: **how close is it to not keeping
up, and which resource gets there first?**

## Why not just utilisation

Utilisation does not predict failure. The AMF at the 10,000-UE rung had
idle CPU, healthy probes, and failing registrations — because the UDSF
HTTP client held Go's default two idle connections per host, so every
context operation opened a fresh socket and the pod ran out of
ephemeral ports. No CPU graph, request-rate counter or health check
said so; it took a bisect to find.

That failure has a shape, and the shape is measurable: **work queued
waiting for a resource**. It rises while utilisation still looks fine.
So every source here reports three things, not one:

| | meaning | when it moves |
|---|---|---|
| `Used` / `Capacity` | utilisation | late — once the resource is already the bottleneck |
| `Queued` | work waiting for it | **early** — the leading indicator |
| `Bounded` | is there a known ceiling at all | never; it is a statement about what we know |

## The binding source

An NF's saturation is the **maximum** over its sources, never the
average, and the report always names which one produced it:

```
amf  saturation 0.83  [watch]  binding: udsf-pool
```

That is a diagnosis, not a number. Averaging would report 0.35 for the
same instance and hide it. It is the same rule the capacity model in
`scaling/core` uses to decide what to buy — find what binds, name it,
never average it away.

An **unbounded** source cannot bind and contributes no utilisation. If
an NF has no bounded source at all, the report says so explicitly
rather than reporting a confident `0.00 / ok`, because "we don't know
this NF's limit" and "this NF is idle" must not look the same.

## Source types

| constructor | measures | notes |
|---|---|---|
| `NewPoolSource` | outbound HTTP connection pool | wraps the RoundTripper; `Queued` comes from `httptrace` GetConn→GotConn. Also tracks connection **reuse**, whose collapse is the signature of the original defect |
| `NewConcurrencySource` | in-flight work vs a ceiling | `Begin()` returns an end-closure; double-release guarded, since a negative gauge would make a drowning NF look idle |
| `NewQueueSource` | bounded work queue | pass `len(ch)` |
| `NewGoroutineSource` | goroutines vs a ceiling | Go hard-caps OS threads at 10,000 and any blocking syscall parks one; this turns that crash into a gauge |
| `NewLatencySource` | tail latency vs an SLO | queueing shows up in the tail first, so this often moves before any resource gauge |

## Consuming it

**Prometheus** — `NewCollector(reg)` on the NF's metrics registry.
Collected at scrape time, so the numbers are as fresh as the scrape.
The `binding` label carries the diagnosis into the alert:

```
mmt_nf_saturation_ratio{nf="amf",binding="udsf-pool"} 0.83
mmt_nf_resource_queued{nf="amf",resource="udsf-pool",unit="requests"} 12
```

Alert on `mmt_nf_saturation_ratio` and the alert arrives already
naming the cause. Alert on `mmt_nf_resource_queued` and it arrives
*earlier*.

**Operators** — `Handler(reg)` on the probe listener. Plain text by
default, because the caller is usually `kubectl exec … curl` on a pod
without `jq`:

```
curl -s localhost:8081/saturation
curl -s localhost:8081/saturation?format=json
```

**The RAN** — see `nf/amf/saturation.go`. The AMF folds its own
saturation into the Relative AMF Capacity it advertises, so a hot AMF
tells connected gNBs to send it less. This closes the loop that makes
the AMF Set scale without a load balancer
(`docs/N2-SCALING-ARCHITECTURE.md`): the gNB balances on a weight that
now reflects real instance health, within one 10s poll, with no
dependency on NWDAF being deployed.

## What the AMF registers today

| source | ceiling | why |
|---|---|---|
| `udsf-pool` | `MaxConnsPerHost` | the resource that actually bound it at 10K |
| `ngap-associations` | 50,000 (planning figure) | the no-LB N2 architecture rests on associations being cheap; notice if that stops being true |
| `nas-dispatch` | **unbounded** | the AMF does not admission-control NAS, so claiming a ceiling would invent one. Reports depth only |
| `gmm-latency` | 250 ms p99 | internal objective, not a 3GPP timer — the tail needs somewhere to degrade before the UE's own timers expire |
| `goroutines` | 8,000 | margin below the runtime's 10,000-thread cap |

## Adding it to another NF

```go
sat := saturation.New("smf")
sat.Add(stateClient.Pool())                       // if it uses platform/state
sat.Add(saturation.NewGoroutineSource(8000))
metricsReg.MustRegister(saturation.NewCollector(sat))
probeRouter.Method("GET", "/saturation", saturation.Handler(sat))
```

Register a ceiling only where one really exists. An invented capacity
is worse than an absent one: it produces a confident number that is
wrong, and the whole point of this package is to be honest about what
binds.
