<!-- Copyright (c) 2026 MakeMyTechnology. All rights reserved. -->

# `ha-multinode-prod` — the deployment shape an operator actually runs

`ha-multinode` is the *lab* shape: control NFs float on a shared pool as
Burstable pods with generous limits. That is convenient (nothing is
stranded, 13 instances on one bill) but it is **not** how a 5G core is
deployed in production, and a benchmark taken on it carries a neighbour
term that no dimensioning rule can use.

This overlay is the production shape. It follows the two node profiles
the Anuket/CNTT Kubernetes reference architecture defines — the one
operator RFPs quote — and which `docs/PERFORMANCE-AUDIT.md` §6 describes:

Before applying it, provision `postgres-cluster-credentials` and the
`{nrf,smf,udr}-postgres-dsns` Secrets described in
`deploy/README.md`. This pooled posture requires `PG_DSN_POOLED` and
`PG_MIGRATE_DSN` in every NF Secret. The direct A/B overlay also requires
`PG_DSN_DIRECT`; no overlay renders or defaults any credential value.

| profile | who | posture |
|---|---|---|
| **basic** | AMF, SMF, AUSF, UDM, UDR, NRF, NSSF, PCF, UDSF, CHF | `Guaranteed` QoS (requests == limits, **integer** CPU) → exclusive cpuset under the kubelet's static CPU manager; `single-numa-node` topology policy; 1:1 CPU, no overcommit |
| **network-intensive** | UPF | all of the above **plus** hugepages, DPDK/SR-IOV NIC on the local NUMA node, `full-pcpus-only` (never a lone hyperthread), dedicated nodes (`pool=upf`) |

## Pinning is a consequence of QoS, not a separate switch

With `cpuManagerPolicy=static` on the kubelet, *any* `Guaranteed` pod
whose CPU request is a whole number receives an exclusive cpuset —
automatically. So this overlay contains no "pinning" directive; it makes
every control NF Guaranteed with an integer CPU count, and the kubelet
does the rest. The node-side half (`static` policy, `single-numa-node`,
`reservedSystemCPUs`) is applied by `scaling/core/multinode/on-node.sh
cpu-pin`, which `run.sh pools` now runs on the **control** pool as well
as the UPF pool.

## The CPU budget — and why the node type follows from it

A pinned deployment cannot overcommit, so the node must be sized to the
budget. With the bench replica set (3× each NF, 2× CHF):

| NF | replicas | vCPU each | total |
|---|---|---|---|
| AMF | 3 | 4 | 12 |
| SMF | 3 | 4 | 12 |
| UDSF | 3 | 4 | 12 |
| UDM, UDR, AUSF, PCF, NRF, NSSF | 3 each | 2 | 36 |
| CHF | 2 | 2 | 4 |
| **total exclusive** | | | **76 vCPU** |

The hard spread constraint puts one replica of each NF on each of the 3
control nodes, so a node carries **24–26 exclusive vCPU** (12 hot + 12
supporting, plus CHF on two of the three). Add `reservedSystemCPUs=0-1`
for the kubelet/OS/IRQ and the node needs **≥ 28 vCPU**: a `c6i.2xlarge`
(8) or `c6i.4xlarge` (16) cannot host this; a **`c6i.8xlarge` (32)**
can, with ~4 vCPU left as the shared pool for DaemonSets. That is why
`run.sh` launches the control pool as `c6i.8xlarge` under this overlay —
the instance type is *derived* from the pinned budget, exactly as an
operator derives it, rather than the sizes being trimmed to fit a
machine that was already running.

### SMT: on here, off on the dataplane

Control nodes keep hyperthreading enabled and do **not** set
`full-pcpus-only`. The basic profile's requirement is pinning and NUMA
alignment, not exclusive physical cores — a Go NF sharing a physical
core's execution units with another Go NF is a second-order effect. A
busy-polling DPDK PMD is not: the UPF nodes are launched with
`CpuOptions ThreadsPerCore=1`, so every vCPU there **is** a physical
core, and the kubelet additionally runs `full-pcpus-only`. Because
`ThreadsPerCore` is fixed at instance launch, the UPF pool has to be
rebuilt to change it — it cannot be reconfigured in place.

### The rest of the fabric follows the same rule

- **State tier** (`r6i.2xlarge`, 8 vCPU / 64 GiB): CNPG Postgres and
  Valkey are memory- and IO-bound. The previous `c6i.xlarge` offered
  8 GiB total to a Postgres configured for 2 GiB `shared_buffers` and
  400 connections. This matters directly to *this* benchmark: the SMF's
  IPAM allocation runs **inside** the CreateSMContext chain, so
  Postgres latency is call-setup latency — which is exactly how the
  IPAM convoy showed up.
- **EBS**: gp3 at 6000 IOPS / 400 MB/s rather than the 3000/125
  default, for the same reason.

If the budget is exceeded the pods stay **Pending**, loudly, and the
bring-up readiness gate fails. That is the correct production behaviour:
an admission failure, not a silently throttled core.

## Reading a benchmark taken here

Numbers from this overlay are per-instance capacities at a stated size
(`N registrations/s per AMF @ 2 vCPU`) and the total-system figure is
their horizontal sum. Sub-linearity between the two is then a real
shared-bottleneck defect — which is how the N2 head-of-line block and
the IPAM convoy surfaced — rather than measurement noise from a noisy
neighbour.

`ha-multinode-isolate/<nf>` remains a *measurement* overlay, not a
production one: it gives a single NF a whole labelled machine to answer
"what does one replica do with nothing else on the box". Production does
not give each NF its own machine — it gives each pod its own cores on a
shared machine, which is what this overlay does.
