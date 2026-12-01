<!-- Copyright (c) 2026 MakeMyTechnology. All rights reserved. -->

# Deployment

Container images + Kubernetes manifests for the MMT Studio Core 5G
SA Core. The reference deployment target is **Kubernetes ≥ 1.27**
with MetalLB (or equivalent BGP/L2 LB) for the external SCTP
LoadBalancer.

## Repository layout

```
deploy/
├── docker/
│   ├── Dockerfile                # multi-stage, ARG NF=<binary>
│   └── build.sh                  # build + tag all 9 NF images
└── k8s/
    ├── base/                     # canonical manifests (Postgres/Valkey/
    │   │                         #  etcd substrate + 23 NF Deployments)
    │   ├── kustomization.yaml
    │   ├── namespace.yaml
    │   ├── substrate/            # postgres + valkey + etcd (StatefulSets;
    │   │                         #  they actually have PVCs)
    │   ├── nrf/   nssf/   udr/
    │   ├── udm/   udsf/  ausf/
    │   ├── pcf/   smf/   upf/    # PDU-session control + user plane
    │   ├── chf/   af/            # charging (N40) + application function
    │   ├── gmlc/  lmf/           # location services (Ngmlc / Nlmf)
    │   ├── nwdaf/ smsf/          # analytics (AnLF+MTLF) + SMS-over-NAS
    │   ├── tsctsf/ tsnaf/        # time-sensitive comms + TSN AF
    │   ├── nsacf/                # slice admission control (Nnsacf_NSAC)
    │   ├── adrf/  dccf/  mfaf/   # AI-native data fabric (Nadrf/Ndccf/Nmfaf)
    │   ├── naif/                 # 6G Network AI Function (forward-looking)
    │   └── amf/                  # Deployment + ClusterIP Svc +
    │                             #  external LoadBalancer (SCTP)
    └── overlays/
        ├── dev/                  # 1 replica everywhere, TCP NGAP
        ├── local/               # kind: prod-like posture, base credential
        └── prod/                 # 3 replicas, SCTP NGAP, sealed secret
```

## Build images

```bash
./deploy/docker/build.sh                       # tags: mmtsc/<nf>:{sha,latest}
REGISTRY=ghcr.io/myorg ./deploy/docker/build.sh --push
```

Seven images are produced: `nrf`, `nssf`, `udr`, `udm`, `ausf`,
`udsf`, `amf`. Each is built from `deploy/docker/Dockerfile` with
`--build-arg NF=<name>`; layer cache is shared across them via
BuildKit `--mount=type=cache`.

## Deploy to a dev cluster (kind / k3d / minikube)

Prerequisites:

  - kubectl + kustomize
  - MetalLB installed in the cluster (`metallb-system` namespace).
    `kubectl apply -f https://raw.githubusercontent.com/metallb/metallb/v0.14.8/config/manifests/metallb-native.yaml`
  - Images loaded into the cluster registry (`kind load docker-image
    mmtsc/<nf>:latest --name <cluster>` or push to a reachable
    registry).

Apply:

```bash
kubectl apply -k deploy/k8s/overlays/dev
kubectl -n mmt-5gc rollout status deployment/amf
kubectl -n mmt-5gc get svc amf-ngap     # should show EXTERNAL-IP from MetalLB
```

The dev overlay runs **TCP NGAP framing** (not real SCTP) because
most dev clusters don't have the SCTP kernel module loaded on the
node. To exercise the real SCTP path locally:

```bash
sudo modprobe sctp
kubectl apply -k deploy/k8s/overlays/prod
```

## One-command bring-up (`deploy.sh`)

### Required PostgreSQL Secret contract

PostgreSQL credentials are operator-owned input. Neither the Kustomize tree
nor the Helm chart renders a credential Secret or a password-bearing
ConfigMap. Before a non-dry-run deployment, create the namespace and provision
these Secrets:

| Secret | Type | Required keys |
|---|---|---|
| `postgres-cluster-credentials` | `kubernetes.io/basic-auth` | `username` (the CNPG application role, currently `mmt`), `password`; label it `cnpg.io/reload=true` in the HA posture |
| `nrf-postgres-dsns` | `Opaque` | `PG_DSN_DIRECT`, `PG_DSN_POOLED`, `PG_MIGRATE_DSN` |
| `smf-postgres-dsns` | `Opaque` | `PG_DSN_DIRECT`, `PG_DSN_POOLED`, `PG_MIGRATE_DSN` |
| `udr-postgres-dsns` | `Opaque` | `PG_DSN_DIRECT`, `PG_DSN_POOLED`, `PG_MIGRATE_DSN` |

The base and Helm postures select `PG_DSN_DIRECT`; HA selects
`PG_DSN_POOLED`; migrations always select the separately required direct
`PG_MIGRATE_DSN`. There is no migration fallback. Secret references are
`optional: false`, and `deploy.sh` rejects absent or empty required keys
before applying any workload.

Use External Secrets, Sealed Secrets, or Vault in managed environments. For a
local operator flow, load values from protected files instead of command-line
literals so credentials do not appear in process arguments:

```bash
kubectl create namespace mmt-5gc
kubectl -n mmt-5gc create secret generic postgres-cluster-credentials \
  --type=kubernetes.io/basic-auth \
  --from-file=username=/secure/path/postgres.username \
  --from-file=password=/secure/path/postgres.password
kubectl -n mmt-5gc label secret postgres-cluster-credentials cnpg.io/reload=true

for nf in nrf smf udr; do
  kubectl -n mmt-5gc create secret generic "${nf}-postgres-dsns" \
    --from-file=PG_DSN_DIRECT="/secure/path/${nf}.direct.dsn" \
    --from-file=PG_DSN_POOLED="/secure/path/${nf}.pooled.dsn" \
    --from-file=PG_MIGRATE_DSN="/secure/path/${nf}.migrate.dsn"
done
```

Each input file must contain exactly one value with no trailing newline; the
DSN files must be complete pgx-compatible DSNs. Protect them with operator-only
filesystem permissions and remove them according to the site's secret-handling
policy after the external secret manager has taken ownership.

`deploy/deploy.sh` is a thin standalone installer — it stands the core up
**without the BSS/OSS stack** (for dev, CI, and the scaling demo), applying
the overlay and gating on readiness (substrate → NRF → the rest):

```bash
./deploy/deploy.sh --env dev            # kustomize overlay (default), waits ready
./deploy/deploy.sh --env prod --helm    # via the Helm chart instead
make deploy ENV=dev                     # same, through the Makefile
```

## Helm chart (`deploy/helm/charts/mmt-5gc`)

The core is also packaged as a Helm chart — the artifact the sibling
**BSS/OSS** repo's Argo CD Application consumes (`mmt-studio-bss-oss` →
`deploy/argocd/apps/core.yaml`, path `deploy/helm/charts/mmt-5gc`), so the
OSS can GitOps-deploy the core. It renders the **same topology as the
kustomize base**: `values.yaml` is *generated* from `deploy/k8s/base` by
`deploy/helm/gen-values.py` (regenerate with `make helm-values`), the 24 NFs
are rendered by a generic template over `.Values.nfs`, and the
substrate/OTel are verbatim templates.

```bash
helm upgrade --install mmt-5gc deploy/helm/charts/mmt-5gc \
  -n mmt-5gc -f deploy/helm/charts/mmt-5gc/values/dev.yaml
make helm-verify         # helm lint + template against every env overlay
```

The **kustomize base stays the source of truth**; the chart mirrors it (edit
the base, regenerate). Argo can alternatively consume the kustomize overlay
directly if you prefer a single rendering path. See the chart's
[README](helm/charts/mmt-5gc/README.md) for the values model and narrowings
(the chart targets SCTP NGAP; use the kustomize `dev` overlay for TCP-NGAP).

## Production deploy

Prerequisites:

  - SCTP kernel module loaded on every node that may host an AMF
    pod (typically via a DaemonSet that runs `modprobe sctp` in a
    privileged init container, or operator-baked into the node OS).
  - The required PostgreSQL Secrets above, provisioned through
    Sealed-Secrets / External-Secrets / Vault before the core rollout.
  - MetalLB pool that owns the IP family the gNB will dial
    (override `deploy/k8s/base/amf/metallb/metallb.yaml` IP range;
    overlays include it as the directory `../../base/amf/metallb`).

Apply:

```bash
kubectl apply -k deploy/k8s/overlays/prod
```

Topology — what runs where and the interfaces between them:

![MMT Studio Core deployment topology — gNB↔AMF over N2 (SCTP via MetalLB), gNB↔UPF over N3 (GTP-U), SMF↔UPF over N4 (PFCP), UPF↔DN over N6; 2+-replica SBI NF Deployments meshed via NRF discovery; single-replica DPDK UPF; Postgres/Valkey/etcd substrate StatefulSets.](../docs/images/features/deployment-topology.png)

*Source: [`../docs/features/diagrams/deployment-topology.puml`](../docs/features/diagrams/deployment-topology.puml) (PlantUML + Graphviz `dot`; Smetana pure-Java fallback where Graphviz is absent).*

The manifests are dependency-ordered so the core comes up cleanly;
`platform/startup` `RetryStart` retries with backoff, so any residual
apply-order race self-heals rather than crash-looping:

![Cluster bring-up order — substrate (Postgres/Valkey/etcd) → NRF → data+auth tier (NSSF, UDR, UDM, UDSF, AUSF) → PCF → UPF → SMF → AMF, with the remaining stateless SBI NFs in the NRF-dependent tier and RetryStart absorbing residual races.](../docs/images/features/startup-order.png)

*Sequence diagram source: [`../docs/features/diagrams/startup-order.puml`](../docs/features/diagrams/startup-order.puml) — rendered offline (PlantUML) with `../docs/features/diagrams/render.sh`. Details in [docs/stateless-architecture.md §9](../docs/stateless-architecture.md).*

## Production hardening (left to operator)

The base manifests boot a working core but treat the substrate
naively. Real production needs:

  - **Postgres → CNPG** managed cluster with sync replication +
    point-in-time backup. Swap `substrate/postgres.yaml` for a
    `cnpg.io/Cluster` CR — the rest of the manifests stay
    unchanged because everything reaches Postgres via the
    `postgres.mmt-5gc.svc.cluster.local` service name.
  - **Valkey → Sentinel** chain or a Valkey Cluster for HA. UDSF
    pods all read/write the same Valkey instance today, so a
    failure rolls every active UE session.
  - **etcd → 3-node** quorum cluster. Single node = no RAFT
    survivability; the scheduler tick survives single-pod failure
    by being leader-elected, but loses the timer index entirely
    if the one etcd node goes down.
  - **Per-pod external SCTP IPs** if the gNB needs to address
    individual AMF replicas directly. The base ships one shared
    LoadBalancer with `sessionAffinity: ClientIP`; per-pod
    addressability needs per-pod LoadBalancer Services + per-pod
    IPs from the MetalLB pool.
  - **NetworkPolicies** restricting east-west traffic (NF → NF
    via NRF discovery only, no cross-NF direct dial).
  - **Telemetry** — Prometheus ServiceMonitors per NF (the
    `/metrics` endpoints are exposed; the operator wires them).
  - **Image signing** (cosign) + admission policy (Kyverno/
    Gatekeeper) so only signed images schedule.

## Tester wiring (mmt-studio-5g6g-private/tester)

The tester's `config/gnb_profiles.json` ships with `amf_ip:
172.30.0.10`. The base MetalLB pool (`amf-ngap-pool`) carves
`172.30.0.10/29` so the LoadBalancer Service picks the same IP.
Confirm:

```bash
kubectl -n mmt-5gc get svc amf-ngap -o jsonpath='{.status.loadBalancer.ingress[0].ip}'
# should print 172.30.0.10 (or whatever the operator pinned)
```

Then start the tester (which uses its own docker compose) on the
same L2 network and run any of its Registration Robot tests. The
tester sees the AMF as a normal external 5GC.

## Subscriber data

The 5GC ships with an **empty UDR** — no `auth_subscription` rows.
Subscriber provisioning is owned by the BSS/OSS studio at
`../mmt-studio-bss-oss`, which (when implemented) POSTs subscribers
through the UDR's `/subscription-data` SBI surface. Until BSS lands,
seed manually:

```bash
kubectl -n mmt-5gc exec -it postgres-0 -- psql -U mmt -d mmt_udr -c "
INSERT INTO auth_subscription (
  supi, authentication_method,
  enc_permanent_key, enc_opc_key,
  authentication_management_field, algorithm_id,
  sqn_scheme, sqn
) VALUES ('imsi-001010000000001', '5G_AKA',
  '465b5ce8b199b49faa5f0a2ee238a6bc',  -- TS 35.207 Test Set 1 K
  'cd63cb71954a9f4e48a5994e37a02baf',  -- OPc
  'b9b9', 'milenage', 'GENERAL', 'ff9bb4d0b606');"
```

## Verifying Phase-3 north-star in-cluster

After Registration completes via the tester, kill the AMF pod the
gNB is currently pinned to. Pod names are random under the
`Deployment` (e.g. `amf-7d4f8b9c5d-x4k2p`), so list them first:

```bash
kubectl -n mmt-5gc get pods -l app=amf
kubectl -n mmt-5gc delete pod <amf-pod-from-above>
```

The tester's NGAP session resets, the gNB re-INITs SCTP, MetalLB
routes the new association to one of the surviving AMF pods, and
the UE's next NAS message is served from UDSF context — no
re-authentication. This is the in-cluster proof of
`TestAMF_FiveGAKA_FullAuth`'s failover assertion.

## Image targets / Go version

Go 1.25, `gcr.io/distroless/static-debian12:nonroot` runtime,
~25 MB per image. All twenty-two static NFs (amf, nrf, nssf, udr, udm,
ausf, udsf, pcf, smf, chf, af, gmlc, lmf, nwdaf, smsf, tsctsf, tsnaf,
nsacf, adrf, dccf, mfaf, naif) share the layer cache, so the build time
after the first NF is dominated by network if pulling distroless from
gcr.io. `upf` is the exception — a cgo + DPDK image built from
`Dockerfile.upf`.

The AI-native NFs (nwdaf AnLF+MTLF, the adrf/dccf/mfaf data fabric, and
the forward-looking naif built on `platform/ai`) are documented in
[../docs/ai-native-architecture.md](../docs/ai-native-architecture.md).

## PDU-session path (SMF + PCF + CHF)

`smf` and `pcf` bring up the PDU-session control plane; `upf` (the
DPDK/PFCP user plane, deploy/docker/Dockerfile.upf) is the SMF's
N4/PFCP peer. `SMF_UPF_N4_ADDR` points at the `upf` Service. The
`mmt_smf` Postgres database (UE-IP ledger) is created by the substrate
`postgres-init` alongside `mmt_udr` and `mmt_nrf`.

`chf` is the converged-charging producer (Nchf_ConvergedCharging,
N40): the SMF opens a charging session at PDU-session establishment,
reports usage on update, and closes it at release; granted-unit quota
per rating group lives in UDSF (realm=chf). `af` is the application
function — it consumes the PCF's Npcf_PolicyAuthorization surface,
translating a northbound QoS request into an AppSessionContext and
persisting the AF-local record in UDSF (realm=af). Both are 2-replica
stateless Deployments: any replica serves the next update/delete for a
session a dead peer created. See the per-NF sections in
[docs/stateless-architecture.md](../docs/stateless-architecture.md).

### SMF ↔ UPF over N4 (build-tagged e2e tests)

The real UPF drives cgo + DPDK, so the tests that exercise it live
behind the `upf_e2e` build tag (normal `go test ./...` stays
cgo-free). Build DPDK once (`make -C libs/dpdk-25.11 …` or the
Dockerfile.upf stage), then:

```bash
export PKG_CONFIG_PATH=$PWD/libs/dpdk-25.11/build/meson-private
export CGO_ENABLED=1
export UPF_DPDK_DRIVER_DIR=$PWD/libs/dpdk-25.11/build/drivers
export UPF_EAL_EXTRA_ARGS="--no-huge --file-prefix=e2e"   # no hugetlbfs needed

# N4 lifecycle: real SMF client ↔ real UPF (assoc/establish/modify/delete)
go test -tags upf_e2e -run TestN4_SMF_to_UPF ./nf/smf/internal/n4/

# North-star failover against the real UPF (kill SMF-A, SMF-B drives the
# same UPF session from UDSF): UPF session count 0→1→1→0
go test -tags upf_e2e -run TestSMF_Failover_RealUPF ./nf/smf/
```

Both exercise the N4 control path + DPDK session-table install; live
N3/N6 packet forwarding additionally needs NET_ADMIN (the TUN device),
i.e. a real cluster/pod, not the CI sandbox.
