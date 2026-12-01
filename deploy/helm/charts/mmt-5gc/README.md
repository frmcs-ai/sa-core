<!-- Copyright (c) 2026 MakeMyTechnology. All rights reserved. -->

# mmt-5gc — Helm chart

The MMT Studio 5G core packaged as a Helm chart. It renders the **same
topology as the canonical kustomize base** at [`../../k8s`](../../k8s): a
Postgres/Valkey/etcd substrate, an OpenTelemetry collector, and the 24 NFs
(with UPF/N3IWF as the Pattern-A single-replica exceptions).

This is the artifact the sibling BSS/OSS repo's Argo CD Application consumes
(`mmt-studio-bss-oss` → `deploy/argocd/apps/core.yaml`, path
`deploy/helm/charts/mmt-5gc`). **The chart name must stay `mmt-5gc`** so that
path resolves.

## Source of truth

`values.yaml` is **generated** from the kustomize base by
[`../../gen-values.py`](../../gen-values.py) — it is a faithful mirror, not a
hand-authored second copy. Edit the base manifests under `deploy/k8s/base`
and regenerate (`make helm-values`); don't hand-edit the per-NF entries.
Substrate (Postgres/Valkey/etcd) and the OTel collector are carried as
verbatim templates; the 24 NFs are rendered by the generic
[`templates/nf.yaml`](templates/nf.yaml) over `.Values.nfs`.

## Install

Provision the required PostgreSQL Secrets in the target namespace before
installing. The chart never creates or defaults credentials:

| Secret | Required keys |
|---|---|
| `postgres-cluster-credentials` (`kubernetes.io/basic-auth`, label `cnpg.io/reload=true` for HA) | `username`, `password` |
| `nrf-postgres-dsns` | `PG_DSN_DIRECT`, `PG_MIGRATE_DSN` |
| `smf-postgres-dsns` | `PG_DSN_DIRECT`, `PG_MIGRATE_DSN` |
| `udr-postgres-dsns` | `PG_DSN_DIRECT`, `PG_MIGRATE_DSN` |

The HA Kustomize posture additionally selects `PG_DSN_POOLED` from each
NF Secret. Supplying all three DSN keys lets the same operator-owned Secret
serve the pooled and direct A/B postures without rewriting workloads.

```sh
# standalone (the namespace and PostgreSQL Secrets already exist)
helm upgrade --install mmt-5gc deploy/helm/charts/mmt-5gc \
  -n mmt-5gc -f deploy/helm/charts/mmt-5gc/values/dev.yaml

# or via the wrapper
./deploy/deploy.sh --helm --env dev

# or GitOps: the BSS/OSS Argo Application points here.
```

## Key values

| Path | Default | Meaning |
|---|---|---|
| `global.namespace` | `mmt-5gc` | target namespace (NF config DNS hardcodes this) |
| `global.replicaOverride` | `null` | cap all NF replicas (e.g. `1` in `values/dev.yaml`); Recreate NFs (UPF/N3IWF) stay 1 |
| `global.createNamespace` | `false` | chart-owned Namespace; off by default (use `--create-namespace` / Argo `CreateNamespace=true`) |
| `metallb.enabled` | `true` | render the AMF/N3IWF MetalLB IP pools (needs MetalLB in `metallb-system`) |
| `metallb.*.addresses` | tester ranges | override to the pool your cluster owns |
| `nfs.<nf>` | generated | per-NF image/replicas/workload/ports/env/config/services |

Env overlays: `values/{dev,local,prod}.yaml`.

## Honest scope / narrowings

- The chart targets **SCTP NGAP** (prod/base shape). The kustomize `dev`
  overlay's TCP-NGAP convenience is not mirrored — use
  `deploy/k8s/overlays/dev` for a TCP-NGAP dev cluster.
- MetalLB pools default to the tester baseline ranges; override for a real
  cluster (and set `loadBalancerIP` on the LB Services).
- The kustomize base remains the source of truth; the chart mirrors it. Argo
  can alternatively consume the kustomize overlay directly if you prefer a
  single rendering path.

Verify with `make helm-verify` (full `helm lint` + `template` render; needs
`helm`) or `make helm-verify-offline` (helm-free structural gate — NF parity,
YAML, template-balance — for CI/sandboxes without helm).
