#!/usr/bin/env bash
# Copyright (c) 2026 MakeMyTechnology. All rights reserved.
#
# deploy.sh — thin standalone installer for the MMT Studio 5G core.
#
# Brings the core up on a Kubernetes cluster WITHOUT requiring the BSS/OSS
# stack — for dev, CI (the north-star pod-kill test), and the scaling demo.
# Default path applies the working kustomize overlay; --helm uses the
# deploy/helm/charts/mmt-5gc chart (the same artifact the OSS Argo app
# consumes). Substrate is brought up first, then the NFs, with readiness
# gates mirroring the documented startup order.
#
# Usage:
#   deploy/deploy.sh [--env dev|local|prod] [--helm] [--namespace mmt-5gc]
#                    [--timeout 300] [--dry-run]
#
# Requires: kubectl (and MetalLB in the cluster for the AMF SCTP LoadBalancer
# when NGAP transport is sctp — the prod/local overlays).
set -euo pipefail

ENV=dev
NAMESPACE=mmt-5gc
USE_HELM=0
TIMEOUT=300
DRY_RUN=0

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo=$(CDPATH= cd -- "$here/.." && pwd)

die() { echo "deploy.sh: $*" >&2; exit 1; }
info() { echo ">> $*"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --env) ENV=${2:?}; shift 2 ;;
    --namespace|-n) NAMESPACE=${2:?}; shift 2 ;;
    --timeout) TIMEOUT=${2:?}; shift 2 ;;
    --helm) USE_HELM=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
done

case "$ENV" in dev|local|prod) ;; *) die "--env must be dev|local|prod (got '$ENV')" ;; esac
command -v kubectl >/dev/null 2>&1 || die "kubectl not found on PATH"

kc() { kubectl -n "$NAMESPACE" "$@"; }

# --- credential preflight ---------------------------------------------------
# Kubernetes secretKeyRef is fail-closed at pod creation, but rejecting an
# incomplete rollout before the first object is mutated produces a much clearer
# operator error. Values are captured only to test non-emptiness and are never
# printed or placed in a process argument.
require_secret_key() {
  local secret=$1 key=$2 encoded
  encoded=$(kc get secret "$secret" -o "jsonpath={.data.${key}}" 2>/dev/null) \
    || die "required Secret $NAMESPACE/$secret is absent"
  [ -n "$encoded" ] || die "required Secret $NAMESPACE/$secret has no non-empty $key key"
}

preflight_postgres_secrets() {
  local secret_type nf
  kc get namespace "$NAMESPACE" >/dev/null 2>&1 \
    || die "namespace $NAMESPACE must exist so PostgreSQL Secrets can be provisioned before deployment"

  secret_type=$(kc get secret postgres-cluster-credentials -o jsonpath='{.type}' 2>/dev/null) \
    || die "required Secret $NAMESPACE/postgres-cluster-credentials is absent"
  [ "$secret_type" = "kubernetes.io/basic-auth" ] \
    || die "Secret $NAMESPACE/postgres-cluster-credentials must have type kubernetes.io/basic-auth"
  require_secret_key postgres-cluster-credentials username
  require_secret_key postgres-cluster-credentials password

  for nf in nrf smf udr; do
    require_secret_key "${nf}-postgres-dsns" PG_DSN_DIRECT
    require_secret_key "${nf}-postgres-dsns" PG_MIGRATE_DSN
  done
}

if [ "$DRY_RUN" -eq 0 ]; then
  preflight_postgres_secrets
fi

# --- apply ------------------------------------------------------------------
if [ "$USE_HELM" -eq 1 ]; then
  command -v helm >/dev/null 2>&1 || die "--helm requested but helm not found on PATH"
  chart="$repo/deploy/helm/charts/mmt-5gc"
  values="$chart/values/$ENV.yaml"
  [ -d "$chart" ] || die "chart not found: $chart"
  [ -f "$values" ] || die "values file not found: $values"
  info "helm upgrade --install mmt-5gc ($ENV) into namespace '$NAMESPACE'"
  helm_args=(upgrade --install mmt-5gc "$chart" -n "$NAMESPACE" --create-namespace -f "$values")
  [ "$DRY_RUN" -eq 1 ] && helm_args+=(--dry-run)
  helm "${helm_args[@]}"
else
  overlay="$repo/deploy/k8s/overlays/$ENV"
  [ -d "$overlay" ] || die "overlay not found: $overlay"
  info "kubectl apply -k $overlay"
  if [ "$DRY_RUN" -eq 1 ]; then
    kubectl apply -k "$overlay" --dry-run=client
  else
    kubectl apply -k "$overlay"
  fi
fi

if [ "$DRY_RUN" -eq 1 ]; then
  info "dry-run complete — no readiness gating."
  exit 0
fi

# --- readiness gates (substrate first, then NFs) ----------------------------
wait_rollout() {
  local kind_name=$1
  info "waiting for $kind_name (timeout ${TIMEOUT}s)"
  kc rollout status "$kind_name" --timeout="${TIMEOUT}s" || die "$kind_name did not become ready"
}

info "Phase 1 — state tier (Postgres / Valkey / etcd)"
for ss in postgres valkey etcd; do
  kc get statefulset "$ss" >/dev/null 2>&1 && wait_rollout "statefulset/$ss" || info "  (statefulset/$ss not present — skipping)"
done

info "Phase 2 — NRF (discovery/registration comes up first)"
kc get deploy nrf >/dev/null 2>&1 && wait_rollout "deploy/nrf" || info "  (deploy/nrf not present — skipping)"

info "Phase 3 — remaining control plane + user plane"
# UPF is a Deployment with Recreate strategy; rollout status still applies.
mapfile -t deploys < <(kc get deploy -o name 2>/dev/null | grep -v '/nrf$' || true)
for d in "${deploys[@]}"; do
  kc rollout status "$d" --timeout="${TIMEOUT}s" || die "$d did not become ready"
done

# --- summary ----------------------------------------------------------------
echo
info "Deployment complete (env=$ENV, namespace=$NAMESPACE)."
kc get deploy,statefulset -o wide 2>/dev/null || true
echo
ngap_ip=$(kc get svc amf-ngap -o jsonpath='{.status.loadBalancer.ingress[0].ip}' 2>/dev/null || true)
if [ -n "${ngap_ip:-}" ]; then
  info "AMF N2/NGAP reachable at ${ngap_ip}:38412 (point the gNB/tester here)."
else
  info "AMF N2/NGAP LoadBalancer IP not yet assigned (needs MetalLB; check 'kubectl -n $NAMESPACE get svc amf-ngap')."
fi
