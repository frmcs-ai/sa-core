#!/usr/bin/env python3
# Copyright (c) 2026 MakeMyTechnology. All rights reserved.
#
# Offline sanity checks for the mmt-5gc Helm chart — a helm-free gate for
# environments without the helm binary (CI without helm, sandboxes). It does
# NOT replace `make helm-verify` (a real `helm lint` + `helm template`),
# which is the authoritative render; this catches the common structural bugs:
#   1. NF parity — every NF in the kustomize base appears in values.nfs.
#   2. YAML validity — values.yaml, the env overlays, and every non-templated
#      (static) template file parse.
#   3. Template balance — {{ }} delimiters and control blocks
#      (range/if/with/define vs end) balance in every template.
#   4. PostgreSQL credential contract — no operational credential literals,
#      no DSNs in ConfigMaps, and exact fail-closed Secret key references in
#      both the Kustomize source and generated Helm values.
#
# Exit non-zero on any failure. Run from the repo root:
#   python3 deploy/helm/verify-offline.py
import os, re, sys, glob
try:
    import yaml
except ImportError:
    print("verify-offline: PyYAML required (pip install pyyaml)", file=sys.stderr)
    sys.exit(2)

CHART = "deploy/helm/charts/mmt-5gc"
BASE = "deploy/k8s/base"
fail = []

def check(cond, msg):
    print(("  ok   " if cond else "  FAIL ") + msg)
    if not cond:
        fail.append(msg)

# 1) NF parity
base_nfs = {d for d in os.listdir(BASE)
            if os.path.isdir(os.path.join(BASE, d))
            and d not in ("substrate", "otel-collector", "log-agent")}
values = yaml.safe_load(open(f"{CHART}/values.yaml"))
chart_nfs = set((values.get("nfs") or {}).keys())
print("[1] NF parity (base vs values.nfs)")
check(base_nfs == chart_nfs,
      f"24-NF parity (base-only={sorted(base_nfs - chart_nfs)} values-only={sorted(chart_nfs - base_nfs)})")

# 2) YAML validity of values + overlays + static templates
print("[2] YAML validity")
for f in [f"{CHART}/values.yaml"] + sorted(glob.glob(f"{CHART}/values/*.yaml")):
    try:
        yaml.safe_load(open(f)); check(True, f)
    except Exception as e:
        check(False, f"{f}: {e}")

# 3) Template delimiter + control-block balance
print("[3] template balance")
opener = re.compile(r"{{-?\s*(range|if|with|define|block)\b")
ender = re.compile(r"{{-?\s*end\s*-?}}")
tfiles = sorted(glob.glob(f"{CHART}/templates/**/*.yaml", recursive=True)) + [f"{CHART}/templates/_helpers.tpl"]
for f in tfiles:
    if not os.path.exists(f):
        continue
    txt = open(f).read()
    if "{{" not in txt:
        try:
            list(yaml.safe_load_all(txt)); check(True, f"{f} (static, valid YAML)")
        except Exception as e:
            check(False, f"{f} static YAML: {e}")
        continue
    delims = txt.count("{{") == txt.count("}}")
    blocks = len(opener.findall(txt)) == len(ender.findall(txt))
    check(delims and blocks,
          f"{f} (delims {txt.count('{{')}/{txt.count('}}')}, blocks {len(opener.findall(txt))}/{len(ender.findall(txt))})")

# 4) PostgreSQL Secret boundary. Test-only DSNs stay in Go *_test.go files;
# this gate covers deployable artifacts only.
print("[4] PostgreSQL credential contract")
deploy_files = sorted(glob.glob("deploy/**/*.yaml", recursive=True)) + [
    "deploy/deploy.sh",
    "deploy/README.md",
    f"{CHART}/README.md",
]
deploy_text = "\n".join(open(f, encoding="utf-8").read()
                         for f in deploy_files if os.path.exists(f))
check("change-me-in-prod" not in deploy_text,
      "no tracked change-me-in-prod operational default")
check("REPLACE_ME_VIA_SEALED_SECRET" not in deploy_text,
      "no tracked replacement-token credential fallback")
check(not re.search(r"PG_(?:MIGRATE_)?DSN:\s*postgres(?:ql)?://", deploy_text),
      "no password-bearing PostgreSQL DSN in deployable YAML/ConfigMaps")

def load_docs(path):
    with open(path, encoding="utf-8") as src:
        return [doc for doc in yaml.safe_load_all(src) if isinstance(doc, dict)]

def one_kind(docs, kind, name):
    matches = [doc for doc in docs
               if doc.get("kind") == kind
               and (doc.get("metadata") or {}).get("name") == name]
    return matches[0] if len(matches) == 1 else None

def container_env(workload):
    try:
        return {
            entry["name"]: entry
            for entry in workload["spec"]["template"]["spec"]["containers"][0].get("env", [])
        }
    except (KeyError, IndexError, TypeError):
        return {}

db_nfs = ("nrf", "smf", "udr")
for nf in db_nfs:
    docs = []
    for path in sorted(glob.glob(f"{BASE}/{nf}/*.yaml")):
        docs.extend(load_docs(path))
    config = one_kind(docs, "ConfigMap", f"{nf}-config")
    workload = one_kind(docs, "Deployment", nf)
    cm_data = (config or {}).get("data") or {}
    check("PG_DSN" not in cm_data and "PG_MIGRATE_DSN" not in cm_data,
          f"{nf}: ConfigMap contains no PostgreSQL DSN")

    env = container_env(workload or {})
    runtime = (((env.get("PG_DSN") or {}).get("valueFrom") or {})
               .get("secretKeyRef") or {})
    migration = (((env.get("PG_MIGRATE_DSN") or {}).get("valueFrom") or {})
                 .get("secretKeyRef") or {})
    check(runtime == {
              "name": f"{nf}-postgres-dsns",
              "key": "PG_DSN_DIRECT",
              "optional": False,
          },
          f"{nf}: runtime DSN is required from PG_DSN_DIRECT")
    check(migration == {
              "name": f"{nf}-postgres-dsns",
              "key": "PG_MIGRATE_DSN",
              "optional": False,
          },
          f"{nf}: migration DSN is independently required")

    helm_nf = (values.get("nfs") or {}).get(nf) or {}
    helm_cm = (helm_nf.get("configMaps") or {}).get(f"{nf}-config") or {}
    helm_env = {entry["name"]: entry for entry in helm_nf.get("env", [])}
    check("PG_DSN" not in helm_cm and "PG_MIGRATE_DSN" not in helm_cm,
          f"Helm {nf}: ConfigMap contains no PostgreSQL DSN")
    check(helm_env.get("PG_DSN") == env.get("PG_DSN")
          and helm_env.get("PG_MIGRATE_DSN") == env.get("PG_MIGRATE_DSN"),
          f"Helm {nf}: Secret references mirror the Kustomize base")

postgres_docs = load_docs(f"{BASE}/substrate/postgres.yaml")
check(not any(doc.get("kind") == "Secret" for doc in postgres_docs),
      "Kustomize base renders no PostgreSQL credential Secret")
postgres_sts = one_kind(postgres_docs, "StatefulSet", "postgres")
postgres_env = container_env(postgres_sts or {})
for env_name, key in (("POSTGRES_USER", "username"), ("POSTGRES_PASSWORD", "password")):
    ref = (((postgres_env.get(env_name) or {}).get("valueFrom") or {})
           .get("secretKeyRef") or {})
    check(ref == {
              "name": "postgres-cluster-credentials",
              "key": key,
              "optional": False,
          },
          f"Postgres {env_name} is required from postgres-cluster-credentials/{key}")

cnpg_docs = load_docs("deploy/k8s/overlays/ha-multinode/postgres-cnpg.yaml")
check(not any(doc.get("kind") == "Secret" for doc in cnpg_docs),
      "CNPG overlay renders no PostgreSQL credential Secret")
cnpg = one_kind(cnpg_docs, "Cluster", "postgres-ha") or {}
cnpg_secret = (((((cnpg.get("spec") or {}).get("bootstrap") or {}).get("initdb") or {})
               .get("secret") or {}).get("name"))
check(cnpg_secret == "postgres-cluster-credentials",
      "CNPG bootstrap consumes postgres-cluster-credentials")

ha_text = open("deploy/k8s/overlays/ha-multinode/kustomization.yaml",
               encoding="utf-8").read()
direct_text = open("deploy/k8s/overlays/ha-multinode-prod-pgdirect/kustomization.yaml",
                   encoding="utf-8").read()
for nf in db_nfs:
    check(f"name: {nf}-postgres-dsns\n                        key: PG_DSN_POOLED" in ha_text,
          f"HA {nf}: runtime selects required pooled Secret key")
    check(f"name: {nf}-postgres-dsns\n                        key: PG_DSN_DIRECT" in direct_text,
          f"direct A/B {nf}: runtime selects required direct Secret key")

helm_postgres = open(f"{CHART}/templates/substrate/postgres.yaml",
                     encoding="utf-8").read()
check("kind: Secret" not in helm_postgres,
      "Helm chart renders no PostgreSQL credential Secret")
check(helm_postgres.count("name: postgres-cluster-credentials") == 2,
      "Helm Postgres references both required basic-auth keys")

print()
if fail:
    print(f"verify-offline: {len(fail)} FAILURE(S)")
    sys.exit(1)
print("verify-offline: OK (helm-free structural checks passed — run `make helm-verify` for the full render)")
