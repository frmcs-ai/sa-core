# Dedicated-lab core fixture barrier

`core_fixturectl.py` is installed as `/opt/mmt/bin/core-fixturectl` (Python 3.9+,
standard library only). It takes no arguments and accepts one JSON object on
stdin. It is an operational fixture-isolation command, not a protocol API.
No Kubernetes operation is run by the unit tests.

The root-owned, non-group/world-writable `/etc/mmt/core-fixturectl.json` must
contain the exact dedicated namespace inventory, reviewed for the deployed
profile. Every cache-writing NF Deployment belongs in `writers`; only UDR,
UDSF and the reviewed datastores belong in `keepalive`. Do not copy this small
illustration as a complete core inventory:

```json
{
  "contract": "mmt.fixture.v1",
  "namespace": "mmt-functional-lab",
  "writers": ["amf", "ausf", "udm", "smf", "upf", "pcf", "nrf", "nssf", "nsacf"],
  "keepalive": [{"kind": "Deployment", "name": "udr"}, {"kind": "Deployment", "name": "udsf"}, {"kind": "StatefulSet", "name": "mongodb"}],
  "kubectl": "/usr/bin/kubectl",
  "kubeconfig": "/etc/mmt/fixture-kubeconfig",
  "timeout_seconds": 120
}
```

Use namespace-scoped RBAC: list/get Deployments, StatefulSets, DaemonSets,
ReplicaSets, Pods, Jobs, CronJobs and HPAs; patch only the named writer
Deployments; get/update the `mmt-core-fixture-lease` ConfigMap. Bootstrap that
ConfigMap with a `receipt.json` value of `{"state":"released"}` to avoid
granting general ConfigMap-create permission. That exact one-field object is
the only bootstrap sentinel; a malformed or partial released receipt is never
overwritten as a free lease. If bootstrap is omitted, the command requires
ConfigMap-create permission. No delete permission is needed.
SSH access must use the fixed executable/forced command with no general shell
or unrestricted kubeconfig access. Disable external reconcilers for this
dedicated namespace: an inventory check cannot prevent an independently
authorized controller from creating or rescaling workloads after the check.

First request:

```json
{"contract":"mmt.fixture.v1","operation":"quiesce","owner":"12345678-1234-4234-8234-123456789012","namespace":"mmt-functional-lab","supis":["imsi-001010000000001"]}
```

The successful response includes `state:"quiesced"`, `complete:true`, an
opaque `token`, the non-secret `config_sha256`, the sorted `supis`, and each
writer's original/current/ready replica and pod counts. All subsequent
requests must include that token and the identical owner/namespace/SUPI set.
The tester must pin the returned configuration hash and SUPI set with its
durable fixture journal. SUPIs identify the fixture lease, not a promise that
only those subscribers are affected: quiescing scales all allowlisted writers
to zero throughout the dedicated namespace.

Workflow: quiesce → independently status → snapshot/provision through UDR →
resume → status (`ready`) → test → quiesce → status → restore UDR fixture →
resume → status → release. The lease persists while NFs run between barriers.
Quiesced ACK requires zero writer pods, including terminating pods; readiness
requires the restored replica count, current observed generation and actual
ready non-terminating pods. Unknown workloads/autoscalers, missing keepalives,
orphan pods and replaced deployment UIDs fail closed. No UDR/datastore is scaled.

The configured deadline is end-to-end, including receipt lookup, inventory,
lease updates, every scale and readiness polling. It is capped at 120 seconds;
each kubectl process is bounded by the remaining budget. The tester's SSH
timeout must remain at least 180 seconds to allow the command to return its
own bounded failure response.

Timeout, scale failure, conflicting lease or interrupted operation does not
auto-release or auto-resume. It leaves a busy receipt with original replicas
for explicit recovery. `recover` requires the same configuration hash, owner,
namespace, SUPIs and opaque token; accepts only a busy `quiescing` or
`resuming` receipt; derives (never accepts from the caller) the saved target;
revalidates the complete inventory and Deployment UIDs; and reapplies only
the recorded replica counts. The receipt remains busy unless the target is
observed and the stable-state compare-and-swap succeeds. Run `status`
independently after recovery. Do not discard that receipt until failed fixture
writes and restoration have been reconciled.

Release takes two consecutive ready snapshots, rejects writer UID,
resourceVersion or generation drift, and persists the verified-ready workload
report plus that version evidence. A same-token `release` or `status` retry
returns that saved released receipt without reinterpreting later live
readiness, closing the tester-crash window after the release CAS. A different
or newer lease still fails the old token. Kubernetes cannot make a transaction
across Deployments and the lease ConfigMap, so disabling every external
reconciler/mutator for this dedicated namespace remains a required operational
gate. A barrier does not flush persistent UDSF/application caches: the reviewed
fixture workflow must also invalidate any subscriber state held outside
restarted NF processes.

Offline regressions:

```text
python -m unittest discover -s tools/core-fixturectl -p test_core_fixturectl.py -v
```
