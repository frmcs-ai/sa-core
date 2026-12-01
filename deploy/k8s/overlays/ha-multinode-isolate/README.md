<!-- Copyright (c) 2026 MakeMyTechnology. All rights reserved. -->

# isolate/ — per-NF CPU isolation for UNIT-CAPACITY benchmarks

Two placement modes for control NFs, on purpose:

| mode | control NFs | when |
|---|---|---|
| **float** (default) | shared control pool, Burstable, generous limits, no CFS throttle | production shape; mixed-load rungs (10k-cp) — total-system numbers |
| **isolate** (this dir) | one NF per labelled node, `Guaranteed` integer CPU on a static-CPU-manager node | unit-capacity rung (PERFORMANCE-AUDIT §5): "what does ONE replica of NF X do on THIS machine" — the number must be that NF's alone |

Floating Go NFs at tens–hundreds of millicores do not distort each
other beyond noise; a busy-polling dataplane does, which is why the UPF
is always isolated. Isolation of control NFs is a *benchmark* setting.

Usage (one NF at a time is the honest way):

```bash
# label a control node for the NF under test, make its kubelet static
kubectl label node <node> mmt.io/isolate=smf
ssh <node> sudo bash /tmp/on-node.sh cpu-pin
kubectl apply -k deploy/k8s/overlays/ha-multinode-isolate/smf
```

Each `<nf>/kustomization.yaml` = ha-multinode + one patch:
nodeSelector `mmt.io/isolate=<nf>`, replicas 1, `Guaranteed` integer
CPU (requests == limits). Revert with the plain ha-multinode overlay.
