// Copyright (c) 2026 MakeMyTechnology. All rights reserved.

// Package health serves Kubernetes liveness and readiness probes.
//
// Two endpoints, with deliberately different semantics:
//
//	/healthz   Liveness.  Always 200 if the process can answer the HTTP
//	           request. Kubernetes uses this to decide whether to
//	           restart the container. Returning 200 here is sufficient
//	           proof of liveness — if the process were truly dead, the
//	           kubelet couldn't get a 200.
//
//	/readyz    Readiness. Aggregates the named CheckFuncs in the
//	           package Registry. Returns 200 only if every check
//	           passes; otherwise 503 with a JSON body listing per-check
//	           status. Kubernetes uses this to decide whether to route
//	           Service traffic to the pod.
//
// Each platform backend that maintains a live connection (db, leader,
// state, ...) should register itself in the Registry at startup so
// pod readiness reflects backend reachability. The implementation
// plan's exit criterion for the AMF is exactly this: readiness =
// "UDSF reachable AND DB reachable AND SCTP bound."
package health
