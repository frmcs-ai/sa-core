#!/usr/bin/env python3
"""Exclusive, fail-closed fixture barrier for a dedicated Kubernetes lab namespace.

Operational test isolation, not a 3GPP protocol endpoint. JSON stdin/stdout only;
no caller-controlled command, executable, cluster or resource selector is accepted.
"""
import json
import hashlib
from pathlib import Path, PurePosixPath
import re
import secrets
import stat
import subprocess
import sys
import time
import uuid

CONTRACT = "mmt.fixture.v1"
CONFIG = Path("/etc/mmt/core-fixturectl.json")
RECEIPT = "mmt-core-fixture-lease"
KINDS = "deployments,statefulsets,daemonsets,replicasets,pods,jobs,cronjobs,horizontalpodautoscalers"
NAME = re.compile(r"[a-z0-9](?:[-a-z0-9]*[a-z0-9])?")
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")


class BarrierError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise BarrierError(message)


def validate_config(config):
    require(config.get("contract") == CONTRACT, "invalid configured contract")
    namespace = config.get("namespace", "")
    require(NAME.fullmatch(namespace) and namespace not in ("default", "kube-system", "kube-public", "kube-node-lease"), "dedicated namespace required")
    writers = config.get("writers", [])
    require(isinstance(writers, list) and writers and len(writers) == len(set(writers)), "explicit unique writer deployment allowlist required")
    require(all(isinstance(x, str) and NAME.fullmatch(x) for x in writers), "invalid writer name")
    keepalive = config.get("keepalive", [])
    require(isinstance(keepalive, list) and keepalive, "explicit keepalive allowlist required")
    keys = []
    for item in keepalive:
        require(isinstance(item, dict) and item.get("kind") in ("Deployment", "StatefulSet", "DaemonSet") and NAME.fullmatch(item.get("name", "")), "invalid keepalive workload")
        keys.append((item["kind"], item["name"]))
    require(len(keys) == len(set(keys)), "duplicate keepalive workload")
    require(not set(writers).intersection(n for k, n in keys if k == "Deployment"), "writer/keepalive overlap")
    require(("Deployment", "udr") in keys and "udr" not in writers, "UDR must remain available")
    require(all(PurePosixPath(config.get(key, "")).is_absolute() for key in ("kubectl", "kubeconfig")), "fixed absolute kubectl/kubeconfig required")
    require(isinstance(config.get("timeout_seconds"), int) and 1 <= config["timeout_seconds"] <= 120, "end-to-end timeout must be 1..120 seconds (SSH envelope: 180 seconds)")
    return config


def validate_owner(owner):
    try:
        require(str(uuid.UUID(owner)) == owner, "canonical owner UUID required")
    except (ValueError, TypeError, AttributeError):
        raise BarrierError("canonical owner UUID required") from None
    return owner


def validate_supis(supis):
    require(isinstance(supis, list) and 1 <= len(supis) <= 2 and all(isinstance(x, str) and re.fullmatch(r"(?:imsi-)?[0-9]{5,15}", x) for x in supis), "one or two explicit SUPIs required")
    require(len(supis) == len({x.removeprefix("imsi-") for x in supis}), "duplicate SUPI")
    return sorted(supis)


def validate_request(request, config):
    require(isinstance(request, dict) and request.get("contract") == CONTRACT, "invalid request contract")
    require(set(request).issubset({"contract", "operation", "owner", "namespace", "supis", "token"}), "unknown request field")
    require(request.get("operation") in ("quiesce", "resume", "status", "recover", "release"), "invalid operation")
    require(request.get("namespace") == config["namespace"], "namespace not allowed")
    validate_owner(request.get("owner", ""))
    validate_supis(request.get("supis", []))


def config_fingerprint(config):
    return hashlib.sha256(json.dumps(config, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


class Kubectl:
    def __init__(self, config):
        self.config = config
        self.deadline = 0

    def call(self, args, document=None):
        remaining = self.deadline - time.monotonic()
        require(remaining > 0, "end-to-end barrier deadline exceeded")
        command = [self.config["kubectl"], "--kubeconfig", self.config["kubeconfig"], "--namespace", self.config["namespace"], "--request-timeout=" + str(min(20, remaining)) + "s", *args]
        try:
            result = subprocess.run(command, input=None if document is None else json.dumps(document), capture_output=True, text=True, timeout=min(30, remaining), check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise BarrierError("kubectl unavailable or timed out") from exc
        # Do not echo kubeconfig, server responses, object contents or tokens.
        require(result.returncode == 0, "Kubernetes operation failed; lease retained for recovery")
        return json.loads(result.stdout) if result.stdout.strip() else None

    def inventory(self):
        return self.call(["get", KINDS, "-o", "json"])["items"]

    def load(self):
        return self.call(["get", "configmap", RECEIPT, "--ignore-not-found", "-o", "json"])

    def save(self, receipt, previous):
        metadata = {"name": RECEIPT, "namespace": self.config["namespace"]}
        if previous:
            metadata["resourceVersion"] = previous["metadata"]["resourceVersion"]
        document = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": metadata, "data": {"receipt.json": json.dumps(receipt, separators=(",", ":"))}}
        # create/replace provides an API-server resourceVersion compare-and-swap.
        return self.call(["replace" if previous else "create", "-f", "-", "-o", "json"], document)

    def scale(self, deployment, replicas):
        metadata = deployment["metadata"]
        patch = [
            {"op": "test", "path": "/metadata/uid", "value": metadata["uid"]},
            {"op": "test", "path": "/metadata/resourceVersion", "value": metadata["resourceVersion"]},
            {"op": "replace", "path": "/spec/replicas", "value": replicas},
        ]
        self.call(["patch", "deployment", metadata["name"], "--type=json", "-p", json.dumps(patch), "-o", "json"])


def controller(obj):
    owners = [r for r in obj.get("metadata", {}).get("ownerReferences", []) if r.get("controller")]
    require(len(owners) == 1, "orphan or ambiguous workload owner")
    return owners[0]["uid"]


def pod_ready(pod):
    return not pod["metadata"].get("deletionTimestamp") and any(c.get("type") == "Ready" and c.get("status") == "True" for c in pod.get("status", {}).get("conditions", []))


def inspect_inventory(config, items):
    """No unknown workload, autoscaler, job, orphan pod or replacement can ACK."""
    allowed = {("Deployment", name) for name in config["writers"]}
    allowed.update((x["kind"], x["name"]) for x in config["keepalive"])
    top = {}
    found = set()
    for obj in items:
        kind, meta = obj["kind"], obj["metadata"]
        if kind in ("Pod", "ReplicaSet"):
            continue
        key = (kind, meta["name"])
        require(key in allowed, "unallowlisted workload or autoscaler: " + kind + "/" + meta["name"])
        require(not meta.get("deletionTimestamp"), "allowed workload is terminating")
        require(meta["uid"] not in top, "duplicate workload UID")
        top[meta["uid"]] = obj
        found.add(key)
    require(found == allowed, "configured workload missing")
    replicasets = {}
    for obj in items:
        if obj["kind"] == "ReplicaSet":
            parent = controller(obj)
            require(parent in top and top[parent]["kind"] == "Deployment", "unallowlisted ReplicaSet")
            replicasets[obj["metadata"]["uid"]] = parent
    pods = {uid: [] for uid in top}
    for obj in items:
        if obj["kind"] != "Pod":
            continue
        parent = controller(obj)
        parent = replicasets.get(parent, parent)
        require(parent in top, "unallowlisted or orphan pod")
        pods[parent].append(obj)  # includes terminating, failed and completed pods
    writers = {}
    for uid, obj in top.items():
        if obj["kind"] == "Deployment" and obj["metadata"]["name"] in config["writers"]:
            require(isinstance(obj.get("spec", {}).get("replicas"), int) and obj["spec"]["replicas"] >= 0, "explicit replicas required")
            writers[obj["metadata"]["name"]] = (obj, pods[uid])
        else:
            desired = obj.get("spec", {}).get("replicas")
            if obj["kind"] == "DaemonSet":
                desired = obj.get("status", {}).get("desiredNumberScheduled", 0)
            ready = obj.get("status", {}).get("numberReady" if obj["kind"] == "DaemonSet" else "readyReplicas", 0)
            require(isinstance(desired, int) and desired > 0 and ready >= desired and sum(pod_ready(p) for p in pods[uid]) >= desired, "keepalive workload unavailable")
    return writers


class Barrier:
    def __init__(self, config, client, clock=time.monotonic, sleep=time.sleep):
        self.config, self.client, self.clock, self.sleep = config, client, clock, sleep
        self.deadline = 0

    def check_deadline(self):
        require(self.clock() < self.deadline, "end-to-end barrier deadline exceeded; lease retained if acquired")

    def wait_for_retry(self):
        remaining = self.deadline - self.clock()
        require(remaining > 0, "end-to-end barrier deadline exceeded; lease retained if acquired")
        self.sleep(min(1, remaining))

    def saved_workloads(self, receipt):
        workloads = receipt.get("workloads")
        require(isinstance(workloads, dict) and set(workloads) == set(self.config["writers"]),
                "writer allowlist changed during active lease")
        for saved in workloads.values():
            require(isinstance(saved, dict) and set(saved) == {"replicas", "uid"}
                    and type(saved.get("replicas")) is int and saved["replicas"] > 0
                    and isinstance(saved.get("uid"), str) and saved["uid"],
                    "invalid saved writer receipt")
        return workloads

    def snapshot(self, receipt):
        self.check_deadline()
        workloads = self.saved_workloads(receipt)
        writers = inspect_inventory(self.config, self.client.inventory())
        self.check_deadline()
        report = []
        for name in sorted(writers):
            obj, pods = writers[name]
            saved = workloads[name]
            require(obj["metadata"]["uid"] == saved["uid"], "writer deployment replaced while lease held")
            report.append({"kind": "Deployment", "name": name, "original_replicas": saved["replicas"], "current_replicas": obj["spec"]["replicas"], "ready_replicas": obj.get("status", {}).get("readyReplicas", 0), "pods": len(pods), "ready_pods": sum(pod_ready(p) for p in pods), "observed": obj.get("status", {}).get("observedGeneration", 0) >= obj["metadata"].get("generation", 0)})
        return writers, report

    @staticmethod
    def reached(report, target):
        if target == "quiesced":
            return all(w["current_replicas"] == 0 and w["pods"] == 0 and w["ready_replicas"] == 0 and w["observed"] for w in report)
        return all(w["current_replicas"] == w["original_replicas"] and w["ready_replicas"] == w["original_replicas"] and w["pods"] == w["original_replicas"] and w["ready_pods"] == w["original_replicas"] and w["observed"] for w in report)

    def response(self, receipt, report, state, complete):
        return {"contract": CONTRACT, "owner": receipt["owner"], "namespace": self.config["namespace"],
                "config_sha256": receipt["config_sha256"], "supis": list(receipt["supis"]),
                "token": receipt["token"], "state": state, "complete": complete, "workloads": report}

    def released_report(self, receipt):
        """Validate the ready evidence saved by the release CAS; never re-probe it."""
        workloads = self.saved_workloads(receipt)
        report = receipt.get("released_report")
        require(isinstance(report, list) and len(report) == len(workloads), "released receipt lacks verified-ready evidence")
        expected = {"kind", "name", "original_replicas", "current_replicas", "ready_replicas",
                    "pods", "ready_pods", "observed"}
        names = set()
        for item in report:
            require(isinstance(item, dict) and set(item) == expected and item.get("kind") == "Deployment"
                    and isinstance(item.get("name"), str) and item["name"] in workloads,
                    "invalid released workload evidence")
            names.add(item["name"])
            require(all(type(item.get(key)) is int and item[key] >= 0 for key in
                        ("original_replicas", "current_replicas", "ready_replicas", "pods", "ready_pods"))
                    and type(item.get("observed")) is bool,
                    "invalid released workload evidence")
            require(item["original_replicas"] == workloads[item["name"]]["replicas"],
                    "released workload evidence differs from lease")
        require(names == set(workloads) and self.reached(report, "ready"),
                "released receipt lacks verified-ready evidence")
        return report

    @staticmethod
    def writer_versions(writers):
        evidence = {}
        for name, (obj, _) in writers.items():
            metadata = obj.get("metadata", {})
            require(isinstance(metadata.get("uid"), str) and metadata["uid"]
                    and isinstance(metadata.get("resourceVersion"), str) and metadata["resourceVersion"]
                    and type(metadata.get("generation")) is int and metadata["generation"] > 0,
                    "writer version evidence missing")
            evidence[name] = {"uid": metadata["uid"], "resource_version": metadata["resourceVersion"],
                              "generation": metadata["generation"]}
        return evidence

    def validate_stored_receipt(self, receipt, config_sha256):
        require(isinstance(receipt, dict), "invalid stored receipt")
        state = receipt.get("state")
        expected = {"contract", "namespace", "config_sha256", "owner", "supis", "token",
                    "state", "busy", "workloads"}
        if state == "released":
            expected.update(("released_report", "released_versions"))
        require(set(receipt) == expected and receipt.get("contract") == CONTRACT
                and receipt.get("namespace") == self.config["namespace"], "invalid stored receipt")
        require(receipt.get("config_sha256") == config_sha256, "core barrier configuration changed during retained receipt")
        validate_owner(receipt.get("owner"))
        require(receipt.get("supis") == validate_supis(receipt.get("supis")), "stored SUPIs must be sorted")
        require(isinstance(receipt.get("token"), str) and TOKEN.fullmatch(receipt["token"]), "invalid stored lease token")
        require(state in ("ready", "quiesced", "quiescing", "resuming", "released")
                and type(receipt.get("busy")) is bool
                and receipt["busy"] is (state in ("quiescing", "resuming")),
                "invalid stored lease phase")
        workloads = self.saved_workloads(receipt)
        if state != "released":
            return None
        report = self.released_report(receipt)
        versions = receipt.get("released_versions")
        require(isinstance(versions, dict) and set(versions) == set(workloads),
                "released receipt lacks writer version evidence")
        for name, item in versions.items():
            require(isinstance(item, dict) and set(item) == {"uid", "resource_version", "generation"}
                    and item.get("uid") == workloads[name]["uid"]
                    and isinstance(item.get("resource_version"), str) and item["resource_version"]
                    and type(item.get("generation")) is int and item["generation"] > 0,
                    "invalid released writer version evidence")
        return report

    @staticmethod
    def require_request_binding(receipt, request):
        require(receipt["owner"] == request["owner"] and receipt["supis"] == sorted(request["supis"]),
                "fixture lease held by another owner or SUPI set")
        token = request.get("token")
        require(isinstance(token, str) and TOKEN.fullmatch(token)
                and secrets.compare_digest(receipt["token"], token), "lease token required")

    def finish_transition(self, receipt, document, writers, target):
        """Drive only the replica target already authorized by the saved lease."""
        require(target in ("quiesced", "ready"), "invalid recovery target")
        for name in sorted(writers):
            self.check_deadline()
            obj, _ = writers[name]
            desired = 0 if target == "quiesced" else receipt["workloads"][name]["replicas"]
            if obj["spec"]["replicas"] != desired:
                self.client.scale(obj, desired)
        while True:
            _, report = self.snapshot(receipt)
            if self.reached(report, target):
                # The resourceVersion-bound save is the only point that clears
                # busy. An interrupted or conflicting recovery therefore keeps
                # the exclusive receipt available for another authenticated try.
                receipt["state"], receipt["busy"] = target, False
                self.client.save(receipt, document)
                return self.response(receipt, report, target, True)
            self.wait_for_retry()

    def run(self, request):
        self.deadline = self.clock() + self.config["timeout_seconds"]
        self.client.deadline = self.deadline
        validate_request(request, self.config)
        document = self.client.load()
        self.check_deadline()
        receipt = json.loads(document["data"]["receipt.json"]) if document else None
        operation = request["operation"]
        config_sha256 = config_fingerprint(self.config)
        bootstrap_sentinel = receipt == {"state": "released"}
        fresh = receipt is None or bootstrap_sentinel
        if not fresh:
            released_report = self.validate_stored_receipt(receipt, config_sha256)
            if receipt["state"] == "released":
                if operation in ("status", "release"):
                    self.require_request_binding(receipt, request)
                    return self.response(receipt, released_report, "released", True)
                require(operation == "quiesce" and not request.get("token"), "no active lease")
                fresh = True
            else:
                self.require_request_binding(receipt, request)
            if operation == "status":
                _, report = self.snapshot(receipt)
                complete = not receipt["busy"] and receipt["state"] in ("ready", "quiesced") and self.reached(report, receipt["state"])
                return self.response(receipt, report, receipt["state"] if complete else "transitioning", complete)
            if operation == "recover":
                require(receipt.get("busy") is True and receipt.get("state") in ("quiescing", "resuming"),
                        "recover requires a busy quiescing or resuming lease")
                writers, _ = self.snapshot(receipt)
                target = "quiesced" if receipt["state"] == "quiescing" else "ready"
                return self.finish_transition(receipt, document, writers, target)
            require(not receipt["busy"], "incomplete operation retains lease; operator recovery required")
        if fresh:
            require(operation == "quiesce" and not request.get("token"), "no active lease")
            writers = inspect_inventory(self.config, self.client.inventory())
            require(all(obj["spec"]["replicas"] > 0 for obj, _ in writers.values()), "writers must initially be enabled")
            receipt = {"contract": CONTRACT, "namespace": self.config["namespace"], "config_sha256": config_sha256, "owner": request["owner"], "supis": sorted(request["supis"]), "token": secrets.token_urlsafe(32), "state": "ready", "busy": False, "workloads": {name: {"replicas": obj["spec"]["replicas"], "uid": obj["metadata"]["uid"]} for name, (obj, _) in writers.items()}}
        writers, report = self.snapshot(receipt)
        if operation == "release":
            require(receipt["state"] == "ready" and self.reached(report, "ready"), "cannot release unrestored workloads")
            versions = self.writer_versions(writers)
            verified_writers, verified_report = self.snapshot(receipt)
            verified_versions = self.writer_versions(verified_writers)
            require(verified_versions == versions, "writer changed during release verification")
            require(self.reached(verified_report, "ready"), "cannot release unrestored workloads")
            receipt["state"], receipt["busy"] = "released", False
            receipt["released_report"] = verified_report
            receipt["released_versions"] = verified_versions
            self.client.save(receipt, document)
            return self.response(receipt, verified_report, "released", True)
        target = "quiesced" if operation == "quiesce" else "ready"
        require(operation in ("quiesce", "resume"), "invalid state transition")
        if receipt["state"] == target and self.reached(report, target) and document:
            return self.response(receipt, report, target, True)
        require(receipt["state"] in ("ready", "quiesced"), "invalid stored phase")
        receipt["state"], receipt["busy"] = "quiescing" if operation == "quiesce" else "resuming", True
        self.check_deadline()
        document = self.client.save(receipt, document)  # exclusive lease before any scale
        return self.finish_transition(receipt, document, writers, target)


def main():
    require(len(sys.argv) == 1, "no command-line arguments permitted")
    metadata = CONFIG.stat()
    require(stat.S_ISREG(metadata.st_mode) and metadata.st_uid == 0 and not metadata.st_mode & 0o022, "configuration must be root-owned and not group/world-writable")
    config = validate_config(json.loads(CONFIG.read_text(encoding="utf-8")))
    raw = sys.stdin.buffer.read(16385)
    require(len(raw) <= 16384, "request too large")
    request = json.loads(raw)
    print(json.dumps(Barrier(config, Kubectl(config)).run(request), separators=(",", ":")), flush=True)


if __name__ == "__main__":
    try:
        main()
    except (BarrierError, OSError, ValueError, KeyError, TypeError) as exc:
        print(json.dumps({"contract": CONTRACT, "state": "failed", "complete": False, "error": str(exc) if isinstance(exc, BarrierError) else "invalid configuration, receipt or request"}), flush=True)
        sys.exit(1)
