import copy
import json
import unittest

import core_fixturectl as ctl


OWNER = "12345678-1234-4234-8234-123456789012"
CONFIG = {"contract": ctl.CONTRACT, "namespace": "mmt-lab", "writers": ["amf", "udm"], "keepalive": [{"kind": "Deployment", "name": "udr"}], "kubectl": "/usr/bin/kubectl", "kubeconfig": "/etc/mmt/fixture-kubeconfig", "timeout_seconds": 1}


def workload(name, replicas, uid=None, resource_version="1", generation=1):
    uid = uid or name + "-uid"
    dep = {"kind": "Deployment", "metadata": {"name": name, "uid": uid, "resourceVersion": resource_version, "generation": generation}, "spec": {"replicas": replicas}, "status": {"readyReplicas": replicas, "observedGeneration": generation}}
    rs = {"kind": "ReplicaSet", "metadata": {"name": name + "-rs", "uid": name + "-rs", "ownerReferences": [{"uid": dep["metadata"]["uid"], "controller": True}]}}
    pods = [{"kind": "Pod", "metadata": {"name": name + "-" + str(i), "uid": name + "-pod-" + str(i), "ownerReferences": [{"uid": rs["metadata"]["uid"], "controller": True}]}, "status": {"conditions": [{"type": "Ready", "status": "True"}]}} for i in range(replicas)]
    return [dep, rs, *pods]


class FakeKube:
    def __init__(self):
        self.items = workload("amf", 2) + workload("udm", 1) + workload("udr", 1)
        self.document = None
        self.changes = []
        self.revision = 0
        self.linger = False
        self.bad_resume = False
        self.fail_save = False
        self.fail_scale = False
        self.object_revision = 1
        self.inventory_calls = 0
        self.mutate_on_inventory = None
        self.bump_after_scale = None

    def load(self):
        return copy.deepcopy(self.document)

    def inventory(self):
        self.inventory_calls += 1
        if self.inventory_calls == self.mutate_on_inventory:
            dep = next(obj for obj in self.items if obj["kind"] == "Deployment" and obj["metadata"]["name"] == "amf")
            self.object_revision += 1
            dep["metadata"]["resourceVersion"] = str(self.object_revision)
            dep["metadata"]["generation"] += 1
            dep["status"]["observedGeneration"] = dep["metadata"]["generation"]
        return copy.deepcopy(self.items)

    def save(self, receipt, previous):
        if self.fail_save:
            raise ctl.BarrierError("conflict")
        if self.document:
            if previous["metadata"]["resourceVersion"] != self.document["metadata"]["resourceVersion"]:
                raise ctl.BarrierError("conflict")
        self.revision += 1
        self.document = {"metadata": {"resourceVersion": str(self.revision)}, "data": {"receipt.json": json.dumps(receipt)}}
        return self.load()

    def scale(self, obj, replicas):
        if self.fail_scale:
            raise ctl.BarrierError("scale failed")
        name = obj["metadata"]["name"]
        current = next(item for item in self.items if item["kind"] == "Deployment" and item["metadata"]["name"] == name)
        if (obj["metadata"]["uid"], obj["metadata"]["resourceVersion"]) != (current["metadata"]["uid"], current["metadata"]["resourceVersion"]):
            raise ctl.BarrierError("scale UID/resourceVersion conflict")
        self.changes.append((name, replicas))
        self.object_revision += 1
        replacement = workload(name, replicas, current["metadata"]["uid"], str(self.object_revision), current["metadata"]["generation"] + 1)
        oldpods = [o for o in self.items if o["kind"] == "Pod" and o["metadata"]["name"].startswith(name + "-")]
        self.items = [o for o in self.items if not (o["metadata"]["name"] == name or o["metadata"]["name"].startswith(name + "-"))] + replacement
        if replicas == 0 and self.linger:
            for p in oldpods:
                p["metadata"]["deletionTimestamp"] = "2026-09-01T00:00:00Z"
            self.items.extend(oldpods)
        if replicas and self.bad_resume:
            for p in replacement:
                if p["kind"] == "Pod":
                    p["status"]["conditions"][0]["status"] = "False"
        if self.bump_after_scale and name == self.bump_after_scale[0]:
            target = next(item for item in self.items if item["kind"] == "Deployment" and item["metadata"]["name"] == self.bump_after_scale[1])
            self.object_revision += 1
            target["metadata"]["resourceVersion"] = str(self.object_revision)


class BarrierTest(unittest.TestCase):
    def setUp(self):
        self.kube = FakeKube()
        self.now = 0
        self.barrier = ctl.Barrier(ctl.validate_config(CONFIG), self.kube, lambda: self.now, self.sleep)

    def sleep(self, seconds):
        self.now += seconds

    def request(self, operation="quiesce", token=None, **changes):
        request = {"contract": ctl.CONTRACT, "operation": operation, "owner": OWNER, "namespace": "mmt-lab", "supis": ["imsi-001010000000001"]}
        if token:
            request["token"] = token
        request.update(changes)
        return request

    def quiesce(self):
        return self.barrier.run(self.request())

    def set_busy_phase(self, phase):
        receipt = json.loads(self.kube.document["data"]["receipt.json"])
        receipt["state"], receipt["busy"] = phase, True
        self.kube.document["data"]["receipt.json"] = json.dumps(receipt)
        return receipt

    def assert_bound_receipt(self, response):
        self.assertEqual(response["config_sha256"], ctl.config_fingerprint(CONFIG))
        self.assertEqual(response["supis"], ["imsi-001010000000001"])

    def test_two_barriers_restore_exact_replicas_hold_lease_then_release(self):
        first = self.quiesce()
        self.assertEqual(first["state"], "quiesced")
        self.assertTrue(first["complete"])
        self.assert_bound_receipt(first)
        token = first["token"]
        self.assertTrue(all(w["pods"] == 0 and w["current_replicas"] == 0 for w in first["workloads"]))
        status = self.barrier.run(self.request("status", token))
        self.assertEqual(status["state"], "quiesced")
        self.assert_bound_receipt(status)
        for iteration in range(2):
            ready = self.barrier.run(self.request("resume", token))
            self.assertEqual(ready["state"], "ready")
            self.assert_bound_receipt(ready)
            self.assertEqual({w["name"]: w["current_replicas"] for w in ready["workloads"]}, {"amf": 2, "udm": 1})
            self.assertTrue(self.barrier.run(self.request("status", token))["complete"])
            with self.assertRaises(ctl.BarrierError):
                self.barrier.run(self.request(owner="22345678-1234-4234-8234-123456789012"))
            if iteration == 0:
                self.assertEqual(self.barrier.run(self.request("quiesce", token))["state"], "quiesced")
        released = self.barrier.run(self.request("release", token))
        self.assertEqual(released["state"], "released")
        self.assert_bound_receipt(released)
        self.assertFalse(any(name == "udr" for name, _ in self.kube.changes))
        self.assertEqual(self.barrier.run(self.request(owner="22345678-1234-4234-8234-123456789012"))["state"], "quiesced")

    def test_terminating_pod_prevents_ack_and_retains_exclusive_receipt(self):
        self.kube.linger = True
        with self.assertRaisesRegex(ctl.BarrierError, "deadline exceeded"):
            self.quiesce()
        receipt = json.loads(self.kube.document["data"]["receipt.json"])
        self.assertTrue(receipt["busy"])
        response = self.barrier.run(self.request("status", receipt["token"]))
        self.assertFalse(response["complete"])
        with self.assertRaisesRegex(ctl.BarrierError, "operator recovery"):
            self.barrier.run(self.request("resume", receipt["token"]))

    def test_ready_status_does_not_substitute_for_actual_pod_readiness(self):
        token = self.quiesce()["token"]
        self.kube.bad_resume = True
        with self.assertRaisesRegex(ctl.BarrierError, "deadline exceeded"):
            self.barrier.run(self.request("resume", token))

    def test_recover_drives_only_saved_transition_targets_then_statuses(self):
        first = self.quiesce()
        token = first["token"]

        self.set_busy_phase("resuming")
        amf = next(obj for obj in self.kube.items if obj["kind"] == "Deployment" and obj["metadata"]["name"] == "amf")
        self.kube.scale(amf, 2)  # already at target; recover must not touch it again
        before = len(self.kube.changes)
        ready = self.barrier.run(self.request("recover", token))
        self.assertEqual(ready["state"], "ready")
        self.assertTrue(ready["complete"])
        self.assert_bound_receipt(ready)
        self.assertEqual(self.kube.changes[before:], [("udm", 1)])
        status = self.barrier.run(self.request("status", token))
        self.assertEqual(status["state"], "ready")
        self.assertTrue(status["complete"])

        self.set_busy_phase("quiescing")
        before = len(self.kube.changes)
        quiesced = self.barrier.run(self.request("recover", token))
        self.assertEqual(quiesced["state"], "quiesced")
        self.assertTrue(quiesced["complete"])
        self.assertEqual(self.kube.changes[before:], [("amf", 0), ("udm", 0)])
        stored = json.loads(self.kube.document["data"]["receipt.json"])
        self.assertEqual(stored["state"], "quiesced")
        self.assertFalse(stored["busy"])

    def test_recover_rejects_nonbusy_wrong_token_config_and_saved_inventory(self):
        first = self.quiesce()
        token = first["token"]
        with self.assertRaisesRegex(ctl.BarrierError, "busy quiescing or resuming"):
            self.barrier.run(self.request("recover", token))

        self.set_busy_phase("resuming")
        before = list(self.kube.changes)
        with self.assertRaisesRegex(ctl.BarrierError, "token"):
            self.barrier.run(self.request("recover", "wrong"))
        self.assertEqual(self.kube.changes, before)

        self.barrier.config = {**CONFIG, "timeout_seconds": 2}
        with self.assertRaisesRegex(ctl.BarrierError, "configuration changed"):
            self.barrier.run(self.request("recover", token))
        self.assertEqual(self.kube.changes, before)
        self.barrier.config = CONFIG

        receipt = json.loads(self.kube.document["data"]["receipt.json"])
        del receipt["workloads"]["udm"]
        self.kube.document["data"]["receipt.json"] = json.dumps(receipt)
        with self.assertRaisesRegex(ctl.BarrierError, "allowlist changed"):
            self.barrier.run(self.request("recover", token))
        self.assertEqual(self.kube.changes, before)

    def test_receipt_sorts_and_binds_two_supis(self):
        supis = ["imsi-001010000000002", "imsi-001010000000001"]
        first = self.barrier.run(self.request(supis=supis))
        self.assertEqual(first["supis"], sorted(supis))
        status = self.barrier.run(self.request("status", first["token"], supis=list(reversed(supis))))
        self.assertEqual(status["supis"], sorted(supis))
        with self.assertRaisesRegex(ctl.BarrierError, "SUPI set"):
            self.barrier.run(self.request("status", first["token"], supis=[supis[0]]))

    def test_recover_rejects_replaced_writer_and_cas_failure_stays_busy(self):
        token = self.quiesce()["token"]
        self.set_busy_phase("resuming")
        for obj in self.kube.items:
            if obj["kind"] == "Deployment" and obj["metadata"]["name"] == "amf":
                obj["metadata"]["uid"] = "replacement"
            if obj["kind"] == "ReplicaSet" and obj["metadata"]["name"] == "amf-rs":
                obj["metadata"]["ownerReferences"][0]["uid"] = "replacement"
        before = list(self.kube.changes)
        with self.assertRaisesRegex(ctl.BarrierError, "replaced"):
            self.barrier.run(self.request("recover", token))
        self.assertEqual(self.kube.changes, before)

        self.kube = FakeKube()
        self.barrier = ctl.Barrier(ctl.validate_config(CONFIG), self.kube, lambda: self.now, self.sleep)
        token = self.quiesce()["token"]
        self.set_busy_phase("resuming")
        self.kube.fail_save = True
        with self.assertRaisesRegex(ctl.BarrierError, "conflict"):
            self.barrier.run(self.request("recover", token))
        stored = json.loads(self.kube.document["data"]["receipt.json"])
        self.assertEqual(stored["state"], "resuming")
        self.assertTrue(stored["busy"])

    def test_recover_scale_failure_retains_busy_receipt(self):
        token = self.quiesce()["token"]
        self.set_busy_phase("resuming")
        self.kube.fail_scale = True
        with self.assertRaisesRegex(ctl.BarrierError, "scale failed"):
            self.barrier.run(self.request("recover", token))
        stored = json.loads(self.kube.document["data"]["receipt.json"])
        self.assertEqual(stored["state"], "resuming")
        self.assertTrue(stored["busy"])

    def test_partial_stale_scale_conflict_is_recoverable_from_fresh_inventory(self):
        token = self.quiesce()["token"]
        self.set_busy_phase("resuming")
        self.kube.bump_after_scale = ("amf", "udm")
        with self.assertRaisesRegex(ctl.BarrierError, "resourceVersion conflict"):
            self.barrier.run(self.request("recover", token))
        stored = json.loads(self.kube.document["data"]["receipt.json"])
        self.assertEqual((stored["state"], stored["busy"]), ("resuming", True))
        replicas = {obj["metadata"]["name"]: obj["spec"]["replicas"] for obj in self.kube.items if obj["kind"] == "Deployment"}
        self.assertEqual((replicas["amf"], replicas["udm"]), (2, 0))

        self.kube.bump_after_scale = None
        before = len(self.kube.changes)
        recovered = self.barrier.run(self.request("recover", token))
        self.assertEqual((recovered["state"], recovered["complete"]), ("ready", True))
        self.assertEqual(self.kube.changes[before:], [("udm", 1)])

    def test_release_and_status_retry_use_saved_evidence_after_crash_window(self):
        token = self.quiesce()["token"]
        self.barrier.run(self.request("resume", token))
        released = self.barrier.run(self.request("release", token))
        revision = self.kube.revision
        changes = list(self.kube.changes)

        # A retry acknowledges the already-committed release from its saved
        # ready report. It must not reinterpret later live readiness or write a
        # second release CAS merely to let the tester retire its local journal.
        self.kube.items = []
        for operation in ("release", "status"):
            retried = self.barrier.run(self.request(operation, token))
            self.assertEqual(retried, released)
            self.assert_bound_receipt(retried)
        self.assertEqual(self.kube.revision, revision)
        self.assertEqual(self.kube.changes, changes)

    def test_released_retry_is_bound_and_rejects_missing_evidence_or_newer_lease(self):
        token = self.quiesce()["token"]
        self.barrier.run(self.request("resume", token))
        self.barrier.run(self.request("release", token))
        with self.assertRaisesRegex(ctl.BarrierError, "token"):
            self.barrier.run(self.request("release", "wrong"))
        with self.assertRaisesRegex(ctl.BarrierError, "owner"):
            self.barrier.run(self.request("status", token, owner="22345678-1234-4234-8234-123456789012"))

        stored = json.loads(self.kube.document["data"]["receipt.json"])
        evidence = stored.pop("released_report")
        self.kube.document["data"]["receipt.json"] = json.dumps(stored)
        with self.assertRaisesRegex(ctl.BarrierError, "invalid stored receipt|verified-ready evidence"):
            self.barrier.run(self.request("release", token))

        stored["released_report"] = evidence
        self.kube.document["data"]["receipt.json"] = json.dumps(stored)
        second_owner = "22345678-1234-4234-8234-123456789012"
        second = self.barrier.run(self.request(owner=second_owner))
        with self.assertRaisesRegex(ctl.BarrierError, "another owner"):
            self.barrier.run(self.request("release", token))
        self.assertNotEqual(second["token"], token)

    def test_bootstrap_sentinel_is_exact_and_malformed_released_receipts_fail_closed(self):
        self.kube.revision = 1
        self.kube.document = {"metadata": {"resourceVersion": "1"}, "data": {"receipt.json": '{"state":"released"}'}}
        first = self.quiesce()
        self.assertEqual(first["state"], "quiesced")
        token = first["token"]
        self.barrier.run(self.request("resume", token))
        self.barrier.run(self.request("release", token))
        good = copy.deepcopy(self.kube.document)
        before = list(self.kube.changes)

        malformed = json.loads(good["data"]["receipt.json"])
        malformed["busy"] = True
        self.kube.document["data"]["receipt.json"] = json.dumps(malformed)
        with self.assertRaisesRegex(ctl.BarrierError, "phase"):
            self.barrier.run(self.request(owner="22345678-1234-4234-8234-123456789012"))
        self.assertEqual(self.kube.changes, before)

        malformed = json.loads(good["data"]["receipt.json"])
        malformed["token"] = ""
        self.kube.document["data"]["receipt.json"] = json.dumps(malformed)
        with self.assertRaisesRegex(ctl.BarrierError, "stored lease token"):
            self.barrier.run(self.request("status", token=""))
        self.assertEqual(self.kube.changes, before)

    def test_release_rejects_writer_change_between_ready_verifications(self):
        token = self.quiesce()["token"]
        self.barrier.run(self.request("resume", token))
        revision = self.kube.revision
        self.kube.mutate_on_inventory = self.kube.inventory_calls + 2
        with self.assertRaisesRegex(ctl.BarrierError, "changed during release"):
            self.barrier.run(self.request("release", token))
        self.assertEqual(self.kube.revision, revision)
        stored = json.loads(self.kube.document["data"]["receipt.json"])
        self.assertEqual((stored["state"], stored["busy"]), ("ready", False))

    def test_retry_wait_never_passes_negative_duration_to_sleep(self):
        sleeps = []
        self.barrier.deadline = 1
        self.barrier.clock = lambda: 1
        self.barrier.sleep = sleeps.append
        with self.assertRaisesRegex(ctl.BarrierError, "deadline exceeded"):
            self.barrier.wait_for_retry()
        self.assertEqual(sleeps, [])

    def test_unknown_workload_or_hpa_rejected_before_mutation(self):
        for kind in ("Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "HorizontalPodAutoscaler"):
            with self.subTest(kind=kind):
                self.kube.items.append({"kind": kind, "metadata": {"name": "unknown", "uid": "unknown"}})
                with self.assertRaises(ctl.BarrierError):
                    self.quiesce()
                self.kube.items.pop()
                self.assertEqual(self.kube.changes, [])

    def test_orphan_pod_rejected(self):
        self.kube.items.append({"kind": "Pod", "metadata": {"name": "orphan", "uid": "orphan"}})
        with self.assertRaises(ctl.BarrierError):
            self.quiesce()
        self.assertEqual(self.kube.changes, [])

    def test_replaced_deployment_and_wrong_token_rejected(self):
        token = self.quiesce()["token"]
        with self.assertRaisesRegex(ctl.BarrierError, "token"):
            self.barrier.run(self.request("resume", "wrong"))
        for obj in self.kube.items:
            if obj["kind"] == "Deployment" and obj["metadata"]["name"] == "amf":
                obj["metadata"]["uid"] = "replacement"
        with self.assertRaises(ctl.BarrierError):
            self.barrier.run(self.request("resume", token))

    def test_failed_lease_cas_never_scales(self):
        self.kube.fail_save = True
        with self.assertRaises(ctl.BarrierError):
            self.quiesce()
        self.assertEqual(self.kube.changes, [])

    def test_no_release_while_quiesced(self):
        token = self.quiesce()["token"]
        with self.assertRaisesRegex(ctl.BarrierError, "unrestored"):
            self.barrier.run(self.request("release", token))

    def test_request_namespace_and_arbitrary_arguments_rejected(self):
        for changes in ({"namespace": "prod"}, {"command": "delete"}, {"owner": "shell;injection"}, {"supis": []}, {"supis": ["00101", "imsi-00101"]}):
            with self.subTest(changes=changes), self.assertRaises(ctl.BarrierError):
                self.barrier.run(self.request(**changes))
        self.assertEqual(self.kube.changes, [])

    def test_keepalive_unready_rejected(self):
        for item in self.kube.items:
            if item["kind"] == "Pod" and item["metadata"]["name"].startswith("udr-"):
                item["status"]["conditions"][0]["status"] = "False"
        with self.assertRaisesRegex(ctl.BarrierError, "keepalive"):
            self.quiesce()
        self.assertEqual(self.kube.changes, [])

    def test_deadline_includes_receipt_lookup_before_any_scale(self):
        original_load = self.kube.load
        def slow_load():
            self.now += 2
            return original_load()
        self.kube.load = slow_load
        with self.assertRaisesRegex(ctl.BarrierError, "deadline exceeded"):
            self.quiesce()
        self.assertEqual(self.kube.changes, [])
        self.assertIsNone(self.kube.document)

    def test_config_cannot_exceed_ssh_operation_envelope(self):
        with self.assertRaisesRegex(ctl.BarrierError, "120 seconds"):
            ctl.validate_config({**CONFIG, "timeout_seconds": 180})

    def test_writer_reclassified_as_keepalive_cannot_shrink_active_lease(self):
        token = self.quiesce()["token"]
        self.barrier.run(self.request("resume", token))
        self.barrier.config = {**CONFIG, "writers": ["amf"], "keepalive": CONFIG["keepalive"] + [{"kind": "Deployment", "name": "udm"}]}
        before = list(self.kube.changes)
        with self.assertRaisesRegex(ctl.BarrierError, "configuration changed"):
            self.barrier.run(self.request("quiesce", token))
        self.assertEqual(self.kube.changes, before)
        receipt = json.loads(self.kube.document["data"]["receipt.json"])
        with self.assertRaisesRegex(ctl.BarrierError, "allowlist changed"):
            self.barrier.snapshot(receipt)


if __name__ == "__main__":
    unittest.main()
