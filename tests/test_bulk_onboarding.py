import copy
import io
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from scripts.plan_bulk_onboarding import main, resume, review


def fixture():
    return {"schema": 1, "applications": [
        {"id": name, "dependencies": deps, "plan_digest": str(i) * 64,
         "listeners": [{"address": "192.0.2.10", "port": 8100 + i}],
         "allocations": [{"network": "test-net", "subnet": "172.25.0.0/24",
                          "address": f"172.25.0.{i}"}]}
        for name, deps, i in (("gamma", [], 3), ("beta", ["alpha"], 2), ("alpha", [], 1))]}


class BulkPlanTest(unittest.TestCase):
    def test_review_deterministic(self):
        doc = fixture()
        plan = review(doc)
        self.assertEqual(plan["order"], ["alpha", "gamma", "beta"])
        self.assertFalse(plan["automatic_apply"])
        self.assertNotIn("192.0.2.10", json.dumps(plan))
        doc["applications"].reverse()
        self.assertEqual(review(doc), plan)

    def test_reject_conflict_cycle_and_invalid(self):
        changes = [
            ("dependencies", ["beta"]),  # beta depends on alpha
            ("dependencies", ["missing"]),
            ("dependencies", ["alpha"]),
            ("dependencies", ["gamma", "gamma"]),
            ("id", "gamma"),
            ("plan_digest", "bad"),
            ("listeners", [{"address": "192.0.2.10", "port": 8102}]),
            ("listeners", [{"address": "0.0.0.0", "port": 8101}]),
            ("listeners", [{"address": "192.0.2.10", "port": True}]),
            ("listeners", [{"address": "fe80::1%eth0", "port": 8101}]),
            ("allocations", [{"network": "test-net", "subnet": "172.25.0.0/25", "address": "172.25.0.1"}]),
            ("allocations", [{"network": "other", "subnet": "172.25.0.0/25", "address": "172.25.0.1"}]),
            ("allocations", [{"network": "test-net", "subnet": "172.25.0.0/24", "address": "172.25.0.2"}]),
            ("allocations", [{"network": "other", "subnet": 123, "address": "172.25.0.1"}]),
            ("allocations", [{"network": "other", "subnet": "172.25.1.0/24", "address": "172.25.0.1"}]),
            ("allocations", [{"network": "other", "subnet": "172.25.1.0/24", "address": "172.25.1.255"}]),
            ("allocations", [{"network": "other", "subnet": "172.25.1.0/24", "address": "172.25.1.0"}]),
        ]
        for key, value in changes:
            with self.subTest(value=value):
                doc = fixture()
                doc["applications"][2][key] = value
                with self.assertRaises(ValueError):
                    review(doc)
        for value in ([], "bad"):
            with self.assertRaises(ValueError):
                review({"schema": 1, "applications": value})
        with self.assertRaises(ValueError):
            review({"schema": True, "applications": []})
        doc = fixture()
        doc["applications"][2]["listeners"] = [{"address": f"192.0.2.{i+1}", "port": 8100}
                                               for i in range(255)]
        with self.assertRaises(ValueError):
            review(doc)

    def test_resume_and_retry(self):
        doc = fixture()
        plan = review(doc)
        approvals = {key: data["approval_digest"] for key, data in plan["applications"].items()}
        checkpoint = {"plan_digest": plan["plan_digest"], "results": {}}
        result = resume(doc, {"alpha": approvals["alpha"]}, checkpoint, [])
        self.assertEqual([x["status"] for x in result["applications"]],
                         ["ready-for-operator", "needs-approval", "blocked-dependency"])
        checkpoint["results"]["alpha"] = {"approval_digest": approvals["alpha"], "status": "succeeded"}
        checkpoint["results"]["gamma"] = {"approval_digest": approvals["gamma"], "status": "failed"}
        result = resume(doc, approvals, checkpoint, [])
        self.assertEqual([x["status"] for x in result["applications"]],
                         ["completed", "failed-needs-review", "ready-for-operator"])
        retry = resume(doc, approvals, checkpoint, ["gamma"])
        self.assertEqual([x["status"] for x in retry["applications"]],
                         ["completed", "ready-for-operator", "ready-for-operator"])
        self.assertFalse(retry["automatic_apply"])
        self.assertEqual(retry["execution"], "not-performed")
        self.assertEqual(retry["checkpoint"], checkpoint)

    def test_resume_rejects_invalid(self):
        doc = fixture()
        plan = review(doc)
        approvals = {key: data["approval_digest"] for key, data in plan["applications"].items()}
        empty = {"plan_digest": plan["plan_digest"], "results": {}}
        cases = [
            ({"alpha": "0" * 64}, empty, []),
            (approvals, {"plan_digest": "0" * 64, "results": {}}, []),
            (approvals, {"plan_digest": plan["plan_digest"], "results": {
                "alpha": {"approval_digest": "0" * 64, "status": "succeeded"}}}, []),
            (approvals, {"plan_digest": plan["plan_digest"], "results": {
                "alpha": {"approval_digest": approvals["alpha"], "status": "unknown"}}}, []),
            (approvals, {"plan_digest": plan["plan_digest"], "results": {
                "beta": {"approval_digest": approvals["beta"], "status": "succeeded"}}}, []),
            (approvals, empty, ["alpha"]),
        ]
        for approved, checkpoint, retry in cases:
            with self.assertRaises(ValueError):
                resume(doc, approved, checkpoint, retry)
        changed = copy.deepcopy(doc)
        changed["applications"][0]["plan_digest"] = "0" * 64
        with self.assertRaises(ValueError):
            resume(changed, {}, empty, [])

    def test_cli(self):
        doc = fixture()
        plan = review(doc)
        for payload, status in (
            (json.dumps({"plan": doc}).encode(), 0),
            (json.dumps({"plan": doc, "approvals": {}, "checkpoint": {
                "plan_digest": plan["plan_digest"], "results": {}}, "retry": []}).encode(), 0),
            (b'{"plan":"secret","other":42}', 2),
            (b"x" * (256 * 1024 + 1), 2),
        ):
            with patch("sys.argv", ["bulk"]), patch("sys.stdin", SimpleNamespace(buffer=io.BytesIO(payload))), patch("sys.stdout", io.StringIO()) as stream:
                self.assertEqual(main(), status)
                self.assertNotIn("secret", stream.getvalue())
