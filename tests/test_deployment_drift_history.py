import copy
import io
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from scripts.deployment_drift_history import advance, main


def fixture(status="drift", evidence="current", count=0):
    field = {"field": "backend_published", "status": status,
             "severity": "critical" if status in ("drift", "unsafe-intent") else
             "review" if status == "unknown" else "none",
             "action": "none" if status == "matched" else "review-effective-port-publication"}
    return {"schema": 1, "evidence": evidence, "applications": [
        {"id": "demo", "status": "drift" if status == "unsafe-intent" else status,
         "findings": [field]}],
        "unregistered_count": count, "protection": "unverified", "automatic_apply": False}


class DriftHistoryTest(unittest.TestCase):
    def test_deduplicate_and_match(self):
        first = advance(fixture(), None, observed_at=1)
        self.assertEqual(first["events"][0]["kind"], "new")
        self.assertFalse(first["unregistered_count_changed"])
        second = advance(fixture(), first["state"], observed_at=2)
        self.assertEqual(second["events"], [])
        third = advance(fixture("matched"), second["state"], observed_at=3)
        self.assertEqual(third["events"][0]["kind"], "comparison-matched")
        self.assertEqual(third["protection"], "unverified")
        self.assertEqual(third["delivery"], "not-performed")
        self.assertEqual(len(third["state"]["history"]), 2)

    def test_missing_and_stale_are_unknown(self):
        first = advance(fixture(), None, observed_at=1)
        missing = fixture()
        missing["applications"] = []
        next_report = advance(missing, first["state"], observed_at=2)
        self.assertEqual(next_report["events"][0]["status"], "unknown")
        replay = advance(fixture("unknown", "stale", 1), next_report["state"], observed_at=3)
        self.assertEqual(replay["events"], [])
        self.assertTrue(replay["unregistered_count_changed"])
        self.assertEqual(advance(fixture("matched"), None, observed_at=1)["events"], [])

    def test_intent_and_application_codes(self):
        doc = fixture()
        doc["applications"][0]["findings"] = [{"field": "application", "status": "unknown",
            "severity": "review", "action": "collect-reviewed-intent-and-evidence"},
            {"field": "intent", "status": "drift", "severity": "high",
             "action": "review-registry-and-policy"}]
        report = advance(doc, None, observed_at=1)
        self.assertEqual(len(report["events"]), 2)

    def test_invalid_reports(self):
        for key, value in (("schema", True), ("evidence", "fake"), ("protection", "verified"),
                           ("automatic_apply", True), ("unregistered_count", True)):
            doc = fixture()
            doc[key] = value
            with self.assertRaises(ValueError):
                advance(doc, None, observed_at=1)
        wrong = fixture()
        wrong["applications"][0]["findings"][0]["action"] = "shell"
        duplicate = fixture()
        duplicate["applications"] *= 2
        bad_field = fixture()
        bad_field["applications"][0]["findings"][0]["field"] = "secret"
        same_field = fixture()
        same_field["applications"][0]["findings"] *= 2
        empty = fixture()
        empty["applications"][0]["findings"] = []
        false_status = fixture()
        false_status["applications"][0]["status"] = "matched"
        for doc in (wrong, duplicate, bad_field, same_field, empty, false_status,
                    fixture("matched", "stale")):
            with self.assertRaises(ValueError):
                advance(doc, None, observed_at=1)

    def test_invalid_state_and_replay(self):
        state = advance(fixture(), None, observed_at=10)["state"]
        for key, value in (("schema", False), ("observed_at", 11), ("unregistered_count", -1),
                           ("history", [{}]), ("history", [{"id": "demo", "field": "backend_published",
                            "status": "drift", "kind": "bad", "time": 4}]),
                           ("history", [{"id": "demo", "field": "backend_published",
                            "status": "drift", "kind": "comparison-matched", "time": 4}]),
                           ("history", [{"id": "demo", "field": "backend_published",
                            "status": "drift", "kind": "new", "time": 20}]),
                            ("findings", "bad")):
            prior = {**copy.deepcopy(state), key: value}
            with self.assertRaises(ValueError):
                advance(fixture(), prior, observed_at=11)
        with self.assertRaises(ValueError):
            advance(fixture(), state, observed_at=10)
        with self.assertRaises(ValueError):
            advance(fixture(), None, observed_at=True)

    def test_bound_history(self):
        state = None
        for i in range(140):
            state = advance(fixture("drift" if i % 2 == 0 else "matched"),
                            state, observed_at=i)["state"]
        self.assertEqual(len(state["history"]), 128)
        self.assertEqual(state["history"][0]["time"], 12)
        self.assertEqual(state["history"][-1]["time"], 139)

    def test_cli(self):
        for payload, status in (
            (json.dumps({"report": fixture(), "previous": None, "observed_at": 1}).encode(), 0),
            (b'{"secret":"raw"}', 2),
            (b"x" * (256 * 1024 + 1), 2),
        ):
            with patch("sys.argv", ["history"]), patch("sys.stdin", SimpleNamespace(buffer=io.BytesIO(payload))), patch("sys.stdout", io.StringIO()) as out:
                self.assertEqual(main(), status)
                self.assertNotIn("secret", out.getvalue())
