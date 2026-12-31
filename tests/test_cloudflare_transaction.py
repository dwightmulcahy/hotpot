from copy import deepcopy
from io import BytesIO, StringIO, TextIOWrapper
import json
from pathlib import Path
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from scripts import cloudflare_transaction as txn
from scripts import cloudflare_route_plan as cf
from test_cloudflare_route_plan import (
    FakeTransport, target, route, cname, envelope, INGRESS_PATH, DNS_PATH,
    TUNNEL, ORIGIN, READ_TOKEN,
)

WRITE_TOKEN = "synthetic_write_token_456"


def window():
    now = int(time.time())
    return "fixture-exclusive-window", now - 1, now + 60


class Provider(FakeTransport):
    def __init__(self):
        super().__init__()
        self.responses[INGRESS_PATH]["result"].update(source="cloudflare", tunnel_id=TUNNEL, version=7)
        self.routes[0]["service"] = "http://unrelated-core:8080"
        self.writes = []
        self.fault = None

    @property
    def config(self):
        return self.responses[INGRESS_PATH]["result"]["config"]

    @property
    def dns(self):
        return self.responses[DNS_PATH]["result"]

    def set_dns(self, rows):
        self.responses[DNS_PATH] = envelope(rows)

    def request(self, method, path, headers, body):
        self.assert_headers(headers, body)
        payload = json.loads(body) if body is not None else None
        self.writes.append((method, path, deepcopy(payload)))
        if method == "PUT":
            assert path == INGRESS_PATH and set(payload) == {"config"}
            result = self.responses[INGRESS_PATH]["result"]
            result["config"] = deepcopy(payload["config"])
            result["version"] += 1
            if self.fault == "route-drift":
                result["version"] += 1
            response = result
        elif method == "POST":
            assert path == DNS_PATH and not self.dns
            assert payload == txn._dns_body(target())
            response = payload | {"id": "d" * 32, "comment": "", "modified_on": "fixture"}
            self.set_dns([deepcopy(response)])
            if self.fault == "dns-drift":
                self.dns[0]["comment"] = "changed"
        elif method == "DELETE":
            assert path == DNS_PATH + "/" + self.dns[0]["id"] and body is None
            response = {"id": self.dns[0]["id"]}
            self.set_dns([])
            if self.fault == "delete-mismatch":
                response["id"] = "f" * 32
        else:
            raise AssertionError("unexpected method")
        if self.fault == "uncertain":
            raise OSError("secret")
        return json.dumps({"success": True, "result": response}).encode()

    @staticmethod
    def assert_headers(headers, body):
        expected = {"Authorization": "Bearer " + WRITE_TOKEN, "Accept": "application/json"}
        if body is not None:
            expected["Content-Type"] = "application/json"
        assert headers == expected


def prepare(provider):
    return txn.prepare_transaction(provider.client(), target(), *window())


def apply(provider, plan):
    return txn.apply_transaction(provider.client(), WRITE_TOKEN, plan, plan["approval_digest"],
                                 request=provider.request)


def rollback(provider, plan, receipt):
    approval = txn.prepare_rollback(plan, receipt, *window())
    return txn.rollback_transaction(provider.client(), WRITE_TOKEN, plan, receipt, approval,
                                    approval["approval_digest"], request=provider.request)


class TransactionTests(unittest.TestCase):
    def test_insert_create_and_exact_rollback(self):
        fake = Provider()
        original = deepcopy(fake.config)
        plan = prepare(fake)
        self.assertNotIn(READ_TOKEN, str(plan))
        self.assertNotIn("unrelated-core", str(plan))
        self.assertEqual(plan["route_action"], "propose-insert-before-catchall")
        self.assertEqual(plan["dns_action"], "propose-create-proxied-cname")
        receipt = apply(fake, plan)
        self.assertEqual(receipt["status"], "applied")
        self.assertTrue(receipt["state_verified"])
        self.assertEqual(fake.routes, original["ingress"][:-1] + [route(), original["ingress"][-1]])
        self.assertEqual([r[0] for r in fake.writes], ["PUT", "POST"])
        self.assertEqual(fake.dns[0]["content"], f"{TUNNEL}.cfargotunnel.com")
        self.assertEqual(receipt["created_dns_id"], fake.dns[0]["id"])
        restored = rollback(fake, plan, receipt)
        self.assertEqual(restored["status"], "rolled-back")
        self.assertEqual([r[0] for r in fake.writes], ["PUT", "POST", "DELETE", "PUT"])
        self.assertEqual(fake.config, original)
        self.assertEqual(fake.dns, [])

    def test_retarget_existing_dns_and_dns_only(self):
        fake = Provider()
        old = route() | {"service": "http://backend-core:8080"}
        fake.routes.insert(0, old)
        fake.set_dns([cname() | {"ttl": 1}])
        original = deepcopy(fake.config)
        plan = prepare(fake)
        self.assertEqual(plan["route_action"], "propose-origin-change")
        receipt = apply(fake, plan)
        self.assertEqual(receipt["status"], "applied")
        self.assertEqual(fake.routes[0]["service"], ORIGIN)
        self.assertIsNone(receipt["created_dns_id"])
        self.assertEqual(rollback(fake, plan, receipt)["status"], "rolled-back")
        self.assertEqual(fake.config, original)
        self.assertEqual([r[0] for r in fake.writes], ["PUT", "PUT"])
        fake = Provider()
        fake.routes.insert(0, route())
        plan = prepare(fake)
        receipt = apply(fake, plan)
        self.assertEqual(receipt["status"], "applied")
        self.assertEqual(rollback(fake, plan, receipt)["status"], "rolled-back")
        self.assertEqual([r[0] for r in fake.writes], ["POST", "DELETE"])

    def test_no_change_conflicts_and_stale(self):
        fake = Provider()
        fake.routes.insert(0, route())
        fake.set_dns([cname() | {"ttl": 1}])
        plan = prepare(fake)
        receipt = apply(fake, plan)
        self.assertEqual(receipt["status"], "no-change")
        with self.assertRaises(cf.CloudflarePlanError):
            txn.prepare_rollback(plan, receipt, *window())
        self.assertFalse(fake.writes)
        for mutation in [
            lambda f: f.responses[INGRESS_PATH]["result"].update(version=8),
            lambda f: f.routes[0].update(service="http://another-core:8080"),
            lambda f: f.set_dns([cname() | {"ttl": 1}]),
        ]:
            fake = Provider()
            plan = prepare(fake)
            mutation(fake)
            with self.assertRaises(cf.CloudflarePlanError):
                apply(fake, plan)
            self.assertFalse(fake.writes)
        for mutation in [
            lambda f: f.routes.insert(0, {"hostname": "*.example.test", "service": ORIGIN}),
            lambda f: f.responses[INGRESS_PATH]["result"].update(source="local"),
            lambda f: f.responses[INGRESS_PATH]["result"].update(version=True),
            lambda f: f.responses[INGRESS_PATH]["result"].update(tunnel_id="wrong"),
            lambda f: f.responses[INGRESS_PATH]["result"].update(account_id="wrong"),
            lambda f: f.config.update({"warp-routing": {"enabled": True}}),
            lambda f: f.routes[0].update(originRequest={"secret": "do-not-retain"}),
            lambda f: f.set_dns([cname() | {"ttl": 60}]),
            lambda f: f.set_dns([cname(), cname() | {"id": "f" * 32}]),
        ]:
            fake = Provider()
            mutation(fake)
            with self.subTest(mutation=mutation), self.assertRaises(cf.CloudflarePlanError) as error:
                prepare(fake)
            self.assertNotIn("secret", str(error.exception))
            self.assertFalse(fake.writes)

    def test_uncertain_partial_mutations_stop_and_manual_recovery(self):
        for fault, stage, writes in [
            ("uncertain", "route-write-attempted", ["PUT"]),
            ("route-drift", "route-write-attempted", ["PUT"]),
            ("dns-drift", "dns-create-attempted", ["PUT", "POST"]),
        ]:
            fake = Provider()
            plan = prepare(fake)
            fake.fault = fault
            receipt = apply(fake, plan)
            self.assertEqual(receipt["status"], "manual-recovery-required")
            self.assertFalse(receipt["state_verified"])
            self.assertEqual(receipt["stage"], stage)
            self.assertEqual([r[0] for r in fake.writes], writes)
            with self.assertRaises(cf.CloudflarePlanError):
                txn.prepare_rollback(plan, receipt, *window())
        fake = Provider()
        plan = prepare(fake)
        receipt = apply(fake, plan)
        fake.fault = "delete-mismatch"
        result = rollback(fake, plan, receipt)
        self.assertEqual(result["status"], "manual-recovery-required")
        self.assertEqual(result["stage"], "dns-delete-attempted")
        self.assertEqual([r[0] for r in fake.writes], ["PUT", "POST", "DELETE"])

    def test_rollback_rejects_foreign_state_and_wrong_approvals(self):
        for mutation in [
            lambda f: f.routes[0].update(service="http://another-core:8080"),
            lambda f: f.dns[0].update(comment="operator changed"),
            lambda f: f.dns[0].update(id="e" * 32),
            lambda f: f.responses[INGRESS_PATH]["result"].update(version=99),
        ]:
            fake = Provider()
            plan = prepare(fake)
            receipt = apply(fake, plan)
            mutation(fake)
            with self.assertRaises(cf.CloudflarePlanError):
                rollback(fake, plan, receipt)
            self.assertEqual(len(fake.writes), 2)
        fake = Provider()
        plan = prepare(fake)
        with self.assertRaises(cf.CloudflarePlanError):
            txn.apply_transaction(fake.client(), WRITE_TOKEN, plan, "wrong", request=fake.request)
        with self.assertRaises(cf.CloudflarePlanError):
            txn.apply_transaction(fake.client(), READ_TOKEN, plan, plan["approval_digest"], request=fake.request)
        self.assertFalse(fake.writes)
        receipt = apply(fake, plan)
        approval = txn.prepare_rollback(plan, receipt, *window())
        with self.assertRaises(cf.CloudflarePlanError):
            txn.rollback_transaction(fake.client(), WRITE_TOKEN, plan, receipt, approval,
                                     plan["approval_digest"], request=fake.request)
        with self.assertRaises(cf.CloudflarePlanError):
            txn.rollback_transaction(fake.client(), WRITE_TOKEN, plan, receipt, None,
                                     "wrong", request=fake.request)
        self.assertEqual(len(fake.writes), 2)

    def test_plan_receipt_validation_and_window(self):
        fake = Provider()
        plan = prepare(fake)
        for change in [{"schema": True}, {"before": {}}, {"route_index": -1},
                       {"dns_action": "arbitrary"}, {"old_origin": ORIGIN},
                       {"approval_digest": "z" * 64}, {"after_config_hash": "not-digest"},
                       {"before": plan["before"] | {"version": True}},
                       {"route_action": "retain"}, {"projection_digest": "c" * 64}]:
            with self.subTest(change=change), self.assertRaises(cf.CloudflarePlanError):
                txn._plan(plan | change, current=True)
        with self.assertRaises(cf.CloudflarePlanError):
            txn._window("test", 0, 1)
        with self.assertRaises(cf.CloudflarePlanError):
            txn._window("test", True, 1)
        with self.assertRaises(cf.CloudflarePlanError):
            txn._hash({"n": float("nan")})
        receipt = apply(fake, plan)
        for change in [{"status": "manual-recovery-required"}, {"state_verified": False}, {"created_dns_id": "bad"},
                       {"applied_state": receipt["applied_state"] | {"version": 9}},
                       {"applied_state": receipt["applied_state"] | {"dns_hash": txn._hash([])}}]:
            with self.assertRaises(cf.CloudflarePlanError):
                txn._applied(plan, receipt | change)
        fake = Provider()
        fake.routes.insert(0, route() | {"service": "http://backend-core:8080"})
        fake.set_dns([cname() | {"ttl": 1}])
        plan = prepare(fake)
        receipt = apply(fake, plan)
        with self.assertRaises(cf.CloudflarePlanError):
            txn._applied(plan, receipt | {"created_dns_id": "d" * 32})

    def test_simple_config_and_inverse_guards(self):
        for config in [None, {"ingress": []},
                       {"ingress": [{"service": "http_status:404"}, {"service": "http_status:404"}]},
                       {"ingress": [{"service": ORIGIN}]},
                       {"ingress": [route() | {"path": "/secret"}, {"service": "http_status:404"}]},
                       {"ingress": [route() | {"service": "http://user:secret@proxy:80"}, {"service": "http_status:404"}]}]:
            with self.assertRaises(cf.CloudflarePlanError):
                txn._simple_config(config)
        with patch.object(txn, "MAX_ROUTES", 1), self.assertRaises(cf.CloudflarePlanError):
            txn._route_change({"ingress": [{"service": "http_status:404"}]}, target())
        fake = Provider()
        fake.routes.insert(0, route())
        fake.routes.insert(0, route())
        with self.assertRaises(cf.CloudflarePlanError):
            txn._route_change(fake.config, target())
        fake.routes[0]["hostname"] = "*.example.test"
        with self.assertRaises(cf.CloudflarePlanError):
            txn._route_change(fake.config, target())
        fake.routes.pop(0)
        fake.routes[0]["service"] = "http_status:404"
        with self.assertRaises(cf.CloudflarePlanError):
            txn._route_change(fake.config, target())
        fake = Provider()
        plan = prepare(fake)
        apply(fake, plan)
        config = deepcopy(fake.config)
        config["ingress"][plan["route_index"]].update(originRequest={})
        with self.assertRaises(cf.CloudflarePlanError):
            txn._inverse(plan, config)
        config = deepcopy(fake.config)
        config["ingress"][0]["service"] = "http://changed:8080"
        with self.assertRaises(cf.CloudflarePlanError):
            txn._inverse(plan, config)
        with self.assertRaises(cf.CloudflarePlanError):
            txn._inverse(plan, {"ingress": [{"service": "http_status:404"}]})

    def test_narrow_write_payloads(self):
        fake = Provider()
        for action, value in [("arbitrary", {}), ("create", {}), ("delete", "../wrong")]:
            with self.assertRaises(cf.CloudflarePlanError):
                txn._write(target(), WRITE_TOKEN, action, value, fake.request)
        with patch.object(txn, "LIMIT", 1):
            with self.assertRaises(cf.CloudflarePlanError):
                txn._write(target(), WRITE_TOKEN, "create", None, fake.request)
        self.assertFalse(fake.writes)

    def test_coordination_lock_and_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "lock"
            path.touch(mode=0o600)
            args = SimpleNamespace(lock_file=str(path), read_token_file="/fixture/read", write_token_file="/fixture/write")
            with txn._exclusive_lock(args):
                with self.assertRaises(cf.CloudflarePlanError), txn._exclusive_lock(args):
                    self.fail("lock should be busy")
            path.write_text("unexpected", encoding="ascii")
            with self.assertRaises(cf.CloudflarePlanError), txn._exclusive_lock(args):
                self.fail("lock should be empty")
            path.write_text("", encoding="ascii")
            for bad in (None, "relative", "/fixture/read", str(path.parent / ".." / "lock")):
                with self.assertRaises(cf.CloudflarePlanError), txn._exclusive_lock(
                        SimpleNamespace(lock_file=bad, read_token_file="/fixture/read", write_token_file="/fixture/write")):
                    self.fail("invalid lock")
            fake = Provider()
            plan = prepare(fake)
            receipt = apply(fake, plan)
            rollback_plan = txn.prepare_rollback(plan, receipt, *window())
            ref, start, end = window()
            commands = [
                (["txn", "prepare"], {"target": target(), "window_ref": ref, "issued_at": start, "expires_at": end}, 0),
                (["txn", "apply"], plan, 1),
                (["txn", "apply", "--approve-change-sha256", plan["approval_digest"],
                  "--lock-file", str(path)], plan, 0),
                (["txn", "prepare-rollback"], {"plan": plan, "receipt": receipt,
                                               "window_ref": ref, "issued_at": start, "expires_at": end}, 0),
                (["txn", "rollback"], {"plan": plan, "receipt": receipt, "rollback": rollback_plan}, 1),
                (["txn", "rollback", "--approve-change-sha256", rollback_plan["approval_digest"],
                  "--lock-file", str(path)], {"plan": plan, "receipt": receipt, "rollback": rollback_plan}, 0),
            ]
            for argv, value, code in commands:
                with patch("sys.argv", argv), patch("sys.stdin", TextIOWrapper(BytesIO(json.dumps(value).encode()))), patch(
                        "sys.stdout", StringIO()) as output, patch.object(
                        txn, "_cli_client", return_value=fake.client()), patch.object(
                        txn, "read_token_file", return_value=WRITE_TOKEN), patch.object(
                        txn, "prepare_transaction", return_value=plan), patch.object(
                        txn, "apply_transaction", return_value=receipt), patch.object(
                        txn, "rollback_transaction", return_value={"status": "rolled-back"}):
                    self.assertEqual(txn.main(), code)
                    self.assertNotIn(WRITE_TOKEN, output.getvalue())
        with patch("sys.argv", ["txn", "prepare"]), patch("sys.stdin", TextIOWrapper(BytesIO(b"x" * (txn.INPUT_LIMIT + 1)))), patch("sys.stdout", StringIO()):
            self.assertEqual(txn.main(), 1)

    def test_read_approval_precedes_token_access(self):
        args = SimpleNamespace(approve_read_sha256="wrong", read_token_file="/fixture/token")
        with patch.object(txn, "read_token_file", return_value=READ_TOKEN) as read:
            with self.assertRaises(cf.CloudflarePlanError):
                txn._cli_client(target(), args)
            read.assert_not_called()
            args.approve_read_sha256 = txn.read_scope_digest(target())
            self.assertIsInstance(txn._cli_client(target(), args), cf.ReadClient)
            read.assert_called_once()
