from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from aiohttp import encode_basic_auth
from aiohttp.test_utils import TestClient, TestServer

from dashboard import runtime as core
from dashboard.applications import (
    LIMIT, MAX_ROWS, _recent, inventory, project_discovery, read_discovery, select_rows,
)
from dashboard.main import build_app
from hotpot_common.app_registry import AppRegistry, RegistryApp


def manifest():
    services = []
    for service, app, role, running, bindings in (
        ("backend", "one", "backend", True, [{"address": "10.80.0.42", "port": 8080}]),
        ("worker", "one", "worker", False, []),
        ("extra", "other", "backend", None, []),
    ):
        services.append({"service": service,
                         "declared": {"app_id": app, "role": role, "volume_refs": ["/private/volume"]},
                         "runtime": {"running": running, "published": bindings} if running is not None else None})
    return {"schema": 1, "evidence_source": "offline-projections", "protection": "unverified",
            "projects": [{"project": "sample", "services": services,
                          "working_dir": "/private/project", "compose_files": ["/private/compose.yml"]}],
            "applications": [
                {"id": "one", "status": "candidate", "members": [
                    {"project": "sample", "service": "backend", "role": "backend"},
                    {"project": "sample", "service": "worker", "role": "worker"}]},
                {"id": "other", "status": "needs-input", "members": [
                    {"project": "sample", "service": "extra", "role": "backend"}]},
            ],
            "networks": [], "potential_port_conflicts": []}


class ProjectionTests(unittest.TestCase):
    def test_projection_omits_private_details_and_reports_snapshot_only(self):
        result = project_discovery(manifest())
        self.assertTrue(result["one"]["exposure"])
        self.assertFalse(result["other"]["exposure"])
        self.assertEqual(result["one"]["members"][1][-1], "reported stopped")
        self.assertEqual(result["other"]["members"][0][-1], "unknown")
        self.assertNotIn("/private/", str(result))
        self.assertNotIn("10.80.0.42", str(result))
        data = manifest()
        data["projects"][0]["services"][2]["declared"] = None
        data["applications"].pop()
        self.assertEqual(set(project_discovery(data)), {"one"})

    def test_reject_invalid_and_ambiguous_projection(self):
        for update in ({"schema": True}, {"schema": 2}, {"evidence_source": "raw"}, {"protection": "verified"},
                       {"projects": None}, {"projects": [{}] * (MAX_ROWS + 1)}):
            with self.subTest(update=list(update)), self.assertRaises(ValueError):
                project_discovery({**manifest(), **update})
        edits = [
            lambda d: d["projects"].append(copy.deepcopy(d["projects"][0])),
            lambda d: d["projects"][0]["services"].append(copy.deepcopy(d["projects"][0]["services"][0])),
            lambda d: d["projects"][0]["services"][0]["runtime"].update(running="true"),
            lambda d: d["applications"].append(copy.deepcopy(d["applications"][0])),
            lambda d: d["applications"][0].update(id="../one"),
            lambda d: d["applications"][0].update(status="protected"),
            lambda d: d["applications"][0]["members"][0].update(role="root"),
            lambda d: d["applications"][0]["members"][0].update(role="worker"),
            lambda d: d["applications"][0]["members"].append(copy.deepcopy(d["applications"][0]["members"][0])),
        ]
        for edit in edits:
            data = manifest()
            edit(data)
            with self.assertRaises(ValueError):
                project_discovery(data)

    def test_file_boundary_rejects_unsafe_and_excessive_input(self):
        self.assertEqual(read_discovery(""), ("not configured", {}))
        self.assertEqual(read_discovery("relative.json"), ("unavailable", {}))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "inventory.json"
            self.assertEqual(read_discovery(str(path)), ("unavailable", {}))
            path.write_text(json.dumps(manifest()), encoding="utf-8")
            self.assertEqual(read_discovery(str(path))[0], "imported (time unknown)")
            symlink = Path(tmp) / "link"
            symlink.symlink_to(path)
            self.assertEqual(read_discovery(str(symlink)), ("unavailable", {}))
            fifo = Path(tmp) / "fifo"
            os.mkfifo(fifo)
            self.assertEqual(read_discovery(str(fifo)), ("unavailable", {}))
            for body in ('{"schema":1,"schema":1}', "x" * (LIMIT + 1), "[]", "{"):
                path.write_text(body, encoding="utf-8")
                self.assertEqual(read_discovery(str(path)), ("unavailable", {}))
            path.write_text("{}", encoding="utf-8")
            with patch("dashboard.applications.LIMIT", 1), patch("dashboard.applications.os.fstat") as info:
                info.return_value.st_mode = 0o100600
                info.return_value.st_size = 0
                self.assertEqual(read_discovery(str(path)), ("unavailable", {}))

    def test_freshness_missing_stale_duplicate_and_failed_probe(self):
        now = datetime.now(timezone.utc)
        self.assertFalse(_recent("bad", now, 60))
        self.assertFalse(_recent("2026-01-01T00:00:00", now, 60))
        self.assertFalse(_recent((now + timedelta(seconds=1)).isoformat(), now, 60))
        self.assertFalse(_recent("x" * 65, now, 60))
        registry = AppRegistry((RegistryApp("one", "One", "http://fixture", (), None, None, None),), "fixture")
        app = {"id": "one", "error": None,
               "upstream_health": {"healthy": False, "last_checked": now.isoformat()}}
        cache = {"generated_at": now.isoformat(), "apps": [app]}
        rows = inventory(registry, cache, {}, now=now, max_age=60)
        self.assertEqual(rows[0]["backend"], "failed")
        self.assertEqual(rows[0]["protection"], "unknown")
        for observed in ({"apps": [app]}, {"generated_at": now.isoformat(), "apps": [app, app]},
                         {"generated_at": now.isoformat(), "apps": [None, app | {"error": "private"}]}):
            row = inventory(registry, observed, {}, now=now, max_age=60)[0]
            self.assertEqual(row["backend"], "unknown")
            self.assertNotIn("private", str(row))
        self.assertEqual(select_rows(rows, "", "unknown", "name"), [])
        with self.assertRaises(ValueError):
            select_rows(rows, "x" * 129, "all", "name")


class ApplicationsWebTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "inventory.json"
        self.path.write_text(json.dumps(manifest()), encoding="utf-8")
        self.env = patch.dict(os.environ, {
            "HOTPOT_DASHBOARD_DATA_DIR": self.tmp.name,
            "HOTPOT_DASHBOARD_TOKEN": "synthetic-viewer",
            "HOTPOT_ADMIN_TOKEN": "synthetic-collector",
            "HOTPOT_DASHBOARD_INSTANCES": json.dumps([
                {"id": "one", "name": "Zulu <script>bad</script>", "url": "http://private.invalid/private-path"},
                {"id": "missing", "name": "Alpha", "url": "http://private.invalid/other-path"},
            ]),
            "HOTPOT_APPLICATION_INVENTORY_FILE": str(self.path),
            "HOTPOT_CLOUDFLARE_ENFORCEMENT_ENABLED": "false",
        }, clear=False)
        self.env.start()
        app = build_app()
        # Retain actual production routes and auth; do not start background
        # collectors, metrics, backup, or any outbound integrations.
        app.on_startup.clear()
        app.on_cleanup.clear()
        now = datetime.now(timezone.utc).isoformat()
        app[core.DASHBOARD_KEY].cache = {
            "generated_at": now, "apps": [{"id": "one", "error": None,
                                           "upstream_health": {"healthy": True, "last_checked": now},
                                           "upstream": "http://private.invalid/SECRET"}],
        }
        self.client = TestClient(TestServer(app))
        self.auth = {"Authorization": encode_basic_auth("operator", "synthetic-viewer")}
        await self.client.start_server()

    async def asyncTearDown(self):
        await self.client.close()
        self.env.stop()
        self.tmp.cleanup()

    async def test_page_navigation_auth_sanitized_and_read_only(self):
        self.assertEqual((await self.client.get("/applications")).status, 401)
        self.assertEqual((await self.client.get("/applications", headers={"Authorization": encode_basic_auth("operator", "wrong")})).status, 401)
        from dashboard.server import build_app as compatibility_app
        compatibility = compatibility_app()
        self.assertTrue(any(route.resource.canonical == "/applications"
                            for route in compatibility.router.routes()))
        index = await self.client.get("/", headers=self.auth)
        self.assertIn('href="/applications"', await index.text())
        response = await self.client.get("/applications", headers=self.auth)
        self.assertEqual(response.status, 200)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertIn("default-src 'none'", response.headers["Content-Security-Policy"])
        body = await response.text()
        for value in ("synthetic-collector", "synthetic-viewer", "/private/", "private.invalid",
                      str(self.path), "10.80.0.42", "<script>"):
            self.assertNotIn(value, body)
        self.assertIn("Zulu &lt;script&gt;bad&lt;/script&gt;", body)
        self.assertIn("backend port reported; unverified", body)
        self.assertIn("responsive", body)
        self.assertIn("needs-input", body)
        self.assertIn("Unknown", body)
        self.assertEqual((await self.client.post("/applications", headers=self.auth)).status, 405)
        # Dashboard session issued by index also works.
        self.assertEqual((await self.client.get("/applications")).status, 200)

    async def test_search_sort_filter_and_invalid_import(self):
        for query, expected in (
            ("q=Zulu", "1 applications"), ("status=discovered", "1 applications"),
            ("status=registered", "2 applications"), ("status=needs-input", "1 applications"),
            ("status=exposure", "1 applications"), ("status=unknown", "2 applications"),
            ("sort=id", "3 applications"), ("sort=status", "3 applications"),
            ("q=nomatch", "No applications match"), ("q=%3Cscript%3E", "&lt;script&gt;"),
        ):
            result = await self.client.get("/applications?" + query, headers=self.auth)
            self.assertEqual(result.status, 200)
            self.assertIn(expected, await result.text())
        for query in ("status=invalid", "sort=invalid"):
            self.assertEqual((await self.client.get("/applications?" + query, headers=self.auth)).status, 400)
        self.path.unlink()
        body = await (await self.client.get("/applications", headers=self.auth)).text()
        self.assertIn("Discovery inventory: unavailable", body)
        self.assertIn("2 applications", body)
        self.assertNotIn("backend port reported", body)


if __name__ == "__main__":
    unittest.main()
