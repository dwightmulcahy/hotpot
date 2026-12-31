from __future__ import annotations

import json
import os
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch

from aiohttp import encode_basic_auth
from aiohttp.test_utils import TestClient, TestServer

from dashboard.applications import project_discovery
from dashboard.main import build_app
from dashboard.onboarding import BODY_LIMIT, build_review
from hotpot_common.app_registry import AppRegistry, RegistryApp
from test_dashboard_applications import manifest


def fields(**changes):
    values = {"source": "manual", "discovered_id": "", "app_id": "new-app",
              "project": "sample-project", "backend_service": "sample-backend",
              "profile": "standard-compose-lan", "lan_port": "8111",
              "preserve_bookmarks": "yes"}
    values.update(changes)
    return values


class ReviewPlanTests(unittest.TestCase):
    def setUp(self):
        self.registry = AppRegistry(
            (RegistryApp("one", "Registered", "http://private.invalid/private-path", (), None, None, None),),
            "private-source",
        )
        self.discovery = project_discovery(manifest())

    def test_manual_and_discovered_plan_are_review_only(self):
        plan = build_review(fields(), self.registry, self.discovery)
        self.assertEqual(plan["backend"], {"project": "sample-project", "service": "sample-backend"})
        self.assertEqual(plan["lan"]["existing_port"], 8111)
        self.assertTrue(plan["lan"]["preserve_existing_address_and_port"])
        self.assertFalse(plan["lan"]["actual_address_verified"])
        self.assertEqual(plan["public_access"], "not requested")
        self.assertFalse(plan["deployment"]["apply"])
        self.assertFalse(plan["deployment"]["executable"])
        discovered = build_review(fields(source="discovered", discovered_id="one",
                                         app_id="", project="", backend_service="", profile="qnap-lan"),
                                  self.registry, self.discovery)
        self.assertEqual(discovered["registry_state"], "registered")
        self.assertEqual(discovered["backend"]["service"], "backend")
        self.assertIn("reported backend publication", str(discovered))
        self.assertIn("QNAP Container Station", str(discovered))
        self.assertNotIn("10.80.0.42", str(discovered))
        self.assertNotIn("private-path", str(discovered))
        other = build_review(fields(source="discovered", discovered_id="other",
                                    app_id="", project="", backend_service=""),
                             self.registry, self.discovery)
        self.assertIn("Resolve discovery identity", str(other))
        ambiguous = {"one": {"members": (), "status": "needs-input", "exposure": False}}
        self.assertIsNone(build_review(fields(source="discovered", discovered_id="one",
                                              app_id="", project="", backend_service=""),
                                       self.registry, ambiguous)["backend"])

    def test_invalid_input_never_generates_plan(self):
        failures = [
            {"profile": "cloudflare"}, {"profile": "mixed"}, {"preserve_bookmarks": "no"},
            {"lan_port": "0"}, {"lan_port": "65536"}, {"lan_port": "080"},
            {"lan_port": "1e3"}, {"source": "public"}, {"app_id": "../x"},
            {"project": "/private/path"}, {"backend_service": "x;touch"},
            {"app_id": "one"}, {"app_id": "other"}, {"discovered_id": "one"},
            {"source": "discovered", "discovered_id": "one"},
            {"source": "discovered", "discovered_id": "nope", "app_id": "",
             "project": "", "backend_service": ""},
            {"unknown_field": "secret"},
        ]
        for edits in failures:
            with self.subTest(edits=edits), self.assertRaises(ValueError):
                build_review(fields(**edits), self.registry, self.discovery)


class WizardWebTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "discovery.json"
        self.path.write_text(json.dumps(manifest()), encoding="utf-8")
        self.env = patch.dict(os.environ, {
            "HOTPOT_DASHBOARD_DATA_DIR": self.tmp.name,
            "HOTPOT_DASHBOARD_TOKEN": "synthetic-viewer",
            "HOTPOT_ADMIN_TOKEN": "synthetic-collector",
            "HOTPOT_DASHBOARD_INSTANCES": json.dumps([{"id": "one", "name": "One",
                                                       "url": "http://private.invalid/private-path"}]),
            "HOTPOT_APPLICATION_INVENTORY_FILE": str(self.path),
            "HOTPOT_CLOUDFLARE_ENFORCEMENT_ENABLED": "false",
        }, clear=False)
        self.env.start()
        app = build_app()
        app.on_startup.clear()
        app.on_cleanup.clear()
        self.client = TestClient(TestServer(app))
        self.auth = {"Authorization": encode_basic_auth("operator", "synthetic-viewer")}
        await self.client.start_server()

    async def asyncTearDown(self):
        await self.client.close()
        self.env.stop()
        self.tmp.cleanup()

    async def open_wizard(self):
        page = await self.client.get("/applications/onboard", headers=self.auth)
        self.assertEqual(page.status, 200)
        body = await page.text()
        csrf = re.search(r'name="csrf" value="([^"]+)"', body).group(1)
        return csrf, body

    async def test_authenticated_review_download_and_staleness(self):
        self.assertEqual((await self.client.get("/applications/onboard")).status, 401)
        self.assertEqual((await self.client.post("/applications/onboard/review", data=fields())).status, 401)
        csrf, body = await self.open_wizard()
        self.assertIn("Choose application", body)
        self.assertIn("one · candidate", body)
        self.assertIn("other · needs-input", body)
        self.assertIn("Keep the existing LAN address and port", body)
        # Session access also works without Basic credentials and retains same CSRF.
        session_page = await self.client.get("/applications/onboard")
        self.assertIn(csrf, await session_page.text())
        applications = await self.client.get("/applications")
        self.assertIn('href="/applications/onboard"', await applications.text())
        data = fields(source="discovered", discovered_id="one",
                      app_id="", project="", backend_service="", csrf=csrf)
        review = await self.client.post("/applications/onboard/review", data=data)
        self.assertEqual(review.status, 200)
        body = await review.text()
        self.assertIn("not an executable deployment plan", body)
        digest = re.search(r'name="review_digest" value="([^"]+)"', body).group(1)
        self.assertNotIn("/private/", body)
        self.assertNotIn("private.invalid", body)
        downloaded = await self.client.post("/applications/onboard/download",
                                            data=data | {"review_digest": digest})
        self.assertEqual(downloaded.status, 200)
        self.assertIn("attachment", downloaded.headers["Content-Disposition"])
        self.assertEqual(downloaded.headers["Cache-Control"], "no-store")
        plan = await downloaded.json()
        self.assertEqual(plan["application_id"], "one")
        self.assertFalse(plan["deployment"]["apply"])
        self.assertNotIn("private", json.dumps(plan))
        self.assertNotIn(csrf, json.dumps(plan))
        for changes in ({"review_digest": "bad"}, {"lan_port": "2120"}):
            result = await self.client.post("/applications/onboard/download",
                                            data=data | {"review_digest": digest} | changes)
            self.assertEqual(result.status, 409)
        # Re-read the discovery input for download; disappearing evidence fails closed.
        self.path.unlink()
        failed = await self.client.post("/applications/onboard/download",
                                        data=data | {"review_digest": digest})
        self.assertEqual(failed.status, 400)

    async def test_csrf_shape_content_limit_and_no_apply_route(self):
        csrf, _ = await self.open_wizard()
        valid = fields(csrf=csrf)
        self.assertEqual((await self.client.post("/applications/onboard/review",
                                                data=valid | {"csrf": "wrong"})).status, 403)
        self.assertEqual((await self.client.post("/applications/onboard/review",
                                                data=valid | {"csrf": "a" * 43})).status, 403)
        self.assertEqual((await self.client.post("/applications/onboard/review",
                                                data=valid | {"profile": "mixed"})).status, 400)
        self.assertEqual((await self.client.post("/applications/onboard/review", json=valid)).status, 400)
        duplicate = list(valid.items()) + [("app_id", "other")]
        self.assertEqual((await self.client.post("/applications/onboard/review", data=duplicate)).status, 400)
        self.assertEqual((await self.client.post("/applications/onboard/review",
                                                data=valid | {"project": "x" * (BODY_LIMIT + 1)})).status, 413)

        async def chunks():
            yield b"x" * BODY_LIMIT
            yield b"x"
        self.assertEqual((await self.client.post("/applications/onboard/review", data=chunks(),
                                                headers={"Content-Type": "application/x-www-form-urlencoded"})).status, 413)
        self.assertEqual((await self.client.post("/applications/onboard/review",
                                                data=b"\xff",
                                                headers={"Content-Type": "application/x-www-form-urlencoded"})).status, 400)
        self.assertEqual((await self.client.get("/applications/onboard/download")).status, 405)
        self.assertEqual((await self.client.post("/applications/onboard/apply", data=valid)).status, 404)
        review = await self.client.post("/applications/onboard/review", data=valid)
        self.assertEqual(review.status, 200)
        self.assertIn("new-app", await review.text())


if __name__ == "__main__":
    unittest.main()
