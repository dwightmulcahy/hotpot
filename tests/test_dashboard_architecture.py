from __future__ import annotations

import unittest
from pathlib import Path


class DashboardArchitectureTests(unittest.TestCase):
    def test_single_runtime_entrypoint_and_static_enhancements(self) -> None:
        root = Path(__file__).resolve().parents[1]
        server = (root / "dashboard" / "server.py").read_text(encoding="utf-8")
        main = (root / "dashboard" / "main.py").read_text(encoding="utf-8")
        policy_runtime = (root / "dashboard" / "policy_runtime.py").read_text(
            encoding="utf-8"
        )
        dockerfile = (root / "Dockerfile.dashboard").read_text(encoding="utf-8")
        security_js = (root / "dashboard" / "static" / "security.js").read_text(
            encoding="utf-8"
        )
        observability_js = (
            root / "dashboard" / "static" / "observability.js"
        ).read_text(encoding="utf-8")
        campaigns_js = (
            root / "dashboard" / "static" / "campaigns.js"
        ).read_text(encoding="utf-8")
        self.assertIn("class DashboardApplication(TransactionalProductionDashboard)", server)
        self.assertNotIn(".replace(", server)
        self.assertIn("partition(\"</head>\")", server)
        self.assertIn("add_static", server)
        self.assertIn("register_api_routes(app, dashboard)", server)
        self.assertIn("/static/campaigns.js", server)
        self.assertIn('CMD ["python", "-m", "dashboard.main"]', dockerfile)
        self.assertIn("from .policy_runtime import build_app as build_dashboard_app", main)
        self.assertIn("class PolicyDashboardApplication(DashboardApplication)", policy_runtime)
        self.assertNotIn("class Dashboard", main)
        self.assertIn("X-Hotpot-CSRF", security_js)
        self.assertIn("/api/notifications/test", observability_js)
        self.assertIn("Investigation timeline", observability_js)
        self.assertIn("/api/campaign/", campaigns_js)
        self.assertIn("data-campaign-actor", campaigns_js)
        self.assertIn("Observational only", campaigns_js)

    def test_old_entrypoints_are_compatibility_shims_not_layers(self) -> None:
        root = Path(__file__).resolve().parents[1] / "dashboard"
        secure = (root / "secure_production.py").read_text(encoding="utf-8")
        observability = (root / "observability_production.py").read_text(
            encoding="utf-8"
        )
        routed = (root / "routed_production.py").read_text(encoding="utf-8")
        for text in (secure, observability, routed):
            self.assertIn("from .server import", text)
            self.assertNotIn("class ", text)

    def test_legacy_dashboard_module_remains_import_compatible(self) -> None:
        root = Path(__file__).resolve().parents[1] / "dashboard"
        legacy = (root / "app.py").read_text(encoding="utf-8")
        self.assertIn("class Dashboard:", legacy)
        self.assertIn("def aggregate", legacy)


class WhatsNewTests(unittest.TestCase):
    def test_included_only_with_bundled_notes(self) -> None:
        import tempfile

        from dashboard import server

        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "missing.json"
            self.assertNotIn("whats-new.js", server.dashboard_page(missing))
            notes = Path(tmp) / "changelog.json"
            notes.write_text('{"current": "1.0.0", "releases": []}')
            page = server.dashboard_page(notes)
        self.assertIn('<script src="/static/whats-new.js" data-src="/static/changelog.json"', page)
        self.assertLess(page.index("whats-new.js"), page.index("</head>"))
        self.assertIn("data-whats-new", page)
        self.assertTrue((server.STATIC_DIR / "whats-new.js").is_file())


class BrandingTests(unittest.TestCase):
    def test_favicon_and_version_badge(self) -> None:
        import os
        import tempfile
        from unittest import mock

        from dashboard import server

        with mock.patch.dict(os.environ, {"HOTPOT_VERSION": "v1.2.3<x>"}):
            with tempfile.TemporaryDirectory() as tmp:
                page = server.dashboard_page(Path(tmp) / "missing.json")
        head = page[: page.index("</head>")]
        self.assertIn('<link rel="icon" href="/static/favicon.svg" type="image/svg+xml">', head)
        self.assertIn('<meta name="hotpot-version" content="v1.2.3&lt;x&gt;">', head)
        self.assertIn('id="appVersion" class="app-version" type="button" data-whats-new', page)
        self.assertTrue((server.STATIC_DIR / "favicon.svg").is_file())

    def test_favicon_ico_redirects(self) -> None:
        import asyncio

        from aiohttp import web

        from dashboard import server

        with self.assertRaises(web.HTTPMovedPermanently) as raised:
            asyncio.run(server.favicon_redirect(None))  # type: ignore[arg-type]
        self.assertEqual(raised.exception.location, "/static/favicon.svg")


if __name__ == "__main__":
    unittest.main()
