import io
import os
import stat
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest.mock import patch

from hotpot import config, main, preflight


MIXED = """
schema_version = 2
[[apps]]
id = "example-lan"
profiles = ["generic"]
[apps.dashboard]
url = "http://gateway-lan:18081"
[apps.deployment]
service = "gateway-lan"
[apps.credentials]
collector_token_file = "/run/secrets/example-lan/collector"
policy_token_file = "/run/secrets/example-lan/policy"
[apps.cloudflare]
zone_id = "example-zone"
hosts = ["example.test"]
[apps.deployment.desired]
project = "example"
backend_service = "web"
backend_protocol = "http"
backend_port = 8080
network = "backend-net"
backend_address = "172.20.0.5"
workers = ["worker"]
tunnel_id = "example-tunnel"
[[apps.deployment.desired.listeners]]
address = "192.0.2.10"
port = 8120
ingress = "lan"
cidrs = ["192.0.2.0/24"]
[[apps.deployment.desired.listeners]]
address = "172.21.0.5"
port = 8080
ingress = "trusted-proxy"
scope = "private-network"
network = "tunnel-net"
trusted_peer = "172.21.0.4/32"
[[apps.deployment.desired.ingress_cores]]
id = "example-lan"
service = "gateway-lan"
dashboard_url = "http://gateway-lan:18081"
collector_token_file = "/run/secrets/example-lan/collector"
policy_token_file = "/run/secrets/example-lan/policy"
listener_address = "192.0.2.10"
listener_port = 8120
[[apps.deployment.desired.ingress_cores]]
id = "example-public"
service = "gateway-public"
dashboard_url = "http://gateway-public:18081"
collector_token_file = "/run/secrets/example-public/collector"
policy_token_file = "/run/secrets/example-public/policy"
listener_address = "172.21.0.5"
listener_port = 8080
"""


def env(public=False):
    return {"HOTPOT_ENABLE_SPLIT_INGRESS": "true", "HOTPOT_APP_REGISTRY": "/example/registry.toml",
            "HOTPOT_INSTANCE_ID": "example-public" if public else "example-lan",
            "HOTPOT_BIND": "172.21.0.5" if public else "192.0.2.10",
            "HOTPOT_PORT": "8080" if public else "8120",
            "HOTPOT_UPSTREAM": "http://172.20.0.5:8080", "HOTPOT_CLIENT_IP_MODE": "cloudflare" if public else "direct",
            "HOTPOT_TRUSTED_PROXY_CIDRS": "172.21.0.4/32" if public else ""}


class SplitCoreStartupTests(unittest.TestCase):
    def test_exact_own_scope_and_listener(self):
        for public in (False, True):
            current = env(public)
            with patch.dict(os.environ, current, clear=True), patch("pathlib.Path.open", return_value=io.BytesIO(MIXED.encode())), patch.object(
                    config, "_scoped_file_secret", side_effect=["collector-token", "policy-token"]) as secrets, patch.object(config, "_file_secret") as legacy:
                settings = config.Settings.from_env()
            self.assertTrue(settings.split_ingress)
            self.assertEqual(settings.instance_id, current["HOTPOT_INSTANCE_ID"])
            self.assertEqual(settings.bind, current["HOTPOT_BIND"])
            self.assertEqual(settings.port, int(current["HOTPOT_PORT"]))
            self.assertEqual(settings.enabled_profiles, ("generic",))
            self.assertIsNone(settings.admin_token)
            self.assertEqual(settings.collector_token, "collector-token")
            self.assertEqual(settings.policy_token, "policy-token")
            self.assertEqual([call.args[0] for call in secrets.call_args_list],
                             [f"/run/secrets/{settings.instance_id}/collector", f"/run/secrets/{settings.instance_id}/policy"])
            legacy.assert_not_called()

    def test_default_and_invalid_split_fail_before_secret_read(self):
        current = env()
        del current["HOTPOT_ENABLE_SPLIT_INGRESS"]
        with patch.dict(os.environ, current, clear=True), patch("pathlib.Path.read_bytes", return_value=MIXED.encode()), patch.object(config, "_scoped_file_secret") as secret:
            with self.assertRaisesRegex(RuntimeError, "planning-only"):
                config.Settings.from_env()
            secret.assert_not_called()
        mutations = [
            ("HOTPOT_ENABLE_SPLIT_INGRESS", "unexpected"),
            ("HOTPOT_INSTANCE_ID", ""), ("HOTPOT_INSTANCE_ID", " example-public "),
            ("HOTPOT_INSTANCE_ID", "gateway-public"), ("HOTPOT_APP_REGISTRY", ""),
            ("HOTPOT_BIND", "0.0.0.0"), ("HOTPOT_PORT", "8121"),
            ("HOTPOT_CLIENT_IP_MODE", "cloudflare"),
            ("HOTPOT_TRUSTED_PROXY_CIDRS", "0.0.0.0/0"),
            ("HOTPOT_UPSTREAM", "http://wrong:8080"),
            ("HOTPOT_UPSTREAM", "http://172.20.0.5:8080///"),
        ]
        mutations += [(name + suffix, "forbidden-value") for name in (
            "HOTPOT_ADMIN_TOKEN", "HOTPOT_COLLECTOR_TOKEN", "HOTPOT_POLICY_TOKEN")
            for suffix in ("", "_FILE")]
        for key, value in mutations:
            current = env()
            current[key] = value
            with self.subTest(key=key), patch.dict(os.environ, current, clear=True), patch(
                    "pathlib.Path.open", return_value=io.BytesIO(MIXED.encode())), patch.object(
                    config, "_scoped_file_secret") as scoped, patch.object(config, "_file_secret") as legacy:
                with self.assertRaises(RuntimeError):
                    config.Settings.from_env()
                scoped.assert_not_called()
                legacy.assert_not_called()

    def test_missing_profiles_same_tokens_and_registry_errors(self):
        with patch.dict(os.environ, env(), clear=True), patch("pathlib.Path.open", return_value=io.BytesIO(
                MIXED.replace('profiles = ["generic"]', '').encode())), patch.object(config, "_scoped_file_secret") as token:
            with self.assertRaisesRegex(RuntimeError, "profile"):
                config.Settings.from_env()
            token.assert_not_called()
        with patch.dict(os.environ, env(), clear=True), patch("pathlib.Path.open", return_value=io.BytesIO(MIXED.encode())), patch.object(
                config, "_scoped_file_secret", return_value="same-token"):
            with self.assertRaisesRegex(RuntimeError, "must differ"):
                config.Settings.from_env()
        for raw in (b"x" * (config._MAX_REGISTRY_BYTES + 1), b"broken = raw-improper"):
            with patch("pathlib.Path.open", return_value=io.BytesIO(raw)), self.assertRaisesRegex(
                    RuntimeError, "Could not validate"):
                config._load_split_registry("/example/registry.toml")
        with patch("pathlib.Path.open", side_effect=OSError()), self.assertRaises(RuntimeError):
            config._load_split_registry("/example/registry.toml")

    def test_legacy_without_split(self):
        with patch.dict(os.environ, {"HOTPOT_UPSTREAM": "http://legacy:80", "HOTPOT_ADMIN_TOKEN": "legacy-token"}, clear=True):
            settings = config.Settings.from_env()
        self.assertFalse(settings.split_ingress)
        self.assertEqual(settings.admin_token, "legacy-token")
        legacy = b'[[apps]]\nid = "legacy"\nprofiles = ["generic"]\n[apps.dashboard]\nurl = "http://legacy:80"\n'
        with patch.dict(os.environ, {"HOTPOT_UPSTREAM": "http://legacy:80", "HOTPOT_APP_REGISTRY": "/example/legacy.toml",
                                      "HOTPOT_INSTANCE_ID": "legacy", "HOTPOT_ENABLE_SPLIT_INGRESS": "false"}, clear=True), patch("pathlib.Path.read_bytes", return_value=legacy):
            self.assertEqual(config.Settings.from_env().instance_id, "legacy")

    def test_main_entrypoint_uses_exact_validated_settings(self):
        current = env(public=True)
        with patch.dict(os.environ, current, clear=True), patch("pathlib.Path.open", return_value=io.BytesIO(MIXED.encode())) as registry, patch.object(
                config, "_scoped_file_secret", side_effect=["collector-token", "policy-token"]) as tokens, patch.object(
                main.sys, "argv", ["hotpot"]), patch.object(main, "run_preflight", return_value={"ok": True}) as check, patch.object(
                main, "build_app", return_value="synthetic-app") as build, patch.object(main.web, "run_app") as run:
            main.main()
            settings = check.call_args.args[0]
            self.assertEqual(settings.instance_id, "example-public")
            build.assert_called_once_with(settings)
            run.assert_called_once_with("synthetic-app", host="172.21.0.5", port=8080, access_log=None)
            registry.assert_called_once()
            self.assertEqual(tokens.call_count, 2)
        with patch.dict(os.environ, {**current, "HOTPOT_ADMIN_TOKEN_FILE": "/unapproved/global"}, clear=True), patch(
                "pathlib.Path.open", return_value=io.BytesIO(MIXED.encode())), patch.object(config, "_scoped_file_secret") as token, patch.object(
                main.sys, "argv", ["hotpot"]), patch.object(main.web, "run_app") as run:
            with self.assertRaisesRegex(RuntimeError, "Split-ingress settings invalid") as failure:
                main.main()
            self.assertNotIn("/unapproved/global", str(failure.exception))
            run.assert_not_called()
            token.assert_not_called()
        with patch.object(main.sys, "argv", ["hotpot", "--check-config"]), patch.object(
                main, "run_preflight", return_value={"ok": False}), redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as failure:
            main.main()
        self.assertEqual(failure.exception.code, 2)
        with patch.dict(os.environ, current, clear=True), patch("pathlib.Path.open", return_value=io.BytesIO(MIXED.encode())), patch.object(
                config, "_scoped_file_secret", side_effect=["collector-token", "policy-token"]), patch.object(
                main.sys, "argv", ["hotpot"]), patch.object(main, "run_preflight", return_value={"ok": False}), self.assertRaisesRegex(
                RuntimeError, "preflight failed"):
            main.main()

    def test_preflight_rejects_global_override_before_secret_reads(self):
        current = {**env(), "HOTPOT_ADMIN_TOKEN_FILE": "/unapproved/global"}
        with patch.dict(os.environ, current, clear=True), patch("pathlib.Path.open", return_value=io.BytesIO(MIXED.encode())), patch(
                "pathlib.Path.read_text") as read, patch.object(config, "_scoped_file_secret") as token:
            result = preflight.run_preflight(check_bind=False)
        self.assertFalse(result["ok"])
        self.assertNotIn("/unapproved/global", str(result))
        token.assert_not_called()
        read.assert_not_called()
        with patch.dict(os.environ, {}, clear=True):
            self.assertFalse(preflight.settings_failure(RuntimeError("legacy problem"))["ok"])

    def test_successful_split_preflight_recognizes_scoped_credentials(self):
        with patch.dict(os.environ, env(public=True), clear=True), patch("pathlib.Path.open", return_value=io.BytesIO(MIXED.encode())), patch.object(
                config, "_scoped_file_secret", side_effect=["collector-token", "policy-token"]), patch(
                "pathlib.Path.mkdir"), patch.object(preflight.tempfile, "NamedTemporaryFile"), patch.object(
                preflight.RuleEngine, "load", return_value=SimpleNamespace(rules=[object()])), patch.object(
                preflight, "Allowlist"), patch.object(preflight, "ClientIPResolver"):
            result = preflight.run_preflight(check_bind=False)
        self.assertTrue(result["ok"])
        token = next(item for item in result["checks"] if item["id"] == "admin-token")
        self.assertEqual(token["status"], "pass")
        self.assertIn("Scoped", token["detail"])


class ScopedFileReadTests(unittest.TestCase):
    def test_scoped_file_reads_are_nofollow_and_bounded(self):
        info = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_nlink=1, st_uid=os.geteuid(),
                               st_dev=1, st_ino=2, st_size=6, st_mtime_ns=1, st_ctime_ns=2)
        path = "/run/secrets/example-lan/collector"
        with patch.object(config.os, "open", side_effect=[10, 11, 12, 13, 14]) as opened, patch.object(
                config.os, "close"), patch.object(config.os, "fstat", return_value=info), patch.object(
                config.os, "fdopen", return_value=io.BytesIO(b"token\n")):
            self.assertEqual(config._scoped_file_secret(path), "token")
            self.assertTrue(all(call.args[1] & os.O_NOFOLLOW for call in opened.call_args_list))
        for changes in ({"st_mode": stat.S_IFREG | 0o644}, {"st_nlink": 2}, {"st_uid": os.geteuid()+1},
                        {"st_size": config._MAX_TOKEN_BYTES+1}, {"st_mode": stat.S_IFIFO | 0o600}):
            with patch.object(config.os, "open", side_effect=[10, 11, 12, 13, 14]), patch.object(config.os, "close"), patch.object(
                    config.os, "fstat", return_value=SimpleNamespace(**{**vars(info), **changes})), self.assertRaisesRegex(RuntimeError, "unsafe"):
                config._scoped_file_secret(path)
        for raw in (b"", b"token with space", b"\xff", b"x" * (config._MAX_TOKEN_BYTES+1)):
            with patch.object(config.os, "open", side_effect=[10, 11, 12, 13, 14]), patch.object(config.os, "close"), patch.object(
                    config.os, "fstat", return_value=info), patch.object(config.os, "fdopen", return_value=io.BytesIO(raw)), self.assertRaisesRegex(RuntimeError, "unsafe"):
                config._scoped_file_secret(path)
        changed = SimpleNamespace(**{**vars(info), "st_mtime_ns": 9})
        with patch.object(config.os, "open", side_effect=[10, 11, 12, 13, 14]), patch.object(config.os, "close"), patch.object(
                config.os, "fstat", side_effect=[info, changed]), patch.object(config.os, "fdopen", return_value=io.BytesIO(b"token")), self.assertRaises(RuntimeError):
            config._scoped_file_secret(path)
        with patch.object(config.os, "open", side_effect=[10, OSError()]), patch.object(config.os, "close"), self.assertRaises(RuntimeError):
            config._scoped_file_secret(path)
        for bad in (None, "/secret/file", "/run/secrets/../collector"):
            with self.assertRaises(RuntimeError):
                config._scoped_file_secret(bad)
        with patch.object(config, "os", SimpleNamespace()), self.assertRaisesRegex(RuntimeError, "unavailable"):
            config._scoped_file_secret(path)


if __name__ == "__main__":
    unittest.main()
