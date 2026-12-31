from copy import deepcopy
import unittest

from scripts.compose_port_transfer import TransferError, generate, validate_effective

SOURCE = """# synthetic fixture
x-common: &common
  restart: unless-stopped

services:
  app:
    <<: *common
    image: synthetic/app:fixture
    env_file:
      - fixture.env
    ports: # approved existing listener
      - "192.0.2.10:8121:8080" # preserve public bookmark
    networks: [appnet]
  worker:
    <<: *common
    image: synthetic/app:worker
    depends_on: [app]
    env_file:
      - fixture.env
    networks: [appnet]
  edge:
    image: synthetic/hotpot:fixture
    environment:
      HOTPOT_PORT: "18081"
      HOTPOT_BIND: "0.0.0.0"
      HOTPOT_UPSTREAM: "http://app:8080"
    labels:
      io.hotpot.managed: "true"
      io.hotpot.role: core
      io.hotpot.instance-id: fixture-app
    networks: [appnet]
networks:
  appnet:
    driver: bridge
"""

PORT_BLOCK = """    ports: # approved existing listener
      - "192.0.2.10:8121:8080" # preserve public bookmark
"""


def normalized():
    binding = {"host_ip": "192.0.2.10", "published": "8121", "target": 8080,
               "protocol": "tcp", "mode": "ingress"}
    before = {"name": "fixture", "networks": {"appnet": {"driver": "bridge"}},
              "services": {
                  "app": {"image": "synthetic/app:fixture", "ports": [binding],
                          "networks": {"appnet": None}, "env_file": ["fixture.env"]},
                  "worker": {"image": "synthetic/app:worker", "depends_on": {"app": {}},
                             "memory": "128M", "networks": {"appnet": None}},
                  "edge": {"image": "synthetic/hotpot:fixture", "networks": {"appnet": None},
                           "environment": {"HOTPOT_PORT": "18081", "HOTPOT_BIND": "0.0.0.0",
                                           "HOTPOT_UPSTREAM": "http://app:8080"},
                           "labels": {"io.hotpot.managed": "true", "io.hotpot.role": "core",
                                      "io.hotpot.instance-id": "fixture-app"}},
              }}
    after = deepcopy(before)
    after["services"]["app"].pop("ports")
    after["services"]["edge"]["ports"] = [binding | {"target": 18081}]
    return before, after


class TransferTests(unittest.TestCase):
    def test_exact_text_and_effective_models(self):
        plan = generate(SOURCE, "app", "edge", 8080, 18081)
        expected = SOURCE.replace(PORT_BLOCK, "").replace(
            "  edge:\n", "  edge:\n" + PORT_BLOCK.replace(":8080\"", ":18081\""))
        self.assertEqual(plan.candidate, expected)
        self.assertEqual(plan.redacted_summary, {"status": "candidate-unvalidated",
                                                "backend_bindings_removed": 1,
                                                "proxy_bindings_added": 1, "unrelated_edits": 0})
        before, after = normalized()
        self.assertEqual(validate_effective(plan, before, after)["status"], "effective-model-validated")
        self.assertNotIn("192.0.2.10", str(validate_effective(plan, before, after)))
        self.assertEqual(before, normalized()[0])
        self.assertEqual(after, normalized()[1])

    def test_ipv6_and_comments(self):
        source = SOURCE.replace('"192.0.2.10:8121:8080"', '"[2001:db8::10]:8121:8080/tcp"')
        source = source.replace("      - \"[2001:", "      # fixture bound listener\n      - \"[2001:")
        plan = generate(source, "app", "edge", 8080, 18081)
        self.assertIn("      # fixture bound listener\n      - \"[2001:db8::10]:8121:18081/tcp\"", plan.candidate)
        self.assertEqual(plan.bindings, (("2001:db8::10", 8121),))

    def test_source_rejections(self):
        mutants = [
            SOURCE.replace("services:", "services: {}"),
            SOURCE.replace("  app:", "  app: {}"),
            SOURCE.replace("  app:", "   app:"),
            SOURCE.replace("  worker:", "  app:"),
            SOURCE.replace("  app:", "  app: &app-anchor"),
            SOURCE.replace("    <<: *common", "    image: duplicate", 1),
            SOURCE.replace(PORT_BLOCK, ""),
            SOURCE.replace("  edge:\n", "  edge:\n    ports: []\n"),
            SOURCE.replace("    ports: # approved existing listener", "    ports: &bindings"),
            SOURCE.replace(PORT_BLOCK, "    ports:\n      - target: 8080\n"),
            SOURCE.replace("192.0.2.10:8121:8080", "8121:8080"),
            SOURCE.replace("192.0.2.10:8121:8080", "0.0.0.0:8121:8080"),
            SOURCE.replace("192.0.2.10:8121:8080", "999.0.0.1:8121:8080"),
            SOURCE.replace("192.0.2.10:8121:8080", "192.0.2.10:8121:8081"),
            SOURCE.replace("192.0.2.10:8121:8080", "192.0.2.10:8121:8080/udp"),
            SOURCE.replace("192.0.2.10:8121:8080", "192.0.2.10:99999:8080"),
            SOURCE.replace(":8080\" # preserve public bookmark",
                           ":8080\" # preserve public bookmark\n      - \"192.0.2.11:8121:8080\""),
            SOURCE.replace(":8080\" # preserve public bookmark",
                           ":8080\" # preserve public bookmark\n      - target: 8080"),
            SOURCE.replace("    image:", "\timage:", 1),
            SOURCE.rstrip("\n"), "---\n" + SOURCE,
            SOURCE + "\nservices:\n  other:\n",
            SOURCE.replace("  edge:", "  other:"),
            "x" * (256 * 1024 + 1),
        ]
        for source in mutants:
            with self.subTest(source=source[:30]), self.assertRaises(TransferError):
                generate(source, "app", "edge", 8080, 18081)
        for args in [("bad service", "edge", 8080, 18081), ("app", "app", 8080, 18081),
                     ("app", "edge", False, 18081)]:
            with self.assertRaises(TransferError):
                generate(SOURCE, *args)

    def test_effective_rejections(self):
        plan = generate(SOURCE, "app", "edge", 8080, 18081)
        mutants = [
            lambda b, a: b.clear(),
            lambda b, a: b["services"].update(worker=[]),
            lambda b, a: a["services"].pop("edge"),
            lambda b, a: b["services"]["app"].update(ports=None),
            lambda b, a: b["services"]["app"]["ports"][0].update(name="unexpected"),
            lambda b, a: b["services"]["app"]["ports"][0].update(protocol="udp"),
            lambda b, a: b["services"]["app"]["ports"][0].update(target=9999),
            lambda b, a: b["services"]["app"]["ports"][0].update(published="UNRESOLVED"),
            lambda b, a: b["services"]["app"]["ports"].append(deepcopy(b["services"]["app"]["ports"][0])),
            lambda b, a: b["services"]["app"]["ports"][0].update(published="8122"),
            lambda b, a: b["services"]["edge"].update(ports=[{}]),
            lambda b, a: a["services"]["app"].update(ports=b["services"]["app"]["ports"]),
            lambda b, a: a["services"]["edge"]["ports"][0].update(target=18082),
            lambda b, a: a["services"]["edge"].update(network_mode="host"),
            lambda b, a: a["services"]["edge"].update(networks=[]),
            lambda b, a: a["networks"]["appnet"].update(driver="overlay"),
            lambda b, a: a["services"]["edge"].update(profiles=["optional"]),
            lambda b, a: a["services"]["edge"].update(environment=None),
            lambda b, a: a["services"]["edge"]["environment"].update(HOTPOT_UPSTREAM="http://wrong:8080"),
            lambda b, a: a["services"]["edge"]["labels"].update({"io.hotpot.role": "dashboard"}),
            lambda b, a: a["services"]["edge"]["labels"].update({"io.hotpot.instance-id": "bad id"}),
            lambda b, a: a["services"]["worker"].update(ports=[{"published": "8121"}]),
            lambda b, a: a["services"]["worker"].update(memory="256M"),
        ]
        for mutate in mutants:
            before, after = normalized()
            mutate(before, after)
            with self.subTest(mutate=mutate), self.assertRaises(TransferError):
                validate_effective(plan, before, after)

    def test_proxy_before_backend_and_last_empty_proxy(self):
        source = "services:\n  edge:\n    image: proxy\n  app:\n    ports:\n      - '192.0.2.1:1:2'\n"
        plan = generate(source, "app", "edge", 2, 3)
        self.assertEqual(plan.candidate, "services:\n  edge:\n    ports:\n      - '192.0.2.1:1:3'\n    image: proxy\n  app:\n")
        source = "services:\n  app:\n    ports:\n      - '192.0.2.1:1:2'\n  edge:\n"
        self.assertTrue(generate(source, "app", "edge", 2, 3).candidate.endswith("  edge:\n    ports:\n      - '192.0.2.1:1:3'\n"))
