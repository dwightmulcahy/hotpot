"""Check the real Compose parser's effective model with synthetic inputs only."""
import json
import sys
from pathlib import Path


def check(model):
    services = model["services"]
    assert set(services) == {"myapp", "hotpot-lan", "hotpot-cloudflare", "cloudflared"}
    lan, tunnel = services["hotpot-lan"], services["hotpot-cloudflare"]
    published = {name for name, service in services.items() if service.get("ports")}
    assert published == {"hotpot-lan"}
    assert len(lan["ports"]) == 1
    port = lan["ports"][0]
    assert port["host_ip"] == "192.0.2.50"
    assert str(port["published"]) == "8121"
    assert port["target"] == 8080
    assert model["networks"]["app_backend"]["internal"] is True
    assert set(services["myapp"]["networks"]) == {"app_backend"}
    assert set(lan["networks"]) == {"lan_frontend", "app_backend"}
    assert set(tunnel["networks"]) == {"tunnel_frontend", "app_backend"}
    assert set(services["cloudflared"]["networks"]) == {"tunnel_frontend"}
    assert services["cloudflared"]["networks"]["tunnel_frontend"]["ipv4_address"] == "172.30.0.10"
    assert tunnel["networks"]["tunnel_frontend"]["ipv4_address"] == "172.30.0.11"
    assert lan["environment"]["HOTPOT_CLIENT_IP_MODE"] == "direct"
    assert lan["environment"]["HOTPOT_TRUSTED_PROXY_CIDRS"] == ""
    assert tunnel["environment"]["HOTPOT_BIND"] == "172.30.0.11"
    assert tunnel["environment"]["HOTPOT_CLIENT_IP_MODE"] == "cloudflare"
    assert tunnel["environment"]["HOTPOT_TRUSTED_PROXY_CIDRS"] == "172.30.0.10/32"
    assert "172.30.0.11:8080/_hotpot/live" in " ".join(tunnel["healthcheck"]["test"])
    for service in (lan, tunnel):
        assert service["user"] == "10001:10001"
        assert service["read_only"] is True
        assert "ALL" in service["cap_drop"]
        assert "no-new-privileges:true" in service["security_opt"]
        assert not service.get("privileged")
        assert service["environment"]["HOTPOT_UPSTREAM"] == "http://myapp:3000"
    assert lan["volumes"][0]["target"] == tunnel["volumes"][0]["target"] == "/data"
    assert lan["volumes"][0]["source"] != tunnel["volumes"][0]["source"]
    assert lan["environment"]["HOTPOT_INSTANCE_ID"] != tunnel["environment"]["HOTPOT_INSTANCE_ID"]
    assert lan["environment"]["HOTPOT_ADMIN_TOKEN"] != tunnel["environment"]["HOTPOT_ADMIN_TOKEN"]


if __name__ == "__main__":
    check(json.loads(Path(sys.argv[1]).read_text(encoding="utf-8")))
    print("Mixed ingress effective Compose model verified.")
