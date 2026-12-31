"""Explicit loopback-only split-ingress status adapter; no operational actions."""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import hmac
import json
import os
from pathlib import Path
import re
from urllib.parse import urlsplit

import aiohttp
from aiohttp import web

from hotpot_common.app_registry import parse_app_registry
from hotpot_common.ingress_binding import (
    IngressBinding, resolve_ingress_binding, validate_logical_configuration,
)
from hotpot_common.scoped_token import read_scoped_token
from .security import secret_from_env

FLAG = "HOTPOT_DASHBOARD_SPLIT_STATUS_ONLY"
MAX_REGISTRY = 128 * 1024
MAX_STATUS = 64 * 1024
MAX_CORES = 32
METRICS = ("proxied", "tarpits_active", "tarpits_total", "telemetry_errors")
FORBIDDEN = tuple(
    name + suffix for name in ("HOTPOT_ADMIN_TOKEN", "HOTPOT_COLLECTOR_TOKEN",
                              "HOTPOT_POLICY_TOKEN", "HOTPOT_CLOUDFLARE_API_TOKEN")
    for suffix in ("", "_FILE")
) + ("HOTPOT_DASHBOARD_INSTANCES", "HOTPOT_CLOUDFLARE_TARGETS")


@dataclass(frozen=True)
class StatusSource:
    binding: IngressBinding = field(repr=False)
    collector_token: str = field(repr=False)


@dataclass(frozen=True)
class StatusSettings:
    bind: str
    port: int
    viewer_token: str = field(repr=False)
    sources: tuple[StatusSource, ...] = field(repr=False)


def status_mode_requested():
    return os.getenv(FLAG, "") not in ("", "0", "false")


def _viewer_token():
    token = secret_from_env("HOTPOT_DASHBOARD_TOKEN", required=True)
    if len(token) > 4096 or not re.fullmatch(r"[!-~]+", token):
        raise RuntimeError("Invalid status-only viewer token")
    return token


def load_status_settings():
    """No global core credential or policy/action fallback in this mode."""
    if os.getenv(FLAG) not in ("true", "1"):
        raise RuntimeError("Explicit split status-only opt-in required")
    if any(os.getenv(name) not in (None, "") for name in FORBIDDEN):
        raise RuntimeError("Legacy/global credentials or routing overrides forbidden")
    for name in ("HOTPOT_CLOUDFLARE_ENFORCEMENT_ENABLED", "HOTPOT_DASHBOARD_NOTIFICATIONS_ENABLED"):
        if os.getenv(name, "") not in ("", "0", "false"):
            raise RuntimeError("Operational enforcement or notifications forbidden")
    bind = os.getenv("HOTPOT_DASHBOARD_BIND", "127.0.0.1")
    if bind not in ("127.0.0.1", "::1"):
        raise RuntimeError("Status-only dashboard requires exact loopback bind")
    try:
        port = int(os.getenv("HOTPOT_DASHBOARD_PORT", "19090"))
        if not 1 <= port <= 65535:
            raise ValueError()
    except ValueError:
        raise RuntimeError("Invalid status-only listen port") from None
    path = os.getenv("HOTPOT_APP_REGISTRY", "")
    if not path:
        raise RuntimeError("Explicit registry required")
    try:
        with Path(path).open("rb") as stream:
            raw = stream.read(MAX_REGISTRY + 1)
        if len(raw) > MAX_REGISTRY:
            raise ValueError()
        registry = parse_app_registry(raw, source="<split-status-registry>")
    except (OSError, ValueError, RuntimeError):
        raise RuntimeError("Invalid split status registry") from None
    if registry.schema_version != 2 or not all(app.desired and app.desired.ingress_cores
                                                for app in registry.apps):
        raise RuntimeError("Status-only mode requires explicit separate cores for every app")
    bindings = tuple(resolve_ingress_binding(registry, core.instance_id)
                     for app in registry.apps for core in app.desired.ingress_cores)
    if not bindings or len(bindings) > MAX_CORES:
        raise RuntimeError("Status-only core count limit")
    for binding in bindings:
        endpoint = urlsplit(binding.dashboard_url)
        if endpoint.hostname != binding.bind or endpoint.port != binding.port:
            raise RuntimeError("Status-only endpoint must match the exact declared literal listener")
    viewer = _viewer_token()
    tokens = {viewer}
    sources = []
    for binding in sorted(bindings, key=lambda item: (item.application_id, item.instance_id)):
        # Never read policy files or derive credentials by URL prefix.
        token = read_scoped_token(binding.credentials.collector_token_file)
        if token in tokens:
            raise RuntimeError("Duplicate credential values across viewer or collector scopes")
        tokens.add(token)
        sources.append(StatusSource(binding, token))
    return StatusSettings(bind, port, viewer, tuple(sources))


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


async def fetch_status(client, source):
    """One fixed GET to this core's exact declared endpoint, no redirects."""
    async with client.get(source.binding.dashboard_url + "/_hotpot/status",
                          headers={"Authorization": "Bearer " + source.collector_token,
                                   "Accept": "application/json", "Accept-Encoding": "identity"},
                          allow_redirects=False) as response:
        if response.status != 200 or response.headers.get("Content-Encoding", "identity") != "identity":
            raise ValueError("core response unavailable")
        if response.content_type != "application/json":
            raise ValueError("invalid core content type")
        data = bytearray()
        async for chunk in response.content.iter_chunked(8192):
            data.extend(chunk)
            if len(data) > MAX_STATUS:
                raise ValueError("core status exceeds limit")
        return json.loads(data, object_pairs_hook=_unique)


def _result(binding, status, *, healthy=None, metrics=None):
    return {"instance_id": binding.instance_id, "ingress": binding.ingress,
            "status": status, "healthy": healthy, "metrics": metrics or {}}


def normalize_status(binding, raw):
    """Emit only bounded scalar telemetry after exact identity/config checks."""
    if not isinstance(raw, dict) or raw.get("instance_id") != binding.instance_id:
        return _result(binding, "identity-mismatch")
    try:
        deployment = raw["deployment"]
        if deployment["instance_id"] != binding.instance_id:
            return _result(binding, "identity-mismatch")
        config = deployment["config"]
        trust = config["trusted_proxy_cidrs"]
        if not isinstance(trust, list):
            raise ValueError()
        validate_logical_configuration(binding, bind=config["bind"], port=config["port"],
                                       upstream=config["upstream"], client_ip_mode=config["client_ip_mode"],
                                       trusted_proxy_cidrs=tuple(trust), credential_environment={})
        secrets = deployment["secret_sources"]
        if (secrets["admin_token"] != "unset" or secrets["collector_token"] != "registry-file" or
                secrets["policy_token"] != "registry-file"):
            raise ValueError()
    except (KeyError, TypeError, ValueError, RuntimeError):
        return _result(binding, "configuration-mismatch")
    healthy = raw.get("healthy")
    stats = raw.get("stats")
    if type(healthy) is not bool or not isinstance(stats, dict):
        return _result(binding, "unavailable")
    metrics = {}
    for key in METRICS:
        if key in stats:
            value = stats[key]
            if type(value) is not int or not 0 <= value <= 2**63 - 1:
                return _result(binding, "unavailable")
            metrics[key] = value
    return _result(binding, "healthy" if healthy else "unhealthy", healthy=healthy, metrics=metrics)


async def collect_grouped(settings, fetch):
    limit = asyncio.Semaphore(4)

    async def one(source):
        async with limit:
            try:
                raw = await asyncio.wait_for(fetch(source), timeout=5)
                status = normalize_status(source.binding, raw)
            except Exception:
                status = _result(source.binding, "unavailable")
            return source.binding.application_id, status

    observations = await asyncio.gather(*(one(source) for source in settings.sources))
    groups = {}
    for app, status in observations:
        groups.setdefault(app, []).append(status)
    return {"schema": 1, "mode": "status-only", "actions_enabled": False, "protection": "unverified",
            "applications": [{"application_id": app, "cores": sorted(cores, key=lambda item: item["instance_id"])}
                             for app, cores in sorted(groups.items())]}


def _authorized(request, token):
    values = request.headers.getall("Authorization", [])
    if len(values) != 1:
        return False
    try:
        auth = aiohttp.BasicAuth.decode(values[0])
        return hmac.compare_digest(auth.password.encode("utf-8"), token.encode("ascii"))
    except (ValueError, UnicodeError):
        return False


def build_status_app(settings, *, fetch=None):
    """Independent GET-only app; never installs legacy policy/action runtime."""
    app = web.Application()
    lock = asyncio.Lock()

    async def status(request):
        if not _authorized(request, settings.viewer_token):
            raise web.HTTPUnauthorized(headers={"WWW-Authenticate": 'Basic realm="Hotpot Status"'})
        if lock.locked():
            raise web.HTTPServiceUnavailable(text="Status collection busy")
        async with lock:
            if fetch is not None:
                result = await collect_grouped(settings, fetch)
            else:
                async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=4),
                                                 trust_env=False, auto_decompress=False,
                                                 cookie_jar=aiohttp.DummyCookieJar()) as client:
                    result = await collect_grouped(settings, lambda source: fetch_status(client, source))
        return web.json_response(result, headers={"Cache-Control": "no-store"})

    async def health(_request):
        # Process liveness only; no unauthenticated topology or core evidence.
        return web.json_response({"healthy": True}, headers={"Cache-Control": "no-store"})

    app.router.add_get("/health", health, allow_head=False)
    app.router.add_get("/api/v1/split-status", status, allow_head=False)
    return app


def run_status_mode(*, check_config):
    try:
        settings = load_status_settings()
    except Exception:
        if check_config:
            print('{"ok":false,"mode":"status-only","error":"invalid-status-configuration"}')
            raise SystemExit(2)
        raise RuntimeError("Split status dashboard configuration invalid") from None
    if check_config:
        print('{"ok":true,"mode":"status-only","network_calls_performed":false,"actions_enabled":false}')
        raise SystemExit(0)
    web.run_app(build_status_app(settings), host=settings.bind, port=settings.port, access_log=None)
