"""Authenticated, read-only application inventory from registry and cached evidence."""
from __future__ import annotations

from datetime import datetime, timezone
from html import escape
import json
import os
import re
import stat
from aiohttp import web

from . import runtime as core

LIMIT = 256 * 1024
MAX_ROWS = 512
ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,127}\Z")
SERVICE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
ROLES = {"core", "backend", "worker", "dependency", "dashboard"}
FILTERS = ("all", "registered", "discovered", "needs-input", "exposure", "unknown")
SORTS = ("name", "id", "status")


def _identifier(value, pattern=ID):
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ValueError("invalid inventory identity")
    return value


def _rows(value):
    if not isinstance(value, list) or len(value) > MAX_ROWS:
        raise ValueError("invalid inventory rows")
    return value


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate inventory key")
        result[key] = value
    return result


def project_discovery(document):
    """Project #118 output; never return paths, image names, bindings or raw facts."""
    if (not isinstance(document, dict) or type(document.get("schema")) is not int
            or document["schema"] != 1 or document.get("evidence_source") != "offline-projections"
            or document.get("protection") != "unverified"):
        raise ValueError("unsupported inventory schema")
    service_facts = {}
    projects = set()
    for project in _rows(document.get("projects")):
        project_id = _identifier(project["project"], SERVICE)
        if project_id in projects:
            raise ValueError("duplicate project")
        projects.add(project_id)
        for service in _rows(project["services"]):
            service_id = _identifier(service["service"], SERVICE)
            key = project_id, service_id
            if key in service_facts:
                raise ValueError("duplicate service")
            runtime = service["runtime"]
            running, published = "unknown", False
            if runtime is not None:
                if type(runtime["running"]) is not bool:
                    raise ValueError("invalid running fact")
                running = "reported running" if runtime["running"] else "reported stopped"
                published = bool(_rows(runtime["published"]))
            declared = service["declared"]
            if declared is None:
                role, owner = None, None
            else:
                role, owner = declared["role"], declared["app_id"]
            service_facts[key] = (role, owner, running, published)
    projected = {}
    for item in _rows(document.get("applications")):
        ident = _identifier(item["id"])
        status = item["status"]
        if ident in projected or status not in ("candidate", "needs-input"):
            raise ValueError("ambiguous application")
        members = []
        seen = set()
        exposed = False
        for member in _rows(item["members"]):
            key = (_identifier(member["project"], SERVICE), _identifier(member["service"], SERVICE))
            role = member["role"]
            if role is not None and role not in ROLES:
                raise ValueError("unsupported member role")
            fact = service_facts[key]
            if key in seen or fact[:2] != (role, ident):
                raise ValueError("ambiguous application member")
            seen.add(key)
            members.append((key[0], key[1], role or "unknown", fact[2]))
            exposed |= role == "backend" and fact[3]
        projected[ident] = {"status": status, "members": tuple(sorted(members)), "exposure": exposed}
    return projected


def read_discovery(path):
    """Read a single explicitly mounted local input; fail without exposing paths."""
    if not path:
        return "not configured", {}
    if not os.path.isabs(path):
        return "unavailable", {}
    try:
        # Nonblocking + no-follow prevents a FIFO or symlink import from hanging
        # the dashboard or following an unrelated file. The operator supplies
        # the trusted mount; no request can select or modify the path.
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            details = os.fstat(stream.fileno())
            if not stat.S_ISREG(details.st_mode) or details.st_size > LIMIT:
                raise ValueError("invalid inventory file")
            data = stream.read(LIMIT + 1)
        if len(data) > LIMIT:
            raise ValueError("inventory too large")
        return "imported (time unknown)", project_discovery(json.loads(data, object_pairs_hook=_unique))
    except (OSError, ValueError, TypeError, KeyError, RecursionError, AttributeError):
        return "unavailable", {}


def _recent(value, now, max_age):
    if not isinstance(value, str) or len(value) > 64:
        return False
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.tzinfo is not None and 0 <= (now - parsed).total_seconds() <= max_age
    except (ValueError, OverflowError):
        return False


def inventory(registry, cache, discovery, *, now, max_age):
    observed = {}
    if _recent(cache.get("generated_at"), now, max_age):
        for row in cache.get("apps", []):
            if isinstance(row, dict) and isinstance(row.get("id"), str):
                ident = row["id"]
                # Duplicate collector rows are ambiguous, never pick one.
                observed[ident] = row if ident not in observed else {}
    configured = registry.by_id()
    result = []
    for ident in sorted(configured.keys() | discovery.keys()):
        app = configured.get(ident)
        evidence = discovery.get(ident)
        status = "registered" if app is not None else "discovered"
        name = app.name if app is not None else ident
        found = observed.get(ident, {}) if app is not None else {}
        collector, backend = "unknown", "unknown"
        if found and "error" in found:
            collector = "unavailable" if found["error"] is not None else "status received"
            probe = found.get("upstream_health")
            if (found["error"] is None and isinstance(probe, dict)
                    and _recent(probe.get("last_checked"), now, max_age)
                    and type(probe.get("healthy")) is bool):
                backend = "responsive" if probe["healthy"] else "failed"
        protection = "unverified" if evidence is not None else "unknown"
        if evidence is not None and evidence["exposure"]:
            protection = "backend port reported; unverified"
        result.append({
            "id": ident, "name": name, "registration": status,
            "configured_service": app.service if app is not None and app.service and SERVICE.fullmatch(app.service) else "unknown",
            "discovery": evidence["status"] if evidence is not None else "unknown",
            "members": evidence["members"] if evidence is not None else (),
            "collector": collector, "backend": backend, "protection": protection,
        })
    return result


def select_rows(rows, query, status, sort):
    if status not in FILTERS or sort not in SORTS or len(query) > 128:
        raise ValueError("invalid inventory filters")
    needle = query.casefold().strip()
    output = []
    for row in rows:
        if needle and needle not in (row["id"] + " " + row["name"]).casefold():
            continue
        if status == "unknown" and row["backend"] != "unknown":
            continue
        if status == "exposure" and not row["protection"].startswith("backend port"):
            continue
        if status == "needs-input" and row["discovery"] != "needs-input":
            continue
        if status in ("registered", "discovered") and row["registration"] != status:
            continue
        output.append(row)
    key = "registration" if sort == "status" else sort
    return sorted(output, key=lambda row: (row[key].casefold(), row["id"]))


def _options(values, selected):
    return "".join(
        f'<option value="{escape(value)}"{" selected" if value == selected else ""}>{escape(value)}</option>'
        for value in values
    )


def render(rows, query, status, sort, imported):
    cards = []
    for row in rows:
        members = "".join(
            f"<li>{escape(project)}/{escape(service)} · {escape(role)} · {escape(state)}</li>"
            for project, service, role, state in row["members"]
        ) or "<li>Unknown</li>"
        cards.append(
            f'<article><h2>{escape(row["name"])}</h2><p class="muted">{escape(row["id"])}</p>'
            f'<dl><dt>Desired registration</dt><dd>{escape(row["registration"])}</dd>'
            f'<dt>Configured service</dt><dd>{escape(row["configured_service"])}</dd>'
            f'<dt>Discovery</dt><dd>{escape(row["discovery"])}</dd>'
            f'<dt>Collector status</dt><dd>{escape(row["collector"])}</dd>'
            f'<dt>Backend probe</dt><dd>{escape(row["backend"])}</dd>'
            f'<dt>Observed protection</dt><dd>{escape(row["protection"])}</dd>'
            '<dt>Independent security verification</dt><dd>Unknown</dd></dl>'
            f'<h3>Imported service identities</h3><ul>{members}</ul></article>'
        )
    content = "".join(cards) or "<p>No applications match these filters.</p>"
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Applications · Hotpot Dashboard</title><style>
:root{{color-scheme:dark}}body{{font:16px/1.5 system-ui;background:#0d1016;color:#e9edf3;margin:0}}main{{max-width:1320px;margin:auto;padding:1.4rem}}a{{color:#84aee8}}.muted{{color:#b2bece}}form{{display:flex;flex-wrap:wrap;align-items:end;gap:.8rem;margin:1rem 0}}label{{display:grid;gap:.2rem}}input,select,button{{font:inherit;padding:.45rem;max-width:100%;color:inherit;background:#171d28;border:1px solid #657184;border-radius:.4rem}}button{{cursor:pointer}}.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,21rem),1fr));gap:1rem}}article{{padding:1rem;background:#171d28;border:1px solid #394459;border-radius:.6rem;overflow-wrap:anywhere}}h2,h3{{margin:.15rem 0}}dl{{display:grid;grid-template-columns:1fr 1fr;gap:.4rem}}dt{{color:#b2bece}}dd{{margin:0}}ul{{padding-left:1.2rem}}
</style></head><body><main>
<nav aria-label="Dashboard sections"><a href="/">Overview</a> / <span aria-current="page">Applications</span></nav>
<h1>Applications <small class="muted">Read-only inventory</small></h1>
<p><a href="/applications/onboard">Plan onboarding</a></p>
<p>Registration is intended configuration, not verified network protection. A responsive backend probe does not establish isolation. Imported runtime facts are historical observations with no timestamp; collector observations are shown only while recent.</p>
<p>Discovery inventory: {escape(imported)}.</p>
<form action="/applications" method="get">
<label>Search <input name="q" type="search" maxlength="128" value="{escape(query)}"></label>
<label>Filter <select name="status">{_options(FILTERS,status)}</select></label>
<label>Sort <select name="sort">{_options(SORTS,sort)}</select></label>
<button type="submit">View results</button>
</form><p role="status">{len(rows)} applications</p><div class="grid">{content}</div>
</main></body></html>"""


async def applications(request):
    dashboard = request.app[core.DASHBOARD_KEY]
    dashboard.require_auth(request)
    query = request.query.get("q", "")
    status = request.query.get("status", "all")
    sort = request.query.get("sort", "name")
    imported, discovery = read_discovery(os.getenv("HOTPOT_APPLICATION_INVENTORY_FILE", ""))
    async with dashboard.cache_lock:
        rows = inventory(dashboard.registry, dashboard.cache, discovery,
                         now=datetime.now(timezone.utc),
                         max_age=max(60, min(600, 3 * dashboard.refresh_seconds)))
    try:
        rows = select_rows(rows, query, status, sort)
    except ValueError as exc:
        raise web.HTTPBadRequest(text="Invalid application filters") from exc
    return web.Response(
        text=render(rows, query, status, sort, imported), content_type="text/html",
        headers={"Cache-Control": "no-store", "X-Robots-Tag": "noindex, nofollow",
                 "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
                 "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff",
                 "Referrer-Policy": "no-referrer"},
    )


def register_application_view(app):
    from .onboarding import register_onboarding

    app.router.add_get("/applications", applications)
    register_onboarding(app)
