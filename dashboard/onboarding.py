"""Offline, authenticated onboarding review. Never applies or generates live config."""
from __future__ import annotations

from hashlib import sha256
from html import escape
import hmac
import json
import os
import re
from urllib.parse import parse_qsl

from aiohttp import web

from . import runtime as core
from .applications import ID, SERVICE, read_discovery
from .security import SESSION_COOKIE

BODY_LIMIT = 4096
PROFILES = ("standard-compose-lan", "qnap-lan")
FIELDS = {"source", "discovered_id", "app_id", "project", "backend_service",
          "profile", "lan_port", "preserve_bookmarks"}
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}\Z")
DIGEST = re.compile(r"[0-9a-f]{64}\Z")


def _headers():
    return {
        "Cache-Control": "no-store",
        "X-Robots-Tag": "noindex, nofollow",
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
    }


def _checked_id(value, pattern=ID):
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ValueError("invalid application or service identity")
    return value


def build_review(fields, registry, discovery):
    """Produce an explicitly non-executable, redacted operator review artifact."""
    if set(fields) != FIELDS or fields["profile"] not in PROFILES:
        raise ValueError("unsupported onboarding fields or profile")
    if fields["preserve_bookmarks"] != "yes":
        raise ValueError("existing LAN bookmark preservation must be confirmed")
    port = fields["lan_port"]
    if not re.fullmatch(r"[1-9][0-9]{0,4}", port) or not 1 <= int(port) <= 65535:
        raise ValueError("existing LAN port must be 1 through 65535")
    source = fields["source"]
    configured = registry.by_id()
    issues = [
        "Confirm the existing LAN address, port and host firewall scope.",
        "Verify effective application and Hotpot Compose model and all dependencies.",
        "Verify current backend networking, address/port conflicts and worker connectivity.",
        "Verify protected backups, health gates, rollback and independently approved isolation tests.",
    ]
    if source == "discovered":
        if fields["app_id"] or fields["project"] or fields["backend_service"]:
            raise ValueError("manual identity fields cannot override discovered identity")
        ident = _checked_id(fields["discovered_id"])
        if ident not in discovery:
            raise ValueError("selected discovery evidence is no longer available")
        evidence = discovery[ident]
        members = [{"project": project, "service": service, "role": role,
                    "snapshot_state": state}
                   for project, service, role, state in evidence["members"]]
        backends = [member for member in members if member["role"] == "backend"]
        backend = ({key: backends[0][key] for key in ("project", "service")}
                   if len(backends) == 1 else None)
        if evidence["status"] != "candidate" or backend is None:
            issues.append("Resolve discovery identity, dependency and runtime ambiguities.")
        if evidence["exposure"]:
            issues.append("Review reported backend publication; independently verify exposure.")
    elif source == "manual":
        if fields["discovered_id"]:
            raise ValueError("discovered selection is not a manual identity")
        ident = _checked_id(fields["app_id"])
        if ident in configured or ident in discovery:
            raise ValueError("application identity already exists; select discovered evidence or review registry")
        backend = {
            "project": _checked_id(fields["project"], SERVICE),
            "service": _checked_id(fields["backend_service"], SERVICE),
        }
        members = []
        issues.append("Manual identity has no observed runtime or dependency evidence.")
    else:
        raise ValueError("unsupported application identity source")
    if ident in configured:
        issues.append("Application is already registered; review existing registration, do not replace it.")
    if fields["profile"] == "qnap-lan":
        issues.append("Confirm QNAP Container Station parser, bridge and persistence; physical acceptance required.")
    return {
        "schema": 1,
        "artifact_type": "hotpot-onboarding-review",
        "status": "operator-review-required",
        "application_id": ident,
        "identity_source": source,
        "registry_state": "registered" if ident in configured else "not registered",
        "profile": fields["profile"],
        "backend": backend,
        "members": members,
        "lan": {
            "existing_port": int(port),
            "preserve_existing_address_and_port": True,
            "actual_address_verified": False,
        },
        "public_access": "not requested",
        "observed_protection": "unverified",
        "checks_required": issues,
        "deployment": {
            "compose_generated": False, "apply": False, "executable": False,
            "reason": "Independent effective-model and deployment planner validation required.",
        },
    }


def _json(plan):
    return json.dumps(plan, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def _page(title, body):
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{escape(title)} · Hotpot</title><style>
:root{{color-scheme:dark}}body{{font:16px/1.5 system-ui;background:#0d1016;color:#e9edf3;margin:0}}main{{max-width:900px;margin:auto;padding:1.4rem}}a{{color:#84aee8}}fieldset{{margin:1rem 0;border:1px solid #657184;border-radius:.4rem;padding:1rem}}label{{display:block;margin:.65rem 0}}input,select,button{{font:inherit;padding:.45rem;max-width:100%;color:inherit;background:#171d28;border:1px solid #657184;border-radius:.4rem}}button{{cursor:pointer}}pre{{white-space:pre-wrap;overflow-wrap:anywhere;background:#171d28;padding:1rem}}small{{color:#b2bece}}
</style></head><body><main><nav aria-label="Dashboard sections"><a href="/">Overview</a> / <a href="/applications">Applications</a> / <span aria-current="page">Onboarding</span></nav>
<h1>{escape(title)}</h1>{body}</main></body></html>"""


def _choices(discovery):
    return "".join(
        f'<option value="{escape(ident)}">{escape(ident)} · {escape(row["status"])}</option>'
        for ident, row in sorted(discovery.items())
    )


def _hidden(fields):
    return "".join(
        f'<input type="hidden" name="{escape(name)}" value="{escape(value)}">'
        for name, value in sorted(fields.items())
    )


async def wizard(request):
    dashboard = request.app[core.DASHBOARD_KEY]
    context = dashboard.auth_context(request)
    if context is None:
        raise web.HTTPUnauthorized(headers={"WWW-Authenticate": 'Basic realm="Hotpot Dashboard"'})
    token = None
    if context.session_id:
        csrf = dashboard.sessions.csrf_token(context)
    else:
        token, _, csrf = dashboard.sessions.issue(context.username)
    imported, discovery = read_discovery(os.getenv("HOTPOT_APPLICATION_INVENTORY_FILE", ""))
    options = _choices(discovery)
    profile_options = "".join(f'<option value="{profile}">{profile}</option>' for profile in PROFILES)
    body = f"""
<p>Prepare an offline review only. No containers, firewall, public access, secrets or files will be changed. Discovery: {escape(imported)}.</p>
<form method="post" action="/applications/onboard/review">
{_hidden({"csrf": csrf})}
<fieldset><legend>1. Application identity</legend>
<label><input type="radio" name="source" value="discovered" checked> Select discovered application</label>
<label>Discovered ID <select name="discovered_id"><option value="">Choose application</option>{options}</select></label>
<label><input type="radio" name="source" value="manual"> Enter manual identity</label>
<label>Manual app ID <input name="app_id" maxlength="128" autocomplete="off"></label>
<label>Manual Compose project <input name="project" maxlength="128" autocomplete="off"></label>
<label>Manual backend service <input name="backend_service" maxlength="128" autocomplete="off"></label>
<small>Fill only the selected identity source. Manual identity is not observed state; use an existing unique discovered app when available.</small>
</fieldset>
<fieldset><legend>2. Preserve LAN bookmarks</legend>
<label>Deployment profile <select name="profile">{profile_options}</select></label>
<label>Existing LAN port <input name="lan_port" type="number" min="1" max="65535" required></label>
<label><input type="checkbox" name="preserve_bookmarks" value="yes" required> Keep the existing LAN address and port.</label>
<small>LAN-only review; public/tunnel-only or mixed profiles are not generated by this wizard. No actual address or conflict is assumed.</small>
</fieldset><button type="submit">Review operator plan</button></form>"""
    response = web.Response(text=_page("Plan application onboarding", body),
                            content_type="text/html", headers=_headers())
    if token:
        dashboard.sessions.set_cookie(response, token)
    return response


async def _form(request, *, download):
    dashboard = request.app[core.DASHBOARD_KEY]
    context = dashboard.sessions.verify(request.cookies.get(SESSION_COOKIE))
    if context is None:
        raise web.HTTPUnauthorized(text="Open the authenticated onboarding wizard first")
    if request.content_type != "application/x-www-form-urlencoded":
        raise web.HTTPBadRequest(text="URL-encoded onboarding form required")
    if request.content_length is not None and request.content_length > BODY_LIMIT:
        raise web.HTTPRequestEntityTooLarge(max_size=BODY_LIMIT, actual_size=request.content_length)
    raw = bytearray()
    async for chunk in request.content.iter_chunked(BODY_LIMIT):
        raw.extend(chunk)
        if len(raw) > BODY_LIMIT:
            raise web.HTTPRequestEntityTooLarge(max_size=BODY_LIMIT, actual_size=len(raw))
    try:
        pairs = parse_qsl(raw.decode("utf-8"), keep_blank_values=True,
                          strict_parsing=True, max_num_fields=10, errors="strict")
        fields = dict(pairs)
        expected = FIELDS | {"csrf"} | ({"review_digest"} if download else set())
        if len(fields) != len(pairs) or set(fields) != expected:
            raise ValueError("invalid form shape")
    except (ValueError, UnicodeError) as exc:
        raise web.HTTPBadRequest(text="Invalid onboarding form") from exc
    csrf = fields.pop("csrf")
    if not TOKEN.fullmatch(csrf) or not dashboard.sessions.verify_csrf(context, csrf):
        raise web.HTTPForbidden(text="Invalid or missing onboarding CSRF token")
    return dashboard, fields, csrf


async def _plan(request, *, download):
    dashboard, fields, csrf = await _form(request, download=download)
    digest = fields.pop("review_digest", None)
    _, discovery = read_discovery(os.getenv("HOTPOT_APPLICATION_INVENTORY_FILE", ""))
    try:
        plan = build_review(fields, dashboard.registry, discovery)
    except (TypeError, ValueError) as exc:
        raise web.HTTPBadRequest(text="Invalid onboarding selection; review the wizard inputs") from exc
    data = _json(plan)
    expected = sha256(data.encode("utf-8")).hexdigest()
    if download:
        if not DIGEST.fullmatch(digest or "") or not hmac.compare_digest(expected, digest):
            raise web.HTTPConflict(text="Review is stale or invalid; generate a new review")
        return web.Response(
            text=data, content_type="application/json",
            headers=_headers() | {"Content-Disposition": 'attachment; filename="hotpot-onboarding-review.json"'},
        )
    hidden = _hidden(fields | {"csrf": csrf, "review_digest": expected})
    body = f"""<p>This redacted review is not an executable deployment plan. No Compose output, live validation or public exposure is approved. Return to the wizard to change inputs. After downloading, use the private local <code>python -m scripts.generate_onboarding_artifacts draft</code> workflow with your original private source and explicit specification; do not upload them here.</p>
<pre>{escape(data)}</pre><form method="post" action="/applications/onboard/download">{hidden}<button type="submit">Download JSON review</button></form>
<p><a href="/applications/onboard">Start another review</a></p>"""
    return web.Response(text=_page("Review onboarding", body),
                        content_type="text/html", headers=_headers())


async def review(request):
    return await _plan(request, download=False)


async def download(request):
    return await _plan(request, download=True)


def register_onboarding(app):
    app.router.add_get("/applications/onboard", wizard)
    app.router.add_post("/applications/onboard/review", review)
    app.router.add_post("/applications/onboard/download", download)
