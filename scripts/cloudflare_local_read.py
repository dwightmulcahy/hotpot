"""Explicit host-side, bounded, fixed-host Cloudflare read transport."""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import multiprocessing
import os
from pathlib import PurePosixPath
import re
import ssl
import stat
import sys
from urllib.parse import parse_qs, urlsplit

if __package__:
    from .cloudflare_route_plan import (
        CloudflarePlanError, ReadClient, plan_route, _spec, _unique, TOKEN, LIMIT,
        MAX_PAGES, PAGE_SIZE,
    )
else:
    from cloudflare_route_plan import (
        CloudflarePlanError, ReadClient, plan_route, _spec, _unique, TOKEN, LIMIT,
        MAX_PAGES, PAGE_SIZE,
    )

HOST = "api.cloudflare.com"
REQUEST_SECONDS = 10
IO_SECONDS = 5
TOKEN_LIMIT = 258
PLAN_LIMIT = 16384


def read_token_file(value):
    """Read an explicitly named private regular token file, never environment."""
    if not isinstance(value, str) or not re.fullmatch(r"/[A-Za-z0-9._/-]{1,511}", value):
        raise CloudflarePlanError("explicit bounded absolute token path required")
    path = PurePosixPath(value)
    if str(path) != value or ".." in path.parts or value.startswith("//"):
        raise CloudflarePlanError("noncanonical token file reference")
    directory = fd = None
    try:
        directory = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        for part in path.parts[1:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                            dir_fd=directory)
            os.close(directory)
            directory = child
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                     dir_fd=directory)
        first = os.fstat(fd)
        if (not stat.S_ISREG(first.st_mode) or first.st_uid != os.geteuid()
                or first.st_nlink != 1 or stat.S_IMODE(first.st_mode) not in (0o400, 0o600)
                or not 16 <= first.st_size <= TOKEN_LIMIT):
            raise CloudflarePlanError("private owned token file required")
        raw = os.read(fd, TOKEN_LIMIT + 1)
        last = os.fstat(fd)
        if (len(raw) != first.st_size or
                (first.st_dev, first.st_ino, first.st_size, first.st_mtime_ns, first.st_ctime_ns) !=
                (last.st_dev, last.st_ino, last.st_size, last.st_mtime_ns, last.st_ctime_ns)):
            raise CloudflarePlanError("token file changed while reading")
        token = raw.decode("ascii").removesuffix("\n")
        if not TOKEN.fullmatch(token):
            raise CloudflarePlanError("invalid scoped token file")
        return token
    except (OSError, UnicodeError):
        raise CloudflarePlanError("private token file unavailable") from None
    finally:
        if fd is not None:
            os.close(fd)
        if directory is not None:
            os.close(directory)


def read_scope_digest(specification):
    spec = _spec(specification)
    data = json.dumps({"operation": "cloudflare-provider-read", "scope": spec},
                      sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(data).hexdigest()


def _exact_url(url):
    if not isinstance(url, str) or len(url) > 4096:
        raise CloudflarePlanError("invalid API URL")
    parsed = urlsplit(url)
    if (parsed.scheme != "https" or parsed.netloc != HOST or parsed.fragment
            or not parsed.path.startswith("/client/v4/") or any(c.isspace() for c in url)):
        raise CloudflarePlanError("fixed HTTPS API destination required")
    return parsed


def _read_path(spec, url):
    parsed = _exact_url(url)
    account, tunnel, zone = spec["account_id"], spec["tunnel_id"], spec["zone_id"]
    endpoints = {
        "/client/v4/zones": {"name": spec["zone_name"]},
        f"/client/v4/accounts/{account}/cfd_tunnel": {"is_deleted": "false"},
        f"/client/v4/zones/{zone}/dns_records": {"name.exact": spec["hostname"]},
    }
    exact = f"/client/v4/accounts/{account}/cfd_tunnel/{tunnel}/configurations"
    if parsed.path == exact and not parsed.query:
        return parsed.path
    if parsed.path not in endpoints:
        raise CloudflarePlanError("API read outside approved scope")
    try:
        query = parse_qs(parsed.query, strict_parsing=True, keep_blank_values=True,
                         max_num_fields=4)
    except ValueError:
        raise CloudflarePlanError("invalid approved API query") from None
    page = query.pop("page", [])
    per_page = query.pop("per_page", [])
    if (len(page) != 1 or not re.fullmatch(r"[0-9]{1,2}", page[0])
            or not 1 <= int(page[0]) <= MAX_PAGES or per_page != [str(PAGE_SIZE)]
            or query != {key: [value] for key, value in endpoints[parsed.path].items()}):
        raise CloudflarePlanError("API query outside approved scope")
    return parsed.path + "?" + parsed.query


def _headers(headers, *, body=False):
    allowed = {"Authorization", "Accept", *({"Content-Type"} if body else set())}
    if (not isinstance(headers, dict) or set(headers) != allowed
            or headers.get("Accept") != "application/json"
            or (body and headers.get("Content-Type") != "application/json")):
        raise CloudflarePlanError("invalid scoped API headers")
    auth = headers.get("Authorization")
    if not isinstance(auth, str) or not auth.startswith("Bearer ") or not TOKEN.fullmatch(auth[7:]):
        raise CloudflarePlanError("invalid scoped API token")


def _https_request(method, path, headers, body):
    context = ssl.create_default_context()
    connection = http.client.HTTPSConnection(HOST, 443, timeout=IO_SECONDS, context=context)
    try:
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        # http.client never follows redirects; all non-2xx fail.
        if not 200 <= response.status < 300:
            raise CloudflarePlanError("provider request unsuccessful")
        declared = response.getheader("Content-Length")
        if declared is not None and (not re.fullmatch(r"[0-9]{1,10}", declared) or int(declared) > LIMIT):
            raise CloudflarePlanError("provider response limit")
        data = response.read(LIMIT + 1)
        if not data or len(data) > LIMIT:
            raise CloudflarePlanError("provider response limit")
        return data
    finally:
        connection.close()


def _worker(send, method, path, headers, body):
    try:
        try:
            data = _https_request(method, path, headers, body)
        except Exception:
            data = b""
        send.send_bytes(data)
    finally:
        send.close()


def _bounded_request(method, path, headers, body=None):
    # One short-lived spawned process enforces the wall-clock request bound,
    # including resolver/TLS/header reads, without global signals or a daemon.
    context = multiprocessing.get_context("spawn")
    recv, send = context.Pipe(duplex=False)
    process = context.Process(target=_worker, args=(send, method, path, headers, body))
    try:
        process.start()
        send.close()
        if not recv.poll(REQUEST_SECONDS):
            raise CloudflarePlanError("provider request deadline")
        data = recv.recv_bytes(LIMIT)
        if not data:
            raise CloudflarePlanError("provider request unavailable")
        return data
    except (OSError, EOFError):
        raise CloudflarePlanError("provider request unavailable") from None
    finally:
        recv.close()
        send.close()
        if process.pid is not None:
            process.join(0.2)
            if process.is_alive():
                process.terminate()
                process.join(0.2)
            if process.is_alive():
                process.kill()
                process.join(0.2)
            process.close()


class ScopedReadTransport:
    """Fixed HTTPS provider read transport for one reviewed exact scope."""

    def __init__(self, specification, authorization_digest):
        self._scope = _spec(specification)
        if authorization_digest != read_scope_digest(self._scope):
            raise CloudflarePlanError("explicit read scope approval required")

    def __call__(self, method, url, headers):
        if method != "GET":
            raise CloudflarePlanError("read-only provider transport")
        path = _read_path(self._scope, url)
        _headers(headers)
        return _bounded_request(method, path, headers)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--read-token-file")
    parser.add_argument("--approve-read-sha256")
    args = parser.parse_args()
    try:
        data = sys.stdin.buffer.read(PLAN_LIMIT + 1)
        if len(data) > PLAN_LIMIT:
            raise CloudflarePlanError("specification size limit")
        spec = _spec(json.loads(data, object_pairs_hook=_unique))
        digest = read_scope_digest(spec)
        if args.approve_read_sha256 != digest:
            print(json.dumps({"schema": 1, "status": "authorization-required",
                              "read_scope_digest": digest}, sort_keys=True))
            return 2
        token = read_token_file(args.read_token_file)
        client = ReadClient(token, ScopedReadTransport(spec, digest))
        result = plan_route(client, spec).redacted_summary
    except (ValueError, TypeError, RecursionError, UnicodeError, OSError):
        print('{"schema":1,"status":"read-unavailable-or-invalid"}')
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
