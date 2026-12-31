"""Narrow standard-Linux Compose runtime candidate; explicit maintenance only.

The supported source model is one literal JSON Compose file, existing services,
same pinned image and storage topology, with only port/network changes. No
production invocation or hardware acceptance is performed by its tests.
"""
from contextlib import contextmanager
import fcntl
import ipaddress
import json
import os
import platform
import re
import selectors
import signal
import stat
import subprocess
import sys
import time

from scripts import durable_deployment as durable
from scripts import runtime_deployment as runtime
from scripts.deployment_transaction import TransactionError, fingerprint, _project

DOCKER = "/usr/bin/docker"
COMPOSE = ("/usr/libexec/docker/cli-plugins/docker-compose",
           "/usr/lib/docker/cli-plugins/docker-compose")
SOCKET = "/run/docker.sock"
SOURCE = "compose.json"
HEX = re.compile(r"[a-f0-9]{64}")
IMAGE = re.compile(r"[a-z0-9][a-z0-9._:/-]*@sha256:[a-f0-9]{64}")
FIELDS = {"image", "healthcheck", "networks", "ports", "expose", "volumes",
          "restart", "read_only", "init", "user", "cap_drop", "security_opt", "depends_on"}
MUTABLE = {"ports", "expose", "networks"}
MAX_OUTPUT = 256 * 1024
RECEIPT_FORMAT = (
    '{"project":{{json (index .Config.Labels "com.docker.compose.project")}},'
    '"service":{{json (index .Config.Labels "com.docker.compose.service")}},'
    '"files":{{json (index .Config.Labels "com.docker.compose.project.config_files")}},'
    '"working":{{json (index .Config.Labels "com.docker.compose.project.working_dir")}},'
    '"hash":{{json (index .Config.Labels "com.docker.compose.config-hash")}},'
    '"image":{{json .Image}},"running":{{json .State.Running}},'
    '"health":{{if .State.Health}}{{json .State.Health.Status}}{{else}}null{{end}}}'
)


def _unique(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise TransactionError("duplicate model key")
        obj[key] = value
    return obj


def _external(records):
    if not isinstance(records, dict) or len(records) > 32:
        raise TransactionError("invalid external resources")
    for key, value in records.items():
        _project(key)
        if not isinstance(value, dict) or set(value) != {"external", "name"} or value["external"] is not True:
            raise TransactionError("only named pre-existing external resources supported")
        _project(value["name"])
    return set(records)


def _ports(ports):
    if not isinstance(ports, list) or len(ports) > 16:
        raise TransactionError("invalid published ports")
    for port in ports:
        if not isinstance(port, dict) or set(port) != {"target", "published", "host_ip", "protocol"}:
            raise TransactionError("explicit TCP port bindings required")
        address = ipaddress.ip_address(port["host_ip"])
        if (address.is_unspecified or address.is_multicast or not address.is_private or
                getattr(address, "scope_id", None) is not None or port["protocol"] != "tcp"):
            raise TransactionError("wildcard or non-TCP binding refused")
        if any(type(port[k]) is not int or not 1 <= port[k] <= 65535 for k in ("target", "published")):
            raise TransactionError("invalid port")


def _model(raw):
    if not isinstance(raw, bytes) or b"$" in raw or len(raw) > MAX_OUTPUT:
        raise TransactionError("literal bounded JSON Compose source required")
    try:
        obj = json.loads(raw, object_pairs_hook=_unique)
        if not isinstance(obj, dict) or not {"services", "networks"} <= set(obj) <= {"services", "networks", "volumes"}:
            raise TransactionError("unsupported Compose top-level fields")
        networks = _external(obj["networks"])
        volumes = _external(obj.get("volumes", {}))
        services = obj["services"]
        if not isinstance(services, dict) or not 1 <= len(services) <= 32:
            raise TransactionError("invalid model services")
        for service, config in services.items():
            _project(service)
            if (not isinstance(config, dict) or not {"image", "healthcheck", "networks"} <= set(config) <= FIELDS or
                    not isinstance(config["image"], str) or not IMAGE.fullmatch(config["image"])):
                raise TransactionError("unsupported service or unpinned image")
            attached = config["networks"]
            if not isinstance(attached, list) or not attached or any(name not in networks for name in attached) or len(set(attached)) != len(attached):
                raise TransactionError("explicit external network attachment required")
            _ports(config.get("ports", []))
            mounts = config.get("volumes", [])
            if not isinstance(mounts, list) or len(mounts) > 16:
                raise TransactionError("invalid volume list")
            for mount in mounts:
                if (not isinstance(mount, dict) or not {"type", "source", "target"} <= set(mount) <=
                        {"type", "source", "target", "read_only"} or mount["type"] != "volume" or
                        mount["source"] not in volumes or not isinstance(mount["target"], str) or
                        not mount["target"].startswith("/") or ".." in mount["target"].split("/") or
                        type(mount.get("read_only", False)) is not bool):
                    raise TransactionError("only declared external named volume mounts supported")
            health = config["healthcheck"]
            deps = config.get("depends_on", [])
            if not isinstance(deps, list) or any(dep not in services or dep == service for dep in deps):
                raise TransactionError("only simple existing dependencies supported")
            if (not isinstance(health, dict) or not isinstance(health.get("test"), list) or
                    not health["test"] or health["test"][0] != "CMD" or health.get("disable")):
                raise TransactionError("explicit healthcheck required")
        return obj
    except (ValueError, TypeError, KeyError, RecursionError, OverflowError):
        raise TransactionError("invalid literal Compose source") from None


def _transition(before, after, names):
    if before["networks"] != after["networks"] or before.get("volumes", {}) != after.get("volumes", {}):
        raise TransactionError("resource definitions changed")
    old, new = before["services"], after["services"]
    if old.keys() != new.keys() or {name for name in old if old[name] != new[name]} != set(names):
        raise TransactionError("affected services do not equal model changes")
    for name in names:
        if ({k: v for k, v in old[name].items() if k not in MUTABLE} !=
                {k: v for k, v in new[name].items() if k not in MUTABLE}):
            raise TransactionError("non-network service change refused")


def _trusted(path, *, socket=False):
    for prefix in ("/" + "/".join(path[1:].split("/")[:i])
                   for i in range(1, len(path[1:].split("/")))):
        info = os.lstat(prefix)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise TransactionError("untrusted executable or socket ancestor")
    info = os.lstat(path)
    if info.st_uid != 0 or (not stat.S_ISSOCK(info.st_mode) if socket else
                            not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022 or
                            not info.st_mode & 0o100):
        raise TransactionError("untrusted executable or socket")


def _platform():
    if (sys.platform != "linux" or os.geteuid() != 0 or "qnap" in platform.release().lower() or
            os.path.exists("/etc/config/uLinux.conf") or os.path.lexists("/nonexistent")):
        raise TransactionError("unsupported host; standard Linux root maintenance only")
    _trusted(DOCKER)
    _trusted(SOCKET, socket=True)
    for path in COMPOSE:
        if os.path.exists(path):
            _trusted(path)
            return path
    raise TransactionError("trusted Compose binary unavailable")


def _run(argv, timeout):
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": "/nonexistent",
           "DOCKER_CONFIG": "/nonexistent", "DOCKER_HOST": "unix://" + SOCKET}
    deadline = time.monotonic() + timeout
    with subprocess.Popen(argv, env=env, stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, start_new_session=True) as proc:
        try:
            output = bytearray()
            with selectors.DefaultSelector() as selector:
                selector.register(proc.stdout, selectors.EVENT_READ)
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not selector.select(remaining):
                        raise TransactionError("local command timeout")
                    block = os.read(proc.stdout.fileno(), 8192)
                    if not block:
                        break
                    output.extend(block)
                    if len(output) > MAX_OUTPUT:
                        raise TransactionError("local command output limit")
            if proc.wait(timeout=max(0, deadline - time.monotonic())):
                raise TransactionError("local command failed")
            return bytes(output)
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()


def _hashes(raw):
    result = {}
    for line in raw.decode("ascii").splitlines():
        pair = line.split()
        if len(pair) != 2 or pair[0] in result or not HEX.fullmatch(pair[1]):
            raise TransactionError("unexpected Compose hash receipt")
        result[_project(pair[0])] = pair[1]
    return result


class Adapter:
    """Trusted internal adapters only. Use run_reviewed for operator invocation."""

    def __init__(self, root, plan, file_plan, proposals, compose, runner):
        self.root, self.plan, self.file_plan, self.proposals = root, plan, file_plan, proposals
        self.compose, self.runner = compose, runner
        self.project = plan["project"]
        self.names = tuple(item["service"] for item in plan["services"])
        self.entries = {item["service"]: item for item in plan["services"]}
        if len(file_plan["changes"]) != 1 or file_plan["changes"][0]["path"] != SOURCE or set(proposals) != {SOURCE}:
            raise TransactionError("one explicit Compose JSON file required")
        item = file_plan["changes"][0]
        self.old = self._source()
        self.new = proposals[SOURCE]
        if fingerprint(self.old) != item["before_sha256"] or fingerprint(self.new) != item["after_sha256"]:
            raise TransactionError("stale source")
        self.before, self.after = _model(self.old), _model(self.new)
        _transition(self.before, self.after, self.names)
        self.old_hashes = None

    def _source(self):
        with durable._directory(self.root) as fd:
            return durable._read(fd, SOURCE, MAX_OUTPUT)[0]

    def _docker(self, args, timeout=5):
        return self.runner([DOCKER, "--host", "unix://" + SOCKET, *args], timeout)

    def _compose(self, args, timeout=5):
        return self.runner([self.compose, "--project-name", self.project, "--project-directory",
                            self.root, "--env-file", "/dev/null", "-f", self.root + "/" + SOURCE,
                            *args], timeout)

    def _scope(self, project, names):
        if project != self.project or any(name not in self.names for name in names):
            raise TransactionError("unapproved runtime scope")

    def _current_hashes(self):
        raw = self._source()
        if raw not in (self.old, self.new):
            raise TransactionError("Compose source changed outside transaction")
        current = self.before if raw == self.old else self.after
        hashes = _hashes(self._compose(["config", "--hash=*"]))
        if set(hashes) != set(current["services"]):
            raise TransactionError("effective service scope mismatch")
        phase = "before" if raw == self.old else "after"
        if any(hashes[name] != self.entries[name][phase]["config_sha256"] for name in self.names):
            raise TransactionError("effective config identity mismatch")
        if self.old_hashes is not None and any(hashes[name] != self.old_hashes[name]
                                                for name in hashes if name not in self.names):
            raise TransactionError("unaffected effective config drift")
        return hashes, current

    def prepare(self):
        version = self.runner([self.compose, "version", "--short"], 5).decode("ascii").strip()
        if not re.fullmatch(r"v?(?:2|5)\.\d+\.\d+", version):
            raise TransactionError("unsupported Compose version")
        up_help = self.runner([self.compose, "up", "--help"], 5)
        if any(flag not in up_help for flag in (b"--no-deps", b"--no-build", b"--pull", b"--force-recreate", b"--detach")):
            raise TransactionError("required Compose capabilities unavailable")
        self.old_hashes, _ = self._current_hashes()
        for name in self.names:
            ref = self.before["services"][name]["image"]
            local = self._docker(["image", "inspect", "--format", "{{.Id}}", ref]).decode("ascii").strip()
            if local != self.entries[name]["before"]["image"]:
                raise TransactionError("local image identity mismatch before staging")

    def _one(self, service, timeout=5):
        deadline = time.monotonic() + timeout
        ids = self._docker(["ps", "--all", "--no-trunc", "--filter",
                            "label=com.docker.compose.project=" + self.project, "--filter",
                            "label=com.docker.compose.service=" + service, "--format", "{{.ID}}"], timeout)
        values = ids.decode("ascii").splitlines()
        if len(values) != 1 or not HEX.fullmatch(values[0]):
            raise TransactionError("missing or ambiguous service container")
        item = json.loads(self._docker(["inspect", "--type", "container", "--format", RECEIPT_FORMAT, values[0]], max(0, deadline - time.monotonic())),
                          object_pairs_hook=_unique)
        if (not isinstance(item, dict) or set(item) != {"project", "service", "files", "working", "hash", "image", "running", "health"} or
                item["project"] != self.project or item["service"] != service or
                item["files"] != self.root + "/" + SOURCE or item["working"] != self.root or
                type(item["running"]) is not bool or item["health"] not in ("healthy", "unhealthy", "starting", None)):
            raise TransactionError("invalid service identity receipt")
        return {"image": item["image"], "config_sha256": item["hash"],
                "healthy": item["running"] and item["health"] == "healthy"}

    def snapshot(self, project, names):
        self._scope(project, names)
        self._current_hashes()
        return {name: self._one(name) for name in names}

    def recreate(self, project, service, image):
        self._scope(project, (service,))
        hashes, current = self._current_hashes()
        phase = "before" if current == self.before else "after"
        expected = self.entries[service][phase]
        observed = self._one(service)
        if (expected["image"] != image or observed["image"] != image or
                observed["config_sha256"] not in {self.entries[service][side]["config_sha256"] for side in ("before", "after")}):
            raise TransactionError("runtime drift before recreation")
        ref = current["services"][service]["image"]
        local = self._docker(["image", "inspect", "--format", "{{.Id}}", ref]).decode("ascii").strip()
        if local != image or hashes[service] != expected["config_sha256"]:
            raise TransactionError("local image or effective config mismatch")
        self._compose(["up", "--detach", "--no-deps", "--no-build", "--pull", "never",
                       "--force-recreate", service], 60)
        return True

    def wait_healthy(self, project, service, seconds):
        self._scope(project, (service,))
        deadline = time.monotonic() + min(seconds, 30)
        while time.monotonic() < deadline:
            if self._one(service, min(5, max(0, deadline - time.monotonic())))["healthy"]:
                return True
            time.sleep(1)
        return False

    @contextmanager
    def locked(self, project):
        self._scope(project, ())
        with durable._directory(self.root) as fd:
            with durable._locked(fd) as state:
                saved = os.dup(state)
            try:
                lock = os.open("runtime-lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=saved)
                try:
                    info = os.fstat(lock)
                    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600:
                        raise TransactionError("unsafe runtime lock")
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    files = set(os.listdir(saved))
                    if len(files) > 4096 or any(name.endswith(".started") and
                            name[:-8] + ".complete" not in files for name in files):
                        raise TransactionError("unfinished runtime journal; manual recovery required")
                    prefix = self.plan["runtime_digest"]
                    durable._atomic(saved, prefix + ".started", b"runtime-started", 0o600, absent=True)
                    try:
                        yield
                    except Exception:
                        durable._atomic(saved, prefix + ".failed", b"inspect-manually", 0o600, absent=True)
                        raise
                    else:
                        durable._atomic(saved, prefix + ".complete", b"runtime-complete", 0o600, absent=True)
                finally:
                    os.close(lock)
            finally:
                os.close(saved)

    def apply(self, file_plan, approved_digest):
        return durable.apply(self.root, file_plan, self.proposals, approved_digest=approved_digest,
                             exclusive_maintenance=True)["status"] == "files-applied"

    def rollback(self, file_plan, approved_digest):
        return durable.rollback(self.root, file_plan, approved_digest=approved_digest,
                                exclusive_maintenance=True)["status"] == "files-restored"


def run_reviewed(root, plan, file_plan, proposals, *, approved_digest, exclusive_maintenance=False):
    """Explicit operator boundary. No runtime operation occurs before approval."""
    runtime.validate_runtime_plan(plan, file_plan)
    if approved_digest != plan["runtime_digest"] or exclusive_maintenance is not True:
        raise TransactionError("explicit runtime approval and maintenance required")
    try:
        if (durable.review(root, file_plan) != plan["file_apply_digest"] or
                durable.review(root, file_plan, action="rollback") != plan["file_rollback_digest"]):
            raise TransactionError("root file approval mismatch")
        adapter = Adapter(root, plan, file_plan, proposals, _platform(), _run)
        adapter.prepare()
        return runtime.execute(adapter, adapter, plan, file_plan, approved_digest=approved_digest,
                               exclusive_maintenance=True)
    except (OSError, ValueError, TypeError, KeyError, subprocess.TimeoutExpired, RecursionError, OverflowError):
        raise TransactionError("local runtime transaction refused; inspect private state") from None
