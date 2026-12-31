"""Offline, default-disabled authorization rehearsal for a future local agent.

No socket, command execution, filesystem access, privilege or deployment dispatch.
"""
from dataclasses import asdict, dataclass
import hashlib
import hmac
import json
from itertools import islice
import re
import threading
from types import MappingProxyType

_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
_HASH = re.compile(r"[a-f0-9]{64}")
_NONCE = re.compile(r"[a-f0-9]{32}")
_MAX_REQUEST = 8192
_MAX_TTL = 300
_ACTIONS = frozenset(("apply", "rollback"))


class Refused(ValueError):
    """Generic authorization refusal; never contains private input."""


def _name(value):
    if not isinstance(value, str) or not _NAME.fullmatch(value):
        raise Refused("invalid identifier")
    return value


def _hash(value):
    if not isinstance(value, str) or not _HASH.fullmatch(value):
        raise Refused("invalid digest")
    return value


def _uid(value):
    if type(value) is not int or not 0 <= value <= 2**32 - 2:
        raise Refused("invalid principal")
    return value


def _services(values):
    if not isinstance(values, (tuple, list)) or not 1 <= len(values) <= 32:
        raise Refused("invalid service scope")
    result = tuple(_name(value) for value in values)
    if result != tuple(sorted(set(result))):
        raise Refused("service scope must be distinct and ordered")
    return result


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def _digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def _unique(items):
    result = {}
    for key, value in items:
        if key in result:
            raise Refused("duplicate request field")
        result[key] = value
    return result


def _decode(raw):
    if not isinstance(raw, bytes) or not 1 <= len(raw) <= _MAX_REQUEST:
        raise Refused("invalid request size")
    try:
        value = json.loads(raw, object_pairs_hook=_unique)
        if canonical(value) != raw:
            raise Refused("noncanonical request")
        return value
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise Refused("invalid canonical request") from None


@dataclass(frozen=True)
class Peer:
    """UID asserted by a future trusted local peer-credential adapter, never JSON."""
    uid: int


@dataclass(frozen=True)
class Enrollment:
    project: str
    root_identity: tuple[int, int]
    services: tuple[str, ...]
    actions: tuple[str, ...]
    requesters: tuple[int, ...]
    approvers: tuple[int, ...]


@dataclass(frozen=True)
class Artifact:
    """Server-enrolled immutable artifact metadata, not caller-authored config."""
    project: str
    action: str
    plan_digest: str
    artifact_digest: str
    expected_observed: str
    services: tuple[str, ...]
    public_exposure: bool
    disruptive: bool
    acceptance_digest: str | None = None


@dataclass(frozen=True)
class Request:
    project: str
    action: str
    plan_digest: str
    artifact_digest: str
    services: tuple[str, ...]
    nonce: str


def _enrollment(value):
    if not isinstance(value, Enrollment):
        raise Refused("invalid enrollment")
    _name(value.project)
    if (not isinstance(value.root_identity, tuple) or len(value.root_identity) != 2
            or any(type(part) is not int or part < 0 for part in value.root_identity)):
        raise Refused("invalid enrolled root identity")
    if _services(value.services) != value.services:
        raise Refused("invalid enrolled services")
    if (not isinstance(value.actions, tuple) or not value.actions
            or not set(value.actions) <= _ACTIONS or len(value.actions) != len(set(value.actions))):
        raise Refused("invalid enrolled actions")
    for principals in (value.requesters, value.approvers):
        if not isinstance(principals, tuple) or not principals or len(principals) > 16:
            raise Refused("invalid enrolled principals")
        if tuple(sorted(set(_uid(uid) for uid in principals))) != principals:
            raise Refused("invalid enrolled principal order")
    if set(value.requesters) & set(value.approvers):
        raise Refused("independent approval principal required")
    return value


def _artifact(value, enrollment):
    if not isinstance(value, Artifact) or value.project != enrollment.project or value.action not in enrollment.actions:
        raise Refused("artifact outside enrollment")
    for digest in (value.plan_digest, value.artifact_digest, value.expected_observed):
        _hash(digest)
    if value.acceptance_digest is not None:
        _hash(value.acceptance_digest)
    if _services(value.services) != value.services or not set(value.services) <= set(enrollment.services):
        raise Refused("artifact outside service scope")
    if type(value.public_exposure) is not bool or type(value.disruptive) is not bool:
        raise Refused("invalid artifact flags")
    return value


def parse_request(raw):
    value = _decode(raw)
    if not isinstance(value, dict) or set(value) != {
        "schema", "project", "action", "plan_digest", "artifact_digest", "services", "nonce"
    } or type(value["schema"]) is not int or value["schema"] != 1:
        raise Refused("unknown request fields")
    if not isinstance(value["action"], str) or value["action"] not in _ACTIONS:
        raise Refused("unauthorized action")
    if not isinstance(value["nonce"], str) or not _NONCE.fullmatch(value["nonce"]):
        raise Refused("invalid request nonce")
    return Request(_name(value["project"]), value["action"], _hash(value["plan_digest"]),
                   _hash(value["artifact_digest"]), _services(value["services"]), value["nonce"])


def _scope(enrollment, artifact, request, peer):
    if not isinstance(peer, Peer) or _uid(peer.uid) not in enrollment.requesters:
        raise Refused("unauthenticated or unenrolled peer")
    if (request.project != enrollment.project or request.project != artifact.project
            or request.action != artifact.action or request.plan_digest != artifact.plan_digest
            or request.artifact_digest != artifact.artifact_digest or request.services != artifact.services):
        raise Refused("request outside enrolled artifact scope")
    return _digest({"enrollment": asdict(enrollment), "artifact": asdict(artifact)})


def _key(key):
    if not isinstance(key, bytes) or not 32 <= len(key) <= 64:
        raise Refused("invalid protected approval key")
    return key


def _sign(key, body):
    return hmac.new(_key(key), body, hashlib.sha256).hexdigest()


@dataclass(frozen=True)
class SignedApproval:
    body: bytes
    signature: str


def issue_approval(key, raw_request, enrollment, artifact, peer, approver,
                   issued_at, expires_at, *, maintenance, public_exposure, disruptive):
    """Trusted independent local operator only; never called by broker/request handler."""
    enrollment = _enrollment(enrollment)
    artifact = _artifact(artifact, enrollment)
    request = parse_request(raw_request)
    scope = _scope(enrollment, artifact, request, peer)
    if not isinstance(approver, Peer) or _uid(approver.uid) not in enrollment.approvers:
        raise Refused("independent approver not enrolled")
    if (type(issued_at) is not int or type(expires_at) is not int or issued_at <= 0
            or not 1 <= expires_at - issued_at <= _MAX_TTL):
        raise Refused("invalid approval lifetime")
    if (maintenance is not True or type(public_exposure) is not bool or type(disruptive) is not bool
            or artifact.public_exposure is not public_exposure or artifact.disruptive is not disruptive):
        raise Refused("missing or excessive operation confirmation")
    body = canonical({"schema": 1, "request_digest": hashlib.sha256(raw_request).hexdigest(),
                      "scope_digest": scope, "nonce": request.nonce, "requester": peer.uid,
                      "approver": approver.uid, "issued_at": issued_at, "expires_at": expires_at,
                      "maintenance": maintenance, "public_exposure": public_exposure,
                      "disruptive": disruptive})
    return SignedApproval(body, _sign(key, body))


class MemoryApprovals:
    """Synthetic lock/consume rehearsal only. No crash-durable persistence."""

    def __init__(self):
        self._records = {}
        self._consumed = set()
        self._last_time = 0
        self._lock = threading.Lock()

    def add(self, nonce, approval):
        """Protected operator-side enrollment only; requests cannot supply records."""
        if (not isinstance(nonce, str) or not _NONCE.fullmatch(nonce) or not isinstance(approval, SignedApproval)
                or not isinstance(approval.body, bytes) or not 1 <= len(approval.body) <= _MAX_REQUEST
                or not isinstance(approval.signature, str) or not _HASH.fullmatch(approval.signature)):
            raise Refused("invalid protected approval record")
        with self._lock:
            if nonce in self._records or nonce in self._consumed:
                raise Refused("approval nonce already recorded")
            self._records[nonce] = approval

    def consume(self, nonce, now, verify):
        with self._lock:
            if type(now) is not int or now <= 0 or now < self._last_time:
                raise Refused("untrusted clock evidence")
            self._last_time = now
            if nonce in self._consumed or nonce not in self._records:
                raise Refused("approval unavailable or consumed")
            verify(self._records[nonce])
            self._consumed.add(nonce)
            return True


class Broker:
    """Offline authorization model only. It cannot dispatch or mutate anything."""

    def __init__(self, enrollments, artifacts, key, approvals, *, enabled=False):
        self._key = _key(key)
        if type(enabled) is not bool:
            raise Refused("invalid broker enable flag")
        if type(approvals) is not MemoryApprovals:
            from hotpot.management_journal import DurableApprovals
            if type(approvals) is not DurableApprovals:
                raise Refused("unsupported approval store")
        enrolled = {}
        enrollments = tuple(islice(enrollments, 65))
        artifacts = tuple(islice(artifacts, 257))
        if len(enrollments) > 64 or len(artifacts) > 256:
            raise Refused("enrollment bounds exceeded")
        for entry in enrollments:
            entry = _enrollment(entry)
            if entry.project in enrolled:
                raise Refused("duplicate enrollment")
            enrolled[entry.project] = entry
        registered = {}
        for entry in artifacts:
            if not isinstance(entry, Artifact) or entry.project not in enrolled:
                raise Refused("artifact not enrolled")
            entry = _artifact(entry, enrolled[entry.project])
            identity = (entry.project, entry.action, entry.plan_digest, entry.artifact_digest)
            if identity in registered:
                raise Refused("duplicate artifact")
            registered[identity] = entry
        self.enrollments = MappingProxyType(enrolled)
        self.artifacts = MappingProxyType(registered)
        self.approvals = approvals
        self.enabled = enabled

    def authorize(self, raw_request, peer, observed_digest, now):
        """Return a redacted rehearsal receipt; consumes approval but performs no action.

        Peer, observed fingerprint and time must come from a trusted local adapter.
        The default-disabled broker does not parse or consume requests.
        """
        if not self.enabled:
            return {"status": "disabled", "execution": False}
        try:
            request = parse_request(raw_request)
            enrollment = self.enrollments[request.project]
            artifact = self.artifacts[(request.project, request.action, request.plan_digest, request.artifact_digest)]
            scope = _scope(enrollment, artifact, request, peer)
            if _hash(observed_digest) != artifact.expected_observed:
                raise Refused("stale observed state")

            def verify(approval):
                if not isinstance(approval.body, bytes) or not isinstance(approval.signature, str):
                    raise Refused("invalid approval encoding")
                if not hmac.compare_digest(_sign(self._key, approval.body), approval.signature):
                    raise Refused("approval authentication failed")
                value = _decode(approval.body)
                required = {"schema", "request_digest", "scope_digest", "nonce", "requester",
                            "approver", "issued_at", "expires_at", "maintenance", "public_exposure", "disruptive"}
                if not isinstance(value, dict) or set(value) != required or type(value["schema"]) is not int or value["schema"] != 1:
                    raise Refused("invalid approval schema")
                if (value["request_digest"] != hashlib.sha256(raw_request).hexdigest()
                        or value["scope_digest"] != scope or value["nonce"] != request.nonce
                        or type(value["requester"]) is not int or value["requester"] != peer.uid
                        or _uid(value["approver"]) not in enrollment.approvers
                        or value["maintenance"] is not True or value["public_exposure"] is not artifact.public_exposure
                        or value["disruptive"] is not artifact.disruptive):
                    raise Refused("approval scope mismatch")
                start, end = value["issued_at"], value["expires_at"]
                if (type(start) is not int or type(end) is not int or start <= 0
                        or not 1 <= end - start <= _MAX_TTL or not start <= now < end):
                    raise Refused("approval expired or not yet valid")

            self.approvals.consume(request.nonce, now, verify)
        except (Refused, ValueError, TypeError, KeyError, UnicodeError, RecursionError, OSError, RuntimeError):
            return {"status": "refused", "execution": False}
        return {"status": "authorized-rehearsal-only", "execution": False}
