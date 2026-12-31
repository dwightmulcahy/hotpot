"""Constrained disposable runtime rehearsal only: no privileged dispatch adapter."""
from contextlib import contextmanager
from dataclasses import asdict, dataclass, replace
import hashlib
import re
import threading
from types import MappingProxyType

from hotpot.management_broker import Artifact, Broker, Peer, Refused, canonical, parse_request
from hotpot.management_journal import DurableApprovals

_HASH = re.compile(r"[a-f0-9]{64}")
_REVISION = re.compile(r"[a-f0-9]{40}")
_CHECKS = (
    "effective-compose-validated",
    "privilege-scope-validated",
    "rollback-rehearsal-passed",
    "runtime-rehearsal-passed",
    "security-reviewed",
)
_MAX_TTL = 3600


def _digest(value):
    return isinstance(value, str) and _HASH.fullmatch(value) is not None


@dataclass(frozen=True)
class Acceptance:
    """Server-owned protected acceptance metadata, never client-supplied."""
    project: str
    action: str
    plan_digest: str
    artifact_digest: str
    expected_before: str
    expected_after: str
    root_identity: tuple[int, int]
    services: tuple[str, ...]
    source_revision: str
    effective_model_digest: str
    checks: tuple[str, ...]
    issued_at: int
    expires_at: int


@dataclass(frozen=True)
class RuntimeSnapshot:
    project: str
    root_identity: tuple[int, int]
    services: tuple[str, ...]
    source_revision: str
    effective_model_digest: str
    observed_digest: str


def receipt_digest(receipt):
    if not isinstance(receipt, Acceptance):
        raise Refused("invalid protected acceptance receipt")
    return hashlib.sha256(canonical(asdict(receipt))).hexdigest()


def _receipt(receipt):
    if not isinstance(receipt, Acceptance) or receipt.checks != _CHECKS:
        raise Refused("semantic acceptance prerequisites missing")
    if receipt.expected_before == receipt.expected_after:
        raise Refused("acceptance requires a distinct postcondition")
    if not all(_digest(value) for value in (receipt.plan_digest, receipt.artifact_digest,
                                           receipt.expected_before, receipt.expected_after,
                                           receipt.effective_model_digest)):
        raise Refused("invalid acceptance fingerprint")
    if (not isinstance(receipt.source_revision, str) or not _REVISION.fullmatch(receipt.source_revision)
            or type(receipt.issued_at) is not int or type(receipt.expires_at) is not int
            or receipt.issued_at <= 0 or not 1 <= receipt.expires_at - receipt.issued_at <= _MAX_TTL):
        raise Refused("invalid acceptance lifetime or source")
    return receipt


class DisposableRuntime:
    """Exact in-memory fixture; deliberately no host, shell, IPC or adapter callback."""

    def __init__(self, snapshots, *, failure=None):
        if failure not in (None, "unchanged", "partial", "postcondition"):
            raise Refused("invalid synthetic failure")
        self._states = {}
        self._locks = {}
        self._guard = threading.Lock()
        self._recovery = set()
        self._failure = failure
        self.calls = []
        for snapshot in snapshots:
            if not isinstance(snapshot, RuntimeSnapshot) or snapshot.project in self._states:
                raise Refused("invalid synthetic runtime state")
            self._states[snapshot.project] = snapshot

    @contextmanager
    def locked(self, project):
        with self._guard:
            lock = self._locks.setdefault(project, threading.Lock())
        if not lock.acquire(blocking=False):
            raise Refused("project rehearsal already active")
        try:
            yield
        finally:
            lock.release()

    def snapshot(self, project):
        with self._guard:
            if project in self._recovery:
                raise Refused("manual recovery required")
            return self._states[project]

    def mark_recovery(self, project):
        with self._guard:
            self._recovery.add(project)

    def execute_fixture(self, artifact, receipt):
        """Only a fixed simulated state transition, no user-controlled commands."""
        with self._guard:
            before = self._states[artifact.project]
            self.calls.append((artifact.project, artifact.action))
            if self._failure == "unchanged":
                raise RuntimeError("synthetic unchanged failure")
            if self._failure in ("partial", "postcondition"):
                self._states[artifact.project] = replace(before, observed_digest="f" * 64)
                if self._failure == "partial":
                    raise RuntimeError("synthetic partial failure")
                return
            self._states[artifact.project] = replace(before, observed_digest=receipt.expected_after)


def _result(status):
    return {"status": status, "execution": False}


class DispatchReview:
    """Independent offline fixed-disposable-adapter gate; not connected to IPC."""

    def __init__(self, broker, runtime, receipts, *, enabled=False):
        if (type(broker) is not Broker or type(runtime) is not DisposableRuntime
                or type(enabled) is not bool or type(broker.approvals) is not DurableApprovals):
            raise Refused("exact durable broker and disposable runtime required")
        enrolled = {}
        for receipt in receipts:
            receipt = _receipt(receipt)
            digest = receipt_digest(receipt)
            if digest in enrolled or len(enrolled) >= 256:
                raise Refused("duplicate or excessive receipt enrollment")
            enrolled[digest] = receipt
        self.broker = broker
        self.runtime = runtime
        self.receipts = MappingProxyType(enrolled)
        self.enabled = enabled

    def _check(self, enrollment, artifact, receipt, snapshot, now):
        if (type(now) is not int or not receipt.issued_at <= now < receipt.expires_at
                or receipt.project != artifact.project or receipt.action != artifact.action
                or receipt.plan_digest != artifact.plan_digest or receipt.artifact_digest != artifact.artifact_digest
                or receipt.expected_before != artifact.expected_observed
                or receipt.root_identity != enrollment.root_identity or receipt.services != artifact.services
                or snapshot.project != receipt.project or snapshot.root_identity != receipt.root_identity
                or snapshot.services != enrollment.services
                or snapshot.source_revision != receipt.source_revision
                or snapshot.effective_model_digest != receipt.effective_model_digest
                or snapshot.observed_digest != receipt.expected_before):
            raise Refused("stale or out-of-scope acceptance evidence")

    def rehearse(self, raw_request, peer, clock):
        if not self.enabled or not self.broker.enabled:
            return _result("disabled")
        try:
            request = parse_request(raw_request)
            enrollment = self.broker.enrollments[request.project]
            if not isinstance(peer, Peer) or peer.uid not in enrollment.requesters:
                raise Refused("unenrolled requester")
            artifact = self.broker.artifacts[(request.project, request.action,
                                              request.plan_digest, request.artifact_digest)]
            if request.services != artifact.services:
                raise Refused("request outside service scope")
            receipt = self.receipts[artifact.acceptance_digest]
            with self.runtime.locked(request.project):
                before = self.runtime.snapshot(request.project)
                now = clock()
                self._check(enrollment, artifact, receipt, before, now)
                decision = self.broker.authorize(raw_request, peer, before.observed_digest, now)
                if decision != _result("authorized-rehearsal-only"):
                    return _result("refused")
                # Recheck the exact enrolled evidence after durable consumption,
                # immediately before the only fixed disposable transition.
                try:
                    current = self.runtime.snapshot(request.project)
                    current_time = clock()
                    if type(current_time) is not int or current_time != now:
                        raise Refused("clock evidence changed")
                    self._check(enrollment, artifact, receipt, current, current_time)
                except (Refused, ValueError, TypeError, KeyError, OSError, RuntimeError):
                    return _result("re-review-required")
                try:
                    self.runtime.execute_fixture(artifact, receipt)
                except (ValueError, TypeError, KeyError, OSError, RuntimeError):
                    try:
                        if self.runtime.snapshot(request.project) == current:
                            return _result("rehearsal-failed-unchanged")
                    except (ValueError, TypeError, KeyError, OSError, RuntimeError):
                        pass
                    self.runtime.mark_recovery(request.project)
                    return _result("manual-recovery-required")
                expected = replace(current, observed_digest=receipt.expected_after)
                try:
                    if self.runtime.snapshot(request.project) == expected:
                        return _result("rehearsal-complete")
                except (ValueError, TypeError, KeyError, OSError, RuntimeError):
                    pass
                self.runtime.mark_recovery(request.project)
                return _result("manual-recovery-required")
        except (Refused, ValueError, TypeError, KeyError, OSError, RuntimeError):
            return _result("refused")
