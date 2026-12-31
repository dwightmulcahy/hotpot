from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

from hotpot_common.app_registry import RegistryApp, load_app_registry, parse_app_registry
from hotpot_common.ingress_binding import resolve_ingress_binding, validate_logical_configuration


SPLIT_INGRESS_FLAG = "HOTPOT_ENABLE_SPLIT_INGRESS"
_MAX_REGISTRY_BYTES = 128 * 1024
_MAX_TOKEN_BYTES = 4096


def split_ingress_enabled() -> bool:
    value = os.getenv(SPLIT_INGRESS_FLAG, "")
    if value in ("", "0", "false"):
        return False
    if value in ("1", "true"):
        return True
    raise RuntimeError("Invalid split-ingress opt-in")


def _load_split_registry(path: str):
    # This path is operator-configured; never use normal runtime loader's
    # primary-only lookup to activate planning metadata implicitly.
    try:
        with Path(path).open("rb") as stream:
            raw = stream.read(_MAX_REGISTRY_BYTES + 1)
        if len(raw) > _MAX_REGISTRY_BYTES:
            raise ValueError()
        return parse_app_registry(raw, source="<split-ingress-registry>")
    except (OSError, RuntimeError, ValueError):
        raise RuntimeError("Could not validate split-ingress registry") from None


def _scoped_file_secret(path: str) -> str:
    if not isinstance(path, str):
        raise RuntimeError("Invalid scoped token-file reference")
    parts = path.split("/")
    if (len(parts) != 5 or parts[:3] != ["", "run", "secrets"] or
            not all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", part) for part in parts[3:])):
        raise RuntimeError("Invalid scoped token-file reference")
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        raise RuntimeError("Safe scoped token-file open unavailable")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        directory = os.open("/", flags)
        try:
            for component in parts[1:-1]:
                next_dir = os.open(component, flags, dir_fd=directory)
                os.close(directory)
                directory = next_dir
            fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                         dir_fd=directory)
            try:
                info = os.fstat(fd)
                if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                        info.st_uid != os.geteuid() or info.st_mode & 0o177 or
                        info.st_size > _MAX_TOKEN_BYTES):
                    raise ValueError()
                with os.fdopen(fd, "rb", closefd=False) as stream:
                    raw = stream.read(_MAX_TOKEN_BYTES + 1)
                after = os.fstat(fd)
                if (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns) != (
                        after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                    raise ValueError()
                if len(raw) > _MAX_TOKEN_BYTES:
                    raise ValueError()
                value = raw.decode("utf-8").strip()
                if not re.fullmatch(r"[!-~]+", value):
                    raise ValueError()
                return value
            finally:
                os.close(fd)
        finally:
            os.close(directory)
    except (OSError, ValueError):
        # Never disclose token contents or an exception containing a private path.
        raise RuntimeError("Scoped token file is unavailable or unsafe") from None


def env_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def env_csv(name: str, default: str = "") -> tuple[str, ...]:
    return tuple(v.strip() for v in os.getenv(name, default).split(",") if v.strip())


def _file_secret(path: str, *, label: str) -> str | None:
    try:
        value = Path(path).read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise RuntimeError(f"Could not read {label}: {exc}") from exc
    return value or None


def env_secret(name: str) -> str | None:
    """Read a secret from NAME_FILE when configured, otherwise from NAME.

    The file-backed form intentionally takes precedence so Docker/Container Station
    deployments can keep credentials out of the container environment shown by
    ``docker inspect``. Empty values are treated as unset.
    """

    file_name = os.getenv(f"{name}_FILE", "").strip()
    if file_name:
        return _file_secret(file_name, label=f"{name}_FILE")
    return os.getenv(name, "").strip() or None


@dataclass(frozen=True)
class Settings:
    bind: str
    port: int
    upstream: str
    data_dir: Path
    profiles_dir: Path
    enabled_profiles: tuple[str, ...]
    max_request_body: int
    upstream_timeout: float
    client_ip_mode: str
    trusted_proxy_cidrs: tuple[str, ...]
    tarpit_enabled: bool
    tarpit_max_concurrent: int
    tarpit_initial_delay: float
    tarpit_chunk_delay: float
    tarpit_max_seconds: float
    tarpit_escalated_max_seconds: float
    admin_token: str | None
    allow_cidrs: tuple[str, ...]
    retention_days: int
    attacker_retention_days: int
    housekeeping_interval_seconds: int
    notify_min_level: int
    notify_cooldown_seconds: int
    notify_webhook_url: str | None
    notify_webhook_bearer: str | None
    smtp_host: str | None
    smtp_port: int
    smtp_starttls: bool
    smtp_username: str | None
    smtp_password: str | None
    smtp_from: str | None
    smtp_to: tuple[str, ...]
    collector_token: str | None = None
    policy_token: str | None = None
    instance_id: str = "hotpot"
    instance_name: str = "hotpot"
    split_ingress: bool = False

    @classmethod
    def from_env(cls) -> "Settings":
        raw_upstream = os.getenv("HOTPOT_UPSTREAM", "")
        upstream = raw_upstream.rstrip("/")
        if not upstream:
            raise RuntimeError("HOTPOT_UPSTREAM is required, e.g. http://myapp:8080")
        raw_id = os.getenv("HOTPOT_INSTANCE_ID", "")
        instance_id = raw_id.strip() or "hotpot"
        registry_app: RegistryApp | None = None
        registry_path = os.getenv("HOTPOT_APP_REGISTRY", "").strip()
        split = split_ingress_enabled()
        binding = None
        bind = os.getenv("HOTPOT_BIND", "0.0.0.0")
        port = int(os.getenv("HOTPOT_PORT", "8080"))
        mode = os.getenv("HOTPOT_CLIENT_IP_MODE", "direct")
        trusted_cidrs = env_csv("HOTPOT_TRUSTED_PROXY_CIDRS")
        if split and (not registry_path or raw_id != instance_id or not raw_id):
            raise RuntimeError("Split ingress requires registry and exact explicit core identity")
        if registry_path:
            if split:
                registry = _load_split_registry(registry_path)
                binding = resolve_ingress_binding(registry, instance_id)
                validate_logical_configuration(binding, bind=bind, port=port, upstream=raw_upstream,
                                               client_ip_mode=mode, trusted_proxy_cidrs=trusted_cidrs,
                                               credential_environment=os.environ)
                registry_app = registry.by_id().get(binding.application_id)
            else:
                registry = load_app_registry(registry_path)
                registry_app = registry.by_id().get(instance_id)
            if registry_app is None:
                raise RuntimeError(
                    f"HOTPOT_INSTANCE_ID {instance_id!r} is not present in app registry"
                )
            if not registry_app.profiles:
                raise RuntimeError(
                    f"App registry entry {instance_id!r} must define at least one profile"
                )
            profiles = registry_app.profiles
            instance_name_default = registry_app.name
        else:
            profiles = env_csv(
                "HOTPOT_PROFILES", "wordpress,secrets,git,php,generic"
            )
            instance_name_default = instance_id
        instance_name = (
            os.getenv("HOTPOT_INSTANCE_NAME", instance_name_default).strip()
            or instance_name_default
        )

        if binding is not None:
            collector_token = _scoped_file_secret(binding.credentials.collector_token_file)
            policy_token = _scoped_file_secret(binding.credentials.policy_token_file)
            if collector_token == policy_token:
                raise RuntimeError("Split-ingress collector and policy tokens must differ")
            admin_token = None
        else:
            collector_token = env_secret("HOTPOT_COLLECTOR_TOKEN")
            policy_token = env_secret("HOTPOT_POLICY_TOKEN")
            admin_token = env_secret("HOTPOT_ADMIN_TOKEN")
        if binding is None and registry_app is not None and registry_app.credentials is not None:
            if collector_token is None:
                collector_token = _file_secret(
                    registry_app.credentials.collector_token_file,
                    label=(
                        f"collector token for registry app {registry_app.instance_id!r}"
                    ),
                )
            if policy_token is None:
                policy_token = _file_secret(
                    registry_app.credentials.policy_token_file,
                    label=(
                        f"policy token for registry app {registry_app.instance_id!r}"
                    ),
                )
        return cls(
            bind=bind,
            port=port,
            upstream=upstream,
            data_dir=Path(os.getenv("HOTPOT_DATA_DIR", "/data")),
            profiles_dir=Path(os.getenv("HOTPOT_PROFILES_DIR", "/app/profiles")),
            enabled_profiles=profiles,
            max_request_body=int(os.getenv("HOTPOT_MAX_REQUEST_BODY", str(8 * 1024 * 1024))),
            upstream_timeout=float(os.getenv("HOTPOT_UPSTREAM_TIMEOUT", "60")),
            client_ip_mode=mode,
            trusted_proxy_cidrs=trusted_cidrs,
            tarpit_enabled=env_bool("HOTPOT_TARPIT_ENABLED", True),
            tarpit_max_concurrent=int(os.getenv("HOTPOT_TARPIT_MAX_CONCURRENT", "10")),
            tarpit_initial_delay=float(os.getenv("HOTPOT_TARPIT_INITIAL_DELAY", "1.0")),
            tarpit_chunk_delay=float(os.getenv("HOTPOT_TARPIT_CHUNK_DELAY", "2.0")),
            tarpit_max_seconds=float(os.getenv("HOTPOT_TARPIT_MAX_SECONDS", "20")),
            tarpit_escalated_max_seconds=float(os.getenv("HOTPOT_TARPIT_ESCALATED_MAX_SECONDS", "60")),
            admin_token=admin_token,
            allow_cidrs=env_csv("HOTPOT_ALLOW_CIDRS"),
            retention_days=max(1, int(os.getenv("HOTPOT_RETENTION_DAYS", "30"))),
            attacker_retention_days=max(1, int(os.getenv("HOTPOT_ATTACKER_RETENTION_DAYS", "90"))),
            housekeeping_interval_seconds=max(300, int(os.getenv("HOTPOT_HOUSEKEEPING_INTERVAL_SECONDS", "21600"))),
            notify_min_level=min(4, max(1, int(os.getenv("HOTPOT_NOTIFY_MIN_LEVEL", "3")))),
            notify_cooldown_seconds=max(60, int(os.getenv("HOTPOT_NOTIFY_COOLDOWN_SECONDS", "3600"))),
            notify_webhook_url=os.getenv("HOTPOT_NOTIFY_WEBHOOK_URL") or None,
            notify_webhook_bearer=env_secret("HOTPOT_NOTIFY_WEBHOOK_BEARER"),
            smtp_host=os.getenv("HOTPOT_SMTP_HOST") or None,
            smtp_port=int(os.getenv("HOTPOT_SMTP_PORT", "587")),
            smtp_starttls=env_bool("HOTPOT_SMTP_STARTTLS", True),
            smtp_username=os.getenv("HOTPOT_SMTP_USERNAME") or None,
            smtp_password=env_secret("HOTPOT_SMTP_PASSWORD"),
            smtp_from=os.getenv("HOTPOT_SMTP_FROM") or None,
            smtp_to=env_csv("HOTPOT_SMTP_TO"),
            collector_token=collector_token,
            policy_token=policy_token,
            instance_id=instance_id,
            instance_name=instance_name,
            split_ingress=split,
        )
