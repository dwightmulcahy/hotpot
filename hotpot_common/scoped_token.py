"""Bounded no-follow token-file reads shared by core and status-only dashboard."""
from __future__ import annotations

import os
import re
import stat

MAX_TOKEN_BYTES = 4096


def read_scoped_token(path: str, *, os_module=os) -> str:
    if not isinstance(path, str):
        raise RuntimeError("Invalid scoped token-file reference")
    parts = path.split("/")
    if (len(parts) != 5 or parts[:3] != ["", "run", "secrets"] or
            not all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", part) for part in parts[3:])):
        raise RuntimeError("Invalid scoped token-file reference")
    if not hasattr(os_module, "O_NOFOLLOW") or not hasattr(os_module, "O_DIRECTORY"):
        raise RuntimeError("Safe scoped token-file open unavailable")
    flags = os_module.O_RDONLY | os_module.O_DIRECTORY | os_module.O_NOFOLLOW
    try:
        directory = os_module.open("/", flags)
        try:
            for component in parts[1:-1]:
                next_dir = os_module.open(component, flags, dir_fd=directory)
                os_module.close(directory)
                directory = next_dir
            fd = os_module.open(parts[-1], os_module.O_RDONLY | os_module.O_NOFOLLOW | os_module.O_NONBLOCK,
                         dir_fd=directory)
            try:
                info = os_module.fstat(fd)
                if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                        info.st_uid != os_module.geteuid() or info.st_mode & 0o177 or
                        info.st_size > MAX_TOKEN_BYTES):
                    raise ValueError()
                with os_module.fdopen(fd, "rb", closefd=False) as stream:
                    raw = stream.read(MAX_TOKEN_BYTES + 1)
                after = os_module.fstat(fd)
                if (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns) != (
                        after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                    raise ValueError()
                if len(raw) > MAX_TOKEN_BYTES:
                    raise ValueError()
                value = raw.decode("utf-8").strip()
                if not re.fullmatch(r"[!-~]+", value):
                    raise ValueError()
                return value
            finally:
                os_module.close(fd)
        finally:
            os_module.close(directory)
    except (OSError, ValueError):
        # Never disclose token contents or an exception containing a private path.
        raise RuntimeError("Scoped token file is unavailable or unsafe") from None
