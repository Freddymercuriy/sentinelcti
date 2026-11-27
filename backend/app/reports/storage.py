"""Report file storage: ``<report_storage_dir>/<YYYY>/<MM>/<uuid>.<ext>``.

Every path is resolved (symlinks included) and must stay inside the storage root. Files are written to a
temporary name with mode 0600 and atomically renamed; the SHA-256 and size are computed over the exact bytes.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import os
import secrets
import uuid
from dataclasses import dataclass
from pathlib import Path

from app.config import get_settings

ALLOWED_EXTENSIONS = frozenset({"pdf", "csv"})


class UnsafePath(ValueError):
    """The storage key would resolve outside the report storage root."""


@dataclass(frozen=True)
class StoredFile:
    key: str
    sha256: str
    size_bytes: int


def storage_root() -> Path:
    return Path(get_settings().report_storage_dir).resolve()


def resolve(key: str) -> Path:
    if not key or key.startswith(("/", "~")) or "\\" in key or "\x00" in key:
        raise UnsafePath("invalid report storage key")
    root = storage_root()
    path = (root / key).resolve()
    if root not in path.parents:
        raise UnsafePath("report path escapes the storage root")
    return path


def storage_key(report_id: uuid.UUID | str, created_at: dt.datetime, ext: str) -> str:
    if ext not in ALLOWED_EXTENSIONS:
        raise ValueError(f"unsupported report extension {ext!r}")
    created = created_at.astimezone(dt.UTC)
    return f"{created:%Y}/{created:%m}/{uuid.UUID(str(report_id))}.{ext}"


def write_report(report_id: uuid.UUID | str, created_at: dt.datetime, ext: str, content: bytes) -> StoredFile:
    key = storage_key(report_id, created_at, ext)
    path = resolve(key)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return StoredFile(key=key, sha256=hashlib.sha256(content).hexdigest(), size_bytes=len(content))


def delete_report_file(key: str | None) -> None:
    if not key:
        return
    try:
        resolve(key).unlink(missing_ok=True)
    except (UnsafePath, OSError):
        pass
