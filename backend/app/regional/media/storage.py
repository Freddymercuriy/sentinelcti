"""The quarantine volume of the media worker (``SENTINEL_REGIONAL_MEDIA_DIR``, default ``/data/media``).

* ``incoming/<sha256>.<jpg|png|webp>``: a fetched original, until the sandboxed decoder has re-encoded it (it is
  deleted right after, whatever the outcome);
* ``png/<sha256>.png``: the metadata-free PNG, until ``regional_media.stored_until`` (7 days at most), or at once
  when its OCR text shows personal data.

``regional_media.stored_path`` holds the relative path. A path is always resolved under the root and a path that
leaves it is never opened, written or deleted. Directories are created 0700 and files 0600 (exclusive create, no
symlink followed). Only the media worker mounts the volume; nothing serves these files.
"""

from __future__ import annotations

import logging
import os
import re
from pathlib import Path

from app.config import get_settings

logger = logging.getLogger(__name__)

INCOMING = "incoming"
SANITIZED = "png"
KINDS = (INCOMING, SANITIZED)
_SHA = re.compile(r"^[0-9a-f]{64}$")
_EXTENSIONS = frozenset({"jpg", "png", "webp"})


def media_root() -> Path:
    return Path(get_settings().regional_media_dir)


def relative(kind: str, sha256: str, extension: str) -> str:
    if kind not in KINDS or not _SHA.match(sha256) or extension not in _EXTENSIONS:
        raise ValueError("invalid media path")
    return f"{kind}/{sha256}.{extension}"


def resolve(rel: str | None) -> Path | None:
    """The absolute path of ``rel`` under the root, or ``None`` when it would leave the root."""
    if not rel:
        return None
    root = media_root().resolve()
    path = (root / rel).resolve()
    if root not in path.parents:
        logger.warning("refusing a media path outside the quarantine root")
        return None
    return path


def ensure_dirs() -> None:
    for kind in KINDS:
        (media_root() / kind).mkdir(mode=0o700, parents=True, exist_ok=True)


def write_new(rel: str, data: bytes) -> bool:
    """Create ``rel`` with ``data`` (0600, exclusive, no symlinks). False when the file already exists."""
    path = resolve(rel)
    if path is None:
        raise ValueError("invalid media path")
    ensure_dirs()
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        return False
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    return True


def delete(rel: str | None) -> bool:
    """Delete ``rel`` if it exists under the root; True when a file was removed."""
    path = resolve(rel)
    if path is None:
        return False
    try:
        path.unlink()
    except FileNotFoundError:
        return False
    except OSError:
        logger.warning("could not delete a quarantined media file", exc_info=True)
        return False
    return True


def files() -> list[tuple[str, Path]]:
    """Every regular file in the quarantine directories, as ``(relative path, absolute path)``."""
    root = media_root()
    out: list[tuple[str, Path]] = []
    for kind in KINDS:
        folder = root / kind
        if not folder.is_dir():
            continue
        for entry in folder.iterdir():
            if entry.is_file() and not entry.is_symlink():
                out.append((f"{kind}/{entry.name}", entry))
    return out
