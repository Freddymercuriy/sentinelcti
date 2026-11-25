"""Keyset pagination helpers. Responses: ``{"items": [...], "next_cursor": "<opaque>" | null}``."""

from __future__ import annotations

import base64
import binascii
import datetime as dt
import json
import uuid
from typing import Annotated, Any, Generic, TypeVar

from fastapi import Query
from pydantic import BaseModel
from sqlalchemy import ColumnElement, tuple_

from app.api.errors import ApiError

T = TypeVar("T")

Limit = Annotated[int, Query(ge=1, le=200, description="Page size (max 200)")]
Cursor = Annotated[str | None, Query(max_length=512, description="Opaque cursor from a previous page")]


class Page(BaseModel, Generic[T]):
    items: list[T]
    next_cursor: str | None = None


def encode_cursor(values: dict[str, Any]) -> str:
    raw = json.dumps(values, default=str, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def decode_cursor(cursor: str | None) -> dict[str, Any] | None:
    if not cursor:
        return None
    try:
        data = json.loads(base64.urlsafe_b64decode((cursor + "=" * (-len(cursor) % 4)).encode()))
        if not isinstance(data, dict):
            raise ValueError("cursor must be an object")
        return data
    except (ValueError, TypeError, binascii.Error, UnicodeDecodeError):
        raise ApiError(422, "invalid_cursor", "Invalid pagination cursor") from None


def created_keyset(cursor: dict[str, Any] | None, ts_col: Any, id_col: Any) -> ColumnElement[bool] | None:
    """Condition for ``ORDER BY ts DESC, id DESC`` pages; cursor = ``{"ts": iso, "id": uuid}``."""
    if cursor is None:
        return None
    try:
        ts = dt.datetime.fromisoformat(str(cursor["ts"]))
        ident = uuid.UUID(str(cursor["id"]))
    except (KeyError, ValueError):
        raise ApiError(422, "invalid_cursor", "Invalid pagination cursor") from None
    return tuple_(ts_col, id_col) < tuple_(ts, ident)


def created_cursor(ts: dt.datetime, ident: uuid.UUID) -> str:
    return encode_cursor({"ts": ts.isoformat(), "id": str(ident)})


def escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
