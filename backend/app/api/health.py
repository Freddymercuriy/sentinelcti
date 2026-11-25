"""Liveness/readiness probes (public, exempt from rate limits)."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse
from sqlalchemy import text

from app.core.redis import get_redis
from app.db import get_engine
from app.security.deps import public

router = APIRouter(prefix="/api/health", tags=["health"])


@router.get("/live", dependencies=[Depends(public())])
async def live() -> dict[str, str]:
    return {"status": "ok"}


@router.get("/ready", dependencies=[Depends(public())])
async def ready() -> JSONResponse:
    checks: dict[str, str] = {}
    try:
        async with get_engine().connect() as conn:
            await conn.execute(text("SELECT 1"))
        checks["database"] = "ok"
    except Exception:
        checks["database"] = "error"
    try:
        await get_redis().ping()
        checks["redis"] = "ok"
    except Exception:
        checks["redis"] = "error"
    ok = all(v == "ok" for v in checks.values())
    return JSONResponse({"status": "ok" if ok else "degraded", "checks": checks}, status_code=200 if ok else 503)
