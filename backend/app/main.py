"""FastAPI application factory. Run with ``uvicorn app.main:create_app --factory``."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from starlette.middleware.body_limit import RequestBodyLimitMiddleware

from app import __version__, db
from app.api import auth, health
from app.api.errors import install_error_handlers
from app.api.v1 import discover_routers
from app.config import get_settings
from app.logging_config import configure_logging
from app.security.middleware import RateLimitMiddleware, RequestContextMiddleware, SecurityHeadersMiddleware


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    owns_engine = not db.engine_initialized()
    if owns_engine:
        db.init_engine()
    try:
        yield
    finally:
        if owns_engine:
            await db.dispose_engine()


def create_app() -> FastAPI:
    s = get_settings()
    configure_logging(s.log_level, json_output=s.log_json)
    docs = not s.is_production
    app = FastAPI(
        title="SentinelCTI API",
        version=__version__,
        lifespan=lifespan,
        docs_url="/api/docs" if docs else None,
        redoc_url=None,
        openapi_url="/api/openapi.json" if docs else None,
        swagger_ui_oauth2_redirect_url=None,
    )
    install_error_handlers(app)
    app.include_router(health.router)
    app.include_router(auth.router)
    for router in discover_routers():
        app.include_router(router, prefix="/api/v1")

    # Starlette wraps in reverse order of registration: the last added is the outermost.
    app.add_middleware(RequestBodyLimitMiddleware, max_body_size=s.max_body_bytes)
    app.add_middleware(RateLimitMiddleware)
    app.add_middleware(RequestContextMiddleware)
    app.add_middleware(SecurityHeadersMiddleware)
    return app
