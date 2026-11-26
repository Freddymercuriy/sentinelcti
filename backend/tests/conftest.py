"""Shared fixtures.

* A fresh Postgres database per test session (``SENTINEL_TEST_PG_URL`` points at a server, default
  ``127.0.0.1:55432``); tables come from ``Base.metadata`` (+ triggers/seeds), truncated after each test
  that uses the ``db`` fixture.
* fakeredis for sessions, rate limits, pub/sub.
* ``client`` (anonymous) and ``make_client(role)`` (logged-in, CSRF + Origin headers preset) httpx clients.
"""

from __future__ import annotations

import base64
import logging
import os
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass

TEST_ENV = {
    "SENTINEL_ENVIRONMENT": "test",
    "SENTINEL_PUBLIC_BASE_URL": "http://testserver",
    "SENTINEL_LOCAL_MASTER_KEY": base64.b64encode(bytes(range(32))).decode(),
    "SENTINEL_BLIND_INDEX_KEY": base64.b64encode(bytes(range(32, 64))).decode(),
    "SENTINEL_SESSION_COOKIE_NAME": "sentinel_session",
    "SENTINEL_SESSION_COOKIE_SECURE": "false",
    "SENTINEL_OIDC_ISSUER": "https://idp.test/realms/sentinel",
    "SENTINEL_OIDC_CLIENT_ID": "sentinel-web",
    "SENTINEL_OIDC_CLIENT_SECRET": "test-client-secret",
    "SENTINEL_OIDC_AUDIENCE": "sentinel-api",
    "SENTINEL_OIDC_SERVICE_CLIENTS": '["siem-connector"]',
    "SENTINEL_RATE_LIMIT_ENABLED": "false",
    "SENTINEL_REDIS_URL": "redis://fake-redis:6379/0",
    "SENTINEL_OPENSEARCH_URL": "",
}
for _k, _v in TEST_ENV.items():
    os.environ[_k] = _v
os.environ.setdefault("SENTINEL_REPORT_STORAGE_DIR", f"/tmp/sentinel-test-reports-{os.getpid()}")

import httpx  # noqa: E402
import pytest  # noqa: E402
import pytest_asyncio  # noqa: E402
from asgi_lifespan import LifespanManager  # noqa: E402
from sqlalchemy import text  # noqa: E402
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, create_async_engine  # noqa: E402

DEFAULT_TEST_PG = "postgresql+asyncpg://sentinel:sentinel@127.0.0.1:55432/postgres"


@pytest.fixture(autouse=True)
def _fresh_settings():
    """Settings are lru-cached; tests that change env vars get a clean read."""
    from app.config import get_settings

    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
def settings_env(monkeypatch):
    """Override settings via environment: ``settings_env(rate_limit_enabled=True)``."""
    import json

    from app.config import get_settings

    def apply(**overrides):
        for key, value in overrides.items():
            env_value = value if isinstance(value, str) else json.dumps(value)
            monkeypatch.setenv(f"SENTINEL_{key.upper()}", env_value)
        get_settings.cache_clear()
        return get_settings()

    return apply


# --------------------------------------------------------------------------- database


@pytest_asyncio.fixture(scope="session")
async def database_url() -> AsyncIterator[str]:
    admin_url = os.environ.get("SENTINEL_TEST_PG_URL", DEFAULT_TEST_PG)
    name = f"sentinel_test_{uuid.uuid4().hex[:12]}"
    admin = create_async_engine(admin_url, isolation_level="AUTOCOMMIT")
    async with admin.connect() as conn:
        await conn.execute(text(f'CREATE DATABASE "{name}"'))
    yield admin_url.rsplit("/", 1)[0] + "/" + name
    from app import db as dbmod

    await dbmod.dispose_engine()
    async with admin.connect() as conn:
        await conn.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
    await admin.dispose()


@pytest_asyncio.fixture(scope="session")
async def engine(database_url: str) -> AsyncIterator[AsyncEngine]:
    from app import db as dbmod
    from app.models import Base
    from app.models.seed import apply_seeds

    eng = dbmod.init_engine(database_url)
    async with eng.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        await apply_seeds(conn)
    yield eng


async def truncate_all(eng: AsyncEngine) -> None:
    """Fast reset: DELETE every table with FK/user triggers disabled (TRUNCATE re-creates files = slow)."""
    from app.models import Base
    from app.models.seed import apply_seeds

    async with eng.begin() as conn:
        # Superuser-only escape hatch so tests can reset the append-only audit log.
        await conn.execute(text("SET session_replication_role = replica"))
        for table in reversed(Base.metadata.sorted_tables):
            await conn.execute(text(f'DELETE FROM "{table.name}"'))  # noqa: S608 - names from metadata
        await conn.execute(text("SET session_replication_role = origin"))
        await apply_seeds(conn)


@pytest_asyncio.fixture
async def db(engine: AsyncEngine) -> AsyncIterator[AsyncEngine]:
    yield engine
    await truncate_all(engine)


@pytest_asyncio.fixture
async def session(db: AsyncEngine) -> AsyncIterator[AsyncSession]:
    from app import db as dbmod

    async with dbmod.get_sessionmaker()() as s:
        yield s


@pytest_asyncio.fixture
async def sessionmaker(db: AsyncEngine):
    from app import db as dbmod

    return dbmod.get_sessionmaker()


# --------------------------------------------------------------------------- redis


@pytest_asyncio.fixture
async def fake_redis():
    import fakeredis

    from app.core import redis as redis_mod

    client = fakeredis.FakeAsyncRedis()
    redis_mod.set_redis(client)
    yield client
    await client.flushall()
    redis_mod.set_redis(None)


# --------------------------------------------------------------------------- app + clients


@pytest_asyncio.fixture
async def app(db, fake_redis):
    from app.main import create_app

    root = logging.getLogger()
    saved_level, saved_handlers = root.level, root.handlers[:]
    application = create_app()  # configure_logging() reconfigures the root logger for the whole process
    try:
        async with LifespanManager(application):
            yield application
    finally:  # keep later tests independent of whether an earlier test built the app
        root.setLevel(saved_level)
        root.handlers[:] = saved_handlers


@pytest_asyncio.fixture
async def client(app) -> AsyncIterator[httpx.AsyncClient]:
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as c:
        yield c


@dataclass
class LoginInfo:
    user_id: uuid.UUID
    session_id: str
    csrf_token: str
    role: str


async def login(c: httpx.AsyncClient, role: str, *, email: str | None = None) -> LoginInfo:
    """Create a user + server-side session directly (bypassing the IdP) and attach the cookie."""
    from app import db as dbmod
    from app.config import get_settings
    from app.models import User
    from app.security.sessions import SessionStore

    email = email or f"{role}-{uuid.uuid4().hex[:6]}@example.com"
    async with dbmod.get_sessionmaker()() as s:
        user = User(
            issuer=get_settings().oidc_issuer,
            subject=str(uuid.uuid4()),
            email=email,
            display_name=f"Test {role.title()}",
            roles=[role],
        )
        s.add(user)
        await s.commit()
        await s.refresh(user)
    store = SessionStore()
    sid, data = await store.create(
        user_id=user.id, subject=user.subject, email=email, display_name=user.display_name or "", roles=[role], mfa=True
    )
    c.headers["Cookie"] = f"{get_settings().session_cookie_name}={sid}"
    return LoginInfo(user_id=user.id, session_id=sid, csrf_token=data.csrf_token, role=role)


@pytest_asyncio.fixture
async def make_client(app) -> AsyncIterator[Callable[..., Awaitable[httpx.AsyncClient]]]:
    created: list[httpx.AsyncClient] = []

    async def factory(role: str = "analyst", **kw) -> httpx.AsyncClient:
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver")
        info = await login(c, role, **kw)
        c.headers.update({"X-CSRF-Token": info.csrf_token, "Origin": "http://testserver"})
        c.login = info  # type: ignore[attr-defined]
        created.append(c)
        return c

    yield factory
    for c in created:
        await c.aclose()
