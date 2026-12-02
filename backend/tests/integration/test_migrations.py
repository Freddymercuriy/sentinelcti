"""Migration drift guard: ``alembic upgrade head`` on an empty database must produce exactly ``Base.metadata``.

The test creates its own database (and a throwaway application role) on the test server, runs Alembic in a
subprocess (``migrations/env.py`` reads ``SENTINEL_MIGRATIONS_DATABASE_URL``; a subprocess also keeps Alembic's
logging config away from this process), then compares the live schema with the models through
``alembic.autogenerate.compare_metadata``. Ignored, and only these:

* server-default rendering (not compared at all: ``compare_server_default`` stays off, as in ``env.py``);
* nothing else. Every other difference (tables, columns, types, nullability, indexes, unique constraints,
  foreign keys) fails the test with the list of operations Alembic would generate.

It also checks the ``sentinel_app``-style grants on the tables added after ``0001`` and that the newest revision
downgrades cleanly and upgrades again.
"""

from __future__ import annotations

import datetime as dt
import os
import subprocess
import sys
import uuid
from pathlib import Path

import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from app.models import Base
from tests.conftest import DEFAULT_TEST_PG

BACKEND = Path(__file__).resolve().parents[2]
REGIONAL_TABLES = (
    "regional_source_profiles",
    "regional_source_candidates",
    "regional_dictionary_terms",
    "regional_items",
    "regional_item_tombstones",
    "regional_settings",
    "ip_country_ranges",
    "regional_incidents",
    "llm_cache",
    "llm_usage_daily",
    "regional_publications",
    "regional_media",
)


def _alembic(url: str, *args: str) -> None:
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["SENTINEL_MIGRATIONS_DATABASE_URL"] = url
    result = subprocess.run(  # noqa: S603 - fixed argv, the interpreter running the tests
        [sys.executable, "-m", "alembic", *args],
        cwd=BACKEND,
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    assert result.returncode == 0, f"alembic {' '.join(args)} failed:\n{result.stderr[-4000:]}"


@pytest.fixture
async def migrated_database():
    admin_url = os.environ.get("SENTINEL_TEST_PG_URL", DEFAULT_TEST_PG)
    suffix = uuid.uuid4().hex[:12]
    name, role = f"sentinel_mig_{suffix}", f"sentinel_app_mig_{suffix}"
    admin = create_async_engine(admin_url, isolation_level="AUTOCOMMIT")
    async with admin.connect() as conn:
        await conn.execute(text(f'CREATE DATABASE "{name}"'))
        await conn.execute(text(f'CREATE ROLE "{role}" NOLOGIN'))
        await conn.execute(text(f"ALTER DATABASE \"{name}\" SET sentinel.app_role = '{role}'"))
    url = admin_url.rsplit("/", 1)[0] + "/" + name
    try:
        yield url, role
    finally:
        async with admin.connect() as conn:
            await conn.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
            await conn.execute(text(f'DROP ROLE IF EXISTS "{role}"'))
        await admin.dispose()


def _diff(sync_conn) -> list:
    context = MigrationContext.configure(sync_conn, opts={"compare_type": True})
    return compare_metadata(context, Base.metadata)


CHECKS_SQL = text(
    "SELECT conrelid::regclass::text AS tbl, conname, pg_get_constraintdef(oid) AS definition FROM pg_constraint "
    "WHERE contype = 'c' AND connamespace = 'public'::regnamespace ORDER BY 1, 2"
)


async def test_upgrade_head_matches_the_models_and_grants_the_app_role(migrated_database, engine):
    url, role = migrated_database
    _alembic(url, "upgrade", "head")

    async with engine.connect() as conn:  # the session database, built by Base.metadata.create_all
        model_checks = {(r.tbl, r.conname): r.definition for r in await conn.execute(CHECKS_SQL)}
    migrated = create_async_engine(url)
    try:
        async with migrated.connect() as conn:
            diff = await conn.run_sync(_diff)
            assert diff == [], "migrations and models differ:\n" + "\n".join(map(repr, diff))
            # Alembic does not compare CHECK constraints; compare their names and definitions directly.
            migrated_checks = {(r.tbl, r.conname): r.definition for r in await conn.execute(CHECKS_SQL)}
            assert migrated_checks == model_checks

            for table in REGIONAL_TABLES:
                granted = await conn.scalar(
                    text("SELECT has_table_privilege(:role, :table, 'SELECT,INSERT,UPDATE,DELETE')"),
                    {"role": role, "table": f"public.{table}"},
                )
                assert granted, f"{role} lacks DML on {table}"
                truncate = await conn.scalar(
                    text("SELECT has_table_privilege(:role, :table, 'TRUNCATE')"),
                    {"role": role, "table": f"public.{table}"},
                )
                assert not truncate, f"{role} must not TRUNCATE {table}"
            sequences = (
                await conn.execute(
                    text(
                        "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                        "WHERE c.relkind = 'S' AND n.nspname = 'public'"
                    )
                )
            ).scalars()
            for sequence in sequences:
                usable = await conn.scalar(
                    text("SELECT has_sequence_privilege(:role, :seq, 'USAGE')"), {"role": role, "seq": sequence}
                )
                assert usable, f"{role} lacks USAGE on sequence {sequence}"
            audit_update = await conn.scalar(
                text("SELECT has_table_privilege(:role, 'public.audit_log', 'UPDATE')"), {"role": role}
            )
            assert not audit_update, "0002 must not re-grant UPDATE on the append-only audit log"
            connectors = await conn.execute(text("SELECT key, connector, module, config FROM feed_sources"))
            assert connectors.all() == []  # an empty database: rows come from the seeds, not the migration
    finally:
        await migrated.dispose()


async def test_newest_revision_downgrades_and_upgrades_again(migrated_database):
    url, _ = migrated_database
    _alembic(url, "upgrade", "0001")
    engine = create_async_engine(url)
    try:
        async with engine.begin() as conn:
            await conn.execute(
                text(
                    "INSERT INTO feed_sources (id, key, name) VALUES "
                    "(gen_random_uuid(), 'nvd', 'NVD'), (gen_random_uuid(), 'otx', 'OTX')"
                )
            )
        _alembic(url, "upgrade", "head")
        async with engine.connect() as conn:
            rows = (
                await conn.execute(text("SELECT key, connector, module, config FROM feed_sources ORDER BY key"))
            ).all()
            assert [tuple(r) for r in rows] == [("nvd", "nvd", "intel", {}), ("otx", "otx", "intel", {})]
        _alembic(url, "downgrade", "0001")
        async with engine.connect() as conn:
            for table in REGIONAL_TABLES:
                assert await conn.scalar(text("SELECT to_regclass(:t)"), {"t": f"public.{table}"}) is None
            columns = set(
                (
                    await conn.execute(
                        text("SELECT column_name FROM information_schema.columns WHERE table_name = 'feed_sources'")
                    )
                ).scalars()
            )
            assert not {"connector", "module", "config"} & columns
        _alembic(url, "upgrade", "head")
    finally:
        await engine.dispose()


async def test_0003_migrates_stage_1_rows_and_downgrades_cleanly(migrated_database):
    url, _ = migrated_database
    _alembic(url, "upgrade", "0002")
    engine = create_async_engine(url)
    source_id, item_id, record_id = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    try:
        async with engine.begin() as conn:
            await conn.execute(
                text(
                    "INSERT INTO processing_records (id, check_type, subject_type, subject_ref, lawful_basis, "
                    "purpose, lia_ref, performed_by_system, retention_until) VALUES (:id, 'regional_watch', "
                    "'feed_source', 'example_rss', 'legitimate_interests', 'Regional threat monitoring', "
                    "'LIA-SENTINEL-001', 'test', now() + interval '1 day')"
                ),
                {"id": record_id},
            )
            await conn.execute(
                text(
                    "INSERT INTO feed_sources (id, key, name, connector, module, config) VALUES "
                    "(:id, 'example_rss', 'Example', 'rss', 'regional', '{}'::jsonb)"
                ),
                {"id": source_id},
            )
            await conn.execute(
                text(
                    "INSERT INTO regional_items (id, source_id, title, snippet, content_sha256, status, "
                    "processing_record_id, retention_until) VALUES (:id, :source, 'Title', 'Snippet', :sha, "
                    "'review', :record, now() + interval '1 day')"
                ),
                {"id": item_id, "source": source_id, "sha": "a" * 64, "record": record_id},
            )
            await conn.execute(
                text(
                    "INSERT INTO regional_settings (id, thresholds, llm) VALUES (1, "
                    """'{"region_min_score": 50}'::jsonb, '{"enabled": true}'::jsonb) ON CONFLICT (id) DO UPDATE """
                    "SET thresholds = EXCLUDED.thresholds, llm = EXCLUDED.llm"
                )
            )
        _alembic(url, "upgrade", "head")
        async with engine.connect() as conn:
            assert await conn.scalar(text("SELECT status FROM regional_items WHERE id = :id"), {"id": item_id}) == (
                "new"
            )  # stage-1 placeholder statuses go back through the pipeline
            thresholds, llm = (await conn.execute(text("SELECT thresholds, llm FROM regional_settings"))).one()
            assert thresholds["region_borderline_score"] == 25 and thresholds["region_min_score"] == 50
            assert llm == {"enabled": True, "provider": "ollama", "model": None, "max_daily_calls": 500}
            assert await conn.scalar(text("SELECT stats FROM feed_runs LIMIT 1")) is None  # column exists
        _alembic(url, "downgrade", "0002")
        async with engine.connect() as conn:
            thresholds, llm = (await conn.execute(text("SELECT thresholds, llm FROM regional_settings"))).one()
            assert "region_borderline_score" not in thresholds and llm == {"enabled": True}
            for table in ("regional_incidents", "llm_cache", "llm_usage_daily"):
                assert await conn.scalar(text("SELECT to_regclass(:t)"), {"t": f"public.{table}"}) is None
        _alembic(url, "upgrade", "head")
    finally:
        await engine.dispose()


async def test_0004_adds_telegram_integrations_and_downgrades_cleanly(migrated_database):
    url, _ = migrated_database
    _alembic(url, "upgrade", "head")
    engine = create_async_engine(url)
    try:
        async with engine.begin() as conn:
            await conn.execute(
                text(
                    "INSERT INTO integrations (id, kind, name, config, enabled) VALUES "
                    "(gen_random_uuid(), 'telegram_mtproto', 'telegram_mtproto', '{}'::jsonb, true), "
                    "(gen_random_uuid(), 'telegram_session', 'telegram_session', '{}'::jsonb, true), "
                    "(gen_random_uuid(), 'nvd', 'nvd', '{}'::jsonb, true)"
                )
            )
            columns = set(
                (
                    await conn.execute(
                        text("SELECT column_name FROM information_schema.columns WHERE table_name = 'regional_items'")
                    )
                ).scalars()
            )
            assert {"has_media", "media_sha256"} <= columns
        _alembic(url, "downgrade", "0003")
        async with engine.connect() as conn:
            kinds = set((await conn.execute(text("SELECT kind FROM integrations"))).scalars())
            assert kinds == {"nvd"}  # the Telegram credentials and session leave with their kinds
            for table, column in (("feed_sources", "next_run_at"), ("regional_items", "media_sha256")):
                found = await conn.scalar(
                    text("SELECT count(*) FROM information_schema.columns WHERE table_name = :t AND column_name = :c"),
                    {"t": table, "c": column},
                )
                assert found == 0
        _alembic(url, "upgrade", "head")
    finally:
        await engine.dispose()


async def test_0005_downgrade_removes_telegram_channels_and_the_publication_log(migrated_database):
    url, _ = migrated_database
    _alembic(url, "upgrade", "head")
    engine = create_async_engine(url)
    channel_id = uuid.uuid4()
    try:
        async with engine.begin() as conn:
            assert await conn.scalar(text("SELECT publishing FROM regional_settings WHERE id = 1")) in (
                None,
                {"enabled": False},
            )
            await conn.execute(
                text(
                    "INSERT INTO notification_channels (id, type, name, config) VALUES "
                    "(:id, 'telegram', 'Feed', '{\"chat_id\": \"@example_channel\"}'::jsonb), "
                    "(gen_random_uuid(), 'slack', 'Slack', '{}'::jsonb)"
                ),
                {"id": channel_id},
            )
            await conn.execute(
                text("INSERT INTO regional_publications (id, channel_id, kind) VALUES (gen_random_uuid(), :c, 'post')"),
                {"c": channel_id},
            )
        _alembic(url, "downgrade", "0004")
        async with engine.connect() as conn:
            assert await conn.scalar(text("SELECT to_regclass('public.regional_publications')")) is None
            assert (await conn.execute(text("SELECT type FROM notification_channels"))).scalars().all() == ["slack"]
        _alembic(url, "upgrade", "head")
    finally:
        await engine.dispose()


async def test_0006_adds_image_analysis_off_by_default_and_downgrades_cleanly(migrated_database):
    url, _ = migrated_database
    _alembic(url, "upgrade", "head")
    engine = create_async_engine(url)
    sha = "ab" * 32
    until = dt.datetime(2026, 12, 14, tzinfo=dt.UTC)
    try:
        async with engine.begin() as conn:
            await conn.execute(text("INSERT INTO regional_settings (id) VALUES (1) ON CONFLICT DO NOTHING"))
            media = await conn.scalar(text("SELECT media FROM regional_settings WHERE id = 1"))
            assert media == {"enabled": False, "vision_enabled": False}
            await conn.execute(
                text(
                    "INSERT INTO retention_policies (data_class, retention_days, legal_hold) VALUES "
                    "('regional_media_files', 7, false), ('regional_media_derived', 180, false)"
                )
            )
            await conn.execute(
                text("INSERT INTO regional_media (sha256, mime, status) VALUES (:sha, 'image/png', 'queued')"),
                {"sha": sha},
            )
            insert = text(
                "INSERT INTO regional_media (sha256, mime, contains_personal_data, stored_path, stored_until) "
                "VALUES (:sha, :mime, :personal, :path, :until)"
            )
            for bad in (
                {"sha": "not-a-hash", "mime": "image/png"},
                {"sha": "cd" * 32, "mime": "image/gif"},
                {"sha": "ef" * 32, "personal": True, "path": f"png/{'ef' * 32}.png", "until": until},
                {"sha": "aa" * 32, "path": "../outside.png", "until": until},
                {"sha": "bb" * 32, "path": f"png/{'bb' * 32}.png"},  # a stored file needs a deadline
            ):
                params = {"mime": "image/png", "personal": False, "path": None, "until": None} | bad
                async with conn.begin_nested() as nested:
                    with pytest.raises(Exception, match="check constraint"):
                        await conn.execute(insert, params)
                    await nested.rollback()
        _alembic(url, "downgrade", "0005")
        async with engine.connect() as conn:
            assert await conn.scalar(text("SELECT to_regclass('public.regional_media')")) is None
            for table, column in (("regional_settings", "media"), ("regional_items", "media_urls")):
                found = await conn.scalar(
                    text("SELECT count(*) FROM information_schema.columns WHERE table_name = :t AND column_name = :c"),
                    {"t": table, "c": column},
                )
                assert found == 0
            classes = set((await conn.execute(text("SELECT data_class FROM retention_policies"))).scalars())
            assert not {"regional_media_files", "regional_media_derived"} & classes
        _alembic(url, "upgrade", "head")
    finally:
        await engine.dispose()
