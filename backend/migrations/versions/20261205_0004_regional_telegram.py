"""Module 8 (Central Asia threat feed), stage 4: reading Telegram (``telegram_web`` and ``telegram_mtproto``)

* ``integrations.kind`` += ``telegram_mtproto`` (api_id/api_hash, Vault Transit) and ``telegram_session`` (the
  Telethon StringSession, Vault Transit).
* ``feed_sources.next_run_at``: "not before" time, set when a source asks us to back off (a Telegram FLOOD_WAIT
  longer than 60 s); the scheduler skips the source until then.
* ``regional_items.has_media`` / ``media_sha256``: whether a Telegram post had attachments and the sha256 of each
  attachment's file metadata (media are never downloaded in this stage).
* Grants for the application role are re-applied (``app.models.ddl.GRANTS_SQL``; no default privileges).

Value lists are frozen here on purpose: later revisions change them, not this one.

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-05 09:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

from app.models.ddl import GRANTS_SQL

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

INTEGRATION_KINDS_0003 = (
    "nvd",
    "abusech",
    "otx",
    "misp",
    "hibp",
    "keycloak_admin",
    "entra",
    "okta",
    "reset_webhook",
    "twilio",
    "shodan",
    "censys",
    "ransomwarelive",
)
NEW_INTEGRATION_KINDS = ("telegram_mtproto", "telegram_session")
MAX_MEDIA = 10


def _in(column: str, values: Sequence[str]) -> str:
    return f"{column} IN ({', '.join(repr(v) for v in values)})"


def _replace_check(table: str, name: str, condition: str) -> None:
    # op.f(): the name is final (the metadata naming convention would otherwise prefix it again)
    op.drop_constraint(op.f(name), table, type_="check")
    op.create_check_constraint(op.f(name), table, condition)


def upgrade() -> None:
    _replace_check(
        "integrations", "ck_integrations_kind_allowed", _in("kind", INTEGRATION_KINDS_0003 + NEW_INTEGRATION_KINDS)
    )
    op.add_column("feed_sources", sa.Column("next_run_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column(
        "regional_items", sa.Column("has_media", sa.Boolean(), server_default=sa.text("false"), nullable=False)
    )
    op.add_column(
        "regional_items",
        sa.Column("media_sha256", postgresql.ARRAY(sa.Text()), server_default=sa.text("'{}'"), nullable=False),
    )
    op.create_check_constraint(
        op.f("ck_regional_items_media_sha256_count"), "regional_items", f"cardinality(media_sha256) <= {MAX_MEDIA}"
    )
    op.execute(GRANTS_SQL)


def downgrade() -> None:
    op.drop_constraint(op.f("ck_regional_items_media_sha256_count"), "regional_items", type_="check")
    op.drop_column("regional_items", "media_sha256")
    op.drop_column("regional_items", "has_media")
    op.drop_column("feed_sources", "next_run_at")
    # Rows that the 0003 constraint would reject (the stored Telegram credentials and session go with them).
    kinds = ", ".join(map(repr, NEW_INTEGRATION_KINDS))
    op.execute(f"DELETE FROM integrations WHERE kind IN ({kinds})")  # noqa: S608
    _replace_check("integrations", "ck_integrations_kind_allowed", _in("kind", INTEGRATION_KINDS_0003))
