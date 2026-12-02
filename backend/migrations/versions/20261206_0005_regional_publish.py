"""Module 8 (Central Asia threat feed), stage 3: publishing to a Telegram channel and the daily digest

* ``notification_channels.type`` += ``telegram`` (the bot token is the channel secret, Vault Transit).
* New table ``regional_publications``: the publication log (post / update / digest), one post per incident and
  channel, one digest per channel and date. Never written to ``alerts`` or ``notifications``.
* ``regional_incidents``: ``publish_decision`` (last policy decision), ``publish_review`` (review-queue verdict),
  ``publish_review_note``, ``publish_reviewed_by``, ``publish_reviewed_at``.
* ``regional_settings.publishing``: ``{"enabled": false}``. Owner default: nothing is published until an admin
  turns it on; the existing row gets the default, never ``true``.
* ``retention_policies.data_class`` += ``regional_publications`` (730 days; the row comes from the seeds).
* Grants for the application role are re-applied (``app.models.ddl.GRANTS_SQL``; no default privileges).

Value lists are frozen here on purpose: later revisions change them, not this one.

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-06 09:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

from app.models.ddl import GRANTS_SQL

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

CHANNEL_TYPES_0004 = ("slack", "email", "webhook", "syslog_cef", "splunk_hec")
NEW_CHANNEL_TYPES = ("telegram",)
DATA_CLASSES_0004 = (
    "iocs_expired",
    "feed_runs",
    "exposures_closed",
    "alerts_closed",
    "notifications",
    "reports",
    "processing_records",
    "audit_log",
    "event_outbox",
    "regional_items",
    "regional_tombstones",
    "regional_incidents",
    "llm_cache",
)
NEW_DATA_CLASSES = ("regional_publications",)
PUBLICATION_POLICIES = ("auto", "auto_labeled", "review", "never")
PUBLISH_REVIEWS = ("approved", "rejected")
PUBLICATION_KINDS = ("post", "update", "digest")
PUBLICATION_STATUSES = ("pending", "sent", "retrying", "failed", "dead")
PUBLISHING = """'{"enabled": false}'::jsonb"""


def _in(column: str, values: Sequence[str], *, nullable: bool = False) -> str:
    condition = f"{column} IN ({', '.join(repr(v) for v in values)})"
    return f"{column} IS NULL OR {condition}" if nullable else condition


def _replace_check(table: str, name: str, condition: str) -> None:
    # op.f(): the name is final (the metadata naming convention would otherwise prefix it again)
    op.drop_constraint(op.f(name), table, type_="check")
    op.create_check_constraint(op.f(name), table, condition)


def upgrade() -> None:
    _replace_check(
        "notification_channels",
        "ck_notification_channels_type_allowed",
        _in("type", CHANNEL_TYPES_0004 + NEW_CHANNEL_TYPES),
    )
    _replace_check(
        "retention_policies",
        "ck_retention_policies_data_class_allowed",
        _in("data_class", DATA_CLASSES_0004 + NEW_DATA_CLASSES),
    )

    # --- settings: publishing is off until an admin turns it on
    op.add_column(
        "regional_settings",
        sa.Column(
            "publishing", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text(PUBLISHING), nullable=False
        ),
    )

    # --- incidents: policy decision and review-queue verdict
    op.add_column("regional_incidents", sa.Column("publish_decision", sa.Text(), nullable=True))
    op.add_column("regional_incidents", sa.Column("publish_review", sa.Text(), nullable=True))
    op.add_column("regional_incidents", sa.Column("publish_review_note", sa.Text(), nullable=True))
    op.add_column("regional_incidents", sa.Column("publish_reviewed_by", sa.UUID(), nullable=True))
    op.add_column("regional_incidents", sa.Column("publish_reviewed_at", sa.DateTime(timezone=True), nullable=True))
    op.create_check_constraint(
        op.f("ck_regional_incidents_publish_decision_allowed"),
        "regional_incidents",
        _in("publish_decision", PUBLICATION_POLICIES, nullable=True),
    )
    op.create_check_constraint(
        op.f("ck_regional_incidents_publish_review_allowed"),
        "regional_incidents",
        _in("publish_review", PUBLISH_REVIEWS, nullable=True),
    )
    op.create_check_constraint(
        op.f("ck_regional_incidents_publish_review_note_length"),
        "regional_incidents",
        "char_length(publish_review_note) <= 500",
    )
    op.create_foreign_key(
        op.f("fk_regional_incidents_publish_reviewed_by_users"),
        "regional_incidents",
        "users",
        ["publish_reviewed_by"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_index(
        op.f("ix_regional_incidents_publish_queue"), "regional_incidents", ["publish_decision", "last_seen_at"]
    )

    # --- publication log
    op.create_table(
        "regional_publications",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("incident_id", sa.UUID(), nullable=True),
        sa.Column("channel_id", sa.UUID(), nullable=True),
        sa.Column("kind", sa.Text(), nullable=False),
        sa.Column("status", sa.Text(), server_default=sa.text("'pending'"), nullable=False),
        sa.Column("decision", sa.Text(), nullable=True),
        sa.Column("attempts", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("sent_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("telegram_message_id", sa.BigInteger(), nullable=True),
        sa.Column("reply_to_message_id", sa.BigInteger(), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("digest_date", sa.Date(), nullable=True),
        sa.Column(
            "snapshot", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"), nullable=False
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint(_in("kind", PUBLICATION_KINDS), name=op.f("ck_regional_publications_kind_allowed")),
        sa.CheckConstraint(_in("status", PUBLICATION_STATUSES), name=op.f("ck_regional_publications_status_allowed")),
        sa.CheckConstraint(
            _in("decision", PUBLICATION_POLICIES, nullable=True),
            name=op.f("ck_regional_publications_decision_allowed"),
        ),
        sa.CheckConstraint("attempts >= 0", name=op.f("ck_regional_publications_attempts_non_negative")),
        sa.CheckConstraint("char_length(last_error) <= 500", name=op.f("ck_regional_publications_last_error_length")),
        sa.CheckConstraint(
            "(kind = 'digest') = (digest_date IS NOT NULL)",
            name=op.f("ck_regional_publications_digest_date_iff_digest"),
        ),
        sa.CheckConstraint(
            "kind <> 'update' OR reply_to_message_id IS NOT NULL",
            name=op.f("ck_regional_publications_update_has_reply_to"),
        ),
        sa.CheckConstraint("jsonb_typeof(snapshot) = 'object'", name=op.f("ck_regional_publications_snapshot_object")),
        sa.ForeignKeyConstraint(
            ["incident_id"],
            ["regional_incidents.id"],
            name=op.f("fk_regional_publications_incident_id_regional_incidents"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["channel_id"],
            ["notification_channels.id"],
            name=op.f("fk_regional_publications_channel_id_notification_channels"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_regional_publications")),
    )
    op.create_index(
        op.f("uq_regional_publications_post"),
        "regional_publications",
        ["incident_id", "channel_id"],
        unique=True,
        postgresql_where=sa.text("kind = 'post'"),
    )
    op.create_index(
        op.f("uq_regional_publications_digest"),
        "regional_publications",
        ["channel_id", "digest_date"],
        unique=True,
        postgresql_where=sa.text("kind = 'digest'"),
    )
    op.create_index(op.f("ix_regional_publications_due"), "regional_publications", ["status", "next_attempt_at"])
    op.create_index(op.f("ix_regional_publications_created_id"), "regional_publications", ["created_at", "id"])
    op.create_index(op.f("ix_regional_publications_incident_id"), "regional_publications", ["incident_id"])

    op.execute(GRANTS_SQL)


def downgrade() -> None:
    op.drop_table("regional_publications")

    op.drop_index(op.f("ix_regional_incidents_publish_queue"), table_name="regional_incidents")
    op.drop_constraint(
        op.f("fk_regional_incidents_publish_reviewed_by_users"), "regional_incidents", type_="foreignkey"
    )
    for name in ("publish_review_note_length", "publish_review_allowed", "publish_decision_allowed"):
        op.drop_constraint(op.f(f"ck_regional_incidents_{name}"), "regional_incidents", type_="check")
    for column in (
        "publish_reviewed_at",
        "publish_reviewed_by",
        "publish_review_note",
        "publish_review",
        "publish_decision",
    ):
        op.drop_column("regional_incidents", column)

    op.drop_column("regional_settings", "publishing")

    # Rows that the 0004 constraints would reject. The value lists are the constants above (no user input).
    data_classes = ", ".join(map(repr, NEW_DATA_CLASSES))
    op.execute(f"DELETE FROM retention_policies WHERE data_class IN ({data_classes})")  # noqa: S608
    _replace_check(
        "retention_policies", "ck_retention_policies_data_class_allowed", _in("data_class", DATA_CLASSES_0004)
    )
    # Telegram channels go with their encrypted bot tokens; alert rules keep the ids (no FK), the notifications of
    # those channels cascade.
    types = ", ".join(map(repr, NEW_CHANNEL_TYPES))
    op.execute(f"DELETE FROM notification_channels WHERE type IN ({types})")  # noqa: S608
    _replace_check("notification_channels", "ck_notification_channels_type_allowed", _in("type", CHANNEL_TYPES_0004))
