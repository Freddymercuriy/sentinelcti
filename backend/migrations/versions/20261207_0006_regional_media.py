"""Module 8 (Central Asia threat feed), stage 5: image analysis

* New table ``regional_media``: what was derived from one image attached to a report, keyed by the image's sha256
  (masked OCR text, the validated vision answer, a personal-data flag, the quarantine path and its deadline).
  The image itself is never stored in the database.
* ``regional_items.media_urls``: image URLs waiting for the media worker (at most 4; emptied when claimed).
* ``regional_settings.media``: ``{"enabled": false, "vision_enabled": false}``. Owner default: no image is fetched
  until an admin turns media analysis on, and the vision LLM is a second switch; the existing row gets the
  default, never ``true``.
* ``retention_policies.data_class`` += ``regional_media_files`` (7 days) and ``regional_media_derived`` (180 days);
  the rows come from the seeds.
* Grants for the application role are re-applied (``app.models.ddl.GRANTS_SQL``; no default privileges).

Value lists are frozen here on purpose: later revisions change them, not this one.

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-07 09:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

from app.models.ddl import GRANTS_SQL

revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

DATA_CLASSES_0005 = (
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
    "regional_publications",
)
NEW_DATA_CLASSES = ("regional_media_files", "regional_media_derived")
MEDIA_STATUSES = ("queued", "processing", "done", "rejected", "failed")
IMAGE_KINDS = ("screenshot_leak_claim", "defacement", "phishing_page", "document", "chart", "other")
IMAGE_MIME_TYPES = ("image/jpeg", "image/png", "image/webp")
MEDIA = """'{"enabled": false, "vision_enabled": false}'::jsonb"""


def _in(column: str, values: Sequence[str], *, nullable: bool = False) -> str:
    condition = f"{column} IN ({', '.join(repr(v) for v in values)})"
    return f"{column} IS NULL OR {condition}" if nullable else condition


def _replace_check(table: str, name: str, condition: str) -> None:
    # op.f(): the name is final (the metadata naming convention would otherwise prefix it again)
    op.drop_constraint(op.f(name), table, type_="check")
    op.create_check_constraint(op.f(name), table, condition)


def upgrade() -> None:
    _replace_check(
        "retention_policies",
        "ck_retention_policies_data_class_allowed",
        _in("data_class", DATA_CLASSES_0005 + NEW_DATA_CLASSES),
    )

    # --- settings: media analysis and the vision LLM are off until an admin turns them on
    op.add_column(
        "regional_settings",
        sa.Column("media", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text(MEDIA), nullable=False),
    )

    # --- items: image URLs waiting for the media worker
    op.add_column(
        "regional_items",
        sa.Column("media_urls", postgresql.ARRAY(sa.Text()), server_default=sa.text("'{}'"), nullable=False),
    )
    op.create_check_constraint(
        op.f("ck_regional_items_media_urls_count"), "regional_items", "cardinality(media_urls) <= 4"
    )

    # --- derived results of image analysis
    op.create_table(
        "regional_media",
        sa.Column("sha256", sa.CHAR(length=64), nullable=False),
        sa.Column("item_id", sa.UUID(), nullable=True),
        sa.Column("mime", sa.Text(), nullable=False),
        sa.Column("width", sa.Integer(), nullable=True),
        sa.Column("height", sa.Integer(), nullable=True),
        sa.Column("stored_path", sa.Text(), nullable=True),
        sa.Column("stored_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("ocr_text", sa.Text(), nullable=True),
        sa.Column("ocr_langs", sa.Text(), nullable=True),
        sa.Column("image_kind", sa.Text(), nullable=True),
        sa.Column("vision", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("contains_personal_data", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("status", sa.Text(), server_default=sa.text("'queued'"), nullable=False),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("sha256 ~ '^[0-9a-f]{64}$'", name=op.f("ck_regional_media_sha256_hex")),
        sa.CheckConstraint(_in("mime", IMAGE_MIME_TYPES), name=op.f("ck_regional_media_mime_allowed")),
        sa.CheckConstraint(_in("status", MEDIA_STATUSES), name=op.f("ck_regional_media_status_allowed")),
        sa.CheckConstraint(
            _in("image_kind", IMAGE_KINDS, nullable=True), name=op.f("ck_regional_media_image_kind_allowed")
        ),
        sa.CheckConstraint("width > 0 AND height > 0", name=op.f("ck_regional_media_dimensions_positive")),
        sa.CheckConstraint("char_length(ocr_text) <= 4000", name=op.f("ck_regional_media_ocr_text_length")),
        sa.CheckConstraint("char_length(note) <= 64", name=op.f("ck_regional_media_note_length")),
        sa.CheckConstraint(
            "stored_path ~ '^[a-z]+/[0-9a-f]{64}[.][a-z]{3,4}$'", name=op.f("ck_regional_media_stored_path_format")
        ),
        sa.CheckConstraint(
            "stored_path IS NULL OR stored_until IS NOT NULL", name=op.f("ck_regional_media_stored_has_deadline")
        ),
        sa.CheckConstraint(
            "NOT contains_personal_data OR stored_path IS NULL",
            name=op.f("ck_regional_media_personal_data_not_stored"),
        ),
        sa.CheckConstraint(
            "vision IS NULL OR jsonb_typeof(vision) = 'object'", name=op.f("ck_regional_media_vision_object")
        ),
        sa.ForeignKeyConstraint(
            ["item_id"],
            ["regional_items.id"],
            name=op.f("fk_regional_media_item_id_regional_items"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("sha256", name=op.f("pk_regional_media")),
    )
    op.create_index(op.f("ix_regional_media_item_id"), "regional_media", ["item_id"])
    op.create_index(op.f("ix_regional_media_status_updated"), "regional_media", ["status", "updated_at"])
    op.create_index(
        op.f("ix_regional_media_stored_until"),
        "regional_media",
        ["stored_until"],
        postgresql_where=sa.text("stored_path IS NOT NULL"),
    )
    op.create_index(op.f("ix_regional_media_created_at"), "regional_media", ["created_at"])

    op.execute(GRANTS_SQL)


def downgrade() -> None:
    # Quarantined files are not touched here: the media worker's purge deletes every file older than 7 days and
    # every file no regional_media row refers to.
    op.drop_table("regional_media")

    op.drop_constraint(op.f("ck_regional_items_media_urls_count"), "regional_items", type_="check")
    op.drop_column("regional_items", "media_urls")
    op.drop_column("regional_settings", "media")

    # Rows that the 0005 constraint would reject. The value list is the constant above (no user input).
    data_classes = ", ".join(map(repr, NEW_DATA_CLASSES))
    op.execute(f"DELETE FROM retention_policies WHERE data_class IN ({data_classes})")  # noqa: S608
    _replace_check(
        "retention_policies", "ck_retention_policies_data_class_allowed", _in("data_class", DATA_CLASSES_0005)
    )
