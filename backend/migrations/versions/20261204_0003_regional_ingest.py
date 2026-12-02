"""Module 8 (Central Asia threat feed), stage 2: open-web ingest, region filter, local-LLM classification, dedupe

* New tables: ``regional_incidents`` (clustered events), ``llm_cache`` (validated model outputs keyed by a hash of
  the masked input), ``llm_usage_daily`` (per-day call counters for the daily cap).
* ``regional_items``: status values become ``new``/``relevant``/``needs_review``/``published``/``rejected``; new
  columns ``claimed_victim`` (masked), ``iocs``, ``mentions``, ``classify_note``; ``incident_id`` gets its FK
  (ON DELETE SET NULL).
* ``regional_dictionary_terms.category`` (keyword terms point to an incident category).
* ``feed_runs.stats``: connector counters (robots_disallowed, not_modified ...).
* ``regional_settings``: ``thresholds.region_borderline_score`` (default half of ``region_min_score``) and the
  ``llm`` keys ``provider``/``model``/``max_daily_calls``; the existing row is completed, never overwritten.
* Enum extensions: ``alert_rules``/``alerts.event_type`` += ``regional.asset_match``; ``integrations.kind`` +=
  ``ransomwarelive``; ``retention_policies.data_class`` += ``regional_incidents``, ``llm_cache``.
* Grants for the application role are re-applied (``app.models.ddl.GRANTS_SQL``; no default privileges).

Value lists are frozen here on purpose: later revisions change them, not this one.

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-04 09:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

from app.models.ddl import GRANTS_SQL

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

COUNTRIES = "ARRAY['UZ', 'KZ', 'KG', 'TJ', 'TM']::text[]"
SEVERITIES = ("info", "low", "medium", "high", "critical")
ITEM_CATEGORIES = (
    "ransomware",
    "data_leak",
    "phishing_fraud",
    "ddos_hacktivism",
    "defacement",
    "apt_espionage",
    "malware_campaign",
    "vulnerability",
    "access_sale",
    "other",
)
ITEM_STATUSES_0002 = ("new", "filtered_out", "candidate", "classified", "review", "published", "rejected")
ITEM_STATUSES = ("new", "relevant", "needs_review", "published", "rejected")
ALERT_EVENT_TYPES_0001 = (
    "ioc.created",
    "ioc.asset_match",
    "vuln.created",
    "vuln.kev_added",
    "vuln.asset_match",
    "exposure.detected",
    "feed.failed",
)
NEW_ALERT_EVENT_TYPES = ("regional.asset_match",)
INTEGRATION_KINDS_0001 = (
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
)
NEW_INTEGRATION_KINDS = ("ransomwarelive",)
DATA_CLASSES_0002 = (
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
)
NEW_DATA_CLASSES = ("regional_incidents", "llm_cache")
NEW_TABLES = ("llm_usage_daily", "llm_cache", "regional_incidents")

THRESHOLDS_0002 = """'{"immediate_min_severity": "high", "region_min_score": 40}'::jsonb"""
THRESHOLDS = """'{"immediate_min_severity": "high", "region_min_score": 40, "region_borderline_score": 20}'::jsonb"""
LLM_0002 = """'{"enabled": false, "telegram_content_allowed": false, "daily_budget_usd": 0}'::jsonb"""
LLM = (
    """'{"enabled": false, "telegram_content_allowed": false, "daily_budget_usd": 0, "provider": "ollama", """
    """"model": null, "max_daily_calls": 500}'::jsonb"""
)


def _in(column: str, values: Sequence[str], *, nullable: bool = False) -> str:
    condition = f"{column} IN ({', '.join(repr(v) for v in values)})"
    return f"{column} IS NULL OR {condition}" if nullable else condition


def _replace_check(table: str, name: str, condition: str) -> None:
    # op.f(): the name is final (the metadata naming convention would otherwise prefix it again)
    op.drop_constraint(op.f(name), table, type_="check")
    op.create_check_constraint(op.f(name), table, condition)


def _jsonb(name: str, default: str) -> sa.Column:
    return sa.Column(
        name, postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text(default), nullable=False
    )


def upgrade() -> None:
    # --- enum extensions
    for table in ("alert_rules", "alerts"):
        _replace_check(
            table, f"ck_{table}_event_type_allowed", _in("event_type", ALERT_EVENT_TYPES_0001 + NEW_ALERT_EVENT_TYPES)
        )
    _replace_check(
        "integrations", "ck_integrations_kind_allowed", _in("kind", INTEGRATION_KINDS_0001 + NEW_INTEGRATION_KINDS)
    )
    _replace_check(
        "retention_policies",
        "ck_retention_policies_data_class_allowed",
        _in("data_class", DATA_CLASSES_0002 + NEW_DATA_CLASSES),
    )

    # --- feed_runs: connector counters
    op.add_column("feed_runs", _jsonb("stats", "'{}'::jsonb"))

    # --- incidents
    op.create_table(
        "regional_incidents",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("category", sa.Text(), server_default=sa.text("'other'"), nullable=False),
        sa.Column("severity", sa.Text(), server_default=sa.text("'low'"), nullable=False),
        sa.Column("countries", postgresql.ARRAY(sa.Text()), server_default=sa.text("'{}'"), nullable=False),
        sa.Column("sectors", postgresql.ARRAY(sa.Text()), server_default=sa.text("'{}'"), nullable=False),
        sa.Column("actors", postgresql.ARRAY(sa.Text()), server_default=sa.text("'{}'"), nullable=False),
        sa.Column("cves", postgresql.ARRAY(sa.Text()), server_default=sa.text("'{}'"), nullable=False),
        _jsonb("iocs", "'[]'::jsonb"),
        _jsonb("mentions", "'[]'::jsonb"),
        sa.Column("claimed_victim", sa.Text(), nullable=True),
        sa.Column("victim_key", sa.CHAR(length=64), nullable=True),
        sa.Column("victim_disclosure", sa.Text(), server_default=sa.text("'sector_only'"), nullable=False),
        sa.Column("confidence", sa.Numeric(precision=4, scale=3), server_default=sa.text("0"), nullable=False),
        _jsonb("confidence_breakdown", "'[]'::jsonb"),
        sa.Column("source_count", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("independent_source_count", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("is_claim", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("global_critical", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("review_status", sa.Text(), server_default=sa.text("'unreviewed'"), nullable=False),
        sa.Column("review_note", sa.Text(), nullable=True),
        sa.Column("reviewed_by", sa.UUID(), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("summary_uz", sa.Text(), nullable=True),
        sa.Column("summary_source", sa.Text(), nullable=True),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("retention_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint(_in("category", ITEM_CATEGORIES), name=op.f("ck_regional_incidents_category_allowed")),
        sa.CheckConstraint(_in("severity", SEVERITIES), name=op.f("ck_regional_incidents_severity_allowed")),
        sa.CheckConstraint(
            _in("victim_disclosure", ("named", "sector_only")),
            name=op.f("ck_regional_incidents_victim_disclosure_allowed"),
        ),
        sa.CheckConstraint(
            _in("review_status", ("unreviewed", "relevant", "irrelevant")),
            name=op.f("ck_regional_incidents_review_status_allowed"),
        ),
        sa.CheckConstraint(
            _in("summary_source", ("llm", "template", "analyst"), nullable=True),
            name=op.f("ck_regional_incidents_summary_source_allowed"),
        ),
        sa.CheckConstraint(f"countries <@ {COUNTRIES}", name=op.f("ck_regional_incidents_countries_known")),
        sa.CheckConstraint("char_length(title) BETWEEN 1 AND 500", name=op.f("ck_regional_incidents_title_length")),
        sa.CheckConstraint(
            "char_length(claimed_victim) <= 300", name=op.f("ck_regional_incidents_claimed_victim_length")
        ),
        sa.CheckConstraint("char_length(summary_uz) <= 1200", name=op.f("ck_regional_incidents_summary_length")),
        sa.CheckConstraint("char_length(review_note) <= 500", name=op.f("ck_regional_incidents_review_note_length")),
        sa.CheckConstraint("confidence BETWEEN 0 AND 1", name=op.f("ck_regional_incidents_confidence_range")),
        sa.CheckConstraint(
            "source_count >= 0 AND independent_source_count >= 0", name=op.f("ck_regional_incidents_source_counts")
        ),
        sa.CheckConstraint(
            "independent_source_count <= source_count", name=op.f("ck_regional_incidents_independent_le_sources")
        ),
        sa.CheckConstraint("victim_key ~ '^[0-9a-f]{64}$'", name=op.f("ck_regional_incidents_victim_key_hex")),
        sa.CheckConstraint("jsonb_typeof(iocs) = 'array'", name=op.f("ck_regional_incidents_iocs_array")),
        sa.CheckConstraint("jsonb_typeof(mentions) = 'array'", name=op.f("ck_regional_incidents_mentions_array")),
        sa.CheckConstraint(
            "jsonb_typeof(confidence_breakdown) = 'array'",
            name=op.f("ck_regional_incidents_confidence_breakdown_array"),
        ),
        sa.ForeignKeyConstraint(
            ["reviewed_by"], ["users.id"], name=op.f("fk_regional_incidents_reviewed_by_users"), ondelete="SET NULL"
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_regional_incidents")),
    )
    op.create_index(op.f("ix_regional_incidents_last_seen_id"), "regional_incidents", ["last_seen_at", "id"])
    op.create_index(
        op.f("ix_regional_incidents_review_last_seen"), "regional_incidents", ["review_status", "last_seen_at"]
    )
    op.create_index(op.f("ix_regional_incidents_category"), "regional_incidents", ["category"])
    op.create_index(op.f("ix_regional_incidents_severity"), "regional_incidents", ["severity"])
    op.create_index(
        op.f("ix_regional_incidents_countries"), "regional_incidents", ["countries"], postgresql_using="gin"
    )
    op.create_index(op.f("ix_regional_incidents_cves"), "regional_incidents", ["cves"], postgresql_using="gin")
    op.create_index(
        op.f("ix_regional_incidents_iocs"),
        "regional_incidents",
        ["iocs"],
        postgresql_using="gin",
        postgresql_ops={"iocs": "jsonb_path_ops"},
    )
    op.create_index(
        op.f("ix_regional_incidents_victim_key"), "regional_incidents", ["victim_key", "last_seen_at"]
    )
    op.create_index(
        op.f("ix_regional_incidents_global_critical"),
        "regional_incidents",
        ["last_seen_at"],
        postgresql_where=sa.text("global_critical"),
    )
    op.create_index(op.f("ix_regional_incidents_retention_until"), "regional_incidents", ["retention_until"])

    # --- items: new status flow, masked victim, extracted indicators/mentions, incident FK
    op.execute(
        "UPDATE regional_items SET status = 'new' "
        "WHERE status IN ('filtered_out', 'candidate', 'classified', 'review')"
    )
    _replace_check("regional_items", "ck_regional_items_status_allowed", _in("status", ITEM_STATUSES))
    op.add_column("regional_items", sa.Column("claimed_victim", sa.Text(), nullable=True))
    op.add_column("regional_items", _jsonb("iocs", "'[]'::jsonb"))
    op.add_column("regional_items", _jsonb("mentions", "'[]'::jsonb"))
    op.add_column("regional_items", sa.Column("classify_note", sa.Text(), nullable=True))
    op.create_check_constraint(
        op.f("ck_regional_items_claimed_victim_length"), "regional_items", "char_length(claimed_victim) <= 300"
    )
    op.create_check_constraint(
        op.f("ck_regional_items_classify_note_length"), "regional_items", "char_length(classify_note) <= 64"
    )
    op.create_check_constraint(op.f("ck_regional_items_iocs_array"), "regional_items", "jsonb_typeof(iocs) = 'array'")
    op.create_check_constraint(
        op.f("ck_regional_items_mentions_array"), "regional_items", "jsonb_typeof(mentions) = 'array'"
    )
    op.execute("UPDATE regional_items SET incident_id = NULL")  # stage 1 never set it; no table to point to
    op.create_foreign_key(
        op.f("fk_regional_items_incident_id_regional_incidents"),
        "regional_items",
        "regional_incidents",
        ["incident_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_index(op.f("ix_regional_items_incident_id"), "regional_items", ["incident_id"])
    op.create_index(op.f("ix_regional_items_url_sha256"), "regional_items", ["url_sha256"])

    # --- dictionary: keyword terms carry a category
    op.add_column("regional_dictionary_terms", sa.Column("category", sa.Text(), nullable=True))
    op.create_check_constraint(
        op.f("ck_regional_dictionary_terms_category_allowed"),
        "regional_dictionary_terms",
        _in("category", ITEM_CATEGORIES, nullable=True),
    )
    op.create_check_constraint(
        op.f("ck_regional_dictionary_terms_category_keyword_only"),
        "regional_dictionary_terms",
        "category IS NULL OR kind = 'keyword'",
    )

    # --- settings: new defaults; complete the existing row without overwriting operator choices
    op.alter_column("regional_settings", "thresholds", server_default=sa.text(THRESHOLDS))
    op.alter_column("regional_settings", "llm", server_default=sa.text(LLM))
    op.execute(
        "UPDATE regional_settings SET thresholds = thresholds || jsonb_build_object('region_borderline_score', "
        "GREATEST(1, COALESCE((thresholds->>'region_min_score')::int, 40) / 2)) "
        "WHERE NOT thresholds ? 'region_borderline_score'"
    )
    op.execute(
        """UPDATE regional_settings SET llm = '{"provider": "ollama", "model": null, "max_daily_calls": 500}'::jsonb"""
        " || llm"
    )

    # --- LLM cache and usage counters
    op.create_table(
        "llm_cache",
        sa.Column("key", sa.CHAR(length=64), nullable=False),
        sa.Column("result", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("key ~ '^[0-9a-f]{64}$'", name=op.f("ck_llm_cache_key_hex")),
        sa.PrimaryKeyConstraint("key", name=op.f("pk_llm_cache")),
    )
    op.create_index(op.f("ix_llm_cache_expires_at"), "llm_cache", ["expires_at"])
    op.create_table(
        "llm_usage_daily",
        sa.Column("day", sa.Date(), nullable=False),
        sa.Column("provider", sa.Text(), nullable=False),
        sa.Column("model", sa.Text(), nullable=False),
        sa.Column("calls", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("prompt_tokens", sa.BigInteger(), server_default=sa.text("0"), nullable=False),
        sa.Column("output_tokens", sa.BigInteger(), server_default=sa.text("0"), nullable=False),
        sa.Column("errors", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("cache_hits", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.CheckConstraint(
            "calls >= 0 AND prompt_tokens >= 0 AND output_tokens >= 0 AND errors >= 0 AND cache_hits >= 0",
            name=op.f("ck_llm_usage_daily_counters_non_negative"),
        ),
        sa.PrimaryKeyConstraint("day", "provider", "model", name=op.f("pk_llm_usage_daily")),
    )

    # Data fix for the Stage 1 seed: the Uzbek city "Qarshi" is also the Uzbek word for "against" (and matches the
    # Azerbaijani "qarşı"), so weight 25 let it push unrelated text toward UZ. New seeds use 10; lower the seeded
    # row (stable uuid5 id from app.regional.seeds.term_id) unless an admin already changed its weight.
    op.execute(
        "UPDATE regional_dictionary_terms SET weight = 10 "
        "WHERE id = '5b98bbc4-4e92-5df6-8b09-fd8632f0a67c' AND weight = 25"
    )

    op.execute(GRANTS_SQL)


def downgrade() -> None:
    for table in NEW_TABLES[:2]:
        op.drop_table(table)

    op.alter_column("regional_settings", "llm", server_default=sa.text(LLM_0002))
    op.alter_column("regional_settings", "thresholds", server_default=sa.text(THRESHOLDS_0002))
    op.execute("UPDATE regional_settings SET llm = llm - 'provider' - 'model' - 'max_daily_calls'")
    op.execute("UPDATE regional_settings SET thresholds = thresholds - 'region_borderline_score'")

    op.drop_constraint(
        op.f("ck_regional_dictionary_terms_category_keyword_only"), "regional_dictionary_terms", type_="check"
    )
    op.drop_constraint(op.f("ck_regional_dictionary_terms_category_allowed"), "regional_dictionary_terms", type_="check")
    op.drop_column("regional_dictionary_terms", "category")

    op.drop_index(op.f("ix_regional_items_url_sha256"), table_name="regional_items")
    op.drop_index(op.f("ix_regional_items_incident_id"), table_name="regional_items")
    op.drop_constraint(op.f("fk_regional_items_incident_id_regional_incidents"), "regional_items", type_="foreignkey")
    for name in ("mentions_array", "iocs_array", "classify_note_length", "claimed_victim_length"):
        op.drop_constraint(op.f(f"ck_regional_items_{name}"), "regional_items", type_="check")
    for column in ("classify_note", "mentions", "iocs", "claimed_victim"):
        op.drop_column("regional_items", column)
    op.execute("UPDATE regional_items SET status = 'new' WHERE status IN ('relevant', 'needs_review')")
    _replace_check("regional_items", "ck_regional_items_status_allowed", _in("status", ITEM_STATUSES_0002))

    op.drop_table("regional_incidents")
    op.drop_column("feed_runs", "stats")

    # Rows that the 0002 constraints would reject. The value lists are the constants above (no user input).
    data_classes = ", ".join(map(repr, NEW_DATA_CLASSES))
    op.execute(f"DELETE FROM retention_policies WHERE data_class IN ({data_classes})")  # noqa: S608
    _replace_check(
        "retention_policies", "ck_retention_policies_data_class_allowed", _in("data_class", DATA_CLASSES_0002)
    )
    kinds = ", ".join(map(repr, NEW_INTEGRATION_KINDS))
    op.execute(f"DELETE FROM integrations WHERE kind IN ({kinds})")  # noqa: S608
    _replace_check("integrations", "ck_integrations_kind_allowed", _in("kind", INTEGRATION_KINDS_0001))
    event_types = ", ".join(map(repr, NEW_ALERT_EVENT_TYPES))
    op.execute(f"DELETE FROM alerts WHERE event_type IN ({event_types})")  # noqa: S608
    op.execute(f"DELETE FROM alert_rules WHERE event_type IN ({event_types})")  # noqa: S608
    for table in ("alerts", "alert_rules"):
        _replace_check(table, f"ck_{table}_event_type_allowed", _in("event_type", ALERT_EVENT_TYPES_0001))
