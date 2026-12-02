"""Module 8 (Central Asia threat feed), stage 1: generic feed sources and the regional registry tables

* ``feed_sources``: ``connector`` (existing rows: ``connector = key``), ``module`` (``intel``/``regional``) and a
  non-secret ``config``; the fixed ``key IN (...)`` CHECK becomes a key pattern.
* ``processing_records.check_type`` += regional_watch, darkweb_watch, media_analysis.
* ``retention_policies.data_class`` += regional_items, regional_tombstones (defaults come from the seeds).
* New tables: regional_source_profiles, regional_source_candidates, regional_dictionary_terms, regional_items,
  regional_item_tombstones, regional_settings, ip_country_ranges.
* Grants for the application role are re-applied (``app.models.ddl.GRANTS_SQL``; no default privileges).

Value lists are frozen here on purpose: later revisions change them, not this one.

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-03 09:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

from app.models.ddl import GRANTS_SQL

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

FEED_KEYS = ("nvd", "cisa_kev", "urlhaus", "malwarebazaar", "threatfox", "otx", "misp")
REGIONAL_CONNECTORS = ("rss", "html", "gdelt", "ransomwarelive", "telegram_web", "telegram_mtproto", "onion")
CHECK_TYPES_0001 = (
    "feed_ingest",
    "hibp_domain_search",
    "manual_lookup",
    "asm_scan",
    "brand_scan",
    "leak_watch",
    "identity_risk_check",
    "report_generation",
)
NEW_CHECK_TYPES = ("regional_watch", "darkweb_watch", "media_analysis")
DATA_CLASSES_0001 = (
    "iocs_expired",
    "feed_runs",
    "exposures_closed",
    "alerts_closed",
    "notifications",
    "reports",
    "processing_records",
    "audit_log",
    "event_outbox",
)
NEW_DATA_CLASSES = ("regional_items", "regional_tombstones")
COUNTRIES = "ARRAY['UZ', 'KZ', 'KG', 'TJ', 'TM']::text[]"
SOURCE_TYPES = (
    "cert",
    "regulator",
    "vendor_research",
    "news",
    "regional_media",
    "aggregator",
    "telegram_channel",
    "onion_site",
)
SEVERITIES = ("info", "low", "medium", "high", "critical")
ITEM_STATUSES = ("new", "filtered_out", "candidate", "classified", "review", "published", "rejected")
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
NEW_TABLES = (
    "regional_items",
    "regional_item_tombstones",
    "regional_source_profiles",
    "regional_source_candidates",
    "regional_dictionary_terms",
    "regional_settings",
    "ip_country_ranges",
)


def _in(column: str, values: Sequence[str], *, nullable: bool = False) -> str:
    condition = f"{column} IN ({', '.join(repr(v) for v in values)})"
    return f"{column} IS NULL OR {condition}" if nullable else condition


def _replace_check(table: str, name: str, condition: str) -> None:
    # op.f(): the name is final (the metadata naming convention would otherwise prefix it again)
    op.drop_constraint(op.f(name), table, type_="check")
    op.create_check_constraint(op.f(name), table, condition)


def _timestamps() -> list[sa.Column]:
    return [
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
    ]


def upgrade() -> None:
    # --- feed_sources: one connector type, many sources
    op.add_column("feed_sources", sa.Column("connector", sa.Text(), nullable=True))
    op.add_column("feed_sources", sa.Column("module", sa.Text(), server_default=sa.text("'intel'"), nullable=False))
    op.add_column(
        "feed_sources",
        sa.Column(
            "config", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"), nullable=False
        ),
    )
    op.execute("UPDATE feed_sources SET connector = key")
    op.alter_column("feed_sources", "connector", nullable=False)
    op.drop_constraint(op.f("ck_feed_sources_key_allowed"), "feed_sources", type_="check")
    op.create_check_constraint(op.f("ck_feed_sources_key_format"), "feed_sources", "key ~ '^[a-z0-9][a-z0-9_]{0,47}$'")
    op.create_check_constraint(
        op.f("ck_feed_sources_connector_allowed"), "feed_sources", _in("connector", FEED_KEYS + REGIONAL_CONNECTORS)
    )
    op.create_check_constraint(
        op.f("ck_feed_sources_module_allowed"), "feed_sources", _in("module", ("intel", "regional"))
    )

    # --- enum extensions
    _replace_check(
        "processing_records",
        "ck_processing_records_check_type_allowed",
        _in("check_type", CHECK_TYPES_0001 + NEW_CHECK_TYPES),
    )
    _replace_check(
        "retention_policies",
        "ck_retention_policies_data_class_allowed",
        _in("data_class", DATA_CLASSES_0001 + NEW_DATA_CLASSES),
    )

    # --- registry
    op.create_table(
        "regional_source_profiles",
        sa.Column("source_id", sa.UUID(), nullable=False),
        sa.Column("source_type", sa.Text(), nullable=False),
        sa.Column("country_focus", postgresql.ARRAY(sa.Text()), server_default=sa.text("'{}'"), nullable=False),
        sa.Column("language", sa.Text(), nullable=True),
        sa.Column("publication_policy", sa.Text(), nullable=False),
        sa.Column("legal_ref", sa.Text(), nullable=False),
        sa.Column("approved_by", sa.UUID(), nullable=False),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("source_family", sa.Text(), nullable=False),
        sa.Column("attribution", sa.Text(), nullable=True),
        sa.Column("notes", sa.Text(), nullable=True),
        *_timestamps(),
        sa.CheckConstraint(
            _in("source_type", SOURCE_TYPES), name=op.f("ck_regional_source_profiles_source_type_allowed")
        ),
        sa.CheckConstraint(
            _in("publication_policy", ("auto", "auto_labeled", "review", "never")),
            name=op.f("ck_regional_source_profiles_publication_policy_allowed"),
        ),
        sa.CheckConstraint(
            f"country_focus <@ {COUNTRIES}", name=op.f("ck_regional_source_profiles_country_focus_known")
        ),
        sa.CheckConstraint(
            "char_length(legal_ref) BETWEEN 2 AND 64 AND legal_ref ~ '^[A-Za-z0-9][A-Za-z0-9 ._:/#()-]*$'",
            name=op.f("ck_regional_source_profiles_legal_ref_format"),
        ),
        sa.CheckConstraint(
            "char_length(source_family) BETWEEN 1 AND 64", name=op.f("ck_regional_source_profiles_source_family_length")
        ),
        sa.CheckConstraint("char_length(notes) <= 500", name=op.f("ck_regional_source_profiles_notes_length")),
        sa.ForeignKeyConstraint(
            ["source_id"],
            ["feed_sources.id"],
            name=op.f("fk_regional_source_profiles_source_id_feed_sources"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["approved_by"], ["users.id"], name=op.f("fk_regional_source_profiles_approved_by_users")
        ),
        sa.PrimaryKeyConstraint("source_id", name=op.f("pk_regional_source_profiles")),
    )
    op.create_table(
        "regional_source_candidates",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("key", sa.Text(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("url", sa.Text(), nullable=False),
        sa.Column("connector", sa.Text(), nullable=False),
        sa.Column("source_type", sa.Text(), nullable=False),
        sa.Column("country_focus", postgresql.ARRAY(sa.Text()), server_default=sa.text("'{}'"), nullable=False),
        sa.Column("language", sa.Text(), nullable=True),
        sa.Column("suggested_reliability", sa.String(length=1), nullable=False),
        sa.Column("evidence_url", sa.Text(), nullable=True),
        sa.Column("rationale", sa.Text(), nullable=True),
        sa.Column("status", sa.Text(), server_default=sa.text("'proposed'"), nullable=False),
        sa.Column("decided_by", sa.UUID(), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("decision_note", sa.Text(), nullable=True),
        sa.Column("source_id", sa.UUID(), nullable=True),
        *_timestamps(),
        sa.CheckConstraint("key ~ '^[a-z0-9][a-z0-9_]{0,47}$'", name=op.f("ck_regional_source_candidates_key_format")),
        sa.CheckConstraint(
            _in("connector", REGIONAL_CONNECTORS), name=op.f("ck_regional_source_candidates_connector_allowed")
        ),
        sa.CheckConstraint(
            _in("source_type", SOURCE_TYPES), name=op.f("ck_regional_source_candidates_source_type_allowed")
        ),
        sa.CheckConstraint(
            _in("suggested_reliability", ("A", "B", "C", "D", "E", "F")),
            name=op.f("ck_regional_source_candidates_suggested_reliability_allowed"),
        ),
        sa.CheckConstraint(
            _in("status", ("proposed", "approved", "rejected")),
            name=op.f("ck_regional_source_candidates_status_allowed"),
        ),
        sa.CheckConstraint(
            f"country_focus <@ {COUNTRIES}", name=op.f("ck_regional_source_candidates_country_focus_known")
        ),
        sa.CheckConstraint(
            "char_length(rationale) <= 500", name=op.f("ck_regional_source_candidates_rationale_length")
        ),
        sa.CheckConstraint(
            "char_length(decision_note) <= 500", name=op.f("ck_regional_source_candidates_decision_note_length")
        ),
        sa.CheckConstraint(
            "status <> 'approved' OR source_id IS NOT NULL",
            name=op.f("ck_regional_source_candidates_approved_has_source"),
        ),
        sa.CheckConstraint("connector <> 'onion'", name=op.f("ck_regional_source_candidates_no_onion_candidates")),
        sa.ForeignKeyConstraint(
            ["decided_by"],
            ["users.id"],
            name=op.f("fk_regional_source_candidates_decided_by_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["source_id"],
            ["feed_sources.id"],
            name=op.f("fk_regional_source_candidates_source_id_feed_sources"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_regional_source_candidates")),
        sa.UniqueConstraint("key", name=op.f("uq_regional_source_candidates_key")),
    )

    # --- dictionary
    op.create_table(
        "regional_dictionary_terms",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("kind", sa.Text(), nullable=False),
        sa.Column("value", sa.Text(), nullable=False),
        sa.Column("normalized", sa.Text(), nullable=False),
        sa.Column("country", sa.Text(), nullable=True),
        sa.Column("lang", sa.Text(), nullable=True),
        sa.Column("script", sa.Text(), nullable=True),
        sa.Column("weight", sa.SmallInteger(), server_default=sa.text("50"), nullable=False),
        sa.Column("sector", sa.Text(), nullable=True),
        sa.Column("aliases", postgresql.ARRAY(sa.Text()), server_default=sa.text("'{}'"), nullable=False),
        sa.Column("enabled", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("source_ref", sa.Text(), nullable=True),
        sa.Column("created_by", sa.UUID(), nullable=True),
        *_timestamps(),
        sa.CheckConstraint(
            _in("kind", ("country", "city", "tld", "org", "actor", "campaign", "keyword")),
            name=op.f("ck_regional_dictionary_terms_kind_allowed"),
        ),
        sa.CheckConstraint(
            _in("country", ("UZ", "KZ", "KG", "TJ", "TM"), nullable=True),
            name=op.f("ck_regional_dictionary_terms_country_allowed"),
        ),
        sa.CheckConstraint(
            _in("script", ("latn", "cyrl"), nullable=True), name=op.f("ck_regional_dictionary_terms_script_allowed")
        ),
        sa.CheckConstraint("weight BETWEEN 1 AND 100", name=op.f("ck_regional_dictionary_terms_weight_range")),
        sa.CheckConstraint(
            "char_length(value) BETWEEN 1 AND 200", name=op.f("ck_regional_dictionary_terms_value_length")
        ),
        sa.CheckConstraint(
            "char_length(normalized) BETWEEN 1 AND 200", name=op.f("ck_regional_dictionary_terms_normalized_length")
        ),
        sa.CheckConstraint(
            "kind NOT IN ('actor', 'campaign') OR source_ref IS NOT NULL",
            name=op.f("ck_regional_dictionary_terms_sourced_terms_need_source_ref"),
        ),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["users.id"],
            name=op.f("fk_regional_dictionary_terms_created_by_users"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_regional_dictionary_terms")),
        sa.UniqueConstraint(
            "kind",
            "normalized",
            "country",
            name=op.f("uq_regional_dictionary_terms_kind_normalized_country"),
            postgresql_nulls_not_distinct=True,
        ),
    )
    op.create_index(op.f("ix_regional_dictionary_terms_kind_enabled"), "regional_dictionary_terms", ["kind", "enabled"])

    # --- masked items and hash-only tombstones
    op.create_table(
        "regional_items",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("source_id", sa.UUID(), nullable=False),
        sa.Column("run_id", sa.UUID(), nullable=True),
        sa.Column("external_id", sa.Text(), nullable=True),
        sa.Column("canonical_url", sa.Text(), nullable=True),
        sa.Column("url_sha256", sa.CHAR(length=64), nullable=True),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("snippet", sa.Text(), server_default=sa.text("''"), nullable=False),
        sa.Column("language", sa.Text(), nullable=True),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("fetched_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("content_sha256", sa.CHAR(length=64), nullable=False),
        sa.Column("simhash", sa.BigInteger(), nullable=True),
        sa.Column("status", sa.Text(), server_default=sa.text("'new'"), nullable=False),
        sa.Column(
            "region_hits",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("countries", postgresql.ARRAY(sa.Text()), server_default=sa.text("'{}'"), nullable=False),
        sa.Column("category", sa.Text(), nullable=True),
        sa.Column("severity", sa.Text(), nullable=True),
        sa.Column("sectors", postgresql.ARRAY(sa.Text()), server_default=sa.text("'{}'"), nullable=False),
        sa.Column("actors", postgresql.ARRAY(sa.Text()), server_default=sa.text("'{}'"), nullable=False),
        sa.Column("cves", postgresql.ARRAY(sa.Text()), server_default=sa.text("'{}'"), nullable=False),
        sa.Column("is_claim", sa.Boolean(), nullable=True),
        sa.Column("confidence", sa.SmallInteger(), nullable=True),
        sa.Column("summary_uz", sa.Text(), nullable=True),
        sa.Column("classifier", sa.Text(), nullable=True),
        sa.Column("contains_personal_data", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column(
            "redaction_counts",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("incident_id", sa.UUID(), nullable=True),  # regional_incidents (and its FK) arrive in stage 2
        sa.Column("processing_record_id", sa.UUID(), nullable=False),
        sa.Column("retention_until", sa.DateTime(timezone=True), nullable=True),
        *_timestamps(),
        sa.CheckConstraint(_in("status", ITEM_STATUSES), name=op.f("ck_regional_items_status_allowed")),
        sa.CheckConstraint(
            _in("category", ITEM_CATEGORIES, nullable=True), name=op.f("ck_regional_items_category_allowed")
        ),
        sa.CheckConstraint(_in("severity", SEVERITIES, nullable=True), name=op.f("ck_regional_items_severity_allowed")),
        sa.CheckConstraint(f"countries <@ {COUNTRIES}", name=op.f("ck_regional_items_countries_known")),
        sa.CheckConstraint("char_length(title) <= 500", name=op.f("ck_regional_items_title_length")),
        sa.CheckConstraint("char_length(snippet) <= 1000", name=op.f("ck_regional_items_snippet_length")),
        sa.CheckConstraint("char_length(summary_uz) <= 1200", name=op.f("ck_regional_items_summary_length")),
        sa.CheckConstraint("confidence BETWEEN 0 AND 100", name=op.f("ck_regional_items_confidence_range")),
        sa.CheckConstraint("url_sha256 ~ '^[0-9a-f]{64}$'", name=op.f("ck_regional_items_url_sha256_hex")),
        sa.CheckConstraint("content_sha256 ~ '^[0-9a-f]{64}$'", name=op.f("ck_regional_items_content_sha256_hex")),
        sa.ForeignKeyConstraint(
            ["source_id"],
            ["feed_sources.id"],
            name=op.f("fk_regional_items_source_id_feed_sources"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["run_id"], ["feed_runs.id"], name=op.f("fk_regional_items_run_id_feed_runs"), ondelete="SET NULL"
        ),
        sa.ForeignKeyConstraint(
            ["processing_record_id"],
            ["processing_records.id"],
            name=op.f("fk_regional_items_processing_record_id_processing_records"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_regional_items")),
    )
    op.create_index(
        op.f("uq_regional_items_source_external_id"),
        "regional_items",
        ["source_id", "external_id"],
        unique=True,
        postgresql_where=sa.text("external_id IS NOT NULL"),
    )
    op.create_index(
        op.f("uq_regional_items_source_url_sha256"),
        "regional_items",
        ["source_id", "url_sha256"],
        unique=True,
        postgresql_where=sa.text("url_sha256 IS NOT NULL"),
    )
    op.create_index(op.f("ix_regional_items_status_fetched"), "regional_items", ["status", "fetched_at"])
    op.create_index(op.f("ix_regional_items_fetched_id"), "regional_items", ["fetched_at", "id"])
    op.create_index(op.f("ix_regional_items_published_at"), "regional_items", ["published_at"])
    op.create_index(op.f("ix_regional_items_countries"), "regional_items", ["countries"], postgresql_using="gin")
    op.create_index(op.f("ix_regional_items_retention_until"), "regional_items", ["retention_until"])

    op.create_table(
        "regional_item_tombstones",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=False), nullable=False),
        sa.Column("source_id", sa.UUID(), nullable=False),
        sa.Column("url_sha256", sa.CHAR(length=64), nullable=True),
        sa.Column("content_sha256", sa.CHAR(length=64), nullable=False),
        sa.Column("seen_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(
            ["source_id"],
            ["feed_sources.id"],
            name=op.f("fk_regional_item_tombstones_source_id_feed_sources"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_regional_item_tombstones")),
    )
    op.create_index(
        op.f("ix_regional_item_tombstones_source_url"), "regional_item_tombstones", ["source_id", "url_sha256"]
    )
    op.create_index(op.f("ix_regional_item_tombstones_content"), "regional_item_tombstones", ["content_sha256"])
    op.create_index(op.f("ix_regional_item_tombstones_seen_at"), "regional_item_tombstones", ["seen_at"])

    # --- settings (single row, seeded by app.regional.seeds) and the IP -> country table
    op.create_table(
        "regional_settings",
        sa.Column("id", sa.SmallInteger(), nullable=False),
        sa.Column(
            "publication_policy_by_reliability",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text(
                """'{"A": "auto", "B": "auto", "C": "auto_labeled", "D": "auto_labeled", "E": "review", """
                """"F": "review"}'::jsonb"""
            ),
            nullable=False,
        ),
        sa.Column(
            "thresholds",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("""'{"immediate_min_severity": "high", "region_min_score": 40}'::jsonb"""),
            nullable=False,
        ),
        sa.Column(
            "digest",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("""'{"time": "09:00", "timezone": "Asia/Tashkent", "enabled": true}'::jsonb"""),
            nullable=False,
        ),
        sa.Column("global_critical_enabled", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column(
            "llm",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text(
                """'{"enabled": false, "telegram_content_allowed": false, "daily_budget_usd": 0}'::jsonb"""
            ),
            nullable=False,
        ),
        sa.Column("updated_by", sa.UUID(), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("id = 1", name=op.f("ck_regional_settings_single_row")),
        sa.ForeignKeyConstraint(
            ["updated_by"], ["users.id"], name=op.f("fk_regional_settings_updated_by_users"), ondelete="SET NULL"
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_regional_settings")),
    )
    op.create_table(
        "ip_country_ranges",
        sa.Column("cidr", postgresql.CIDR(), nullable=False),
        sa.Column("country", sa.Text(), nullable=False),
        sa.Column("source_date", sa.Date(), nullable=False),
        sa.CheckConstraint(
            _in("country", ("UZ", "KZ", "KG", "TJ", "TM")), name=op.f("ck_ip_country_ranges_country_allowed")
        ),
        sa.PrimaryKeyConstraint("cidr", name=op.f("pk_ip_country_ranges")),
    )
    op.create_index(
        op.f("ix_ip_country_ranges_cidr_gist"),
        "ip_country_ranges",
        ["cidr"],
        postgresql_using="gist",
        postgresql_ops={"cidr": "inet_ops"},
    )

    op.execute(GRANTS_SQL)


def downgrade() -> None:
    for table in NEW_TABLES:  # items first: they reference processing_records, feed_runs and feed_sources
        op.drop_table(table)
    # Rows that the 0001 constraints would reject: regional sources (and, by cascade, their runs) and records/
    # policies of the new check types and data classes. The value lists are the constants above (no user input).
    feed_keys = ", ".join(map(repr, FEED_KEYS))
    op.execute(f"DELETE FROM feed_sources WHERE module <> 'intel' OR key NOT IN ({feed_keys})")  # noqa: S608
    check_types = ", ".join(map(repr, NEW_CHECK_TYPES))
    op.execute(f"DELETE FROM processing_records WHERE check_type IN ({check_types})")  # noqa: S608
    data_classes = ", ".join(map(repr, NEW_DATA_CLASSES))
    op.execute(f"DELETE FROM retention_policies WHERE data_class IN ({data_classes})")  # noqa: S608
    _replace_check(
        "retention_policies", "ck_retention_policies_data_class_allowed", _in("data_class", DATA_CLASSES_0001)
    )
    _replace_check(
        "processing_records", "ck_processing_records_check_type_allowed", _in("check_type", CHECK_TYPES_0001)
    )
    op.drop_constraint(op.f("ck_feed_sources_module_allowed"), "feed_sources", type_="check")
    op.drop_constraint(op.f("ck_feed_sources_connector_allowed"), "feed_sources", type_="check")
    op.drop_constraint(op.f("ck_feed_sources_key_format"), "feed_sources", type_="check")
    op.create_check_constraint(op.f("ck_feed_sources_key_allowed"), "feed_sources", _in("key", FEED_KEYS))
    op.drop_column("feed_sources", "config")
    op.drop_column("feed_sources", "module")
    op.drop_column("feed_sources", "connector")
