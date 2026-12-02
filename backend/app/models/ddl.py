"""Raw DDL that the ORM cannot express: extensions and the append-only, hash-chained audit log.

Used both by ``Base.metadata.create_all`` (via event listeners, for tests) and by Alembic migrations.
SQL avoids ``%`` because SQLAlchemy ``DDL`` applies %-formatting.
"""

from __future__ import annotations

from sqlalchemy import DDL, event

from app.models.base import Base

EXTENSION_STATEMENTS = ["CREATE EXTENSION IF NOT EXISTS pg_trgm"]

AUDIT_STATEMENTS = [
    # Canonical, unambiguous row encoding (JSON array) used for hashing and verification.
    """
CREATE OR REPLACE FUNCTION audit_canonical(r audit_log) RETURNS text
LANGUAGE sql STABLE AS $fn$
  SELECT jsonb_build_array(
    r.id,
    to_char(r.ts AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
    r.actor_type, r.actor_id, r.actor_display, r.action, r.target_type, r.target_id, r.outcome,
    host(r.ip), r.user_agent, r.request_id, r.details
  )::text
$fn$
""",
    # Assign gapless id + timestamp and extend the hash chain under a row lock on the head.
    """
CREATE OR REPLACE FUNCTION audit_log_chain() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $fn$
DECLARE
  head audit_chain_head;
BEGIN
  SELECT * INTO head FROM audit_chain_head WHERE id = 1 FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING MESSAGE = 'audit chain head row is missing';
  END IF;
  NEW.id := head.last_id + 1;
  NEW.ts := clock_timestamp();
  NEW.prev_hash := head.last_hash;
  NEW.hash := sha256(NEW.prev_hash || convert_to(audit_canonical(NEW), 'UTF8'));
  UPDATE audit_chain_head SET last_id = NEW.id, last_hash = NEW.hash WHERE id = 1;
  RETURN NEW;
END
$fn$
""",
    """
CREATE OR REPLACE FUNCTION audit_log_reject_change() RETURNS trigger
LANGUAGE plpgsql AS $fn$
BEGIN
  RAISE EXCEPTION USING MESSAGE = 'audit_log is append-only: ' || TG_OP || ' blocked';
END
$fn$
""",
    "DROP TRIGGER IF EXISTS audit_log_chain ON audit_log",
    "CREATE TRIGGER audit_log_chain BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION audit_log_chain()",
    "DROP TRIGGER IF EXISTS audit_log_no_change ON audit_log",
    "CREATE TRIGGER audit_log_no_change BEFORE UPDATE OR DELETE ON audit_log "
    "FOR EACH ROW EXECUTE FUNCTION audit_log_reject_change()",
    "DROP TRIGGER IF EXISTS audit_log_no_truncate ON audit_log",
    "CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log "
    "FOR EACH STATEMENT EXECUTE FUNCTION audit_log_reject_change()",
]

# Grants for the restricted application role, re-run by every revision that creates tables (there are no default
# privileges). Same statements as revision 0001; GRANT/REVOKE are idempotent. Run with op.execute only (not DDL(),
# which would %-format the %I placeholders).
GRANTS_SQL = """
DO $grants$
DECLARE app_role text := coalesce(current_setting('sentinel.app_role', true), 'sentinel_app');
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = app_role) THEN
    EXECUTE format('GRANT USAGE ON SCHEMA public TO %I', app_role);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO %I', app_role);
    EXECUTE format('GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO %I', app_role);
    -- append-only audit trail: the application may only insert and read
    EXECUTE format('REVOKE UPDATE, DELETE, TRUNCATE ON audit_log FROM %I', app_role);
    EXECUTE format('REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON audit_chain_head FROM %I', app_role);
    EXECUTE format('REVOKE ALL ON alembic_version FROM %I', app_role);
    EXECUTE format('GRANT SELECT ON alembic_version TO %I', app_role);
  END IF;
END
$grants$
"""

CHAIN_HEAD_SEED = (
    "INSERT INTO audit_chain_head (id, last_id, last_hash) "
    "VALUES (1, 0, decode(repeat('00', 32), 'hex')) ON CONFLICT (id) DO NOTHING"
)


def register_ddl_events() -> None:
    for stmt in EXTENSION_STATEMENTS:
        event.listen(Base.metadata, "before_create", DDL(stmt))
    # after *all* tables exist: the chain trigger references audit_chain_head
    for stmt in AUDIT_STATEMENTS:
        event.listen(Base.metadata, "after_create", DDL(stmt))
