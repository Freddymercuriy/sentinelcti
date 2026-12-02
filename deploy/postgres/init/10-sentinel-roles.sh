#!/bin/sh
# Runs once, on first start of an empty data directory (docker-entrypoint-initdb.d).
#   sentinel_owner  owns database "sentinel" and its schema; Alembic migrations run as this role
#                   (SENTINEL_MIGRATIONS_DATABASE_URL). Not a superuser.
#   sentinel_app    LOGIN role used by api/worker/beat (SENTINEL_DATABASE_URL). Its table privileges are
#                   granted by the baseline migration (GRANTS_SQL; role name from setting sentinel.app_role).
# Passwords come from the environment (.env), never from this file.
set -eu

: "${SENTINEL_DB_OWNER_PASSWORD:?SENTINEL_DB_OWNER_PASSWORD is required}"
: "${SENTINEL_DB_APP_PASSWORD:?SENTINEL_DB_APP_PASSWORD is required}"

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres \
     -v owner_pw="$SENTINEL_DB_OWNER_PASSWORD" -v app_pw="$SENTINEL_DB_APP_PASSWORD" <<'SQL'
CREATE ROLE sentinel_owner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD :'owner_pw';
CREATE ROLE sentinel_app   LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD :'app_pw'
       CONNECTION LIMIT 200;
CREATE DATABASE sentinel OWNER sentinel_owner ENCODING 'UTF8' TEMPLATE template0;
REVOKE ALL ON DATABASE sentinel FROM PUBLIC;
GRANT CONNECT, TEMPORARY ON DATABASE sentinel TO sentinel_owner;
GRANT CONNECT ON DATABASE sentinel TO sentinel_app;
SQL

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname sentinel <<'SQL'
-- The public schema belongs to the schema owner; nobody else may create objects in it.
ALTER SCHEMA public OWNER TO sentinel_owner;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO sentinel_app;
-- Let the migrations know which role to grant DML to (read by GRANTS_SQL via current_setting).
ALTER DATABASE sentinel SET sentinel.app_role = 'sentinel_app';
SQL
