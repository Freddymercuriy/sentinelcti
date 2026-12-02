"""Operational commands: ``python -m app.cli <command>``.

  seed                         idempotent reference data (retention defaults, feed sources, default rules ...)
  verify-audit                 verify the audit hash chain (exit 1 if broken)
  purge                        run the retention purge now
  dispatch                     drain the event outbox once
  load-secrets [--env-file F]  store third-party API keys from environment variables (or a .env file) as
                               encrypted integration secrets. Keys never appear on the command line, in
                               output or in the audit log (only name + status).
  egress-allowlist             print the FQDNs the enabled regional sources may reach (one per line, sorted),
                               for the production egress proxy's allowlist (ARCHITECTURE §4.5)

Recognised variables for ``load-secrets``: see ``SECRET_ENV_VARS`` / ``CONFIG_ENV_VARS``.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from collections.abc import Mapping
from pathlib import Path

from app import db

# environment variable -> (integration name, integration kind)
SECRET_ENV_VARS: dict[str, tuple[str, str]] = {
    "NVD_API_KEY": ("nvd", "nvd"),
    "ABUSECH_AUTH_KEY": ("abusech", "abusech"),
    "OTX_API_KEY": ("otx", "otx"),
    "HIBP_API_KEY": ("hibp", "hibp"),
    "MISP_API_KEY": ("misp", "misp"),
}
# environment variable -> (integration name, config key); applied together with that integration's secret
CONFIG_ENV_VARS: dict[str, tuple[str, str]] = {
    "MISP_BASE_URL": ("misp", "base_url"),
}


def parse_env_file(path: str | Path) -> dict[str, str]:
    """Minimal ``KEY=VALUE`` parser (comments, ``export``, single/double quotes); malformed lines are ignored."""
    values: dict[str, str] = {}
    for raw in Path(path).read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].lstrip()
        key, sep, value = line.partition("=")
        key = key.strip()
        if not sep or not key.isidentifier():
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        values[key] = value
    return values


async def load_secrets(env: Mapping[str, str]) -> dict[str, str]:
    """Upsert integrations from ``env``; returns ``{integration name: set|unchanged|skipped|error:<code>}``."""
    from app.core import audit, crypto, integrations
    from app.models import Integration

    results: dict[str, str] = {}
    async with db.get_sessionmaker()() as session:
        for var, (name, kind) in SECRET_ENV_VARS.items():
            value = (env.get(var) or "").strip()
            if not value:
                results[name] = "skipped"
                continue
            integ = await integrations.get_integration(session, name)
            created = integ is None
            if integ is None:
                integ = Integration(kind=kind, name=name, config={}, enabled=True)
                session.add(integ)
            elif integ.kind != kind:
                results[name] = "error:kind_mismatch"
                continue
            config = dict(integ.config or {})
            for config_var, (target, key) in CONFIG_ENV_VARS.items():
                config_value = (env.get(config_var) or "").strip()
                if target == name and config_value:
                    config[key] = config_value
            try:
                config = integrations.validate_config(config)
            except ValueError:
                results[name] = "error:invalid_config"
                continue
            if not created and integ.secret_ciphertext and config == (integ.config or {}):
                current = await crypto.decrypt_secret(
                    integ.secret_ciphertext, context=integrations.secret_context(integ.name)
                )
                if current == value:
                    results[name] = "unchanged"
                    continue
            integ.config = config
            await integrations.set_secret(integ, value)
            await session.flush()
            await audit.record(
                session,
                action="integration.update",
                actor_type="system",
                actor_id="cli:load-secrets",
                actor_display="CLI load-secrets",
                target_type="integration",
                target_id=name,
                details={
                    "kind": kind,
                    "created": created,
                    "enabled": integ.enabled,
                    "secret_changed": True,
                    "secret_cleared": False,
                    "config_keys": sorted(config),
                    "source": "environment",
                },
            )
            results[name] = "set"
        await session.commit()
    return results


async def _seed(args: argparse.Namespace) -> int:
    from app.models.seed import apply_seeds

    async with db.get_engine().begin() as conn:
        await apply_seeds(conn)
    print("seeds applied")
    return 0


async def _verify(args: argparse.Namespace) -> int:
    from app.core import audit

    async with db.get_sessionmaker()() as session:
        result = await audit.verify_chain(session)
    print(json.dumps(result.__dict__))
    return 0 if result.ok else 1


async def _purge(args: argparse.Namespace) -> int:
    from app.workers.tasks import purge_and_audit

    print(json.dumps(await purge_and_audit()))
    return 0


async def _dispatch(args: argparse.Namespace) -> int:
    from app.workers.tasks import dispatch_all

    print(json.dumps({"dispatched": await dispatch_all()}))
    return 0


async def _load_secrets(args: argparse.Namespace) -> int:
    env = dict(os.environ)
    if args.env_file:
        env.update(parse_env_file(args.env_file))
    results = await load_secrets(env)
    print(json.dumps(results, sort_keys=True))
    return 1 if any(v.startswith("error:") for v in results.values()) else 0


async def _egress_allowlist(args: argparse.Namespace) -> int:
    from app.regional.egress import egress_hosts

    async with db.get_sessionmaker()() as session:
        hosts = await egress_hosts(session)
    print("\n".join(hosts))
    return 0


COMMANDS = {
    "seed": _seed,
    "egress-allowlist": _egress_allowlist,
    "verify-audit": _verify,
    "purge": _purge,
    "dispatch": _dispatch,
    "load-secrets": _load_secrets,
}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    parser.add_argument("command", choices=sorted(COMMANDS))
    parser.add_argument("--env-file", help="load-secrets: read variables from this .env file as well")
    args = parser.parse_args(argv)

    async def run() -> int:
        try:
            return await COMMANDS[args.command](args)
        finally:
            await db.dispose_engine()

    return asyncio.run(run())


if __name__ == "__main__":
    sys.exit(main())
