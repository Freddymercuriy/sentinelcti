"""Operational commands: ``python -m app.cli <command>``.

seed            idempotent reference data (retention defaults, feed sources, default rules ...)
verify-audit    verify the audit hash chain (exit 1 if broken)
purge           run the retention purge now
dispatch        drain the event outbox once
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys

from app import db


async def _seed() -> int:
    from app.models.seed import apply_seeds

    async with db.get_engine().begin() as conn:
        await apply_seeds(conn)
    print("seeds applied")
    return 0


async def _verify() -> int:
    from app.core import audit

    async with db.get_sessionmaker()() as session:
        result = await audit.verify_chain(session)
    print(json.dumps(result.__dict__))
    return 0 if result.ok else 1


async def _purge() -> int:
    from app.workers.tasks import purge_and_audit

    print(json.dumps(await purge_and_audit()))
    return 0


async def _dispatch() -> int:
    from app.workers.tasks import dispatch_all

    print(json.dumps({"dispatched": await dispatch_all()}))
    return 0


COMMANDS = {"seed": _seed, "verify-audit": _verify, "purge": _purge, "dispatch": _dispatch}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    parser.add_argument("command", choices=sorted(COMMANDS))
    args = parser.parse_args(argv)

    async def run() -> int:
        try:
            return await COMMANDS[args.command]()
        finally:
            await db.dispose_engine()

    return asyncio.run(run())


if __name__ == "__main__":
    sys.exit(main())
