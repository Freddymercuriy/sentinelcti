"""Every ``app.regional`` module imports on its own, in a fresh interpreter.

Inside one pytest process the import order hides cycles: whichever module came first has already finished loading.
A worker that starts by importing a leaf module (``celery -A`` with a task path, ``python -m``) does not get that
help, so each module is imported alone in a subprocess here. The environment is the test one (conftest), which the
settings need; nothing connects anywhere at import time.
"""

from __future__ import annotations

import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[2]
PACKAGE = BACKEND / "app" / "regional"


def regional_modules() -> list[str]:
    """Module names from the files on disk (walk_packages would import the packages in this process)."""
    names = []
    for path in sorted(PACKAGE.rglob("*.py")):
        parts = path.relative_to(BACKEND).with_suffix("").parts
        names.append(".".join(parts[:-1] if parts[-1] == "__init__" else parts))
    return names


def import_alone(name: str) -> tuple[str, int, str]:
    result = subprocess.run(  # noqa: S603 - fixed argv: this interpreter and a module name taken from the file tree
        [sys.executable, "-c", f"import {name}"],
        cwd=BACKEND,
        env=os.environ.copy(),
        capture_output=True,
        text=True,
        timeout=120,
    )
    last = result.stderr.strip().splitlines()[-1] if result.stderr.strip() else ""
    return name, result.returncode, last


def test_the_module_list_covers_the_package():
    names = regional_modules()
    assert "app.regional" in names and "app.regional.telegram.web" in names and "app.regional.connectors" in names
    assert all(name.startswith("app.regional") for name in names)


def test_every_regional_module_imports_alone_in_a_fresh_interpreter():
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(import_alone, regional_modules()))
    failures = [f"{name}: {last}" for name, code, last in results if code != 0]
    assert failures == []
