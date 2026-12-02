"""Run a command in a child process under resource limits (the image decoder and Tesseract).

The child starts through a tiny launcher, ``python -I -S -c LAUNCHER <limits> <argv...>``: the launcher sets the
rlimits on itself and then ``exec``s the command, so the limits hold for the command and nothing runs between fork
and exec in the (possibly multi-threaded) worker process (no ``preexec_fn``).

Limits: address space (``RLIMIT_AS``), CPU seconds (``RLIMIT_CPU``: the kernel sends SIGXCPU, which terminates the
child), size of any file the child writes (``RLIMIT_FSIZE``), open files (``RLIMIT_NOFILE``) and no core dumps
(``RLIMIT_CORE`` 0). A wall-clock timeout kills the child (``subprocess.run(timeout=...)``). The environment is
replaced by a minimal one (no secrets, no proxy variables), stdin is closed, and the captured output is capped.
"""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

MIB = 1024 * 1024
MAX_OUTPUT = 1 * MIB
LAUNCHER = (
    "import json,os,resource,sys\n"
    "for name,value in json.loads(sys.argv[1]).items():\n"
    "    resource.setrlimit(getattr(resource,name),(value,value))\n"
    "os.execvp(sys.argv[2],sys.argv[2:])\n"
)
BASE_ENV = {"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}


@dataclass(frozen=True)
class Limits:
    wall_seconds: float
    cpu_seconds: int
    address_space: int  # bytes
    file_size: int = 64 * MIB
    open_files: int = 64

    def rlimits(self) -> dict[str, int]:
        return {
            "RLIMIT_AS": int(self.address_space),
            "RLIMIT_CPU": max(1, int(self.cpu_seconds)),
            "RLIMIT_FSIZE": int(self.file_size),
            "RLIMIT_NOFILE": int(self.open_files),
            "RLIMIT_CORE": 0,
        }


@dataclass(frozen=True)
class Outcome:
    returncode: int | None  # None: killed for the wall clock
    stdout: bytes
    stderr: bytes
    timed_out: bool = False

    @property
    def ok(self) -> bool:
        return not self.timed_out and self.returncode == 0

    @property
    def signal(self) -> int | None:
        """The signal that ended the child (e.g. SIGXCPU, SIGKILL), else ``None``."""
        return -self.returncode if self.returncode is not None and self.returncode < 0 else None


def run_limited(
    argv: Sequence[str],
    limits: Limits,
    *,
    env: Mapping[str, str] | None = None,
    cwd: str | None = None,
    max_output: int = MAX_OUTPUT,
) -> Outcome:
    """Run ``argv`` under ``limits``; never raises for the child's own failure (see ``Outcome``)."""
    command = [sys.executable, "-I", "-S", "-c", LAUNCHER, json.dumps(limits.rlimits()), *argv]
    child_env = {**BASE_ENV, "HOME": cwd or "/tmp", **dict(env or {})}  # noqa: S108 - HOME of a throwaway child
    try:
        result = subprocess.run(  # noqa: S603 - fixed launcher; argv comes from this package, never from input
            command,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=limits.wall_seconds,
            env=child_env,
            cwd=cwd,
            check=False,
            start_new_session=True,
        )
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout if isinstance(exc.stdout, bytes) else b""
        err = exc.stderr if isinstance(exc.stderr, bytes) else b""
        return Outcome(None, out[:max_output], err[:max_output], timed_out=True)
    return Outcome(result.returncode, result.stdout[:max_output], result.stderr[:max_output])
