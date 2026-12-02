#!/usr/bin/env python3
"""Print the current TOTP code of a dev demo user (admin|analyst|viewer) from .env. Dev convenience only.

make totp USER=analyst
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

import pyotp


def main() -> int:
    user = (sys.argv[1] if len(sys.argv) > 1 else "analyst").upper()
    env_file = Path(__file__).resolve().parent.parent / ".env"
    for line in env_file.read_text().splitlines():
        key, _, value = line.partition("=")
        if key.strip() == f"KC_DEMO_{user}_TOTP_SECRET":
            totp = pyotp.TOTP(value.strip())
            print(f"{totp.now()}  (valid for {totp.interval - int(time.time()) % totp.interval}s)")
            return 0
    print(f"KC_DEMO_{user}_TOTP_SECRET not found in {env_file}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
