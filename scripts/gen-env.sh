#!/usr/bin/env bash
# Create .env from .env.example, replacing <generate:...> placeholders with random values from openssl.
# Usage: scripts/gen-env.sh [example] [target]   (FORCE=1 overwrites an existing target)
set -euo pipefail

example=${1:-.env.example}
target=${2:-.env}

if [[ -e "$target" && "${FORCE:-0}" != "1" ]]; then
  echo "$target already exists; not overwriting (FORCE=1 to regenerate, which invalidates existing volumes)" >&2
  exit 1
fi
command -v openssl >/dev/null || { echo "openssl is required" >&2; exit 1; }

gen() {
  case "$1" in
    hex) openssl rand -hex 16 ;;
    b64key) openssl rand -base64 32 ;;
    # 20 random bytes -> 32 base32 chars (RFC 4648, no padding), the usual TOTP seed size.
    base32) openssl rand 20 | base32 | tr -d '=\n' ;;
    # Satisfies the realm policy: length >= 12, upper, lower, digit, special.
    password) printf '%s-Aa1!' "$(openssl rand -base64 24 | tr -dc 'A-Za-z0-9' | head -c 20)" ;;
    *) echo "unknown generator: $1" >&2; return 1 ;;
  esac
}

umask 077
tmp=$(mktemp "${target}.XXXXXX")
trap 'rm -f "$tmp"' EXIT
while IFS= read -r line || [[ -n "$line" ]]; do
  if [[ "$line" =~ ^([A-Za-z_][A-Za-z0-9_]*)=\<generate:([a-z0-9]+)\>$ ]]; then
    printf '%s=%s\n' "${BASH_REMATCH[1]}" "$(gen "${BASH_REMATCH[2]}")"
  else
    printf '%s\n' "$line"
  fi
done <"$example" >"$tmp"
chmod 600 "$tmp"
mv "$tmp" "$target"
trap - EXIT
echo "wrote $target (mode 600) from $example"
