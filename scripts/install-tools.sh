#!/usr/bin/env bash
# Install pinned kubeconform, actionlint and (on request) trivy for linux/amd64 or linux/arm64 into $BIN_DIR
# (default ~/.local/bin). Each archive is verified against the checksum file published with the same GitHub
# release before it is unpacked; a mismatch aborts. No sudo.
# Usage: scripts/install-tools.sh [kubeconform] [actionlint] [trivy]   (default: kubeconform actionlint)
set -euo pipefail

KUBECONFORM_VERSION=${KUBECONFORM_VERSION:-v0.8.0}
ACTIONLINT_VERSION=${ACTIONLINT_VERSION:-1.7.12}
TRIVY_VERSION=${TRIVY_VERSION:-0.77.0}
BIN_DIR=${BIN_DIR:-$HOME/.local/bin}

case "$(uname -m)" in
  x86_64 | amd64) arch=amd64 trivy_arch=64bit ;;
  aarch64 | arm64) arch=arm64 trivy_arch=ARM64 ;;
  *) echo "unsupported architecture $(uname -m)" >&2; exit 1 ;;
esac

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$BIN_DIR"

fetch() { curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o "$2" "$1"; }

verify() { # verify <checksum file> <archive name> <archive path>
  local want got
  want=$(awk -v f="$2" '$2 == f || $2 == "*"f {print $1}' "$1")
  [[ -n "$want" ]] || { echo "no checksum for $2" >&2; exit 1; }
  got=$(sha256sum "$3" | awk '{print $1}')
  [[ "$want" == "$got" ]] || { echo "sha256 mismatch for $2: want $want got $got" >&2; exit 1; }
  echo "sha256 ok  $2  $got"
}

install_kubeconform() {
  local name="kubeconform-linux-${arch}.tar.gz"
  local base="https://github.com/yannh/kubeconform/releases/download/${KUBECONFORM_VERSION}"
  fetch "$base/$name" "$work/$name"
  fetch "$base/CHECKSUMS" "$work/kubeconform.CHECKSUMS"
  verify "$work/kubeconform.CHECKSUMS" "$name" "$work/$name"
  mkdir "$work/kc" && tar -xzf "$work/$name" -C "$work/kc" kubeconform
  install -m 0755 "$work/kc/kubeconform" "$BIN_DIR/kubeconform"
  "$BIN_DIR/kubeconform" -v
}

install_actionlint() {
  local name="actionlint_${ACTIONLINT_VERSION}_linux_${arch}.tar.gz"
  local base="https://github.com/rhysd/actionlint/releases/download/v${ACTIONLINT_VERSION}"
  fetch "$base/$name" "$work/$name"
  fetch "$base/actionlint_${ACTIONLINT_VERSION}_checksums.txt" "$work/actionlint.checksums"
  verify "$work/actionlint.checksums" "$name" "$work/$name"
  mkdir "$work/al" && tar -xzf "$work/$name" -C "$work/al" actionlint
  install -m 0755 "$work/al/actionlint" "$BIN_DIR/actionlint"
  "$BIN_DIR/actionlint" -version | head -1
}

install_trivy() {
  local name="trivy_${TRIVY_VERSION}_Linux-${trivy_arch}.tar.gz"
  local base="https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}"
  fetch "$base/$name" "$work/$name"
  fetch "$base/trivy_${TRIVY_VERSION}_checksums.txt" "$work/trivy.checksums"
  verify "$work/trivy.checksums" "$name" "$work/$name"
  mkdir "$work/tv" && tar -xzf "$work/$name" -C "$work/tv" trivy
  install -m 0755 "$work/tv/trivy" "$BIN_DIR/trivy"
  "$BIN_DIR/trivy" --version | head -1
}

tools=("$@")
[[ ${#tools[@]} -gt 0 ]] || tools=(kubeconform actionlint)
for tool in "${tools[@]}"; do
  case "$tool" in
    kubeconform | actionlint | trivy) "install_$tool" ;;
    *) echo "unknown tool: $tool" >&2; exit 1 ;;
  esac
done
