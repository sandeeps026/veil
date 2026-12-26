#!/usr/bin/env bash
set -euo pipefail

# Install veil (latest GitHub Release binary) on macOS or Linux.
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/sandeeps026/veil/main/scripts/install.sh | bash
#   VEIL_VERSION="v0.1.0" bash scripts/install.sh

REPO="${VEIL_REPO:-sandeeps026/veil}"
VERSION="${VEIL_VERSION:-latest}"
INSTALL_DIR="${VEIL_INSTALL_DIR:-$HOME/.local/bin}"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"

case "$OS" in
  darwin) OS_TAG="macos" ;;
  linux)  OS_TAG="linux" ;;
  *)
    echo "Unsupported OS: $OS (use scripts/install.ps1 on Windows)" >&2
    exit 1
    ;;
esac

case "$ARCH" in
  x86_64|amd64) ARCH_TAG="x86_64" ;;
  arm64|aarch64)
    if [[ "$OS_TAG" == "macos" ]]; then ARCH_TAG="arm64"; else ARCH_TAG="aarch64"; fi
    ;;
  *)
    echo "Unsupported architecture: $ARCH" >&2
    exit 1
    ;;
esac

ASSET="veil-${OS_TAG}-${ARCH_TAG}"
command -v gh >/dev/null || { echo "Install GitHub CLI for release verification" >&2; exit 1; }
if [[ "$VERSION" == "latest" ]]; then
  VERSION="$(gh release view --repo "$REPO" --json tagName --jq .tagName)"
fi
[[ "$VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Expected vMAJOR.MINOR.PATCH" >&2; exit 1; }
mkdir -p "$INSTALL_DIR"
STAGE="$(mktemp -d "$INSTALL_DIR/.veil.XXXXXXXX")"
TMP_BIN="$STAGE/$ASSET"
trap 'rm -f "$TMP_BIN"; rmdir "$STAGE"' EXIT
gh release download "$VERSION" --repo "$REPO" --pattern "$ASSET" --dir "$STAGE"
gh attestation verify "$TMP_BIN" --repo "$REPO" --signer-workflow "$REPO/.github/workflows/release.yml" --source-ref "refs/tags/$VERSION" --deny-self-hosted-runners
chmod 755 "$TMP_BIN"
mv "$TMP_BIN" "$INSTALL_DIR/veil"

echo "Installed veil to ${INSTALL_DIR}/veil"
if [[ ":$PATH:" != *":${INSTALL_DIR}:"* ]]; then
  echo "Add ${INSTALL_DIR} to your PATH:"
  echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
fi
echo "Verify with: veil demo && veil check"
