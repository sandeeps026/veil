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
if [[ "$VERSION" == "latest" ]]; then
  URL="https://github.com/${REPO}/releases/latest/download/${ASSET}"
else
  URL="https://github.com/${REPO}/releases/download/${VERSION}/${ASSET}"
fi

mkdir -p "$INSTALL_DIR"
TMP_BIN="${INSTALL_DIR}/veil.tmp.$$"
echo "Downloading ${URL}..."
curl -fsSL "$URL" -o "$TMP_BIN"
chmod +x "$TMP_BIN"
mv "$TMP_BIN" "${INSTALL_DIR}/veil"

echo "Installed veil to ${INSTALL_DIR}/veil"
if [[ ":$PATH:" != *":${INSTALL_DIR}:"* ]]; then
  echo "Add ${INSTALL_DIR} to your PATH:"
  echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
fi
echo "Verify with: veil demo && veil check"
