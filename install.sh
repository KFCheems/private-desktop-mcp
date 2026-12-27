#!/usr/bin/env sh
set -eu

REPO="KFCheems/private-desktop-mcp"
INSTALL_DIR="${PCC_INSTALL_DIR:-$HOME/.local/bin}"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"

case "$OS" in
  linux) OS_TAG="linux" ;;
  darwin) OS_TAG="darwin" ;;
  *) echo "Unsupported OS: $OS" >&2; exit 1 ;;
esac

case "$ARCH" in
  x86_64|amd64) ARCH_TAG="x64" ;;
  aarch64|arm64) ARCH_TAG="arm64" ;;
  *) echo "Unsupported arch: $ARCH" >&2; exit 1 ;;
esac

ASSET="pcc-${OS_TAG}-${ARCH_TAG}"
TAG="${PCC_VERSION:-latest}"

if [ "$TAG" = "latest" ]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
  BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
fi

mkdir -p "$INSTALL_DIR"
TMP_BIN="$(mktemp)"
TMP_SHA="$(mktemp)"
trap 'rm -f "$TMP_BIN" "$TMP_SHA"' EXIT

echo "⬇️  Downloading ${ASSET} (${TAG})..."
curl -fsSL "${BASE_URL}/${ASSET}" -o "$TMP_BIN"

if curl -fsSL "${BASE_URL}/${ASSET}.sha256" -o "$TMP_SHA" 2>/dev/null; then
  EXPECTED="$(awk '{print $1}' "$TMP_SHA")"
  if command -v sha256sum >/dev/null 2>&1; then
    ACTUAL="$(sha256sum "$TMP_BIN" | awk '{print $1}')"
  else
    ACTUAL="$(shasum -a 256 "$TMP_BIN" | awk '{print $1}')"
  fi
  if [ "$EXPECTED" != "$ACTUAL" ]; then
    echo "❌ SHA-256 verification failed!" >&2
    exit 1
  fi
  echo "🔒 SHA-256 verified"
fi

chmod +x "$TMP_BIN"
mv "$TMP_BIN" "${INSTALL_DIR}/pcc"
echo "✅ Installed pcc to ${INSTALL_DIR}/pcc"
"${INSTALL_DIR}/pcc" --version
