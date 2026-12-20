#!/bin/sh
# Standalone POSIX installer for infra-red (ir & irx).
# Downloads the matching GitHub Release archive, verifies SHA-256, and installs ir & irx.
#
# Environment overrides:
#   IR_VERSION      Release tag to install (default: latest)
#   IR_INSTALL_DIR  Destination directory (default: ${XDG_BIN_HOME:-$HOME/.local/bin})
#   IR_REPO         GitHub owner/repo (default: l3enjamin/infra-red)

set -eu

REPO="${IR_REPO:-l3enjamin/infra-red}"
VERSION="${IR_VERSION:-latest}"
INSTALL_DIR="${IR_INSTALL_DIR:-${XDG_BIN_HOME:-$HOME/.local/bin}}"

need_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "error: required command '$1' not found" >&2
    exit 1
  fi
}

need_cmd curl
need_cmd tar
need_cmd uname
need_cmd mktemp

OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS" in
  Linux)
    case "$ARCH" in
      x86_64|amd64) TARGET="x86_64-unknown-linux-musl" ;;
      aarch64|arm64) TARGET="aarch64-unknown-linux-musl" ;;
      *)
        echo "error: unsupported Linux architecture: $ARCH" >&2
        exit 1
        ;;
    esac
    ;;
  Darwin)
    case "$ARCH" in
      x86_64|amd64) TARGET="x86_64-apple-darwin" ;;
      aarch64|arm64) TARGET="aarch64-apple-darwin" ;;
      *)
        echo "error: unsupported macOS architecture: $ARCH" >&2
        exit 1
        ;;
    esac
    ;;
  *)
    echo "error: unsupported operating system: $OS" >&2
    echo "For Windows, use: irm https://l3enjamin.github.io/infra-red/install.ps1 | iex" >&2
    exit 1
    ;;
esac

ARCHIVE="infra-red-${TARGET}.tar.gz"
CHECKSUM_FILE="${ARCHIVE}.sha256"

if [ "$VERSION" = "latest" ]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
  case "$VERSION" in
    v*) TAG="$VERSION" ;;
    *) TAG="v${VERSION}" ;;
  esac
  BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
fi

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM

echo "Downloading ${ARCHIVE} (${VERSION}) from ${REPO}..."
curl -fsSL --retry 3 "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"
curl -fsSL --retry 3 "${BASE_URL}/${CHECKSUM_FILE}" -o "${TMP_DIR}/${CHECKSUM_FILE}"

echo "Verifying SHA-256 checksum..."
EXPECTED_HASH="$(awk '{print $1}' "${TMP_DIR}/${CHECKSUM_FILE}")"
if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_HASH="$(sha256sum "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL_HASH="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
else
  echo "error: neither sha256sum nor shasum found for checksum verification" >&2
  exit 1
fi

if [ "$EXPECTED_HASH" != "$ACTUAL_HASH" ]; then
  echo "error: SHA-256 checksum mismatch for ${ARCHIVE}" >&2
  echo "  expected: ${EXPECTED_HASH}" >&2
  echo "  actual:   ${ACTUAL_HASH}" >&2
  exit 1
fi

echo "Extracting to ${INSTALL_DIR}..."
tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$TMP_DIR"
EXTRACT_DIR="${TMP_DIR}/infra-red-${TARGET}"

mkdir -p "$INSTALL_DIR"
cp "${EXTRACT_DIR}/ir" "${INSTALL_DIR}/ir.tmp.$$"
chmod 755 "${INSTALL_DIR}/ir.tmp.$$"
mv -f "${INSTALL_DIR}/ir.tmp.$$" "${INSTALL_DIR}/ir"

cp "${EXTRACT_DIR}/irx" "${INSTALL_DIR}/irx.tmp.$$"
chmod 755 "${INSTALL_DIR}/irx.tmp.$$"
mv -f "${INSTALL_DIR}/irx.tmp.$$" "${INSTALL_DIR}/irx"

echo "Installed:"
echo "  ${INSTALL_DIR}/ir ($("${INSTALL_DIR}/ir" --version 2>/dev/null || echo "unknown"))"
echo "  ${INSTALL_DIR}/irx ($("${INSTALL_DIR}/irx" --version 2>/dev/null || echo "unknown"))"

case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo ""
    echo "Add ${INSTALL_DIR} to your PATH to run 'ir' and 'irx' directly:"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
