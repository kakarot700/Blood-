#!/bin/sh
# Blood installer for Linux & macOS (x86_64 / aarch64) with mandatory SHA256 verification.
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/kakarot700/Blood-/main/install.sh | sh
#   BLOOD_VERSION=v0.2.0 BLOOD_INSTALL_DIR="$HOME/.local/bin" sh install.sh
set -eu

REPO="${BLOOD_REPO:-kakarot700/Blood-}"
INSTALL_DIR="${BLOOD_INSTALL_DIR:-$HOME/.local/bin}"
VERSION="${BLOOD_VERSION:-latest}"

# Validate REPO (owner/name) and VERSION strictly to prevent URL injection/traversal.
case "${REPO}" in
  */*)
    if ! printf '%s\n' "${REPO}" | grep -Eq '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$'; then
      echo "error: invalid BLOOD_REPO '${REPO}'" >&2
      exit 1
    fi
    ;;
  *)
    echo "error: invalid BLOOD_REPO '${REPO}' (expected owner/repo)" >&2
    exit 1
    ;;
esac

if [ "${VERSION}" != "latest" ]; then
  if ! printf '%s\n' "${VERSION}" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.]+)?$'; then
    echo "error: invalid BLOOD_VERSION '${VERSION}' (expected 'latest' or semver tag like v0.2.0)" >&2
    exit 1
  fi
fi

OS="$(uname -s)"
ARCH="$(uname -m)"

case "${OS}" in
  Linux)
    case "${ARCH}" in
      x86_64|amd64)  TARGET="x86_64-unknown-linux-gnu" ;;
      aarch64|arm64) TARGET="aarch64-unknown-linux-gnu" ;;
      *)
        echo "error: unsupported Linux architecture: ${ARCH}" >&2
        exit 1
        ;;
    esac
    ;;
  Darwin)
    case "${ARCH}" in
      x86_64)        TARGET="x86_64-apple-darwin" ;;
      arm64|aarch64) TARGET="aarch64-apple-darwin" ;;
      *)
        echo "error: unsupported macOS architecture: ${ARCH}" >&2
        exit 1
        ;;
    esac
    ;;
  *)
    echo "error: unsupported OS '${OS}' (use install.ps1 on Windows)" >&2
    exit 1
    ;;
esac

if ! command -v curl >/dev/null 2>&1; then
  echo "error: curl is required to install blood" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  SHA_TOOL="sha256sum"
elif command -v shasum >/dev/null 2>&1; then
  SHA_TOOL="shasum"
else
  echo "error: sha256sum or shasum is required to verify download integrity" >&2
  exit 1
fi

if [ "${VERSION}" = "latest" ]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
  BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
fi

TMP_DIR="$(mktemp -d)"
cleanup() {
  rc=$?
  rm -rf "${TMP_DIR}"
  trap - EXIT INT TERM
  exit "$rc"
}
trap cleanup EXIT INT TERM

echo "Fetching SHA256SUMS.txt from ${BASE_URL}..."
curl --proto '=https' --tlsv1.2 -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"

ENTRY="$(grep -E "^[0-9a-fA-F]{64}[[:space:]]+\*?blood-v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.]+)?-${TARGET}\.tar\.gz$" "${TMP_DIR}/SHA256SUMS.txt" | head -n 1 || true)"
if [ -z "${ENTRY}" ]; then
  echo "error: no valid release asset entry found for ${TARGET} in SHA256SUMS.txt" >&2
  exit 1
fi

EXPECTED_SHA="$(printf '%s\n' "${ENTRY}" | awk '{print tolower($1)}')"
ASSET_NAME="$(printf '%s\n' "${ENTRY}" | awk '{print $2}' | sed 's/^\*//')"

if ! printf '%s\n' "${EXPECTED_SHA}" | grep -Eq '^[0-9a-f]{64}$'; then
  echo "error: malformed SHA256 digest in SHA256SUMS.txt" >&2
  exit 1
fi

case "${ASSET_NAME}" in
  */*|*\\*|*..*|*\?*|*\#*|*[[:space:]]*)
    echo "error: unsafe asset filename '${ASSET_NAME}' in SHA256SUMS.txt" >&2
    exit 1
    ;;
esac

echo "Downloading ${ASSET_NAME}..."
curl --proto '=https' --tlsv1.2 -fsSL "${BASE_URL}/${ASSET_NAME}" -o "${TMP_DIR}/${ASSET_NAME}"

if [ "${SHA_TOOL}" = "sha256sum" ]; then
  ACTUAL_SHA="$(sha256sum "${TMP_DIR}/${ASSET_NAME}" | awk '{print tolower($1)}')"
else
  ACTUAL_SHA="$(shasum -a 256 "${TMP_DIR}/${ASSET_NAME}" | awk '{print tolower($1)}')"
fi

if [ "${ACTUAL_SHA}" != "${EXPECTED_SHA}" ]; then
  echo "error: SHA256 verification failed for ${ASSET_NAME}" >&2
  echo "  expected: ${EXPECTED_SHA}" >&2
  echo "  actual:   ${ACTUAL_SHA}" >&2
  exit 1
fi

echo "SHA256 verified (${ACTUAL_SHA})."
tar -xzf "${TMP_DIR}/${ASSET_NAME}" -C "${TMP_DIR}"

BIN_SRC="$(find "${TMP_DIR}" -type f -name blood | head -n 1)"
if [ -z "${BIN_SRC}" ]; then
  echo "error: blood binary not found in archive ${ASSET_NAME}" >&2
  exit 1
fi

mkdir -p "${INSTALL_DIR}"
cp "${BIN_SRC}" "${INSTALL_DIR}/blood.tmp.$$"
chmod 755 "${INSTALL_DIR}/blood.tmp.$$"
mv "${INSTALL_DIR}/blood.tmp.$$" "${INSTALL_DIR}/blood"

echo ""
echo "Installed blood to ${INSTALL_DIR}/blood"
case ":${PATH:-}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo "Add ${INSTALL_DIR} to your PATH:"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
echo ""
echo "Next step: run 'blood setup' to wire your shell, AI agent hooks, MCP server, and git pre-commit hook."
