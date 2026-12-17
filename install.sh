#!/usr/bin/env sh
# Aegis Vault — Linux x86_64 Installer (SHA-256 verified)
# Usage: curl -fsSL https://raw.githubusercontent.com/JelacicBan/aegis-vault/main/install.sh | sh

set -eu

REPO="JelacicBan/aegis-vault"
ASSET="aegis-vault-linux-x86_64"
BASE_URL="https://github.com/${REPO}/releases/latest/download"
INSTALL_DIR="${HOME}/.local/bin"
TARGET="${INSTALL_DIR}/aegis-vault"

ARCH="$(uname -m)"
OS="$(uname -s)"
if [ "$OS" != "Linux" ] || [ "$ARCH" != "x86_64" ]; then
    echo "Prebuilt binary installer currently supports Linux x86_64 (detected: ${OS} ${ARCH})." >&2
    echo "Build from source with: cargo install --git https://github.com/${REPO} vault-cli" >&2
    exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading ${ASSET} and SHA256SUMS.txt from GitHub Releases..."
curl -fsSL "${BASE_URL}/${ASSET}" -o "${TMP_DIR}/${ASSET}"
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"

EXPECTED="$(grep " ${ASSET}\$" "${TMP_DIR}/SHA256SUMS.txt" | awk '{print $1}')"
if [ -z "$EXPECTED" ]; then
    echo "Error: ${ASSET} not found in SHA256SUMS.txt" >&2
    exit 1
fi
ACTUAL="$(sha256sum "${TMP_DIR}/${ASSET}" | awk '{print $1}')"
if [ "$ACTUAL" != "$EXPECTED" ]; then
    echo "Error: SHA-256 mismatch! Expected ${EXPECTED}, got ${ACTUAL}" >&2
    exit 1
fi
echo "SHA-256 verified: ${ACTUAL}"

mkdir -p "$INSTALL_DIR"
install -m 0755 "${TMP_DIR}/${ASSET}" "$TARGET"

echo ""
echo "Aegis Vault installed to ${TARGET}!"
case ":${PATH}:" in
    *":${INSTALL_DIR}:"*) ;;
    *) echo "Add ${INSTALL_DIR} to your PATH: export PATH=\"\$HOME/.local/bin:\$PATH\"" ;;
esac
echo "Run 'aegis-vault' to start the setup wizard / TUI."
