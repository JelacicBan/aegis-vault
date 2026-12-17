#!/usr/bin/env sh
# Aegis Vault — Linux x86_64 Installer (Desktop GUI + CLI, SHA-256 verified)
# Usage: curl -fsSL https://raw.githubusercontent.com/JelacicBan/aegis-vault/main/install.sh | sh

set -eu

REPO="JelacicBan/aegis-vault"
GUI_ASSET="aegis-vault-gui-linux-x86_64"
CLI_ASSET="aegis-vault-linux-x86_64"
BASE_URL="https://github.com/${REPO}/releases/latest/download"
INSTALL_DIR="${HOME}/.local/bin"

ARCH="$(uname -m)"
OS="$(uname -s)"
if [ "$OS" != "Linux" ] || [ "$ARCH" != "x86_64" ]; then
    echo "Prebuilt binary installer currently supports Linux x86_64 (detected: ${OS} ${ARCH})." >&2
    echo "Build from source with: cargo build --release" >&2
    exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading SHA256SUMS.txt from GitHub Releases..."
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"

download_and_verify() {
    asset="$1"
    dest="$2"
    echo "Downloading ${asset}..."
    curl -fsSL "${BASE_URL}/${asset}" -o "${TMP_DIR}/${asset}"
    expected="$(grep " ${asset}\$" "${TMP_DIR}/SHA256SUMS.txt" | awk '{print $1}')"
    if [ -z "$expected" ]; then
        echo "Error: ${asset} not found in SHA256SUMS.txt" >&2
        exit 1
    fi
    actual="$(sha256sum "${TMP_DIR}/${asset}" | awk '{print $1}')"
    if [ "$actual" != "$expected" ]; then
        echo "Error: SHA-256 mismatch for ${asset}! Expected ${expected}, got ${actual}" >&2
        exit 1
    fi
    echo "SHA-256 verified (${asset}): ${actual}"
    install -m 0755 "${TMP_DIR}/${asset}" "$dest"
}

mkdir -p "$INSTALL_DIR"
download_and_verify "$GUI_ASSET" "${INSTALL_DIR}/aegis-vault-gui"
download_and_verify "$CLI_ASSET" "${INSTALL_DIR}/aegis-vault"

echo ""
echo "Aegis Vault installed to ${INSTALL_DIR}!"
case ":${PATH}:" in
    *":${INSTALL_DIR}:"*) ;;
    *) echo "Add ${INSTALL_DIR} to your PATH: export PATH=\"\$HOME/.local/bin:\$PATH\"" ;;
esac
echo "Run 'aegis-vault-gui' for the Desktop GUI, or 'aegis-vault' for CLI/TUI."
