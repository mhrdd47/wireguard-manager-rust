#!/usr/bin/env bash
# wireguard-manager-rust installer
# One-line install:
#   curl -fsSL https://raw.githubusercontent.com/mhrdd47/wireguard-manager-rust/main/install.sh | sudo bash
set -euo pipefail

REPO="mhrdd47/wireguard-manager-rust"
BIN_NAME="wireguard-manager"
INSTALL_PATH="/usr/local/bin/${BIN_NAME}"

if [ "$(id -u)" -ne 0 ]; then
  echo "Please run as root (sudo)." >&2
  exit 1
fi

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ASSET="wireguard-manager-linux-amd64" ;;
  aarch64|arm64) ASSET="wireguard-manager-linux-arm64" ;;
  *) ASSET="" ;;
esac

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

installed=0

# 1) Try the prebuilt binary from the latest GitHub Release.
if [ -n "$ASSET" ]; then
  echo "Looking for prebuilt binary (${ASSET}) in the latest release..."
  if curl -fsSL -o "$TMP/$ASSET" \
      "https://github.com/${REPO}/releases/latest/download/${ASSET}"; then
    # Verify checksum when checksums.txt is published with the release.
    if curl -fsSL -o "$TMP/checksums.txt" \
        "https://github.com/${REPO}/releases/latest/download/checksums.txt"; then
      expected="$(awk -v f="$ASSET" '$2 == f || $2 == "*"f {print $1}' "$TMP/checksums.txt" | head -n1)"
      if [ -n "$expected" ]; then
        actual="$(sha256sum "$TMP/$ASSET" | awk '{print $1}')"
        if [ "$actual" != "$expected" ]; then
          echo "Checksum mismatch for ${ASSET} - aborting." >&2
          exit 1
        fi
        echo "Checksum verified (sha256) for ${ASSET}."
      else
        echo "Warning: ${ASSET} not listed in checksums.txt, skipping verification."
      fi
    else
      echo "Warning: no checksums.txt in the release, skipping verification."
    fi
    install -m 755 "$TMP/$ASSET" "$INSTALL_PATH"
    installed=1
    echo "Installed prebuilt binary to ${INSTALL_PATH}."
  else
    echo "No prebuilt binary available, will build from source."
  fi
fi

# 2) Fall back to building from the source tarball.
if [ "$installed" -ne 1 ]; then
  echo "Downloading source from ${REPO}..."
  curl -fsSL -o "$TMP/source.tar.gz" \
    "https://github.com/${REPO}/archive/refs/heads/main.tar.gz"
  tar -xzf "$TMP/source.tar.gz" -C "$TMP"
  SRC_DIR="$(find "$TMP" -maxdepth 1 -type d -name 'wireguard-manager-rust-*' | head -n1)"
  if [ -z "$SRC_DIR" ]; then
    echo "Could not find extracted source directory." >&2
    exit 1
  fi

  if ! command -v cargo >/dev/null 2>&1; then
    if [ -x "$HOME/.cargo/bin/cargo" ]; then
      export PATH="$HOME/.cargo/bin:$PATH"
    else
      echo "Rust not found, installing via rustup..."
      curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal
      export PATH="$HOME/.cargo/bin:$PATH"
    fi
  fi

  echo "Building (cargo build --release)..."
  (cd "$SRC_DIR" && cargo build --release)
  install -m 755 "$SRC_DIR/target/release/wireguard-manager-rust" "$INSTALL_PATH"
  echo "Built from source and installed to ${INSTALL_PATH}."
fi

echo
"$INSTALL_PATH" --version || true
echo
echo "Done. Next steps:"
echo "  1. Run the menu:        sudo wireguard-manager"
echo "  2. In the menu, first:  System -> Install wireguard-tools (if missing)"
echo "  3. Then:                Interfaces -> Create interface"
echo "  4. Then:                Clients -> Create client (config is printed as text to copy-paste)"
echo "  5. Optional:            Speed tuning -> Apply tuning (BBR + fq + 16MB buffers)"
echo
echo "Note: open the WireGuard UDP listen port in your provider's firewall panel too."
