#!/bin/bash
# Build OpenVPN-UI (Rust backend) and install the required local dependencies.
set -euo pipefail

MIN_RUST_VERSION="1.85"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

confirm() {
    local answer
    read -r -p "$1 (y/n) " -n 1 answer
    echo
    [[ "$answer" =~ ^[Yy]$ ]]
}

echo "This script will install OpenVPN-UI and its dependencies on your local environment. No containers will be used."
if ! confirm "Do you want to continue?"; then
    exit 1
fi

# Check for Rust/Cargo.
if ! command -v cargo >/dev/null 2>&1; then
    echo "Rust/Cargo is not installed (minimum supported version: ${MIN_RUST_VERSION})."
    if confirm "Would you like to install Rust via rustup?"; then
        curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
        # shellcheck disable=SC1091
        source "$HOME/.cargo/env"
    else
        echo "Installation terminated: Cargo is required to build OpenVPN-UI."
        exit 1
    fi
fi

echo "Using $(rustc --version) / $(cargo --version)"

if confirm "Would you like to run apt-get update?"; then
    echo "Updating package metadata with apt-get update"
    sudo apt-get update -y
fi

if confirm "Would you like to install the runtime/build dependencies (build-essential, pkg-config, curl, git, jq, easy-rsa, oathtool, qrencode)?"; then
    echo "Installing dependencies"
    sudo apt-get install -y \
        build-essential \
        pkg-config \
        ca-certificates \
        curl \
        git \
        jq \
        easy-rsa \
        oathtool \
        qrencode
fi

if confirm "Would you like to build the OpenVPN-UI release binary?"; then
    echo "Building OpenVPN-UI with Cargo"
    cd "$REPO_ROOT"
    cargo build --release --locked
    echo "Built: $REPO_ROOT/target/release/openvpn-ui"
fi

cat <<EOF

Build finished. To run OpenVPN-UI as a standalone application:
  1. Copy the binary, views/, static/, locales/, conf/ and the scripts from build/assets/ to your deployment directory.
  2. Place the helper scripts in /opt/scripts (or set OPENVPN_UI_SCRIPTS_DIR to their directory).
  3. Update OpenVpnPath, EasyRsaPath and DbPath in conf/app.conf.
  4. On first start, set OPENVPN_ADMIN_USERNAME and OPENVPN_ADMIN_PASSWORD, then run ./openvpn-ui -config conf.
EOF
