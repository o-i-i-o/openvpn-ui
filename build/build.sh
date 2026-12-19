#!/bin/bash
# Build the OpenVPN-UI container image from the Rust sources.
set -euo pipefail

ARCH=$(uname -m)
case "$ARCH" in
  armv6*)
    PLATFORM="linux/arm/v6"
    ;;
  armv7*)
    PLATFORM="linux/arm/v7"
    ;;
  aarch64*|arm64*)
    PLATFORM="linux/arm64"
    ;;
  *)
    PLATFORM="linux/amd64"
    ;;
esac

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
IMAGE_NAME="${IMAGE_NAME:-local/openvpn-ui}"
RUST_IMAGE="${RUST_IMAGE:-rust:1-alpine}"
RUNTIME_IMAGE="${RUNTIME_IMAGE:-alpine}"

start_time=$(date +%s)

printf "\033[1;34mBuilding OpenVPN-UI for\033[0m %s (%s)\n" "$ARCH" "$PLATFORM"
printf "  \033[1;34mBuilder image:\033[0m %s\n  \033[1;34mRuntime image:\033[0m %s\n" "$RUST_IMAGE" "$RUNTIME_IMAGE"

docker build \
  --progress=plain \
  --platform "$PLATFORM" \
  --build-arg "RUST_IMAGE=$RUST_IMAGE" \
  --build-arg "RUNTIME_IMAGE=$RUNTIME_IMAGE" \
  -f "$SCRIPT_DIR/Dockerfile" \
  -t "$IMAGE_NAME" \
  "$REPO_ROOT"

end_time=$(date +%s)
execution_time=$((end_time - start_time))
minutes=$((execution_time / 60))
seconds=$((execution_time % 60))

printf "\033[1;34mAll done.\033[0m\n"
printf "\033[1;34mImage:\033[0m %s\n" "$IMAGE_NAME"
printf "\033[1;34mExecution time: %02d:%02d\033[0m (%d sec)\n" "$minutes" "$seconds" "$execution_time"
