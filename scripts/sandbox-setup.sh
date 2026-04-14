#!/usr/bin/env bash
set -euo pipefail

IMAGE_NAME="openclaw-sandbox:bookworm-slim"

# Defaults to UID 501 (macOS). Override for Linux:
#   SANDBOX_UID=1000 SANDBOX_GID=1000 scripts/sandbox-setup.sh
docker build \
  ${SANDBOX_UID:+--build-arg SANDBOX_UID="${SANDBOX_UID}"} \
  ${SANDBOX_GID:+--build-arg SANDBOX_GID="${SANDBOX_GID}"} \
  -t "${IMAGE_NAME}" -f Dockerfile.sandbox .
echo "Built ${IMAGE_NAME}"
