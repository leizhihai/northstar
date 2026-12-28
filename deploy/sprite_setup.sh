#!/usr/bin/env bash
# Reference startup script for running Northstar inside a Fly.io Sprite (Sprites 2).
# Review and replace placeholders before running. Never paste API tokens into this file.
set -euo pipefail

export HOST="${HOST:-0.0.0.0}"
export PORT="${PORT:-8080}"
export NORTHSTAR_DATA_DIR="${NORTHSTAR_DATA_DIR:-./data}"
export NORTHSTAR_CONNECTOR_MODE="${NORTHSTAR_CONNECTOR_MODE:-live}"
export SPRITES_GENERATION="${SPRITES_GENERATION:-v2}"
# Sprites 2: http://sprite.internal/v1/gateway
# Sprites 1: https://api.sprites.dev/v1/gateway
export SPRITES_GATEWAY_BASE="${SPRITES_GATEWAY_BASE:-http://sprite.internal/v1/gateway}"

# Non-secret configuration identifiers only:
: "${SPRITES_GITHUB_CONNECTION_ID:?Set SPRITES_GITHUB_CONNECTION_ID from your Sprites Connectors dashboard}"
: "${NORTHSTAR_DEFAULT_REPO:?Set NORTHSTAR_DEFAULT_REPO as owner/repo}"

echo "Starting Northstar in mode=${NORTHSTAR_CONNECTOR_MODE} (zero tokens in env)..."
exec python3 app.py
