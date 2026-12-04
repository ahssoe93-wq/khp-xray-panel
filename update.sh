#!/usr/bin/env bash
# KHP Xray Panel — updater (v1)
#
# Pulls the latest panel code and restarts the panel + agent only.
# Xray is deliberately NOT restarted: existing keys keep working
# across panel updates (Xray only restarts when its own config
# changes, which the agent handles).
#
# Usage: bash update.sh   (as root, on the panel server)
# Idempotent: safe to re-run.

set -euo pipefail

INSTALL_DIR="/opt/khp-xray-panel"

if [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: update.sh must run as root." >&2
    exit 1
fi

if [ ! -d "${INSTALL_DIR}/.git" ]; then
    echo "ERROR: ${INSTALL_DIR} is not a git checkout. Run install.sh first." >&2
    exit 1
fi

echo "[khp-update] Pulling latest code..."
git -C "$INSTALL_DIR" pull --ff-only

echo "[khp-update] Installing Python dependencies..."
"${INSTALL_DIR}/.venv/bin/pip" install --quiet -r "${INSTALL_DIR}/requirements.txt"

echo "[khp-update] Reloading systemd and restarting panel + agent (Xray untouched)..."
systemctl daemon-reload
systemctl restart khp-xray-panel.service
systemctl restart khp-xray-agent.service

echo "[khp-update] Done. Panel and agent restarted; Xray (and all keys) kept running."
systemctl --no-pager status khp-xray-panel.service khp-xray-agent.service --lines=0 || true
