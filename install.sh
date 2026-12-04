#!/usr/bin/env bash
# KHP Xray Panel — installer (v1)
#
# Installs the panel on Ubuntu/Debian, as root. Idempotent: safe to
# re-run; re-running pulls the latest repo code and restarts services.
#
# Usage:
#   DOMAIN=<panel domain or empty> PANEL_PORT=<port, default 8080> \
#   MODE=<test|prod, default prod> AGENT_PORT=<port, default 2054> \
#   bash install.sh
#
#   DOMAIN empty  -> panel served directly on http://<server-ip>:PANEL_PORT
#   DOMAIN given  -> Caddy reverse-proxies it with automatic HTTPS,
#                    but only when port 443 is free at install time.
#
# Ports (Xray inbounds):
#   test: Outline 1180, VLESS TLS 2443, VLESS WS 28443, Trojan 2444,
#         VLESS XHTTP CDN 28080, VLESS WS CDN 28081. No Caddy.
#   prod: Outline 1080, VLESS TLS 443, VLESS WS 8443, Trojan 443,
#         VLESS XHTTP CDN 2087, VLESS WS CDN 2083.
#
# CDN ports must be Cloudflare HTTPS ports (443, 2053, 2083, 2087, 2096,
# 8443): the client connects to the CDN domain on one of these and
# Cloudflare forwards to the origin on the SAME port. 8080/8081 do not
# work — 8081 is not a Cloudflare-proxied port at all, 8080 is HTTP-only,
# and 8080 also collides with the panel's own port (PANEL_PORT). 2087
# matches the user's working MK XHTTP CDN port.
#
# Prod port note: Trojan and VLESS TLS both want port 443 in prod, and
# only one process can listen on a port. So in prod, Trojan does NOT
# listen on 443 directly. Instead the VLESS TLS inbound on 443 carries
# an Xray "fallbacks" entry pointing at a Trojan inbound that listens
# only on 127.0.0.1:12444 (not reachable from outside). Xray inspects
# the incoming TLS handshake: VLESS traffic is handled by the VLESS
# inbound, anything else (Trojan) falls through to the local Trojan
# inbound. One public port, two protocols. In test mode the ports do
# not collide, so Trojan simply listens on 2444 and no fallback is used.
#
# Secrets are never written by this script: admin password, Telegram
# bot token and agent tokens are created by the first-run setup wizard
# and stored in config.local.json (0600) + secret.key, never in the repo.

set -euo pipefail

# ---------------------------------------------------------------- config
DOMAIN="${DOMAIN:-}"
PANEL_PORT="${PANEL_PORT:-8080}"
MODE="${MODE:-prod}"
AGENT_PORT="${AGENT_PORT:-2054}"

REPO_URL="https://github.com/ahssoe93-wq/khp-xray-panel.git"
INSTALL_DIR="/opt/khp-xray-panel"
XRAY_VERSION="v26.11.9"
XRAY_ZIP_URL="https://github.com/XTLS/Xray-core/releases/download/${XRAY_VERSION}/Xray-linux-64.zip"
ENV_FILE="${INSTALL_DIR}/.env"

if [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: install.sh must run as root." >&2
    exit 1
fi

case "$MODE" in
    test|prod) ;;
    *) echo "ERROR: MODE must be 'test' or 'prod' (got '$MODE')." >&2; exit 1 ;;
esac

# Port set for this mode.
if [ "$MODE" = "test" ]; then
    XRAY_OUTLINE_PORT=1180
    XRAY_VLESS_TLS_PORT=2443
    XRAY_VLESS_WS_PORT=28443
    XRAY_TROJAN_PORT=2444
    XRAY_TROJAN_INTERNAL_PORT=2444   # same: no fallback in test mode
    XRAY_CDN_XHTTP_PORT=28080
    XRAY_CDN_WS_PORT=28081
else
    XRAY_OUTLINE_PORT=1080
    XRAY_VLESS_TLS_PORT=443
    XRAY_VLESS_WS_PORT=8443
    XRAY_TROJAN_PORT=443            # public port, shared via fallback
    XRAY_TROJAN_INTERNAL_PORT=12444 # Trojan really listens here, localhost only
    XRAY_CDN_XHTTP_PORT=2087
    XRAY_CDN_WS_PORT=2083
fi

log() { echo "[khp-install] $*"; }

# ------------------------------------------------------------ packages
log "Updating apt and installing base packages..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y --no-install-recommends \
    python3 python3-venv python3-pip git curl unzip ca-certificates \
    iproute2 procps sudo

# ---------------------------------------------------------------- Xray
# Download the official Xray core release. Re-download is harmless:
# the same version overwrites the same files.
if [ ! -x /usr/local/bin/xray ] || ! /usr/local/bin/xray version 2>/dev/null | grep -q "${XRAY_VERSION#v}"; then
    log "Downloading Xray core ${XRAY_VERSION}..."
    mkdir -p /usr/local/bin /usr/local/etc/xray /var/log/khp-xray
    TMP_ZIP="$(mktemp /tmp/xray-XXXXXX.zip)"
    trap 'rm -f "$TMP_ZIP"' EXIT
    curl -fL -o "$TMP_ZIP" "$XRAY_ZIP_URL"
    TMP_DIR="$(mktemp -d /tmp/xray-extract-XXXXXX)"
    unzip -o -q "$TMP_ZIP" -d "$TMP_DIR"
    install -m 0755 "$TMP_DIR/xray" /usr/local/bin/xray
    install -m 0644 "$TMP_DIR/geoip.dat" /usr/local/etc/xray/geoip.dat
    install -m 0644 "$TMP_DIR/geosite.dat" /usr/local/etc/xray/geosite.dat
    rm -rf "$TMP_DIR" "$TMP_ZIP"
    trap - EXIT
    log "Xray installed: $(/usr/local/bin/xray version | head -n 1)"
else
    log "Xray ${XRAY_VERSION} already installed, skipping download."
    mkdir -p /usr/local/etc/xray /var/log/khp-xray
fi

# Xray's default asset lookup is the binary's directory: keep
# geoip.dat/geosite.dat beside /usr/local/bin/xray too. Without them,
# `xray run -test` fails on any config with a geoip rule (the panel
# always adds geoip:private) and no key ever reaches Xray — seen live
# on SG-GIFT 2026-12-05. (The panel agent also falls back to
# /usr/local/etc/xray, but a copy beside the binary makes every Xray
# invocation work, including manual ones and the systemd unit.)
for _dat in geoip.dat geosite.dat; do
    if [ -f "/usr/local/etc/xray/$_dat" ]; then
        cp -f "/usr/local/etc/xray/$_dat" "/usr/local/bin/$_dat"
    fi
done

# ------------------------------------------------------- repo checkout
if [ -d "${INSTALL_DIR}/.git" ]; then
    log "Updating repo in ${INSTALL_DIR}..."
    git -C "$INSTALL_DIR" pull --ff-only
elif [ -d "$INSTALL_DIR" ]; then
    # Directory exists but is not a git checkout (e.g. a previous
    # partial run): back it up rather than deleting user data, then clone.
    BACKUP_DIR="${INSTALL_DIR}.bak.$(date +%Y%m%d%H%M%S)"
    log "WARNING: ${INSTALL_DIR} exists without .git; moving it to ${BACKUP_DIR}"
    mv "$INSTALL_DIR" "$BACKUP_DIR"
    git clone "$REPO_URL" "$INSTALL_DIR"
else
    log "Cloning repo to ${INSTALL_DIR}..."
    git clone "$REPO_URL" "$INSTALL_DIR"
fi

# ------------------------------------------------------------- env file
# Written once, then only the managed keys are refreshed on re-runs,
# so anything the wizard or operator added by hand is preserved.
mkdir -p "$INSTALL_DIR/backups"
set_env_key() { # set_env_key KEY VALUE FILE
    local key="$1" value="$2" file="$3"
    if grep -q "^${key}=" "$file" 2>/dev/null; then
        sed -i "s|^${key}=.*|${key}=${value}|" "$file"
    else
        printf '%s=%s\n' "$key" "$value" >> "$file"
    fi
}
if [ ! -f "$ENV_FILE" ]; then
    : > "$ENV_FILE"
    chmod 0600 "$ENV_FILE"
fi
set_env_key KHP_XRAY_MODE "$MODE" "$ENV_FILE"
set_env_key PANEL_PORT "$PANEL_PORT" "$ENV_FILE"
set_env_key AGENT_PORT "$AGENT_PORT" "$ENV_FILE"
set_env_key XRAY_OUTLINE_PORT "$XRAY_OUTLINE_PORT" "$ENV_FILE"
set_env_key XRAY_VLESS_TLS_PORT "$XRAY_VLESS_TLS_PORT" "$ENV_FILE"
set_env_key XRAY_VLESS_WS_PORT "$XRAY_VLESS_WS_PORT" "$ENV_FILE"
set_env_key XRAY_TROJAN_PORT "$XRAY_TROJAN_PORT" "$ENV_FILE"
set_env_key XRAY_TROJAN_INTERNAL_PORT "$XRAY_TROJAN_INTERNAL_PORT" "$ENV_FILE"
set_env_key XRAY_CDN_XHTTP_PORT "$XRAY_CDN_XHTTP_PORT" "$ENV_FILE"
set_env_key XRAY_CDN_WS_PORT "$XRAY_CDN_WS_PORT" "$ENV_FILE"

# ------------------------------------------------------- Python venv
log "Setting up Python virtualenv..."
if [ ! -x "${INSTALL_DIR}/.venv/bin/python" ]; then
    python3 -m venv "${INSTALL_DIR}/.venv"
fi
"${INSTALL_DIR}/.venv/bin/pip" install --quiet --upgrade pip
"${INSTALL_DIR}/.venv/bin/pip" install --quiet -r "${INSTALL_DIR}/requirements.txt"

# ------------------------------------------- initial Xray config (once)
# The panel/agent rewrites this file whenever keys change; the installer
# only seeds a valid starting config so Xray can start on first boot.
# Existing configs are never overwritten.
if [ ! -f /usr/local/etc/xray/config.json ]; then
    log "Writing initial Xray config (no keys yet)..."
    if [ "$MODE" = "prod" ]; then
        # Prod: VLESS TLS on 443 with a fallback to the local Trojan
        # inbound (see the port note at the top of this script).
        cat > /usr/local/etc/xray/config.json <<EOF
{
  "log": {
    "loglevel": "warning",
    "access": "/var/log/khp-xray/access.log",
    "error": "/var/log/khp-xray/error.log"
  },
  "api": { "tag": "api", "services": ["StatsService"] },
  "stats": {},
  "policy": {
    "levels": { "0": { "statsUserUplink": true, "statsUserDownlink": true, "statsUserOnline": true } },
    "system": { "statsInboundUplink": true, "statsInboundDownlink": true }
  },
  "inbounds": [
    {
      "tag": "outline",
      "port": ${XRAY_OUTLINE_PORT},
      "protocol": "shadowsocks",
      "settings": { "method": "chacha20-ietf-poly1305", "clients": [], "network": "tcp,udp" }
    },
    {
      "tag": "vless-tls",
      "port": ${XRAY_VLESS_TLS_PORT},
      "protocol": "vless",
      "settings": { "clients": [], "decryption": "none", "fallbacks": [ { "dest": ${XRAY_TROJAN_INTERNAL_PORT} } ] },
      "streamSettings": { "network": "tcp", "security": "tls", "tlsSettings": { "certificates": [ { "certificateFile": "/usr/local/etc/xray/cert.pem", "keyFile": "/usr/local/etc/xray/key.pem" } ] } }
    },
    {
      "tag": "vless-ws",
      "port": ${XRAY_VLESS_WS_PORT},
      "protocol": "vless",
      "settings": { "clients": [], "decryption": "none" },
      "streamSettings": { "network": "ws", "wsSettings": { "path": "/khp" } }
    },
    {
      "tag": "trojan",
      "listen": "127.0.0.1",
      "port": ${XRAY_TROJAN_INTERNAL_PORT},
      "protocol": "trojan",
      "settings": { "clients": [] },
      "streamSettings": { "network": "tcp", "security": "tls", "tlsSettings": { "certificates": [ { "certificateFile": "/usr/local/etc/xray/cert.pem", "keyFile": "/usr/local/etc/xray/key.pem" } ] } }
    },
    {
      "tag": "vless-cdn-ws",
      "port": ${XRAY_CDN_WS_PORT},
      "protocol": "vless",
      "settings": { "clients": [], "decryption": "none" },
      "streamSettings": { "network": "ws", "wsSettings": { "path": "/khp" } }
    },
    {
      "tag": "vless-cdn-xhttp",
      "port": ${XRAY_CDN_XHTTP_PORT},
      "protocol": "vless",
      "settings": { "clients": [], "decryption": "none" },
      "streamSettings": { "network": "xhttp", "xhttpSettings": { "path": "/khp" } }
    },
    {
      "tag": "api",
      "listen": "127.0.0.1",
      "port": 10085,
      "protocol": "dokodemo-door",
      "settings": { "address": "127.0.0.1" }
    }
  ],
  "outbounds": [
    { "tag": "direct", "protocol": "freedom" },
    { "tag": "blocked", "protocol": "blackhole" }
  ],
  "routing": {
    "rules": [
      { "type": "field", "inboundTag": [ "api" ], "outboundTag": "api" },
      { "type": "field", "ip": [ "geoip:private" ], "outboundTag": "blocked" }
    ]
  }
}
EOF
    else
        # Test mode: every protocol on its own port, no fallback.
        cat > /usr/local/etc/xray/config.json <<EOF
{
  "log": {
    "loglevel": "warning",
    "access": "/var/log/khp-xray/access.log",
    "error": "/var/log/khp-xray/error.log"
  },
  "api": { "tag": "api", "services": ["StatsService"] },
  "stats": {},
  "policy": {
    "levels": { "0": { "statsUserUplink": true, "statsUserDownlink": true, "statsUserOnline": true } },
    "system": { "statsInboundUplink": true, "statsInboundDownlink": true }
  },
  "inbounds": [
    {
      "tag": "outline",
      "port": ${XRAY_OUTLINE_PORT},
      "protocol": "shadowsocks",
      "settings": { "method": "chacha20-ietf-poly1305", "clients": [], "network": "tcp,udp" }
    },
    {
      "tag": "vless-tls",
      "port": ${XRAY_VLESS_TLS_PORT},
      "protocol": "vless",
      "settings": { "clients": [], "decryption": "none" },
      "streamSettings": { "network": "tcp", "security": "tls", "tlsSettings": { "certificates": [ { "certificateFile": "/usr/local/etc/xray/cert.pem", "keyFile": "/usr/local/etc/xray/key.pem" } ] } }
    },
    {
      "tag": "vless-ws",
      "port": ${XRAY_VLESS_WS_PORT},
      "protocol": "vless",
      "settings": { "clients": [], "decryption": "none" },
      "streamSettings": { "network": "ws", "wsSettings": { "path": "/khp" } }
    },
    {
      "tag": "trojan",
      "port": ${XRAY_TROJAN_PORT},
      "protocol": "trojan",
      "settings": { "clients": [] },
      "streamSettings": { "network": "tcp", "security": "tls", "tlsSettings": { "certificates": [ { "certificateFile": "/usr/local/etc/xray/cert.pem", "keyFile": "/usr/local/etc/xray/key.pem" } ] } }
    },
    {
      "tag": "vless-cdn-ws",
      "port": ${XRAY_CDN_WS_PORT},
      "protocol": "vless",
      "settings": { "clients": [], "decryption": "none" },
      "streamSettings": { "network": "ws", "wsSettings": { "path": "/khp" } }
    },
    {
      "tag": "vless-cdn-xhttp",
      "port": ${XRAY_CDN_XHTTP_PORT},
      "protocol": "vless",
      "settings": { "clients": [], "decryption": "none" },
      "streamSettings": { "network": "xhttp", "xhttpSettings": { "path": "/khp" } }
    },
    {
      "tag": "api",
      "listen": "127.0.0.1",
      "port": 10085,
      "protocol": "dokodemo-door",
      "settings": { "address": "127.0.0.1" }
    }
  ],
  "outbounds": [
    { "tag": "direct", "protocol": "freedom" },
    { "tag": "blocked", "protocol": "blackhole" }
  ],
  "routing": {
    "rules": [
      { "type": "field", "inboundTag": [ "api" ], "outboundTag": "api" },
      { "type": "field", "ip": [ "geoip:private" ], "outboundTag": "blocked" }
    ]
  }
}
EOF
    fi
    chmod 0644 /usr/local/etc/xray/config.json
else
    log "Existing Xray config found, leaving it untouched."
fi

# Self-signed cert for the TLS inbounds, created once. In production the
# panel domain cert (via Caddy) replaces this path when configured.
if [ ! -f /usr/local/etc/xray/cert.pem ]; then
    if command -v openssl >/dev/null 2>&1; then
        openssl req -x509 -newkey rsa:2048 -nodes \
            -keyout /usr/local/etc/xray/key.pem \
            -out /usr/local/etc/xray/cert.pem -days 3650 \
            -subj "/CN=localhost" >/dev/null 2>&1
        chmod 0600 /usr/local/etc/xray/key.pem
        chmod 0644 /usr/local/etc/xray/cert.pem
        log "Self-signed TLS cert created for Xray TLS inbounds."
    else
        log "WARNING: openssl not found; TLS inbounds need cert.pem/key.pem before Xray can start."
    fi
fi

# ------------------------------------------------- panel bind host
# Caddy (when installed) is the public front door and the panel only
# needs localhost. Without Caddy the panel must listen on all
# interfaces, or the promised http://<server-ip>:PANEL_PORT URL is
# unreachable from outside (ERR_CONNECTION_REFUSED — seen live on
# SG-GIFT: gunicorn on 127.0.0.1:8080, local curl 302, browser refused).
# Caddy is installed only in prod, with a domain, when port 443 is
# free — so test mode, and prod without a domain / with 443 busy,
# both bind 0.0.0.0. The agent is NOT affected: it stays localhost-only.
PANEL_BIND_HOST="0.0.0.0"
if [ "$MODE" = "prod" ] && [ -n "$DOMAIN" ]; then
    if ! ss -ltn 2>/dev/null | grep -qE '[:.]443\s'; then
        PANEL_BIND_HOST="127.0.0.1"
    fi
fi

# ------------------------------------------------------------- services
log "Installing systemd services..."
chown -R www-data:www-data "$INSTALL_DIR"
chmod 0600 "$ENV_FILE"
# Sudoers for the in-panel Update button: the panel runs as www-data
# but update.sh needs root (git pull is fine as www-data; systemctl
# restarts are not). Only these exact commands are allowed, no password.
# The file is validated with visudo before install — a broken sudoers
# file would break sudo for everyone, so a failed check aborts it.
SUDOERS_TMP="$(mktemp /tmp/khp-sudoers-XXXXXX)"
cat > "$SUDOERS_TMP" <<'SUDOERS'
# KHP Xray Panel: let the panel (www-data) run its own updater.
www-data ALL=(root) NOPASSWD: /bin/bash /opt/khp-xray-panel/update.sh, /bin/systemctl daemon-reload, /bin/systemctl restart khp-xray-panel.service, /bin/systemctl restart khp-xray-agent.service
SUDOERS
if visudo -c -f "$SUDOERS_TMP" >/dev/null 2>&1; then
    install -m 0440 "$SUDOERS_TMP" /etc/sudoers.d/khp-xray-panel-update
    log "Sudoers rule installed for in-panel updates."
else
    log "WARNING: sudoers validation failed; in-panel Update will not work (run update.sh as root instead)."
fi
rm -f "$SUDOERS_TMP"
# Data files the panel writes must stay writable by www-data even after
# a re-run that re-chowns the tree (config.local.json / secret.key are
# created by the wizard with 0600, owned by www-data).
install -m 0644 "${INSTALL_DIR}/xray.service" /etc/systemd/system/xray.service
# The panel service carries a PANEL_BIND_HOST_PLACEHOLDER (see the
# bind-host note above); substitute it the same way the Caddyfile is
# templated below, so re-running the installer also refreshes the bind.
PANEL_SERVICE_TMP="$(mktemp /tmp/khp-panel-service-XXXXXX)"
sed -e "s/PANEL_BIND_HOST_PLACEHOLDER/${PANEL_BIND_HOST}/g" \
    "${INSTALL_DIR}/khp-xray-panel.service" > "$PANEL_SERVICE_TMP"
install -m 0644 "$PANEL_SERVICE_TMP" /etc/systemd/system/khp-xray-panel.service
rm -f "$PANEL_SERVICE_TMP"
install -m 0644 "${INSTALL_DIR}/khp-xray-agent.service" /etc/systemd/system/khp-xray-agent.service
systemctl daemon-reload
systemctl enable xray.service khp-xray-panel.service khp-xray-agent.service >/dev/null
systemctl restart xray.service
systemctl restart khp-xray-panel.service
systemctl restart khp-xray-agent.service

# ---------------------------------------------------------------- Caddy
# Only in prod, only with a domain, only when 443 is free. In test mode
# Caddy is always skipped.
PANEL_URL=""
if [ "$MODE" = "prod" ] && [ -n "$DOMAIN" ]; then
    # PANEL_BIND_HOST is 127.0.0.1 exactly when Caddy can be installed
    # (prod + domain + port 443 free; see the bind-host note above).
    if [ "$PANEL_BIND_HOST" != "127.0.0.1" ]; then
        log "WARNING: port 443 is already in use — skipping Caddy. Panel will be direct on port ${PANEL_PORT}."
        PANEL_URL=""
    else
        log "Installing Caddy (official repo) for ${DOMAIN}..."
        if [ ! -x /usr/bin/caddy ]; then
            apt-get install -y --no-install-recommends debian-keyring debian-archive-keyring apt-transport-https
            curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
            curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' | tee /etc/apt/sources.list.d/caddy-stable.list >/dev/null
            apt-get update -y
            apt-get install -y caddy
        fi
        mkdir -p /etc/caddy
        sed -e "s/DOMAIN_PLACEHOLDER/${DOMAIN}/g" \
            -e "s/PANEL_PORT_PLACEHOLDER/${PANEL_PORT}/g" \
            "${INSTALL_DIR}/Caddyfile" > /etc/caddy/Caddyfile
        chmod 0644 /etc/caddy/Caddyfile
        systemctl enable caddy >/dev/null 2>&1 || true
        systemctl reload-or-restart caddy
        PANEL_URL="https://${DOMAIN}"
    fi
fi

if [ -z "$PANEL_URL" ]; then
    SERVER_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
    SERVER_IP="${SERVER_IP:-localhost}"
    PANEL_URL="http://${SERVER_IP}:${PANEL_PORT}"
fi

# ------------------------------------------------------------- done
echo
echo "KHP Xray Panel installed (mode: ${MODE})."
echo "Panel URL: ${PANEL_URL}"
echo
echo "Next steps:"
echo "  1. Open ${PANEL_URL} in your browser."
echo "  2. Finish the setup wizard: set the admin password"
echo "     (and, optionally, the domain, Telegram bot token and backup hour)."
echo "  3. Add your servers and create your first key."
echo
echo "Useful commands:"
echo "  systemctl status khp-xray-panel khp-xray-agent xray"
echo "  bash ${INSTALL_DIR}/update.sh        # update the panel (keys keep working)"
