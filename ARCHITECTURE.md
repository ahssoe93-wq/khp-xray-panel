# KHP Xray Panel — v1 architecture (read this first)

## Stack
Python 3 + Flask + SQLite + gunicorn, systemd services, Caddy for HTTPS
(optional). Xray core v26.11.9 (official release). Same house style as the
KHP Family Panel. Branding is "KHP" ONLY — never the owner's real name
anywhere (code, UI, docs, repo).

## Layout (file ownership — do not write another owner's files)
- `app.py` — Flask panel app, entry point (owner: backend)
- `khp_xray/db.py` — SQLite schema + helpers (backend)
- `khp_xray/auth.py` — login, roles, password hashing (backend)
- `khp_xray/xray.py` — Xray config builder, Xray control, stats gRPC
  client (backend). Stats proto reference: `khp_xray/xray_stats.proto`
- `khp_xray/agent.py` — node agent mode (Flask app on each node) (backend)
- `khp_xray/agent_client.py` — panel -> agent HTTP client (backend)
- `khp_xray/links.py` — ss://, vless://, trojan:// link builders (links)
- `khp_xray/geo.py` — torrent/country routing rules, CDN setup + verify (links)
- `khp_xray/backup.py` — backup zip + Telegram send + restore (installer)
- `khp_xray/importers.py` — 3X-UI + Marzban .db importers (installer)
- `templates/`, `static/` — UI (frontend)
- `install.sh`, `update.sh`, `khp-xray-panel.service`,
  `khp-xray-agent.service`, `xray.service`, `Caddyfile` (installer)

## Two modes, one codebase
- **Panel mode** (`app.py`): central web UI + central SQLite DB. Talks to
  agents over HTTPS. Also runs an agent for its own local Xray.
- **Agent mode** (`app.py --agent`): small Flask API on a node server. It
  owns the local Xray: writes config, restarts Xray, reports stats.
- A single-server install runs panel + agent on the same box.

## Agent API (node, default 127.0.0.1:2054; header X-KHP-Agent-Token)
- `GET /node/health` -> {ok:true}
- `GET /node/status` -> {ok, xray_running, xray_version, uptime_s}
- `POST /node/apply` body {config:{...full xray config...}} -> writes
  /usr/local/etc/xray/config.json, restarts xray, {ok, xray_running}
- `POST /node/stats` body {reset:false} -> {ok, users:[{email, uplink,
  downlink, ips:[{ip,last_seen}]}]} — from Xray StatsService
  GetUsersStats(include_traffic=true). NEVER reset counters on read.
- `GET /node/state` -> {ok, data:"<base64 of node state JSON>"} (for backup)
- `POST /node/restore` body {data:"<base64>"} -> restore, restart xray

## Panel API (Flask, session auth; JSON under /api/)
- /login, /logout, /api/me
- /api/servers (GET/POST), /api/servers/<id> (PUT/DELETE),
  /api/servers/<id>/test (POST -> reachability + xray status)
- /api/keys (GET list, POST create), /api/keys/<id> (GET/PUT/DELETE),
  /api/keys/<id>/renew, /api/keys/<id>/swap, /api/keys/<id>/toggle
- /api/keys/<id>/links?server=<label> (GET -> {outline, vless_tls,
  vless_ws, trojan, cdn_ws, cdn_xhttp} — read from stored values, never
  guess a host)
- /api/subscription/<token> (GET -> plain-text list of all links for
  that key across its servers)
- /api/overview (GET -> totals: keys, online, used, expiring, down)
- /api/settings (GET/PUT): torrent_block, block_countries[], myanmar_only,
  cdn_domain, backup settings, update check
- /api/backup (POST -> build zip + send to Telegram), /api/restore
  (POST upload), /api/import (POST upload .db -> preview + confirm)
- /api/update-check (GET -> {current, latest, update_available})
- /api/version (GET -> {version})

## Data model (central DB)
- users(id, username, password_hash, role[admin|reseller|viewer],
  owner_tag, created_at)
- servers(id, label, country[SG|JP|TH|...], host, agent_port, agent_token
  (Fernet-encrypted), share_host_outline, share_host_vless,
  share_host_trojan, cdn_domain, enabled, created_at)
- keys(id, name, owner_id, protocols[outline|vless|trojan], password,
  uuid, gb_limit_bytes, expiry_ms, servers_json [server ids],
  enabled, created_at, updated_at)
- usage(key_id, server_id, uplink, downlink, updated_at) — cumulative
  totals per key per server; panel polls agents every 60s and adds
  DELTAS (new-old; if new < old, delta = new, i.e. Xray restarted).
  Key used_total = SUM over servers. Over limit or expired or disabled
  -> the key is EXCLUDED from the pushed Xray config (that is how a key
  is disabled; Xray has no per-client disable flag).
- settings(key, value_json) — single-row settings incl. torrent_block,
  block_countries, myanmar_only, cdn_domain, backup config, version.

## Xray config (built by khp_xray/xray.py from agent-local key state)
- Inbounds (TEST ports — Gift servers already run 3X-UI on 1080/443/
  1082/8443; PRODUCTION ports in brackets):
  - Outline Shadowsocks: 1180 [1080], chacha20-ietf-poly1305,
    clients [{password, email}]
  - VLESS TLS: 2443 [443], tls cert (self-signed for test; panel domain
    cert in production), clients [{id: uuid, email, flow:""}]
  - VLESS WS: 28443 [8443], ws path /<random8>, clients same uuids
  - Trojan: 2444 [443 via fallback], clients [{password, email}]
    (prod: VLESS TLS 443 carries fallbacks dest 12444; Trojan really
    listens only on 127.0.0.1:12444. Fallbacks live in the VLESS
    *settings* — in streamSettings they are silently ignored.)
  - VLESS WS CDN: 2083 [2083], ws path /<random8>, NO tls by default
    (Cloudflare terminates TLS); with tls_cert_file set (Cloudflare
    Origin Certificate) it serves TLS with that cert (Full-strict)
  - VLESS XHTTP CDN: 2087 [2087], xhttp path /<random8>, NO tls by
    default, TLS with the origin cert when tls_cert_file is set
    (CDN ports MUST be Cloudflare HTTPS ports — 443, 2053, 2083, 2087,
    2096, 8443 — because Cloudflare forwards to the origin on the same
    port the client used. 2087 matches the working MK XHTTP CDN port.)
- Outbounds: direct (freedom), blocked (blackhole)
- Routing (in order): api inbound -> api outbound (FIRST — the
  geoip:private rule would otherwise block the stats API, whose
  destination is 127.0.0.1); geoip:private -> blocked; protocol
  bittorrent -> blocked (only when torrent_block ON); source geoip
  blocklist -> blocked; myanmar_only: geoip:mm -> direct, then
  everything else -> blocked (only when myanmar_only ON). No final
  rule: unmatched traffic goes to the first outbound (direct) by
  default — a field rule with no selector is rejected by Xray.
- API: stats + api on 127.0.0.1:10085; stats enabled
- Log: access /var/log/khp-xray/access.log (ON by default), error log
- DNS: default. geoip.dat + geosite.dat ship with the Xray release.

## Link rules (NEVER break these)
- Outline: ss://base64(method:password)@SHARE_HOST:PORT?type=tcp#Outline-<name>-<GB>GB-<days>D
  Base64-encode ONLY 'method:password'; host:port stays PLAIN TEXT.
  Panel base64 has NO '=' padding; copy the generated value as-is.
- VLESS: vless://uuid@SHARE_HOST:PORT?encryption=none&security=tls&
  sni=PANEL_DOMAIN&type=tcp#VLESS-<name> ; WS adds &type=ws&
  path=%2F<path>&host=PANEL_DOMAIN. Custom share address goes ONLY in
  the @host; SNI + Host stay the ORIGINAL panel domain.
- Trojan: trojan://password@SHARE_HOST:PORT?security=tls&
  sni=PANEL_DOMAIN#Trojan-<name>
- CDN links: @host = CDN domain, sni = CDN domain (Cloudflare is the TLS
  endpoint here — the one exception to the SNI rule above).
- Test mode (self-signed cert): the direct TLS links (vless_tls,
  vless_ws, trojan) carry &allowInsecure=1. CDN links never do —
  Cloudflare serves a real certificate. Prod uses the panel domain
  cert, so no allowInsecure anywhere.
- WS/XHTTP paths are generated ONCE at setup and stored in settings;
  they are never rotated — a push that re-randomised them would break
  every WS/XHTTP link issued before.
- Read every link from the panel before claiming it is correct. Verify
  WS and XHTTP links separately.

## Install / update
- One command: bash <(curl -Ls https://raw.githubusercontent.com/
  ahssoe93-wq/khp-xray-panel/main/install.sh)
- Installs Python3, Xray core v26.11.9, Caddy (only when DOMAIN is given
  AND port 443 is free), clones repo to /opt/khp-xray-panel, venv,
  systemd services (khp-xray-panel, khp-xray-agent, xray), starts all.
- Env knobs: DOMAIN, PANEL_PORT (default 8080; Caddy reverse-proxies
  it when DOMAIN is given and 443 is free), MODE=test (Gift servers:
  alternate Xray ports above, no Caddy), AGENT_PORT (default 2054).
- Update: re-run install.sh (git pull + restart) or in-panel Update
  button; panel shows current vs latest VERSION from GitHub raw.
- Setup wizard (first run, web): admin password, domain, optional
  Telegram bot token + chat ids + backup hour. Secrets live in
  config.local.json (0600) + secret.key — NEVER in the repo.

## UI (approved sample: ~/workspace/your_files/khp-xray-panel-ui-sample.png)
Dark navy #0F172A bg, cards #1E293B, lime #84CC16 accent. Phone-first
(~390px). Header: "KHP Xray Panel" + server chip + status dot.
Stats row: Keys / Online / Used. Tabs: Outline / VLESS / Trojan.
Search bar. Key cards: name, expiry, GB bar, status. Big lime
"+ Add Key" button. Tap a key -> details, copy link, renew, swap,
disable, delete (destructive = two taps to confirm).

## Hard rules
- NEVER touch a live key in tests. Throwaway test keys only, delete
  after, verify gone.
- Test ONLY on Gift servers SG-GIFT 172.237.73.233 / JP-GIFT
  172.237.13.73. Never STH PREMIUM1/2 or any live-customer server.
- No secrets in the repo. No real name anywhere — "KHP" only.
- Keep all work files under ~/workspace/khp-xray-panel/ (durable).
