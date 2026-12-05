"""KHP Xray Panel — Flask panel app (entry point).

Panel mode (default): central web UI + central SQLite DB, talks to
agents over HTTP(S). Agent mode: `python app.py --agent`.

Setup wizard on first run (no users yet): admin password, domain,
optional Telegram bot token + chat ids + backup hour. Secrets live in
config.local.json (0600) + secret.key — never in the repo.

Run locally (test mode):
  KHP_XRAY_MODE=test KHP_XRAY_DB=./khp_xray.db \
  .venv/bin/python app.py --port 5000
"""
from __future__ import annotations

import base64
import io
import json
import os
import secrets
import shutil
import string
import threading
import time
import uuid
import zipfile
from pathlib import Path

from flask import (Flask, jsonify, redirect, render_template, request,
                   send_file, session, url_for)

from khp_xray import auth as auth_mod
from khp_xray import db as dbmod
from khp_xray import xray as xray_mod
from khp_xray.agent_client import AgentClient, AgentError

BASE_DIR = Path(__file__).resolve().parent
VERSION = (BASE_DIR / "VERSION").read_text().strip() if (BASE_DIR / "VERSION").exists() else "1.0.0"

# Poll state kept in memory: last agent poll per server.
# "online" is the set of key names with traffic/a session; "online_details"
# is the per-(key, server) list /api/online serves (name, first IP, total
# bytes, protocols, server label), sorted by name.
POLL_STATE: dict = {"servers": {}, "online": set(), "online_details": [],
                    "last_poll": 0}
_POLL_LOCK = threading.Lock()

# Update state kept in memory (background update.sh run).
UPDATE_STATE: dict = {"running": False, "started_at": None,
                      "returncode": None, "error": None, "log": None}
_UPDATE_LOCK = threading.Lock()


# ------------------------------------------------------------ local config
def local_config_path() -> Path:
    p = os.environ.get("KHP_XRAY_LOCAL_CONFIG")
    return Path(p).expanduser() if p else BASE_DIR / "config.local.json"


def load_local_config() -> dict:
    p = local_config_path()
    if p.exists():
        try:
            return json.loads(p.read_text())
        except (ValueError, OSError):
            return {}
    return {}


def save_local_config(data: dict) -> None:
    p = local_config_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, indent=2))
    os.chmod(tmp, 0o600)
    os.replace(tmp, p)
    os.chmod(p, 0o600)


def _flask_secret() -> str:
    cfg = load_local_config()
    secret = cfg.get("flask_secret")
    if not secret:
        secret = secrets.token_hex(32)
        cfg["flask_secret"] = secret
        try:
            save_local_config(cfg)
        except OSError:
            pass
    return secret


# ------------------------------------------------------------ link fallback
# links.py belongs to another builder; use it when present, else build
# the same links here from stored share hosts (never guess a host).
def build_links(key: dict, server: dict, settings: dict) -> dict:
    try:
        from khp_xray import links as links_mod
        return links_mod.build_links(
            key, server, settings,
            ports=xray_mod.ports_for(),
            tls_self_signed=(xray_mod.get_mode() == "test"))
    except Exception:
        pass
    import urllib.parse

    def _b64_nopad(raw: str) -> str:
        return base64.b64encode(raw.encode()).decode().rstrip("=")

    name = key.get("name", "")
    gb = int(key.get("gb_limit_bytes") or 0) // (1024 ** 3)
    days = ""
    expiry = int(key.get("expiry_ms") or 0)
    if expiry:
        days = str(max(0, (expiry - int(time.time() * 1000)) // 86400000))
    protos = key.get("protocols_list") or []
    domain = settings.get("domain") or settings.get("panel_domain") or ""
    out = {"outline": None, "vless_tls": None, "vless_ws": None,
           "trojan": None, "cdn_ws": None, "cdn_xhttp": None}
    ports = xray_mod.ports_for()
    # Test mode uses a self-signed cert: clients need allowInsecure=1.
    insecure = "&allowInsecure=1" if xray_mod.get_mode() == "test" else ""
    if "outline" in protos and server.get("share_host_outline") and key.get("password"):
        token = _b64_nopad(f"chacha20-ietf-poly1305:{key['password']}")
        out["outline"] = (
            f"ss://{token}@{server['share_host_outline']}:{ports['outline']}"
            f"?type=tcp#Outline-{name}-{gb}GB-{days}D")
    if "vless" in protos and key.get("uuid"):
        # Never emit an empty sni= (or host=) when no panel domain is set.
        sni = f"&sni={domain}" if domain else ""
        host_q = f"&host={domain}" if domain else ""
        if server.get("share_host_vless"):
            out["vless_tls"] = (
                f"vless://{key['uuid']}@{server['share_host_vless']}:{ports['vless_tls']}"
                f"?encryption=none&security=tls{sni}&type=tcp"
                f"&fp=chrome&alpn=h2,http/1.1{insecure}#VLESS-{name}")
            ws_path = settings.get("ws_path") or ""
            out["vless_ws"] = (
                f"vless://{key['uuid']}@{server['share_host_vless']}:{ports['vless_ws']}"
                f"?encryption=none&security=tls{sni}&type=ws"
                f"&path=%2F{ws_path}{host_q}&fp=chrome&alpn=h2,http/1.1{insecure}#VLESS-{name}")
        cdn = server.get("cdn_domain") or settings.get("cdn_domain") or ""
        if cdn:
            ws_path = settings.get("ws_path") or ""
            xhttp_path = settings.get("xhttp_path") or ""
            out["cdn_ws"] = (
                f"vless://{key['uuid']}@{cdn}:{ports['cdn_ws']}"
                f"?encryption=none&security=tls&sni={cdn}&type=ws"
                f"&path=%2F{ws_path}&host={cdn}#VLESS-{name}")
            out["cdn_xhttp"] = (
                f"vless://{key['uuid']}@{cdn}:{ports['cdn_xhttp']}"
                f"?encryption=none&security=tls&sni={cdn}&type=xhttp"
                f"&path=%2F{xhttp_path}&host={cdn}"
                f"&mode=auto&xPaddingBytes=100-1000#VLESS-{name}")
    if "trojan" in protos and server.get("share_host_trojan") and key.get("password"):
        sni = f"&sni={domain}" if domain else ""
        out["trojan"] = (
            f"trojan://{key['password']}@{server['share_host_trojan']}:{ports['trojan']}"
            f"?security=tls{sni}{insecure}#Trojan-{name}")
    return out


# ------------------------------------------------------------ app factory
def create_app(db_path=None):
    app = Flask(__name__, template_folder=str(BASE_DIR / "templates"),
                static_folder=str(BASE_DIR / "static"))
    app.config["SECRET_KEY"] = os.environ.get("KHP_XRAY_FLASK_SECRET") or _flask_secret()
    app.config["DB_PATH"] = str(db_path) if db_path else None
    app.config["JSON_SORT_KEYS"] = False

    def conn():
        return dbmod.init_db(app.config["DB_PATH"])

    def _render(template: str, fallback: dict, **ctx):
        try:
            return render_template(template, **ctx)
        except Exception:
            return jsonify(fallback)

    def _me():
        return auth_mod.current_user(conn())

    def _require_admin():
        user = _me()
        if not user:
            return None, (jsonify({"ok": False, "error": "login required"}), 401)
        if user.get("role") != "admin":
            return None, (jsonify({"ok": False, "error": "forbidden"}), 403)
        return user, None

    # ---------------------------------------------------------- push logic
    def _server_config(server: dict, c=None) -> dict:
        """The full Xray config for a server, from its active keys."""
        c = c or conn()
        settings = dbmod.get_all_settings(c)
        # Safety net for panels set up before ws/xhttp paths were stored
        # at setup: generate once, persist, never rotate afterwards.
        if not settings.get("ws_path"):
            settings["ws_path"] = xray_mod.random_path()
            dbmod.set_setting(c, "ws_path", settings["ws_path"])
        if not settings.get("xhttp_path"):
            settings["xhttp_path"] = xray_mod.random_path()
            dbmod.set_setting(c, "xhttp_path", settings["xhttp_path"])
        keys = dbmod.active_keys_for_server(c, server["id"])
        for k in keys:
            k["used_total"] = dbmod.get_used_total(c, k["id"])
        return xray_mod.build_config(keys, settings)

    def push_server(server: dict) -> dict:
        """Build the server's config and push it with a full apply
        (validate + restart). Used by Settings changes, where routing /
        TLS / paths may have changed and a restart is required."""
        config = _server_config(server)
        client = AgentClient.from_server(server, db_path=app.config["DB_PATH"])
        try:
            result = client.apply_config(config)
            out = {"ok": bool(result.get("ok")),
                   "xray_running": result.get("xray_running")}
            if result.get("error"):
                out["error"] = result["error"]
            return out
        except AgentError as exc:
            return {"ok": False, "error": str(exc)}

    def sync_server(server: dict) -> dict:
        """Push a server's config via /node/sync: the agent applies
        only the user diff over gRPC (no restart) when only users
        changed, and falls back to a full apply itself when the gRPC
        path cannot run. Key create/update/delete/renew/swap/toggle
        all flow through here — a full Xray restart on every key
        change wipes the per-user counters and cuts live connections.
        """
        config = _server_config(server)
        client = AgentClient.from_server(server, db_path=app.config["DB_PATH"])
        try:
            result = client.sync_users(config)
            out = {"ok": bool(result.get("ok")),
                   "xray_running": result.get("xray_running")}
            if result.get("error"):
                out["error"] = result["error"]
            return out
        except AgentError as exc:
            return {"ok": False, "error": str(exc)}

    def _key_needs_xray_sync(c, old: dict, new: dict) -> bool:
        """True when the Xray user set for this key could have changed.

        A GB-limit / expiry-only edit only changes panel-side
        filtering — no Xray touch is needed — UNLESS it flips the
        key's active state (e.g. renewing an expired key re-adds it,
        or a raised limit re-adds an over-limit key). Any change to
        name, password, uuid, protocols, enabled, or server set
        always needs a sync.
        """
        if old is None or new is None:
            return True
        for f in ("name", "password", "uuid", "enabled"):
            if old.get(f) != new.get(f):
                return True
        if (old.get("protocols_list") or []) != (new.get("protocols_list") or []):
            return True
        if (old.get("servers") or []) != (new.get("servers") or []):
            return True
        return (dbmod.key_is_active(c, old)
                != dbmod.key_is_active(c, new))

    def push_keys_servers(key: dict, old_key: dict | None = None) -> list:
        """Sync a key's servers after a key change (no restart when
        only users changed). When old_key is given (an edit), a
        GB-limit / expiry-only change that leaves the key's active
        state untouched skips Xray entirely.
        """
        if old_key is not None:
            c = conn()
            if not _key_needs_xray_sync(c, old_key, key):
                return []
        errors = []
        c = conn()
        for sid in (key.get("servers") or []):
            server = dbmod.get_server(c, sid)
            if server and server.get("enabled"):
                r = sync_server(server)
                if not r.get("ok"):
                    errors.append({"server": server.get("label"), "error": r.get("error", "push failed")})
        return errors

    def _key_public(key: dict, c=None):
        c = c or conn()
        d = dict(key)
        d["used_total"] = dbmod.get_used_total(c, key["id"])
        d["active"] = dbmod.key_is_active(c, key)
        # Shapes the UI expects: protocols as an array (a comma-joined
        # string is misread by the UI as a single protocol), servers as
        # an int id list (plus server_ids alias), and a subscription
        # token for /api/subscription/<token> (uuid when present, else
        # the numeric id — the subscription endpoint accepts both).
        protos = d.get("protocols_list") or [
            p.strip() for p in str(d.get("protocols") or "").split(",") if p.strip()]
        d["protocols"] = protos
        d["protocols_list"] = protos
        server_ids = [int(s) for s in (d.get("servers") or [])
                      if str(s).lstrip("-").isdigit()]
        d["servers"] = server_ids
        d["server_ids"] = server_ids
        d["subscription_token"] = d.get("uuid") or str(d["id"])
        with _POLL_LOCK:
            d["online"] = key["name"] in POLL_STATE["online"]
        return d

    def _coerce_server_ids(raw) -> list:
        """Checkbox values arrive as strings; DB/push code needs ints."""
        out = []
        for v in (raw or []):
            try:
                out.append(int(v))
            except (TypeError, ValueError):
                continue
        return out

    # ---------------------------------------------------------- poll thread
    def poll_once():
        c = conn()
        settings = dbmod.get_all_settings(c)
        servers = dbmod.list_servers(c, enabled_only=True)
        online = set()
        online_details = []
        for server in servers:
            client = AgentClient.from_server(server, db_path=app.config["DB_PATH"])
            try:
                data = client.stats()
                users = data.get("users") or []
                # Map agent email (= key name) -> totals, delta vs stored.
                by_email = {u.get("email"): u for u in users}
                for key in dbmod.list_keys(c):
                    if server["id"] not in (key.get("servers") or []):
                        continue
                    u = by_email.get(key["name"])
                    if not u:
                        continue
                    new_uplink = int(u.get("uplink") or 0)
                    new_downlink = int(u.get("downlink") or 0)
                    new_total = new_uplink + new_downlink
                    rows = dbmod.get_usage_for_key(c, key["id"])
                    old = next((r for r in rows if r["server_id"] == server["id"]), None)
                    old_uplink = old["uplink"] if old else 0
                    old_downlink = old["downlink"] if old else 0
                    # Delta rule, per direction: new-old; if new < old,
                    # delta = new (Xray restarted, counters reset).
                    # Deltas accumulate into usage_lifetime, which only
                    # ever grows — the lifetime total never drops on a
                    # restart. `usage` stays the last-seen cumulative
                    # totals, which the next poll diffs against.
                    du = (new_uplink - old_uplink
                          if new_uplink >= old_uplink else new_uplink)
                    dd = (new_downlink - old_downlink
                          if new_downlink >= old_downlink else new_downlink)
                    dbmod.upsert_usage(c, key["id"], server["id"],
                                       new_uplink, new_downlink)
                    dbmod.add_usage_delta(c, key["id"], server["id"], du, dd)
                    if u.get("ips") or new_total > 0:
                        online.add(key["name"])
                        ips = u.get("ips") or []
                        first_ip = ""
                        if ips and isinstance(ips[0], dict):
                            first_ip = ips[0].get("ip") or ""
                        online_details.append({
                            "name": key["name"],
                            "ip": first_ip,
                            "usage": new_total,
                            "protocols": key.get("protocols_list") or [],
                            "server": server.get("label") or "",
                        })
                with _POLL_LOCK:
                    POLL_STATE["servers"][server["id"]] = {"ok": True, "users": len(users)}
            except AgentError as exc:
                with _POLL_LOCK:
                    POLL_STATE["servers"][server["id"]] = {"ok": False, "error": str(exc)}
        with _POLL_LOCK:
            POLL_STATE["online"] = online
            POLL_STATE["online_details"] = sorted(
                online_details, key=lambda d: d["name"])
            POLL_STATE["last_poll"] = int(time.time())

    def _poll_loop():
        while True:
            try:
                poll_once()
            except Exception:
                pass
            time.sleep(60)

    if os.environ.get("KHP_XRAY_POLL", "1") != "0":
        t = threading.Thread(target=_poll_loop, daemon=True, name="agent-poll")
        t.start()

    # ---------------------------------------------------------- page routes
    @app.before_request
    def _setup_gate():
        if request.path.startswith(("/api/", "/static/")):
            return None
        if request.path in ("/setup", "/login", "/logout"):
            return None
        c = conn()
        if not auth_mod.is_setup_done(c):
            return redirect(url_for("setup_page"))
        if not session.get("user_id"):
            return redirect(url_for("login_page"))
        return None

    @app.get("/")
    def index():
        return _render("dashboard.html", {"ok": True, "page": "dashboard"})

    @app.get("/login")
    def login_page():
        if not auth_mod.is_setup_done(conn()):
            return redirect(url_for("setup_page"))
        return _render("login.html", {"ok": True, "page": "login"})

    @app.get("/setup")
    def setup_page():
        if auth_mod.is_setup_done(conn()):
            return redirect(url_for("login_page"))
        # First run: render the wizard. The setup form ("First-time
        # setup", admin password) lives in login.html behind
        # {% if setup_required %} — rendering settings.html here left
        # the wizard unreachable (no admin could ever be created, so
        # the page kept showing "login required" forever).
        return _render("login.html", {"ok": True, "page": "setup"},
                       setup_required=True)

    @app.get("/servers")
    def servers_page():
        return _render("server.html", {"ok": True, "page": "servers"})

    @app.get("/settings")
    def settings_page():
        return _render("settings.html", {"ok": True, "page": "settings"})

    # ---------------------------------------------------------- auth routes
    def _do_setup(data, already_status: int = 403):
        """Shared first-run wizard logic.

        Body (both field spellings accepted): admin_password (or
        password), domain, telegram_bot_token, telegram_chat_ids (or
        backup_chat_ids), backup_hour. Creates the admin user + saves
        settings. Only allowed when no admin exists yet.
        Returns (http_status, payload_dict).
        """
        c = conn()
        if auth_mod.is_setup_done(c):
            return already_status, {"ok": False, "error": "already set up"}
        username = (data.get("username") or "admin").strip()
        password = data.get("admin_password") or data.get("password") or ""
        if len(password) < 8:
            return 400, {"ok": False,
                         "error": "password must be at least 8 characters"}
        user = dbmod.create_user(c, username, auth_mod.hash_password(password), "admin")
        domain = (data.get("domain") or "").strip()
        cfg = load_local_config()
        if domain:
            cfg["domain"] = domain
        bot_token = (data.get("telegram_bot_token") or "").strip()
        if bot_token:
            cfg["telegram_bot_token"] = bot_token
        chat_ids = (data.get("telegram_chat_ids") or data.get("backup_chat_ids")
                    or data.get("chat_ids") or [])
        if isinstance(chat_ids, str):
            chat_ids = [s.strip() for s in chat_ids.split(",") if s.strip()]
        if chat_ids:
            cfg["backup_chat_ids"] = chat_ids
        if data.get("backup_hour") is not None:
            try:
                cfg["backup_hour"] = int(data.get("backup_hour"))
            except (TypeError, ValueError):
                pass
        if "agent_token" not in cfg:
            cfg["agent_token"] = secrets.token_hex(16)
        save_local_config(cfg)
        if domain:
            dbmod.set_setting(c, "domain", domain)
            dbmod.set_setting(c, "panel_domain", domain)
        # WS/XHTTP stream paths are generated ONCE here and stored: the
        # config builder falls back to a fresh random path when they are
        # empty, which would change the paths on every push and break
        # every WS/XHTTP link issued before. Never regenerate them.
        if not dbmod.get_setting(c, "ws_path"):
            dbmod.set_setting(c, "ws_path", xray_mod.random_path())
        if not dbmod.get_setting(c, "xhttp_path"):
            dbmod.set_setting(c, "xhttp_path", xray_mod.random_path())
        if bot_token:
            dbmod.set_setting(c, "telegram_bot_token", bot_token)
        if chat_ids:
            dbmod.set_setting(c, "backup_chat_ids", chat_ids)
        auth_mod.login_user(user)
        return 200, {"ok": True, "user": {"id": user["id"],
                                           "username": user["username"],
                                           "role": user["role"]}}

    @app.post("/setup")
    def setup():
        data = request.get_json(silent=True) or request.form
        # Legacy page wizard keeps its original 400 when already set up.
        status, payload = _do_setup(data, already_status=400)
        return jsonify(payload), status

    @app.post("/api/setup")
    def api_setup():
        """First-run wizard (UI calls this). 403 once an admin exists."""
        data = request.get_json(silent=True) or request.form
        status, payload = _do_setup(data, already_status=403)
        return jsonify(payload), status

    @app.post("/login")
    def login():
        data = request.get_json(silent=True) or request.form
        username = (data.get("username") or "").strip()
        password = data.get("password") or ""
        c = conn()
        user = dbmod.get_user_by_username(c, username)
        if not user or not auth_mod.verify_password(user["password_hash"], password):
            return jsonify({"ok": False, "error": "bad username or password"}), 401
        auth_mod.login_user(user)
        return jsonify({"ok": True, "user": {"id": user["id"], "username": user["username"],
                                             "role": user["role"]}})

    @app.post("/logout")
    @app.get("/logout")
    def logout():
        auth_mod.logout_user()
        if request.path.startswith("/api/"):
            return jsonify({"ok": True})
        return redirect(url_for("login_page"))

    @app.get("/api/me")
    def me():
        user = _me()
        if not user:
            return jsonify({"ok": False, "error": "login required"}), 401
        return jsonify({"ok": True, "user": {"id": user["id"], "username": user["username"],
                                             "role": user["role"], "owner_tag": user.get("owner_tag", "")}})

    # ---------------------------------------------------------- servers API
    @app.get("/api/servers")
    @auth_mod.login_required
    def list_servers_api():
        c = conn()
        out = []
        for s in dbmod.list_servers(c):
            d = dict(s)
            d.pop("agent_token", None)
            with _POLL_LOCK:
                d["last_poll"] = POLL_STATE["servers"].get(s["id"])
            out.append(d)
        return jsonify({"ok": True, "servers": out})

    @app.post("/api/servers")
    @auth_mod.login_required
    @auth_mod.role_required("admin")
    def create_server_api():
        data = request.get_json(silent=True) or {}
        if not data.get("label") or not data.get("host"):
            return jsonify({"ok": False, "error": "label and host are required"}), 400
        c = conn()
        try:
            server = dbmod.create_server(
                c, data["label"], data["host"],
                agent_port=int(data.get("agent_port") or 2054),
                agent_token=data.get("agent_token") or "",
                country=data.get("country") or "",
                share_host_outline=data.get("share_host_outline") or "",
                share_host_vless=data.get("share_host_vless") or "",
                share_host_trojan=data.get("share_host_trojan") or "",
                cdn_domain=data.get("cdn_domain") or "",
                enabled=data.get("enabled", True),
                db_path=app.config["DB_PATH"])
        except Exception as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        d = dict(server)
        d.pop("agent_token", None)
        return jsonify({"ok": True, "server": d}), 201

    @app.put("/api/servers/<int:server_id>")
    @auth_mod.login_required
    @auth_mod.role_required("admin")
    def update_server_api(server_id):
        data = request.get_json(silent=True) or {}
        c = conn()
        server = dbmod.update_server(c, server_id, db_path=app.config["DB_PATH"], **data)
        if not server:
            return jsonify({"ok": False, "error": "server not found"}), 404
        d = dict(server)
        d.pop("agent_token", None)
        return jsonify({"ok": True, "server": d})

    @app.delete("/api/servers/<int:server_id>")
    @auth_mod.login_required
    @auth_mod.role_required("admin")
    def delete_server_api(server_id):
        dbmod.delete_server(conn(), server_id)
        return jsonify({"ok": True})

    @app.post("/api/servers/<int:server_id>/test")
    @auth_mod.login_required
    def test_server_api(server_id):
        c = conn()
        server = dbmod.get_server(c, server_id)
        if not server:
            return jsonify({"ok": False, "error": "server not found"}), 404
        try:
            status = AgentClient.from_server(server, db_path=app.config["DB_PATH"]).test()
            return jsonify({"ok": True, "reachable": True, "status": status})
        except AgentError as exc:
            return jsonify({"ok": False, "reachable": False, "error": str(exc)}), 502

    # ---------------------------------------------------------- keys API
    @app.get("/api/keys")
    @auth_mod.login_required
    def list_keys_api():
        c = conn()
        user = _me()
        owner = None if user.get("role") == "admin" else user["id"]
        keys = dbmod.list_keys(c, owner_id=owner)
        return jsonify({"ok": True, "keys": [_key_public(k, c) for k in keys]})

    @app.post("/api/keys")
    @auth_mod.login_required
    def create_key_api():
        user = _me()
        if not auth_mod.can_write_keys(user.get("role")):
            return jsonify({"ok": False, "error": "forbidden"}), 403
        data = request.get_json(silent=True) or {}
        name = (data.get("name") or "").strip()
        if not name:
            return jsonify({"ok": False, "error": "name is required"}), 400
        protocols = data.get("protocols") or ["outline"]
        if isinstance(protocols, str):
            protocols = [p.strip() for p in protocols.split(",") if p.strip()]
        gb = data.get("gb_limit_bytes")
        if gb is None and data.get("gb") is not None:
            gb = int(data["gb"]) * 1024 ** 3
        expiry_ms = int(data.get("expiry_ms") or 0)
        if not expiry_ms and data.get("months"):
            # UI sends months (1/2/3); a month is 30 days here.
            expiry_ms = int(time.time() * 1000) + int(data["months"]) * 30 * 86400000
        if not expiry_ms and data.get("days"):
            expiry_ms = int(time.time() * 1000) + int(data["days"]) * 86400000
        password = data.get("password") or secrets.token_hex(11)
        key_uuid = data.get("uuid") or (str(uuid.uuid4()) if "vless" in protocols or "trojan" in protocols else "")
        c = conn()
        key = dbmod.create_key(
            c, name, user["id"], protocols, password=password, uuid=key_uuid,
            gb_limit_bytes=int(gb or 0), expiry_ms=expiry_ms,
            servers=_coerce_server_ids(data.get("servers") or data.get("server_ids") or []),
            enabled=data.get("enabled", True))
        errors = push_keys_servers(key)
        return jsonify({"ok": True, "key": _key_public(key, c), "push_errors": errors}), 201

    @app.get("/api/keys/<int:key_id>")
    @auth_mod.login_required
    def get_key_api(key_id):
        c = conn()
        key = dbmod.get_key(c, key_id)
        if not key:
            return jsonify({"ok": False, "error": "key not found"}), 404
        return jsonify({"ok": True, "key": _key_public(key, c)})

    @app.put("/api/keys/<int:key_id>")
    @auth_mod.login_required
    def update_key_api(key_id):
        user = _me()
        if not auth_mod.can_write_keys(user.get("role")):
            return jsonify({"ok": False, "error": "forbidden"}), 403
        data = request.get_json(silent=True) or {}
        c = conn()
        fields = {k: v for k, v in data.items()
                  if k in ("name", "owner_id", "protocols", "password",
                           "uuid", "gb_limit_bytes", "expiry_ms",
                           "enabled", "servers")}
        if "servers" in fields:
            fields["servers"] = _coerce_server_ids(fields["servers"])
        if "server_ids" in data:
            fields["servers"] = _coerce_server_ids(data["server_ids"])
        old_key = dbmod.get_key(c, key_id)
        if not old_key:
            return jsonify({"ok": False, "error": "key not found"}), 404
        key = dbmod.update_key(c, key_id, **fields)
        if not key:
            return jsonify({"ok": False, "error": "key not found"}), 404
        # GB-limit / expiry-only edits that leave the key's active
        # state untouched skip Xray entirely (push_keys_servers
        # decides via the old key); anything else syncs the servers.
        errors = push_keys_servers(key, old_key=old_key)
        return jsonify({"ok": True, "key": _key_public(key, c), "push_errors": errors})

    @app.delete("/api/keys/<int:key_id>")
    @auth_mod.login_required
    def delete_key_api(key_id):
        user = _me()
        if not auth_mod.can_write_keys(user.get("role")):
            return jsonify({"ok": False, "error": "forbidden"}), 403
        c = conn()
        key = dbmod.get_key(c, key_id)
        if not key:
            return jsonify({"ok": False, "error": "key not found"}), 404
        dbmod.delete_key(c, key_id)
        errors = push_keys_servers(key)
        return jsonify({"ok": True, "push_errors": errors})

    @app.post("/api/keys/<int:key_id>/renew")
    @auth_mod.login_required
    def renew_key_api(key_id):
        user = _me()
        if not auth_mod.can_write_keys(user.get("role")):
            return jsonify({"ok": False, "error": "forbidden"}), 403
        data = request.get_json(silent=True) or {}
        c = conn()
        key = dbmod.get_key(c, key_id)
        if not key:
            return jsonify({"ok": False, "error": "key not found"}), 404
        # UI sends {months}; days is also accepted. A month is 30 days.
        if data.get("months"):
            days = int(data["months"]) * 30
        else:
            days = int(data.get("days") or 30)
        base = max(int(key.get("expiry_ms") or 0), int(time.time() * 1000))
        new_key = dbmod.update_key(c, key_id, expiry_ms=base + days * 86400000)
        # Renew only changes expiry: an active key needs no Xray touch,
        # but renewing an expired key re-adds it (active state flips).
        errors = push_keys_servers(new_key, old_key=key)
        return jsonify({"ok": True, "key": _key_public(new_key, c), "push_errors": errors})

    @app.post("/api/keys/<int:key_id>/swap")
    @auth_mod.login_required
    def swap_key_api(key_id):
        user = _me()
        if not auth_mod.can_write_keys(user.get("role")):
            return jsonify({"ok": False, "error": "forbidden"}), 403
        c = conn()
        key = dbmod.get_key(c, key_id)
        if not key:
            return jsonify({"ok": False, "error": "key not found"}), 404
        new_password = secrets.token_hex(11)
        fields = {"password": new_password}
        if "vless" in (key.get("protocols_list") or []):
            fields["uuid"] = str(uuid.uuid4())
        key = dbmod.update_key(c, key_id, **fields)
        errors = push_keys_servers(key)
        return jsonify({"ok": True, "key": _key_public(key, c), "push_errors": errors})

    @app.post("/api/keys/<int:key_id>/toggle")
    @auth_mod.login_required
    def toggle_key_api(key_id):
        user = _me()
        if not auth_mod.can_write_keys(user.get("role")):
            return jsonify({"ok": False, "error": "forbidden"}), 403
        c = conn()
        key = dbmod.get_key(c, key_id)
        if not key:
            return jsonify({"ok": False, "error": "key not found"}), 404
        key = dbmod.update_key(c, key_id, enabled=not bool(key.get("enabled")))
        errors = push_keys_servers(key)
        return jsonify({"ok": True, "key": _key_public(key, c), "push_errors": errors})

    @app.get("/api/keys/<int:key_id>/links")
    @auth_mod.login_required
    def key_links_api(key_id):
        c = conn()
        key = dbmod.get_key(c, key_id)
        if not key:
            return jsonify({"ok": False, "error": "key not found"}), 404
        settings = dbmod.get_all_settings(c)
        label = request.args.get("server")
        servers = dbmod.list_servers(c)
        if label:
            servers = [s for s in servers if s["label"] == label]
        out = {}
        for s in servers:
            if s["id"] in (key.get("servers") or []):
                out[s["label"]] = build_links(key, s, settings)
        return jsonify({"ok": True, "links": out})

    @app.get("/api/subscription/<token>")
    def subscription_api(token):
        c = conn()
        key = None
        # Token is the key's uuid (or its numeric id as a fallback).
        for k in dbmod.list_keys(c):
            if k.get("uuid") and k["uuid"] == token:
                key = k
                break
        if key is None and token.isdigit():
            key = dbmod.get_key(c, int(token))
        if not key:
            return "key not found", 404, {"Content-Type": "text/plain"}
        settings = dbmod.get_all_settings(c)
        lines = []
        for s in dbmod.list_servers(c):
            if s["id"] in (key.get("servers") or []):
                for v in build_links(key, s, settings).values():
                    if v:
                        lines.append(v)
        return "\n".join(lines) + "\n", 200, {"Content-Type": "text/plain"}

    # ---------------------------------------------------------- online list
    @app.get("/api/online")
    @auth_mod.login_required
    def online_api():
        """Keys currently online, from the last agent poll.

        Returns {"ok": true, "online": [{name, ip, usage, protocols,
        server}]}, sorted by name. ip is the first reported IP (or ""),
        usage is that key's total bytes on that server, protocols is
        the key's protocol list, server is the server label.
        """
        with _POLL_LOCK:
            details = [dict(d) for d in POLL_STATE.get("online_details") or []]
        details.sort(key=lambda d: d["name"])
        return jsonify({"ok": True, "online": details})

    # ---------------------------------------------------------- overview
    @app.get("/api/overview")
    @auth_mod.login_required
    def overview_api():
        c = conn()
        keys = dbmod.list_keys(c)
        now = int(time.time() * 1000)
        expiring = sum(1 for k in keys
                       if k.get("expiry_ms") and 0 < k["expiry_ms"] - now <= 3 * 86400000)
        used = sum(dbmod.get_used_total(c, k["id"]) for k in keys)
        with _POLL_LOCK:
            down = sum(1 for v in POLL_STATE["servers"].values() if not v.get("ok"))
            online = len(POLL_STATE["online"])
        return jsonify({"ok": True, "keys": len(keys), "online": online,
                        "used": used, "expiring": expiring, "down": down})

    # ---------------------------------------------------------- settings
    @app.get("/api/settings")
    @auth_mod.login_required
    def get_settings_api():
        settings = dbmod.get_all_settings(conn())
        settings.pop("telegram_bot_token", None)
        return jsonify({"ok": True, "settings": settings})

    @app.put("/api/settings")
    @auth_mod.login_required
    @auth_mod.role_required("admin")
    def put_settings_api():
        data = request.get_json(silent=True) or {}
        c = conn()
        for k, v in data.items():
            if k in ("torrent_block", "block_countries", "myanmar_only",
                     "cdn_domain", "domain", "panel_domain", "backup_hour",
                     "backup_chat_ids", "ws_path", "xhttp_path",
                     "tls_cert_file", "tls_key_file",
                     "telegram_bot_token"):
                dbmod.set_setting(c, k, v)
            elif k == "backup_bot_token":
                # UI field name for the Telegram bot token.
                dbmod.set_setting(c, "telegram_bot_token", v)
        # Push new routing settings to all enabled servers.
        errors = []
        for server in dbmod.list_servers(c, enabled_only=True):
            r = push_server(server)
            if not r.get("ok"):
                errors.append({"server": server.get("label"), "error": r.get("error", "push failed")})
        return jsonify({"ok": True, "settings": dbmod.get_all_settings(c),
                        "push_errors": errors})

    # ---------------------------------------------------------- backup etc.
    @app.post("/api/backup")
    @auth_mod.login_required
    @auth_mod.role_required("admin")
    def backup_api():
        try:
            from khp_xray import backup as backup_mod
            return backup_mod.backup_endpoint(conn())
        except Exception:
            pass
        # Fallback: zip the DB + local config (no Telegram send without
        # the installer-owned backup module).
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            db_path = Path(app.config["DB_PATH"] or dbmod.default_db_path())
            if db_path.exists():
                z.write(db_path, "khp_xray.db")
            cfg = local_config_path()
            if cfg.exists():
                z.write(cfg, "config.local.json")
        buf.seek(0)
        return send_file(buf, mimetype="application/zip",
                         as_attachment=True, download_name="khp-xray-backup.zip")

    @app.post("/api/restore")
    @auth_mod.login_required
    @auth_mod.role_required("admin")
    def restore_api():
        try:
            from khp_xray import backup as backup_mod
            return backup_mod.restore_endpoint(request, conn())
        except Exception as exc:
            return jsonify({"ok": False, "error": f"restore module unavailable: {exc}"}), 501

    @app.post("/api/import")
    @auth_mod.login_required
    @auth_mod.role_required("admin")
    def import_api():
        """3X-UI / Marzban .db import, preview then confirm.

        First POST (file only) parses with khp_xray.importers and
        returns {ok, preview:[...], warnings:[...], count} WITHOUT
        writing anything. A second POST with the same file +
        confirm=true imports the previewed keys for real and returns
        {ok, imported:[...], skipped:[...], warnings:[...], count}.
        (The importers module has no endpoint of its own, so the
        preview/confirm flow lives here, using import_xui /
        import_marzban directly.)
        """
        import tempfile as _tf

        user = _me()
        data = request.form
        confirm = str(data.get("confirm") or "").strip().lower() in (
            "true", "1", "yes", "on")
        if request.is_json:
            confirm = bool((request.get_json(silent=True) or {}).get("confirm"))
        upload = request.files.get("file") or request.files.get("db")
        if upload is None or not upload.filename:
            return jsonify({"ok": False, "error": "no file uploaded"}), 400
        tmp = _tf.NamedTemporaryFile(suffix=".db", delete=False)
        try:
            upload.save(tmp.name)
            tmp.close()
            from khp_xray import importers as importers_mod
            keys, warnings = None, []
            try:
                keys, warnings = importers_mod.import_xui(tmp.name)
            except ValueError:
                # Not a 3X-UI db — try Marzban before giving up.
                keys, warnings = importers_mod.import_marzban(tmp.name)
            except Exception as exc:
                return jsonify({"ok": False, "error": str(exc)}), 400
            preview = keys or []
            if not confirm:
                return jsonify({"ok": True, "preview": preview,
                                "warnings": warnings, "count": len(preview)})
            # --- confirm: write for real ---
            c = conn()
            target_servers = _coerce_server_ids(
                data.getlist("servers") or data.getlist("server_ids") or [])
            if not target_servers:
                # No servers chosen: assign to every enabled server so
                # the imported keys are actually pushed somewhere.
                target_servers = [s["id"] for s in dbmod.list_servers(c, enabled_only=True)]
            # Group per-protocol rows by name into one panel key each.
            grouped: dict[str, dict] = {}
            for row in preview:
                g = grouped.setdefault(row["name"], {
                    "name": row["name"], "protocols": [], "password": "",
                    "uuid": "", "gb_limit_bytes": 0, "expiry_ms": 0,
                    "enabled": True})
                proto = row.get("protocol")
                if proto and proto not in g["protocols"]:
                    g["protocols"].append(proto)
                if row.get("password") and not g["password"]:
                    g["password"] = row["password"]
                if row.get("uuid") and not g["uuid"]:
                    g["uuid"] = row["uuid"]
                if row.get("gb_limit_bytes"):
                    g["gb_limit_bytes"] = max(g["gb_limit_bytes"], int(row["gb_limit_bytes"]))
                if row.get("expiry_ms"):
                    g["expiry_ms"] = max(g["expiry_ms"], int(row["expiry_ms"]))
                if row.get("enabled") is False:
                    g["enabled"] = False
            existing = {k["name"] for k in dbmod.list_keys(c)}
            imported, skipped = [], []
            for name, g in grouped.items():
                if name in existing:
                    skipped.append({"name": name,
                                    "reason": "a key with this name already exists"})
                    continue
                if "vless" in g["protocols"] and not g["uuid"]:
                    g["uuid"] = str(uuid.uuid4())
                if not g["password"]:
                    g["password"] = secrets.token_hex(11)
                key = dbmod.create_key(
                    c, name, user["id"], g["protocols"],
                    password=g["password"], uuid=g["uuid"],
                    gb_limit_bytes=g["gb_limit_bytes"],
                    expiry_ms=g["expiry_ms"], servers=target_servers,
                    enabled=g["enabled"])
                imported.append(_key_public(key, c))
            errors = []
            for key in imported:
                errors.extend(push_keys_servers(key))
            return jsonify({"ok": True, "imported": imported,
                            "skipped": skipped, "warnings": warnings,
                            "count": len(imported), "push_errors": errors})
        except Exception as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        finally:
            try:
                os.unlink(tmp.name)
            except OSError:
                pass

    @app.post("/api/update")
    @auth_mod.login_required
    @auth_mod.role_required("admin")
    def update_api():
        """In-panel Update button. Runs the update in the background
        (git pull + pip install + restart panel/agent, NEVER xray) and
        returns {ok, started:true} immediately. Reuses update.sh when
        present; otherwise the same steps inline. Progress/result is
        kept in UPDATE_STATE and the log file it names."""
        import subprocess
        import sys
        import tempfile

        with _UPDATE_LOCK:
            if UPDATE_STATE.get("running"):
                return jsonify({"ok": False, "error": "update already running"}), 409
            UPDATE_STATE.update({"running": True, "started_at": int(time.time()),
                                 "returncode": None, "error": None,
                                 "log": str(Path(tempfile.gettempdir()) / "khp-xray-update.log")})

        def _run_update():
            log_path = Path(UPDATE_STATE["log"])
            try:
                # On a real install the installer leaves
                # /etc/sudoers.d/khp-xray-panel-update, which lets the
                # panel (www-data) run update.sh as root (systemctl
                # restarts need root; update.sh refuses non-root).
                # Without it (local/dev) run plain, as before.
                use_sudo = bool(shutil.which("sudo")) and Path(
                    "/etc/sudoers.d/khp-xray-panel-update").exists()
                update_sh = BASE_DIR / "update.sh"
                if update_sh.exists():
                    cmd = (["sudo", "bash", str(update_sh)] if use_sudo
                           else ["bash", str(update_sh)])
                else:
                    # Same steps as update.sh, inline.
                    sp = "sudo " if use_sudo else ""
                    cmd = ["bash", "-c",
                           f"git -C {BASE_DIR} pull --ff-only && "
                           f"{sys.executable} -m pip install --quiet -r {BASE_DIR}/requirements.txt && "
                           f"{sp}systemctl daemon-reload; "
                           f"{sp}systemctl restart khp-xray-panel.service; "
                           f"{sp}systemctl restart khp-xray-agent.service || true"]
                with open(log_path, "w") as lf:
                    r = subprocess.run(cmd, stdout=lf, stderr=subprocess.STDOUT,
                                       timeout=600)
                with _UPDATE_LOCK:
                    UPDATE_STATE["returncode"] = r.returncode
                    if r.returncode != 0:
                        UPDATE_STATE["error"] = (
                            f"update exited {r.returncode}; see {log_path}")
            except Exception as exc:
                with _UPDATE_LOCK:
                    UPDATE_STATE["error"] = str(exc)
                    UPDATE_STATE["returncode"] = -1
            finally:
                with _UPDATE_LOCK:
                    UPDATE_STATE["running"] = False

        threading.Thread(target=_run_update, daemon=True,
                         name="panel-update").start()
        return jsonify({"ok": True, "started": True})

    @app.get("/api/update")
    @auth_mod.login_required
    @auth_mod.role_required("admin")
    def update_status_api():
        """Update progress (for the UI to poll after starting one)."""
        with _UPDATE_LOCK:
            return jsonify({"ok": True, "update": dict(UPDATE_STATE)})

    @app.post("/api/settings/cdn-verify")
    @auth_mod.login_required
    @auth_mod.role_required("admin")
    def cdn_verify_api():
        """Live CDN check: DNS + Cloudflare-range check via
        khp_xray.geo.verify_cdn. Returns {ok, cdn, ips, error}."""
        data = request.get_json(silent=True) or {}
        domain = (data.get("domain") or "").strip()
        if not domain:
            return jsonify({"ok": False, "cdn": False, "ips": [],
                            "error": "domain is required"}), 400
        try:
            from khp_xray import geo as geo_mod
            result = geo_mod.verify_cdn(domain)
        except Exception as exc:
            return jsonify({"ok": False, "cdn": False, "ips": [],
                            "error": str(exc)}), 502
        return jsonify({"ok": bool(result.get("ok")), "cdn": bool(result.get("cdn")),
                        "ips": result.get("ips") or [],
                        "error": result.get("error")})

    @app.get("/api/update-check")
    @auth_mod.login_required
    def update_check_api():
        latest, available = None, False
        try:
            import requests
            r = requests.get(
                "https://raw.githubusercontent.com/ahssoe93-wq/khp-xray-panel/main/VERSION",
                timeout=5)
            if r.ok:
                latest = r.text.strip()
                available = latest not in ("", VERSION)
        except Exception:
            pass
        return jsonify({"ok": True, "current": VERSION, "latest": latest,
                        "update_available": available})

    @app.get("/api/version")
    def version_api():
        return jsonify({"ok": True, "version": VERSION})

    @app.get("/api/health")
    def health_api():
        return jsonify({"ok": True, "version": VERSION})

    return app


app = create_app()


def main():
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--agent", action="store_true", help="run in agent mode")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=None)
    parser.add_argument("--db", default=None)
    args = parser.parse_args()
    if args.agent:
        from khp_xray.agent import run_agent
        run_agent(host=args.host,
                  port=args.port or int(os.environ.get("AGENT_PORT", "2054")))
    else:
        port = args.port or int(os.environ.get("PANEL_PORT", "5000"))
        create_app(db_path=args.db).run(host=args.host, port=port)


if __name__ == "__main__":
    main()
