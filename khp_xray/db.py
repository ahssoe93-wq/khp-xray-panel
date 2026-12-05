"""KHP Xray Panel — SQLite schema + helpers.

Tables (see ARCHITECTURE.md):
  users, servers, keys, usage, settings.
Agent tokens in `servers.agent_token` are Fernet-encrypted; the Fernet
key lives in `secret.key` (0600) next to the DB file (or at
KHP_XRAY_SECRET_KEY_PATH). No secret is ever stored in the repo.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'viewer'
        CHECK (role IN ('admin','reseller','viewer')),
    owner_tag TEXT DEFAULT '',
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS servers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    label TEXT UNIQUE NOT NULL,
    country TEXT DEFAULT '',
    host TEXT NOT NULL,
    agent_port INTEGER NOT NULL DEFAULT 2054,
    agent_token TEXT DEFAULT '',
    share_host_outline TEXT DEFAULT '',
    share_host_vless TEXT DEFAULT '',
    share_host_trojan TEXT DEFAULT '',
    cdn_domain TEXT DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    owner_id INTEGER,
    protocols TEXT NOT NULL DEFAULT 'outline',
    password TEXT DEFAULT '',
    uuid TEXT DEFAULT '',
    gb_limit_bytes INTEGER NOT NULL DEFAULT 0,
    expiry_ms INTEGER NOT NULL DEFAULT 0,
    servers_json TEXT NOT NULL DEFAULT '[]',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    FOREIGN KEY (owner_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS usage (
    key_id INTEGER NOT NULL,
    server_id INTEGER NOT NULL,
    uplink INTEGER NOT NULL DEFAULT 0,
    downlink INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (key_id, server_id)
);
CREATE TABLE IF NOT EXISTS usage_lifetime (
    key_id INTEGER NOT NULL,
    server_id INTEGER NOT NULL,
    uplink INTEGER NOT NULL DEFAULT 0,
    downlink INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (key_id, server_id)
);
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_keys_owner ON keys(owner_id);
CREATE INDEX IF NOT EXISTS idx_keys_enabled ON keys(enabled);
CREATE INDEX IF NOT EXISTS idx_usage_key ON usage(key_id);
"""

DEFAULT_SETTINGS = {
    "torrent_block": True,
    "block_countries": [],
    "myanmar_only": False,
    "cdn_domain": "",
    "domain": "",
    "panel_domain": "",
    "backup_hour": 3,
    "backup_chat_ids": [],
    "telegram_bot_token": "",
    "ws_path": "",
    "xhttp_path": "",
    "tls_cert_file": "",
    "tls_key_file": "",
    "version": "1.0.0",
}

_lock = threading.RLock()


def default_db_path() -> Path:
    env = os.environ.get("KHP_XRAY_DB")
    if env:
        return Path(env).expanduser()
    return Path.cwd() / "khp_xray.db"


def secret_key_path(db_path: Path | str | None = None) -> Path:
    env = os.environ.get("KHP_XRAY_SECRET_KEY_PATH")
    if env:
        return Path(env).expanduser()
    base = Path(db_path).expanduser() if db_path else default_db_path()
    return base.parent / "secret.key"


def load_or_create_fernet(db_path: Path | str | None = None) -> Fernet:
    """Load the Fernet key from secret.key (0600), creating it if absent."""
    path = secret_key_path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        raw = path.read_bytes().strip()
        if raw:
            return Fernet(raw)
    key = Fernet.generate_key()
    # Write atomically-ish, then lock down permissions.
    tmp = path.with_suffix(".key.tmp")
    tmp.write_bytes(key)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    os.chmod(path, 0o600)
    return Fernet(key)


def encrypt_token(plain: str, db_path: Path | str | None = None) -> str:
    if not plain:
        return ""
    return load_or_create_fernet(db_path).encrypt(plain.encode()).decode()


def decrypt_token(cipher: str, db_path: Path | str | None = None) -> str:
    if not cipher:
        return ""
    try:
        return load_or_create_fernet(db_path).decrypt(cipher.encode()).decode()
    except (InvalidToken, ValueError):
        # Legacy / plain value: return as-is rather than losing the token.
        return cipher


def connect(db_path: Path | str | None = None) -> sqlite3.Connection:
    path = Path(db_path).expanduser() if db_path else default_db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


def init_db(db_path: Path | str | None = None) -> sqlite3.Connection:
    conn = connect(db_path)
    with _lock:
        conn.executescript(SCHEMA)
        for k, v in DEFAULT_SETTINGS.items():
            conn.execute(
                "INSERT OR IGNORE INTO settings(key, value_json) VALUES (?, ?)",
                (k, json.dumps(v)),
            )
        # Lifetime-usage migration (v1.0.5): seed usage_lifetime from
        # the existing `usage` rows (the current cumulative totals) so
        # existing totals are not lost. INSERT OR IGNORE runs on every
        # init: rows already accumulated are never overwritten, and
        # rows created later are added by add_usage_delta instead.
        conn.execute(
            "INSERT OR IGNORE INTO usage_lifetime"
            "(key_id, server_id, uplink, downlink, updated_at)"
            " SELECT key_id, server_id, uplink, downlink, updated_at"
            " FROM usage")
        conn.commit()
    return conn


def now_ms() -> int:
    return int(time.time() * 1000)


# ---------------------------------------------------------------- settings
def get_setting(conn: sqlite3.Connection, key: str, default=None):
    row = conn.execute(
        "SELECT value_json FROM settings WHERE key=?", (key,)
    ).fetchone()
    if row is None:
        return DEFAULT_SETTINGS.get(key, default)
    try:
        return json.loads(row["value_json"])
    except (ValueError, TypeError):
        return default


def set_setting(conn: sqlite3.Connection, key: str, value) -> None:
    with _lock:
        conn.execute(
            "INSERT INTO settings(key, value_json) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json",
            (key, json.dumps(value)),
        )
        conn.commit()


def get_all_settings(conn: sqlite3.Connection) -> dict:
    out = dict(DEFAULT_SETTINGS)
    for row in conn.execute("SELECT key, value_json FROM settings"):
        try:
            out[row["key"]] = json.loads(row["value_json"])
        except (ValueError, TypeError):
            pass
    return out


# ------------------------------------------------------------------- users
def _row_to_dict(row):
    return dict(row) if row is not None else None


def create_user(conn, username: str, password_hash: str, role: str = "viewer",
                owner_tag: str = "") -> dict:
    with _lock:
        cur = conn.execute(
            "INSERT INTO users(username, password_hash, role, owner_tag, created_at)"
            " VALUES (?,?,?,?,?)",
            (username, password_hash, role, owner_tag or "", now_ms()),
        )
        conn.commit()
        return get_user_by_id(conn, cur.lastrowid)


def get_user_by_username(conn, username: str):
    return _row_to_dict(conn.execute(
        "SELECT * FROM users WHERE username=?", (username,)).fetchone())


def get_user_by_id(conn, user_id: int):
    return _row_to_dict(conn.execute(
        "SELECT * FROM users WHERE id=?", (user_id,)).fetchone())


def list_users(conn):
    return [dict(r) for r in conn.execute(
        "SELECT * FROM users ORDER BY id")]


def update_user(conn, user_id: int, **fields) -> dict | None:
    allowed = {"password_hash", "role", "owner_tag", "username"}
    sets, vals = [], []
    for k, v in fields.items():
        if k in allowed:
            sets.append(f"{k}=?")
            vals.append(v)
    if sets:
        with _lock:
            conn.execute(
                f"UPDATE users SET {', '.join(sets)} WHERE id=?",
                (*vals, user_id))
            conn.commit()
    return get_user_by_id(conn, user_id)


def delete_user(conn, user_id: int) -> None:
    with _lock:
        conn.execute("DELETE FROM users WHERE id=?", (user_id,))
        conn.commit()


def count_users(conn) -> int:
    return conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]


# ----------------------------------------------------------------- servers
def _server_dict(row, db_path=None):
    if row is None:
        return None
    d = dict(row)
    # Never expose the encrypted token raw; callers that need the plain
    # token use decrypt_server_token().
    return d


def create_server(conn, label: str, host: str, agent_port: int = 2054,
                  agent_token: str = "", country: str = "",
                  share_host_outline: str = "", share_host_vless: str = "",
                  share_host_trojan: str = "", cdn_domain: str = "",
                  enabled: bool = True, db_path=None) -> dict:
    with _lock:
        cur = conn.execute(
            "INSERT INTO servers(label, country, host, agent_port, agent_token,"
            " share_host_outline, share_host_vless, share_host_trojan,"
            " cdn_domain, enabled, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (label, country, host, agent_port,
             encrypt_token(agent_token, db_path) if agent_token else "",
             share_host_outline, share_host_vless, share_host_trojan,
             cdn_domain, 1 if enabled else 0, now_ms()),
        )
        conn.commit()
        return get_server(conn, cur.lastrowid)


def get_server(conn, server_id: int):
    return _server_dict(conn.execute(
        "SELECT * FROM servers WHERE id=?", (server_id,)).fetchone())


def get_server_by_label(conn, label: str):
    return _server_dict(conn.execute(
        "SELECT * FROM servers WHERE label=?", (label,)).fetchone())


def list_servers(conn, enabled_only: bool = False):
    q = "SELECT * FROM servers"
    if enabled_only:
        q += " WHERE enabled=1"
    q += " ORDER BY id"
    return [dict(r) for r in conn.execute(q)]


def decrypt_server_token(server: dict, db_path=None) -> str:
    if not server:
        return ""
    return decrypt_token(server.get("agent_token") or "", db_path)


def update_server(conn, server_id: int, db_path=None, **fields) -> dict | None:
    allowed = {"label", "country", "host", "agent_port", "share_host_outline",
               "share_host_vless", "share_host_trojan", "cdn_domain", "enabled"}
    sets, vals = [], []
    for k, v in fields.items():
        if k in allowed:
            sets.append(f"{k}=?")
            vals.append(1 if (k == "enabled" and isinstance(v, bool)) else v)
    if "agent_token" in fields and fields["agent_token"] is not None:
        sets.append("agent_token=?")
        vals.append(encrypt_token(fields["agent_token"], db_path)
                    if fields["agent_token"] else "")
    if sets:
        with _lock:
            conn.execute(
                f"UPDATE servers SET {', '.join(sets)} WHERE id=?",
                (*vals, server_id))
            conn.commit()
    return get_server(conn, server_id)


def delete_server(conn, server_id: int) -> None:
    with _lock:
        conn.execute("DELETE FROM servers WHERE id=?", (server_id,))
        conn.execute("DELETE FROM usage WHERE server_id=?", (server_id,))
        conn.execute("DELETE FROM usage_lifetime WHERE server_id=?", (server_id,))
        conn.commit()


# -------------------------------------------------------------------- keys
def _key_dict(row):
    if row is None:
        return None
    d = dict(row)
    try:
        d["servers"] = json.loads(d.get("servers_json") or "[]")
    except ValueError:
        d["servers"] = []
    d["protocols_list"] = [p.strip() for p in (d.get("protocols") or "").split(",") if p.strip()]
    return d


def create_key(conn, name: str, owner_id: int | None, protocols,
               password: str = "", uuid: str = "", gb_limit_bytes: int = 0,
               expiry_ms: int = 0, servers=None, enabled: bool = True) -> dict:
    if isinstance(protocols, (list, tuple)):
        protocols = ",".join(protocols)
    servers = list(servers or [])
    ts = now_ms()
    with _lock:
        cur = conn.execute(
            "INSERT INTO keys(name, owner_id, protocols, password, uuid,"
            " gb_limit_bytes, expiry_ms, servers_json, enabled, created_at,"
            " updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (name, owner_id, protocols, password, uuid, int(gb_limit_bytes),
             int(expiry_ms), json.dumps(servers), 1 if enabled else 0, ts, ts),
        )
        conn.commit()
        return get_key(conn, cur.lastrowid)


def get_key(conn, key_id: int):
    return _key_dict(conn.execute(
        "SELECT * FROM keys WHERE id=?", (key_id,)).fetchone())


def list_keys(conn, owner_id: int | None = None):
    if owner_id is not None:
        rows = conn.execute(
            "SELECT * FROM keys WHERE owner_id=? ORDER BY id", (owner_id,))
    else:
        rows = conn.execute("SELECT * FROM keys ORDER BY id")
    return [_key_dict(r) for r in rows]


def update_key(conn, key_id: int, **fields) -> dict | None:
    allowed = {"name", "owner_id", "protocols", "password", "uuid",
               "gb_limit_bytes", "expiry_ms", "enabled"}
    sets, vals = [], []
    for k, v in fields.items():
        if k in allowed:
            sets.append(f"{k}=?")
            vals.append(1 if (k == "enabled" and isinstance(v, bool)) else v)
        elif k == "servers":
            sets.append("servers_json=?")
            vals.append(json.dumps(list(v or [])))
    if not sets:
        return get_key(conn, key_id)
    sets.append("updated_at=?")
    vals.append(now_ms())
    with _lock:
        conn.execute(
            f"UPDATE keys SET {', '.join(sets)} WHERE id=?", (*vals, key_id))
        conn.commit()
    return get_key(conn, key_id)


def delete_key(conn, key_id: int) -> None:
    with _lock:
        conn.execute("DELETE FROM keys WHERE id=?", (key_id,))
        conn.execute("DELETE FROM usage WHERE key_id=?", (key_id,))
        conn.execute("DELETE FROM usage_lifetime WHERE key_id=?", (key_id,))
        conn.commit()


# ------------------------------------------------------------------- usage
def upsert_usage(conn, key_id: int, server_id: int, uplink: int, downlink: int) -> None:
    """Store cumulative totals (as reported by the agent)."""
    with _lock:
        conn.execute(
            "INSERT INTO usage(key_id, server_id, uplink, downlink, updated_at)"
            " VALUES (?,?,?,?,?) ON CONFLICT(key_id, server_id) DO UPDATE SET"
            " uplink=excluded.uplink, downlink=excluded.downlink,"
            " updated_at=excluded.updated_at",
            (key_id, server_id, int(uplink), int(downlink), now_ms()),
        )
        conn.commit()


def get_usage_for_key(conn, key_id: int):
    rows = conn.execute(
        "SELECT * FROM usage WHERE key_id=?", (key_id,)).fetchall()
    return [dict(r) for r in rows]


def get_all_usage(conn):
    return [dict(r) for r in conn.execute("SELECT * FROM usage")]


def add_usage_delta(conn, key_id: int, server_id: int,
                    uplink: int, downlink: int) -> None:
    """Accumulate per-direction deltas into the lifetime table.

    The `usage` table keeps the last-seen cumulative counters (needed
    to compute deltas); this table only ever grows, so an Xray restart
    (counters drop to zero) never loses already-counted usage.
    """
    uplink, downlink = int(uplink), int(downlink)
    if not uplink and not downlink:
        return
    with _lock:
        conn.execute(
            "INSERT INTO usage_lifetime(key_id, server_id, uplink, downlink, updated_at)"
            " VALUES (?,?,?,?,?) ON CONFLICT(key_id, server_id) DO UPDATE SET"
            " uplink=usage_lifetime.uplink+excluded.uplink,"
            " downlink=usage_lifetime.downlink+excluded.downlink,"
            " updated_at=excluded.updated_at",
            (key_id, server_id, uplink, downlink, now_ms()),
        )
        conn.commit()


def get_lifetime_usage_for_key(conn, key_id: int):
    rows = conn.execute(
        "SELECT * FROM usage_lifetime WHERE key_id=?", (key_id,)).fetchall()
    return [dict(r) for r in rows]


def get_used_total(conn, key_id: int) -> int:
    """Lifetime total: the usage_lifetime sum across servers.

    Survives Xray restarts (which reset the agent's per-user
    counters to zero) — see add_usage_delta / poll_once.
    """
    row = conn.execute(
        "SELECT COALESCE(SUM(uplink + downlink), 0) FROM usage_lifetime"
        " WHERE key_id=?",
        (key_id,)).fetchone()
    return int(row[0] or 0)


def key_is_over_limit(conn, key: dict) -> bool:
    limit = int(key.get("gb_limit_bytes") or 0)
    if limit <= 0:
        return False
    return get_used_total(conn, key["id"]) >= limit


def key_is_expired(key: dict, at_ms: int | None = None) -> bool:
    expiry = int(key.get("expiry_ms") or 0)
    if expiry <= 0:
        return False
    return expiry <= (at_ms if at_ms is not None else now_ms())


def key_is_active(conn, key: dict, at_ms: int | None = None) -> bool:
    """Active = enabled AND not expired AND not over its GB limit."""
    if not key.get("enabled"):
        return False
    if key_is_expired(key, at_ms):
        return False
    if key_is_over_limit(conn, key):
        return False
    return True


def active_keys_for_server(conn, server_id: int, at_ms: int | None = None):
    out = []
    for key in list_keys(conn):
        if server_id in (key.get("servers") or []):
            if key_is_active(conn, key, at_ms):
                out.append(key)
    return out
