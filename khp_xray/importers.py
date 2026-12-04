"""KHP Xray Panel — importers for 3X-UI and Marzban databases (v1).

Parses an existing 3X-UI ``x-ui.db`` or a Marzban database into the
panel's common key format::

    {
        "name": str,              # key / client name
        "protocol": "outline" | "vless" | "trojan",
        "password": str | None,   # Outline / Trojan password
        "uuid": str | None,       # VLESS client id
        "gb_limit_bytes": int | None,   # None = unlimited
        "expiry_ms": int | None,        # epoch ms; None = never expires
        "enabled": bool,
        "source_server": str,     # where this key came from
    }

Both importers are READ-ONLY on the input file (SQLite URI
``mode=ro``): importing never modifies or locks the source panel's
database. They return ``(keys, warnings)``; warnings explain every
row that was skipped or downgraded, so the panel can show a preview
before the user confirms the import.
"""

from __future__ import annotations

import json
import sqlite3
import urllib.parse
from pathlib import Path

# 3X-UI protocol values -> panel protocol names.
_XUI_PROTOCOLS = {
    "shadowsocks": "outline",
    "vless": "vless",
    "trojan": "trojan",
}

_MARZBAN_PROTOCOLS = {
    "shadowsocks": "outline",
    "vless": "vless",
    "trojan": "trojan",
    # Marzban proxy keys are sometimes spelled differently.
    "shadowsocks2022": "outline",
}


def _connect_ro(db_path: Path) -> sqlite3.Connection:
    """Open a SQLite file read-only. Raises FileNotFoundError / sqlite3.Error."""
    db_path = Path(db_path)
    if not db_path.is_file():
        raise FileNotFoundError(f"database file not found: {db_path}")
    uri = "file:" + urllib.parse.quote(str(db_path.resolve())) + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def _table_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}


def _as_bool(value, default: bool = True) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on", "enable", "enabled")
    return default


def _as_int(value) -> int | None:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        try:
            return int(float(value))
        except (TypeError, ValueError):
            return None


def _limit_or_none(value) -> int | None:
    """0 / negative / missing limit means unlimited in both sources."""
    n = _as_int(value)
    return n if n and n > 0 else None


# ------------------------------------------------------------------ 3X-UI

def import_xui(db_path, source_server: str = "3x-ui") -> tuple[list[dict], list[str]]:
    """Parse a 3X-UI ``x-ui.db``.

    Inbounds table: ``settings`` is JSON with a ``clients`` list, each
    client having email / id / password / flow / totalGB / expiryTime /
    enable. ``expiryTime`` is epoch milliseconds (0 = never expires);
    ``totalGB`` is bytes (0 = unlimited).
    """
    keys: list[dict] = []
    warnings: list[str] = []
    conn = _connect_ro(db_path)
    try:
        cols = _table_columns(conn, "inbounds")
        if not cols:
            raise ValueError("not a 3X-UI database: no 'inbounds' table")
        for needed in ("protocol", "settings"):
            if needed not in cols:
                raise ValueError(f"not a 3X-UI database: 'inbounds' has no '{needed}' column")
        for row in conn.execute("SELECT id, tag, protocol, settings FROM inbounds ORDER BY id"):
            protocol = _XUI_PROTOCOLS.get(str(row["protocol"] or "").strip().lower())
            if protocol is None:
                warnings.append(
                    f"inbound {row['id']} ({row['tag'] or 'untagged'}): "
                    f"unsupported protocol '{row['protocol']}' — skipped"
                )
                continue
            try:
                settings = json.loads(row["settings"] or "{}")
            except ValueError:
                warnings.append(f"inbound {row['id']}: settings is not valid JSON — skipped")
                continue
            clients = settings.get("clients") if isinstance(settings, dict) else None
            if not isinstance(clients, list):
                warnings.append(f"inbound {row['id']}: no clients list in settings — skipped")
                continue
            for client in clients:
                if not isinstance(client, dict):
                    warnings.append(f"inbound {row['id']}: malformed client entry — skipped")
                    continue
                name = str(client.get("email") or "").strip()
                if not name:
                    warnings.append(f"inbound {row['id']}: client without email — skipped")
                    continue
                password = client.get("password") or None
                uuid = client.get("id") or None
                if protocol == "vless" and not uuid:
                    warnings.append(f"{name}: VLESS client without uuid — skipped")
                    continue
                if protocol in ("outline", "trojan") and not password:
                    warnings.append(f"{name}: {protocol} client without password — skipped")
                    continue
                expiry = _as_int(client.get("expiryTime"))
                keys.append({
                    "name": name,
                    "protocol": protocol,
                    "password": str(password) if password is not None else None,
                    "uuid": str(uuid) if uuid is not None else None,
                    "gb_limit_bytes": _limit_or_none(client.get("totalGB")),
                    "expiry_ms": expiry if expiry and expiry > 0 else None,
                    "enabled": _as_bool(client.get("enable"), default=True),
                    "source_server": source_server,
                })
    finally:
        conn.close()
    return keys, warnings


# ---------------------------------------------------------------- Marzban

def _marzban_proxies(raw) -> dict:
    """Parse Marzban's ``proxies`` JSON into {protocol: credentials}."""
    if raw is None:
        return {}
    if isinstance(raw, dict):
        data = raw
    else:
        try:
            data = json.loads(raw)
        except (TypeError, ValueError):
            return {}
    if not isinstance(data, dict):
        return {}
    out: dict = {}
    for proto_key, creds in data.items():
        protocol = _MARZBAN_PROTOCOLS.get(str(proto_key).strip().lower())
        if protocol is None or not isinstance(creds, dict):
            continue
        out[protocol] = creds
    return out


def import_marzban(db_path, source_server: str = "marzban") -> tuple[list[dict], list[str]]:
    """Parse a Marzban database.

    Users table: ``username``, ``proxies`` JSON
    (e.g. {"shadowsocks": {"password": ...}, "vless": {"id": ...},
    "trojan": {"password": ...}}), ``data_limit`` in bytes (0 =
    unlimited), ``expire`` as a Unix timestamp in SECONDS (0 = never
    expires), ``status`` ("active" = enabled).
    """
    keys: list[dict] = []
    warnings: list[str] = []
    conn = _connect_ro(db_path)
    try:
        cols = _table_columns(conn, "users")
        if not cols:
            raise ValueError("not a Marzban database: no 'users' table")
        for needed in ("username",):
            if needed not in cols:
                raise ValueError(f"not a Marzban database: 'users' has no '{needed}' column")

        select_cols = ["username"]
        for optional in ("proxies", "data_limit", "data_limit_reset_strategy",
                         "expire", "status"):
            if optional in cols:
                select_cols.append(optional)
        rows = conn.execute(f"SELECT {', '.join(select_cols)} FROM users ORDER BY username")
        for row in rows:
            name = str(row["username"] or "").strip()
            if not name:
                warnings.append("user row without username — skipped")
                continue
            proxies = _marzban_proxies(row["proxies"]) if "proxies" in cols else {}
            if not proxies:
                warnings.append(f"{name}: no usable proxies — skipped")
                continue
            gb_limit = _limit_or_none(row["data_limit"]) if "data_limit" in cols else None
            expire_raw = _as_int(row["expire"]) if "expire" in cols else None
            expiry_ms: int | None = None
            if expire_raw and expire_raw > 0:
                # Marzban stores seconds; tolerate a value already in ms.
                expiry_ms = expire_raw if expire_raw > 10**12 else expire_raw * 1000
            status = str(row["status"] or "").strip().lower() if "status" in cols else "active"
            enabled = status in ("active", "on_hold") if status else True
            if status and status not in ("active", "on_hold", "expired", "limited", "disabled"):
                warnings.append(f"{name}: unknown status '{status}' — imported as enabled={enabled}")
            for protocol, creds in proxies.items():
                password = creds.get("password") or None
                uuid = creds.get("id") or creds.get("uuid") or None
                if protocol == "vless" and not uuid:
                    warnings.append(f"{name}: VLESS proxy without id — skipped")
                    continue
                if protocol in ("outline", "trojan") and not password:
                    warnings.append(f"{name}: {protocol} proxy without password — skipped")
                    continue
                keys.append({
                    "name": name,
                    "protocol": protocol,
                    "password": str(password) if password is not None else None,
                    "uuid": str(uuid) if uuid is not None else None,
                    "gb_limit_bytes": gb_limit,
                    "expiry_ms": expiry_ms,
                    "enabled": enabled,
                    "source_server": source_server,
                })
    finally:
        conn.close()
    return keys, warnings
