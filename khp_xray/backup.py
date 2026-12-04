"""KHP Xray Panel — backup / restore (v1).

Builds a backup zip (panel SQLite DB + config.local.json + secret.key
+ per-server node state fetched from each agent's GET /node/state),
sends it to Telegram via the Bot API, and restores from a zip.

Secrets (Telegram bot token, chat ids, agent tokens) come ONLY from
settings / config.local.json — they are NEVER hardcoded here and NEVER
logged. The zip itself contains secret.key / config.local.json, so
treat a backup zip as sensitive: it is sent only to the configured
chat ids, never to a public place.

CLI:
    python -m khp_xray.backup backup
    python -m khp_xray.backup backup --send
    python -m khp_xray.backup restore <backup.zip>

The per-owner staggered schedule (backup hour per install) lives in
settings (key ``backup_hour``); the scheduler that calls this module
reads it — this module does not schedule itself.
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VERSION = (ROOT / "VERSION").read_text(encoding="utf-8").strip() if (ROOT / "VERSION").exists() else "1.0.0"

DB_CANDIDATES = ("data/panel.db", "panel.db", "data/khp-xray.db", "khp-xray.db")
DEFAULT_DB_REL = "data/panel.db"
TELEGRAM_API = "https://api.telegram.org"

# ---------------------------------------------------------------- helpers

def _now_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")


def _utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _load_json_file(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _load_local_settings(root: Path) -> dict:
    """Settings from config.local.json (written by the setup wizard).

    Recognised keys: telegram_bot_token, telegram_chat_ids (list, max
    2), backup_hour, agent_token, agent_port, db_path.
    """
    settings = _load_json_file(root / "config.local.json")
    # Env overrides, for installs that keep secrets in the environment.
    if os.environ.get("KHP_XRAY_TELEGRAM_TOKEN"):
        settings["telegram_bot_token"] = os.environ["KHP_XRAY_TELEGRAM_TOKEN"]
    if os.environ.get("KHP_XRAY_TELEGRAM_CHAT_IDS"):
        settings["telegram_chat_ids"] = [
            c.strip() for c in os.environ["KHP_XRAY_TELEGRAM_CHAT_IDS"].split(",") if c.strip()
        ]
    return settings


def _find_db(root: Path, settings: dict) -> Path | None:
    candidates = []
    if settings.get("db_path"):
        candidates.append(Path(str(settings["db_path"])))
    if os.environ.get("KHP_XRAY_DB"):
        candidates.append(Path(os.environ["KHP_XRAY_DB"]))
    candidates.extend(root / rel for rel in DB_CANDIDATES)
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def _redact(value: str, keep: int = 4) -> str:
    """Last few chars only, for logs — never print a whole secret."""
    value = str(value)
    return ("*" * max(0, len(value) - keep)) + value[-keep:] if len(value) > keep else "****"


# ------------------------------------------------------------- node state

def get_node_state(host: str, port: int, token: str | None = None,
                   timeout: float = 15.0) -> dict:
    """GET /node/state from one agent. Returns the parsed JSON body.

    Raises on HTTP/network/JSON failure — callers record it as a
    warning instead of failing the whole backup.
    """
    url = f"http://{host}:{port}/node/state"
    req = urllib.request.Request(url, method="GET")
    if token:
        req.add_header("X-KHP-Agent-Token", token)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = json.loads(resp.read().decode("utf-8"))
    if not isinstance(body, dict) or not body.get("ok"):
        raise ValueError(f"agent {host}:{port} returned an unsuccessful state response")
    return body


def post_node_restore(host: str, port: int, data_b64: str,
                      token: str | None = None, timeout: float = 30.0) -> dict:
    """POST /node/restore to one agent. Returns the parsed JSON body."""
    url = f"http://{host}:{port}/node/restore"
    payload = json.dumps({"data": data_b64}).encode("utf-8")
    req = urllib.request.Request(url, data=payload, method="POST")
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("X-KHP-Agent-Token", token)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _try_decrypt_agent_token(value: str, root: Path) -> str | None:
    """Agent tokens are stored Fernet-encrypted in the DB. Best effort:
    returns the plaintext token, or None if it cannot be decrypted
    (caller then skips that server with a warning)."""
    if not value:
        return None
    if not value.startswith("gAAAAA"):
        return value  # already plaintext (older / local installs)
    try:
        from cryptography.fernet import Fernet
        key = (root / "secret.key").read_text(encoding="utf-8").strip()
        return Fernet(key.encode()).decrypt(value.encode()).decode("utf-8")
    except Exception:
        return None


def _servers_from_db(db_path: Path, root: Path) -> list[dict]:
    """Read the servers table (label/host/agent_port/agent_token).

    Returns [] if the DB or table is missing — the local agent is
    still backed up. Read-only connection; never writes to the DB.
    """
    servers: list[dict] = []
    try:
        uri = "file:" + urllib.parse.quote(str(db_path)) + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True)
        try:
            cols = {row[1] for row in conn.execute("PRAGMA table_info(servers)")}
            if not {"label", "host"}.issubset(cols):
                return []
            query_cols = ["label", "host"]
            if "agent_port" in cols:
                query_cols.append("agent_port")
            if "agent_token" in cols:
                query_cols.append("agent_token")
            if "enabled" in cols:
                query_cols.append("enabled")
            for row in conn.execute(f"SELECT {', '.join(query_cols)} FROM servers"):
                rec = dict(zip(query_cols, row))
                if rec.get("enabled") == 0:
                    continue
                token = None
                if rec.get("agent_token"):
                    token = _try_decrypt_agent_token(str(rec["agent_token"]), root)
                servers.append({
                    "label": str(rec.get("label") or rec["host"]),
                    "host": str(rec["host"]),
                    "port": int(rec.get("agent_port") or 2054),
                    "token": token,
                })
        finally:
            conn.close()
    except sqlite3.Error:
        return []
    return servers


# -------------------------------------------------------------- building

def build_backup(root: Path | None = None, settings: dict | None = None,
                 include_node_states: bool = True) -> tuple[Path, dict]:
    """Build a backup zip in <root>/backups/.

    Returns (zip_path, manifest). Node-state fetch failures are
    recorded in manifest["warnings"] and do not fail the backup —
    the DB + config alone are still a usable restore.
    """
    root = Path(root) if root else ROOT
    settings = dict(settings) if settings else _load_local_settings(root)
    backup_dir = root / "backups"
    backup_dir.mkdir(parents=True, exist_ok=True)

    stamp = _now_stamp()
    zip_path = backup_dir / f"khp-xray-backup-{stamp}.zip"
    files: list[str] = []
    warnings: list[str] = []
    node_states: list[dict] = []

    db_path = _find_db(root, settings)
    config_path = root / "config.local.json"
    secret_path = root / "secret.key"

    if include_node_states:
        targets: list[dict] = [{
            "label": "local",
            "host": "127.0.0.1",
            "port": int(settings.get("agent_port") or os.environ.get("AGENT_PORT") or 2054),
            "token": settings.get("agent_token"),
        }]
        if db_path is not None:
            for srv in _servers_from_db(db_path, root):
                # Skip the local agent if it is also listed as a server.
                if srv["host"] in ("127.0.0.1", "localhost") and srv["port"] == targets[0]["port"]:
                    continue
                targets.append(srv)
        for target in targets:
            try:
                state = get_node_state(target["host"], target["port"], target["token"])
                node_states.append({
                    "label": target["label"],
                    "host": target["host"],
                    "port": target["port"],
                    "data": state.get("data"),
                })
            except Exception as exc:  # noqa: BLE001 — one node must not sink the backup
                warnings.append(
                    f"node state unavailable for {target['label']} "
                    f"({target['host']}:{target['port']}): {exc}"
                )

    manifest = {
        "app": "khp-xray-panel",
        "version": VERSION,
        "created_at": _utc_iso(),
        "files": files,
        "node_states": [s["label"] for s in node_states],
        "warnings": warnings,
    }

    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        if db_path is not None and db_path.is_file():
            # Copy first so a live DB write mid-zip cannot corrupt it.
            tmp_copy = backup_dir / f".db-copy-{uuid.uuid4().hex}.tmp"
            try:
                shutil.copyfile(db_path, tmp_copy)
                zf.write(tmp_copy, arcname="panel.db")
                files.append("panel.db")
            finally:
                tmp_copy.unlink(missing_ok=True)
        else:
            warnings.append("panel database not found; backup has no DB")
        if config_path.is_file():
            zf.write(config_path, arcname="config.local.json")
            files.append("config.local.json")
        else:
            warnings.append("config.local.json not found")
        if secret_path.is_file():
            zf.write(secret_path, arcname="secret.key")
            files.append("secret.key")
        else:
            warnings.append("secret.key not found")
        for state in node_states:
            safe_label = "".join(c if c.isalnum() or c in "-_." else "_" for c in state["label"])
            arcname = f"node_state_{safe_label}.json"
            zf.writestr(arcname, json.dumps(state, indent=2))
            files.append(arcname)
        manifest["files"] = files
        manifest["warnings"] = warnings
        zf.writestr("manifest.json", json.dumps(manifest, indent=2))

    return zip_path, manifest


# -------------------------------------------------------------- Telegram

def _telegram_multipart(token: str, chat_id: str, zip_path: Path,
                        caption: str) -> dict:
    """POST sendDocument with a manually built multipart body (stdlib
    only, so backup works even if `requests` is unavailable)."""
    boundary = "----khpbackup" + uuid.uuid4().hex
    body = bytearray()

    def _field(name: str, value: str) -> None:
        body.extend(f"--{boundary}\r\n".encode())
        body.extend(f'Content-Disposition: form-data; name="{name}"\r\n\r\n'.encode())
        body.extend(value.encode())
        body.extend(b"\r\n")

    _field("chat_id", chat_id)
    _field("caption", caption)
    body.extend(f"--{boundary}\r\n".encode())
    body.extend(
        f'Content-Disposition: form-data; name="document"; '
        f'filename="{zip_path.name}"\r\n'
        f"Content-Type: application/zip\r\n\r\n".encode()
    )
    body.extend(zip_path.read_bytes())
    body.extend(f"\r\n--{boundary}--\r\n".encode())

    url = f"{TELEGRAM_API}/bot{token}/sendDocument"
    req = urllib.request.Request(url, data=bytes(body), method="POST")
    req.add_header("Content-Type", f"multipart/form-data; boundary={boundary}")
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"Telegram sendDocument failed (HTTP {exc.code}): {detail[:200]}") from exc


def send_to_telegram(zip_path: Path, token: str, chat_ids: list[str]) -> list[dict]:
    """Send the backup zip to up to 2 Telegram chat ids.

    Returns one result dict per chat id ({chat_id, ok, ...}).
    The token is never logged; on failure only the HTTP status is kept.
    """
    if not token:
        raise ValueError("no Telegram bot token configured")
    chat_ids = [str(c) for c in chat_ids if str(c).strip()][:2]
    if not chat_ids:
        raise ValueError("no Telegram chat ids configured")
    caption = f"KHP Xray Panel backup — {zip_path.name}"
    results = []
    for chat_id in chat_ids:
        try:
            resp = _telegram_multipart(token, chat_id, Path(zip_path), caption)
            results.append({"chat_id": chat_id, "ok": bool(resp.get("ok")), "response": resp})
        except Exception as exc:  # noqa: BLE001 — one chat failing must not hide the other
            results.append({"chat_id": chat_id, "ok": False, "error": str(exc)[:200]})
    return results


def backup_and_send(root: Path | None = None, settings: dict | None = None) -> dict:
    """Build a backup and send it to the configured Telegram chats."""
    root = Path(root) if root else ROOT
    settings = dict(settings) if settings else _load_local_settings(root)
    zip_path, manifest = build_backup(root=root, settings=settings)
    result: dict = {"zip": str(zip_path), "manifest": manifest, "telegram": []}
    token = settings.get("telegram_bot_token")
    chat_ids = settings.get("telegram_chat_ids") or []
    if token and chat_ids:
        result["telegram"] = send_to_telegram(zip_path, str(token), [str(c) for c in chat_ids])
    else:
        result["telegram"] = [{"ok": False, "error": "Telegram not configured; backup saved locally only"}]
    return result


# -------------------------------------------------------------- restoring

def _restart_services() -> list[str]:
    """Restart panel, agent and Xray after a restore. Best effort and
    skipped when not root, when systemctl is missing, or when
    KHP_XRAY_NO_RESTART=1 (used by tests). Returns lines of output.
    """
    if os.environ.get("KHP_XRAY_NO_RESTART") == "1":
        return ["restart skipped (KHP_XRAY_NO_RESTART=1)"]
    if os.geteuid() != 0 or shutil.which("systemctl") is None:
        return ["restart skipped (not root or no systemctl)"]
    out: list[str] = []
    for unit in ("khp-xray-panel.service", "khp-xray-agent.service", "xray.service"):
        rc = os.system(f"systemctl restart {unit} >/dev/null 2>&1")
        out.append(f"{unit}: {'restarted' if rc == 0 else 'restart FAILED'}")
    return out


def restore(zip_path: Path | str, root: Path | None = None,
            settings: dict | None = None) -> dict:
    """Restore DB/config/secret from a backup zip, push node states
    back to the agents, and restart the services.

    Returns a report dict. Existing DB/config are replaced — callers
    should confirm with the user first (the panel's /api/restore does).
    """
    root = Path(root) if root else ROOT
    settings = dict(settings) if settings else _load_local_settings(root)
    zip_path = Path(zip_path)
    if not zip_path.is_file():
        raise FileNotFoundError(f"backup file not found: {zip_path}")

    restored: list[str] = []
    warnings: list[str] = []
    node_results: list[dict] = []

    with tempfile.TemporaryDirectory(prefix="khp-xray-restore-") as tmp:
        tmpdir = Path(tmp)
        with zipfile.ZipFile(zip_path) as zf:
            bad = zf.testzip()
            if bad is not None:
                raise ValueError(f"backup zip is corrupt (bad file: {bad})")
            zf.extractall(tmpdir)

        manifest = _load_json_file(tmpdir / "manifest.json")
        if manifest.get("app") not in (None, "khp-xray-panel"):
            warnings.append(f"unexpected backup app in manifest: {manifest.get('app')}")

        db_src = tmpdir / "panel.db"
        if db_src.is_file():
            db_target = _find_db(root, settings) or (root / DEFAULT_DB_REL)
            db_target.parent.mkdir(parents=True, exist_ok=True)
            # Keep a copy of the pre-restore DB next to it, just in case.
            if db_target.is_file():
                kept = db_target.with_suffix(f".pre-restore-{_now_stamp()}.db")
                shutil.copyfile(db_target, kept)
                warnings.append(f"previous DB kept at {kept.name}")
            shutil.copyfile(db_src, db_target)
            restored.append(f"panel.db -> {db_target}")
        else:
            warnings.append("backup has no panel.db; database left unchanged")

        for name in ("config.local.json", "secret.key"):
            src = tmpdir / name
            if src.is_file():
                dest = root / name
                shutil.copyfile(src, dest)
                os.chmod(dest, 0o600)
                restored.append(name)
            else:
                warnings.append(f"backup has no {name}; left unchanged")

        # Node states: push each one back to its agent.
        settings = _load_local_settings(root)  # re-read: restore may have replaced it
        for state_file in sorted(tmpdir.glob("node_state_*.json")):
            state = _load_json_file(state_file)
            data_b64 = state.get("data")
            if not data_b64:
                warnings.append(f"{state_file.name}: no node state data; skipped")
                continue
            host = str(state.get("host") or "127.0.0.1")
            port = int(state.get("port") or 2054)
            token = settings.get("agent_token")
            # A server listed in the restored DB may hold this node's token.
            try:
                resp = post_node_restore(host, port, str(data_b64), token)
                node_results.append({
                    "label": state.get("label"), "host": host, "port": port,
                    "ok": bool(resp.get("ok")), "response": resp,
                })
            except Exception as exc:  # noqa: BLE001
                node_results.append({
                    "label": state.get("label"), "host": host, "port": port,
                    "ok": False, "error": str(exc)[:200],
                })
                warnings.append(f"node restore failed for {state.get('label')}: {exc}")

    return {
        "restored": restored,
        "node_results": node_results,
        "warnings": warnings,
        "restart": _restart_services(),
    }


# ------------------------------------------------------------------- CLI

def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] not in ("backup", "restore"):
        print("Usage: python -m khp_xray.backup backup [--send] | restore <backup.zip>",
              file=sys.stderr)
        return 2
    try:
        if argv[0] == "backup":
            if "--send" in argv[1:]:
                result = backup_and_send()
                print(f"Backup saved: {result['zip']}")
                for entry in result["telegram"]:
                    print(f"Telegram {entry.get('chat_id', 'n/a')}: "
                          f"{'sent' if entry.get('ok') else 'FAILED — ' + str(entry.get('error', ''))}")
                if result["manifest"].get("warnings"):
                    for w in result["manifest"]["warnings"]:
                        print(f"Warning: {w}")
                return 0 if all(e.get("ok") for e in result["telegram"]) else 1
            zip_path, manifest = build_backup()
            print(f"Backup saved: {zip_path}")
            for w in manifest.get("warnings", []):
                print(f"Warning: {w}")
            return 0
        report = restore(argv[1] if len(argv) > 1 else "")
        for line in report["restored"]:
            print(f"Restored: {line}")
        for entry in report["node_results"]:
            print(f"Node {entry.get('label')}: {'ok' if entry.get('ok') else 'FAILED'}")
        for w in report["warnings"]:
            print(f"Warning: {w}")
        for line in report["restart"]:
            print(line)
        return 0
    except (OSError, ValueError, RuntimeError, FileNotFoundError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
