"""KHP Xray Panel — node agent mode.

Small Flask API on a node server. Owns the local Xray: writes config,
restarts Xray, reports stats. Auth: X-KHP-Agent-Token header (token
from config.local.json or KHP_XRAY_AGENT_TOKEN env). /node/health is
the unauthenticated liveness probe; every other endpoint needs the token.

Endpoints (ARCHITECTURE.md):
  GET  /node/health  -> {ok:true}
  GET  /node/status  -> {ok, xray_running, xray_version, uptime_s}
  POST /node/apply   body {config:{...}} -> writes config, restarts
  POST /node/stats   body {reset:false} -> {ok, users:[...]} (never resets)
  GET  /node/state   -> {ok, data:"<base64 of node state JSON>"}
  POST /node/restore body {data:"<base64>"} -> restore, restart xray
"""
from __future__ import annotations

import base64
import json
import os
import time
from pathlib import Path

from flask import Flask, jsonify, request

from . import xray as xray_mod

_STARTED = time.time()


def load_agent_token(config_dir: str | Path | None = None) -> str:
    """Token from env first, else config.local.json next to the app."""
    env = os.environ.get("KHP_XRAY_AGENT_TOKEN")
    if env:
        return env
    base = Path(config_dir) if config_dir else Path.cwd()
    for candidate in (base / "config.local.json",
                      Path(__file__).resolve().parent.parent / "config.local.json"):
        if candidate.exists():
            try:
                data = json.loads(candidate.read_text())
                token = data.get("agent_token") or data.get("agentToken") or ""
                if token:
                    return token
            except (ValueError, OSError):
                continue
    return ""


def agent_state_path() -> Path:
    p = os.environ.get("KHP_XRAY_AGENT_STATE")
    return Path(p).expanduser() if p else Path.cwd() / "agent-state.json"


def _save_state(state: dict) -> None:
    p = agent_state_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(state, indent=2))


def _load_state() -> dict:
    p = agent_state_path()
    if p.exists():
        try:
            return json.loads(p.read_text())
        except (ValueError, OSError):
            return {}
    return {}


def create_agent_app(token: str | None = None,
                     config_dir: str | Path | None = None) -> Flask:
    app = Flask(__name__)
    app.config["AGENT_TOKEN"] = token if token is not None else load_agent_token(config_dir)

    def _auth_ok() -> bool:
        expected = app.config["AGENT_TOKEN"]
        if not expected:
            return False
        return request.headers.get("X-KHP-Agent-Token") == expected

    @app.before_request
    def _check_token():
        if request.path == "/node/health":
            return None
        if request.path.startswith("/node/") and not _auth_ok():
            return jsonify({"ok": False, "error": "bad agent token"}), 401
        return None

    @app.get("/node/health")
    def health():
        return jsonify({"ok": True})

    @app.get("/node/status")
    def status():
        return jsonify({
            "ok": True,
            "xray_running": xray_mod.is_running(),
            "xray_version": xray_mod.xray_version(),
            "uptime_s": int(time.time() - _STARTED),
        })

    @app.post("/node/apply")
    def apply():
        body = request.get_json(silent=True) or {}
        config = body.get("config")
        if not isinstance(config, dict):
            return jsonify({"ok": False, "error": "config is required"}), 400
        result = xray_mod.apply_config(config)
        if result["ok"]:
            _save_state({"config": config, "saved_at": int(time.time()),
                         "mode": xray_mod.get_mode()})
        resp = {"ok": result["ok"], "xray_running": result["xray_running"]}
        if result.get("error"):
            resp["error"] = result["error"]
        return jsonify(resp)

    @app.post("/node/stats")
    def stats():
        # NEVER reset counters on read — ignore any reset=true in the body.
        try:
            users = xray_mod.get_users_stats()
        except Exception as exc:  # Xray down / API unreachable
            return jsonify({"ok": False, "error": str(exc), "users": []}), 502
        return jsonify({"ok": True, "users": users})

    @app.get("/node/state")
    def state():
        data = _load_state()
        if not data:
            # Fall back to the live config file on disk.
            cfg_path = xray_mod.config_path()
            if cfg_path.exists():
                try:
                    data = {"config": json.loads(cfg_path.read_text()),
                            "saved_at": int(time.time())}
                except (ValueError, OSError):
                    data = {}
        blob = base64.b64encode(json.dumps(data).encode()).decode()
        return jsonify({"ok": True, "data": blob})

    @app.post("/node/restore")
    def restore():
        body = request.get_json(silent=True) or {}
        blob = body.get("data") or ""
        try:
            data = json.loads(base64.b64decode(blob).decode())
        except Exception:
            return jsonify({"ok": False, "error": "invalid base64 state"}), 400
        config = data.get("config")
        if not isinstance(config, dict):
            return jsonify({"ok": False, "error": "state has no config"}), 400
        result = xray_mod.apply_config(config)
        if result["ok"]:
            _save_state(data)
        resp = {"ok": result["ok"], "xray_running": result["xray_running"]}
        if result.get("error"):
            resp["error"] = result["error"]
        return jsonify(resp)

    return app


def run_agent(host: str = "127.0.0.1", port: int | None = None,
              token: str | None = None) -> None:
    port = port or int(os.environ.get("AGENT_PORT", "2054"))
    app = create_agent_app(token=token)
    app.run(host=host, port=port)
