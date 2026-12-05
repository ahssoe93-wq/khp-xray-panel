"""KHP Xray Panel — node agent mode.

Small Flask API on a node server. Owns the local Xray: writes config,
restarts Xray, reports stats. Auth: X-KHP-Agent-Token header (token
from config.local.json or KHP_XRAY_AGENT_TOKEN env). /node/health is
the unauthenticated liveness probe; every other endpoint needs the token.

Endpoints (ARCHITECTURE.md):
  GET  /node/health  -> {ok:true}
  GET  /node/status  -> {ok, xray_running, xray_version, uptime_s}
  POST /node/apply   body {config:{...}} -> writes config, restarts
  POST /node/sync    body {config:{...}} -> gRPC user diff when only
       users changed (no restart), else full apply; falls back to a
       full apply whenever the gRPC path cannot run
  POST /node/stats   body {reset:false} -> {ok, users:[...]} (never resets;
       users filtered to the last-applied config, so a gRPC-removed
       user whose counters linger does not look online forever)
  GET  /node/state   -> {ok, data:"<base64 of node state JSON>"}
  POST /node/restore body {data:"<base64>"} -> restore, restart xray
"""
from __future__ import annotations

import base64
import copy
import json
import os
import tempfile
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


# ------------------------------------------------- HandlerService gRPC sync
# Xray's HandlerService (xray.app.proxyman.command.HandlerService) lets
# the panel add/remove users WITHOUT restarting Xray — a restart wipes
# Xray's per-user counters and cuts every live connection mid-click.
# The running Xray only enables the services listed in its config's
# api.services, so /node/sync injects "HandlerService" into the config
# it writes: the first sync after the upgrade therefore still does one
# full apply (restart) to enable it, and every later user-only sync
# runs over gRPC with the process untouched. Any gRPC failure falls
# back to a full apply as well, so a sync never leaves Xray half-updated.
#
# IMPORTANT (verified live against the shipped Xray 26.11.9, 2026-12-05):
# this Xray version has NO AddUser/RemoveUser RPCs on HandlerService —
# calling them answers grpc-status 12 "unknown method AddUser for
# service xray.app.proxyman.command.HandlerService" (and the binary's
# registered methods are only Add/Remove/Alter/List inbound/outbound,
# GetInboundUsers[Count]). User changes go through AlterInbound, with
# the operation wrapped in a TypedMessage — the same call 3x-ui makes:
#   AlterInboundRequest{tag=1, operation=2{TypedMessage{type=1, value=2}}}
#   add:    type "xray.app.proxyman.command.AddUserOperation",
#           value AddUserOperation{user=1}
#   remove: type "xray.app.proxyman.command.RemoveUserOperation",
#           value RemoveUserOperation{email=1}
#   User{level=1, email=2, account=3{TypedMessage{type=1, value=2}}}
#   shadowsocks.Account{password=1, cipher_type=2} (CHACHA20_POLY1305=7)
#   vless.Account{id=1, flow=2, encryption=3}
#   trojan.Account{password=1}
# NOTE the types are BARE proto full names, not type.googleapis.com/
# URLs: Xray's serial.TypedMessage.Type is the bare name
# (GetMessageType returns Descriptor().FullName(), and GetInstance
# resolves it with FindMessageByName). A URL-prefixed type answers
# "unknown operation > proto: not found" (verified live).
# Wire format uses the hand-rolled protobuf + raw AF_INET socket client
# from xray.py — grpcio's C-core dials via AF_INET6 v4-mapped loopback
# and gets RST in this sandbox, so the raw client is the reliable path.
_HANDLER_SERVICE = "xray.app.proxyman.command.HandlerService"

# CipherType enum, proxy/shadowsocks/config.proto (current Xray):
# UNKNOWN=0, AES_128_GCM=5, AES_256_GCM=6, CHACHA20_POLY1305=7,
# XCHACHA20_POLY1305=8. The panel's method "chacha20-ietf-poly1305"
# is CHACHA20_POLY1305 here (value 7).
_SS_CIPHER_TYPE = {
    "aes-128-gcm": 5, "aes-256-gcm": 6, "chacha20-poly1305": 7,
    "chacha20-ietf-poly1305": 7, "xchacha20-poly1305": 8,
    "xchacha20-ietf-poly1305": 8,
}


def _grpc_address() -> str:
    return f"127.0.0.1:{xray_mod.ports_for()['api']}"


def _typed_message(type_name: str, value: bytes) -> bytes:
    """xray.common.serial.TypedMessage{type=1, value=2}.

    type_name is the BARE proto full name (see note above)."""
    enc_str = xray_mod._encode_str_field
    return (enc_str(1, type_name)
            + xray_mod._tag(2, 2) + xray_mod._varint(len(value)) + value)


def _account_typed(protocol: str, client: dict, inbound_settings: dict) -> bytes:
    """serial.TypedMessage wrapping the per-protocol account message."""
    enc_str = xray_mod._encode_str_field
    if protocol == "shadowsocks":
        method = (inbound_settings or {}).get("method") or "chacha20-ietf-poly1305"
        value = (enc_str(1, client.get("password") or "")
                 + xray_mod._tag(2, 0)
                 + xray_mod._varint(_SS_CIPHER_TYPE.get(method, 7)))
        type_name = "xray.proxy.shadowsocks.Account"
    elif protocol == "vless":
        value = (enc_str(1, client.get("id") or "")
                 + enc_str(2, client.get("flow") or "")
                 + enc_str(3, "none"))
        type_name = "xray.proxy.vless.Account"
    elif protocol == "trojan":
        value = enc_str(1, client.get("password") or "")
        type_name = "xray.proxy.trojan.Account"
    else:
        raise ValueError(f"no HandlerService account for protocol {protocol!r}")
    return _typed_message(type_name, value)


def _user_message(email: str, protocol: str, client: dict,
                  inbound_settings: dict) -> bytes:
    """xray.common.protocol.User{level=1, email=2, account=3} (level 0)."""
    enc_str = xray_mod._encode_str_field
    account = _account_typed(protocol, client, inbound_settings)
    return (enc_str(2, email)
            + xray_mod._tag(3, 2) + xray_mod._varint(len(account)) + account)


def _alter_inbound(address: str, tag: str, operation_type: str,
                   operation_value: bytes) -> None:
    """One HandlerService.AlterInbound call."""
    enc_str = xray_mod._encode_str_field
    operation = _typed_message(operation_type, operation_value)
    req = (enc_str(1, tag)
           + xray_mod._tag(2, 2) + xray_mod._varint(len(operation)) + operation)
    xray_mod._grpc_unary_h2(address, f"/{_HANDLER_SERVICE}/AlterInbound", req)


def _handler_add_user(address: str, tag: str, email: str, protocol: str,
                      client: dict, inbound_settings: dict) -> None:
    """Add a user to an inbound, no restart (AlterInbound +
    AddUserOperation)."""
    user = _user_message(email, protocol, client, inbound_settings)
    op_value = (xray_mod._tag(1, 2) + xray_mod._varint(len(user)) + user)
    _alter_inbound(
        address, tag,
        "xray.app.proxyman.command.AddUserOperation",
        op_value)


def _handler_remove_user(address: str, tag: str, email: str) -> None:
    """Remove a user from an inbound, no restart (AlterInbound +
    RemoveUserOperation)."""
    op_value = xray_mod._encode_str_field(1, email)
    _alter_inbound(
        address, tag,
        "xray.app.proxyman.command.RemoveUserOperation",
        op_value)


def _inbound_clients(config: dict) -> dict:
    """tag -> (protocol, settings, {email: client}) for each inbound."""
    out = {}
    for ib in (config or {}).get("inbounds", []):
        tag = ib.get("tag")
        if not tag:
            continue
        settings = ib.get("settings") or {}
        by_email = {}
        for cl in settings.get("clients") or []:
            email = str(cl.get("email") or "")
            if email:
                by_email[email] = cl
        out[tag] = (ib.get("protocol"), settings, by_email)
    return out


def _client_creds(client: dict) -> dict:
    """Credential fields of a config client entry (email excluded)."""
    return {k: v for k, v in (client or {}).items() if k != "email"}


def _user_diff(old_config: dict, new_config: dict) -> list:
    """User ops to turn old_config's users into new_config's.

    Each op is ("add"|"remove", tag, email, protocol, client, settings).
    A changed user (same email, different credentials) becomes a
    remove followed by an add — AddUser on an existing email is not
    a reliable replace. Derived purely from the two configs, so the
    panel never has to describe the diff itself.
    """
    old, new = _inbound_clients(old_config), _inbound_clients(new_config)
    ops = []
    for tag in sorted(set(old) | set(new)):
        o_proto, o_settings, o_users = old.get(tag, (None, {}, {}))
        n_proto, n_settings, n_users = new.get(tag, (None, {}, {}))
        protocol = n_proto or o_proto
        settings = n_settings or o_settings
        for email in sorted(set(o_users) - set(n_users)):
            ops.append(("remove", tag, email, protocol, None, settings))
        for email in sorted(set(n_users) - set(o_users)):
            ops.append(("add", tag, email, protocol, n_users[email], settings))
        for email in sorted(set(o_users) & set(n_users)):
            if _client_creds(o_users[email]) != _client_creds(n_users[email]):
                ops.append(("remove", tag, email, protocol, None, settings))
                ops.append(("add", tag, email, protocol, n_users[email], settings))
    return ops


def _strip_users(config: dict) -> dict:
    """Config with every inbound's client list emptied — comparing two
    stripped configs tells whether anything OTHER than users changed
    (inbounds, routing, TLS certs, paths, API services)."""
    cfg = copy.deepcopy(config or {})
    for ib in cfg.get("inbounds", []):
        settings = ib.get("settings") or {}
        if "clients" in settings:
            settings["clients"] = []
    return cfg


def _ensure_handler_service(config: dict) -> dict:
    """Config copy whose api.services include HandlerService (kept
    alongside whatever is already there, e.g. StatsService)."""
    cfg = copy.deepcopy(config)
    api = cfg.setdefault("api", {})
    services = api.setdefault("services", [])
    for svc in ("StatsService", "HandlerService"):
        if svc not in services:
            services.append(svc)
    return cfg


def _last_applied_config() -> dict | None:
    """Last config the agent applied, from agent-state.json or the
    config file on disk (so a later restart recovers it)."""
    cfg = _load_state().get("config")
    if isinstance(cfg, dict):
        return cfg
    cfg_path = xray_mod.config_path()
    if cfg_path.exists():
        try:
            data = json.loads(cfg_path.read_text())
            if isinstance(data, dict):
                return data
        except (ValueError, OSError):
            pass
    return None


def _sync_full_apply(config: dict, method: str, error: str = "") -> dict:
    """Fallback path: validate + write + restart Xray with the config."""
    result = xray_mod.apply_config(config)
    if result["ok"]:
        _save_state({"config": config, "saved_at": int(time.time()),
                     "mode": xray_mod.get_mode()})
    resp = {"ok": result["ok"], "xray_running": result["xray_running"],
            "method": method}
    if error:
        resp["fallback_error"] = error
    if result.get("error"):
        resp["error"] = result["error"]
    return resp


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

    @app.post("/node/sync")
    def sync():
        """Apply a full config, restarting Xray ONLY when needed.

        Body {config}: the full new config, built by the panel exactly
        as for /node/apply. The agent:
          1. injects HandlerService into api.services (so the next
             sync can use gRPC) and validates the config — an invalid
             config is rejected without touching the running Xray;
          2. if anything other than users changed (or there is no
             last-applied config, or the running Xray predates
             HandlerService), does a full apply_config (restart);
          3. otherwise applies ONLY the user diff via HandlerService
             AlterInbound (AddUserOperation / RemoveUserOperation)
             over gRPC — the Xray process keeps running, live
             connections stay up, counters survive;
          4. any gRPC failure falls back to a full apply_config, so
             the config on disk always matches the running Xray.
        On the gRPC path the new config is written to disk +
        agent-state.json, so a later restart recovers it.
        Returns {ok, xray_running, method: "grpc"|"restart"|
        "restart-fallback", users_added, users_removed, ...}.
        """
        body = request.get_json(silent=True) or {}
        config = body.get("config")
        if not isinstance(config, dict):
            return jsonify({"ok": False, "error": "config is required"}), 400
        new_config = _ensure_handler_service(config)
        # Validate before touching disk or the running Xray.
        tmp_path = Path(tempfile.gettempdir()) / f"khp-xray-sync-{os.getpid()}.json"
        try:
            tmp_path.write_text(json.dumps(new_config, indent=2))
            ok, error = xray_mod.validate_config_file(tmp_path)
        except Exception as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400
        finally:
            try:
                tmp_path.unlink()
            except OSError:
                pass
        if not ok:
            return jsonify({"ok": False,
                            "error": f"config rejected by xray: {error}"}), 400
        old_config = _last_applied_config()
        if (old_config is None
                or not xray_mod.is_running()
                or _strip_users(old_config) != _strip_users(new_config)):
            # First sync, Xray down, non-user change, or the running
            # Xray was started before HandlerService was enabled:
            # full apply (restart).
            return jsonify(_sync_full_apply(new_config, "restart"))
        ops = _user_diff(old_config, new_config)
        added = sum(1 for op in ops if op[0] == "add")
        removed = sum(1 for op in ops if op[0] == "remove")
        if ops:
            address = _grpc_address()
            try:
                for kind, tag, email, protocol, client, settings in ops:
                    if kind == "add":
                        _handler_add_user(address, tag, email, protocol,
                                          client, settings)
                    else:
                        _handler_remove_user(address, tag, email)
            except Exception as exc:
                # Any failed user op: restart with the full config
                # rather than leave Xray half-updated.
                resp = _sync_full_apply(new_config, "restart-fallback",
                                        error=str(exc))
                resp["users_added"] = added
                resp["users_removed"] = removed
                return jsonify(resp)
        xray_mod.write_config(new_config)
        _save_state({"config": new_config, "saved_at": int(time.time()),
                     "mode": xray_mod.get_mode()})
        return jsonify({"ok": True, "xray_running": xray_mod.is_running(),
                        "method": "grpc", "users_added": added,
                        "users_removed": removed})

    @app.post("/node/stats")
    def stats():
        # NEVER reset counters on read — ignore any reset=true in the body.
        try:
            users = xray_mod.get_users_stats()
        except Exception as exc:  # Xray down / API unreachable
            return jsonify({"ok": False, "error": str(exc), "users": []}), 502
        # Drop users the running Xray no longer serves: after a gRPC
        # RemoveUser the stats counters stay behind (GetUsersStats
        # still lists the user with its frozen totals), so without
        # this a removed key would look online forever and the panel
        # would keep polling a ghost. Filter to the emails in the
        # last-applied config — the panel only ever polls keys that
        # are in the config anyway, and deltas are computed against
        # the stored last-seen totals, so a user missed for one poll
        # cycle loses no usage.
        config = _last_applied_config()
        if isinstance(config, dict):
            live = set()
            for _tag, (_proto, _settings, by_email) in _inbound_clients(config).items():
                live.update(by_email)
            users = [u for u in users if u.get("email") in live]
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
