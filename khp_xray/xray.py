"""KHP Xray Panel — Xray config builder, Xray control, stats gRPC client.

Config is built from a list of local key dicts + settings (see
ARCHITECTURE.md). Test ports vs production ports are selected with
KHP_XRAY_MODE=test|prod (default test when the env var is unset and no
explicit mode is passed? No — default is prod-safe: explicit mode
argument wins, then env, then "prod").

Stats: GetUsersStats(include_traffic=true) over 127.0.0.1:10085 via
grpcio, using a hand-rolled protobuf codec (no grpcio-tools needed at
runtime). Counters are NEVER reset on read.
"""
from __future__ import annotations

import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import time
from pathlib import Path

# ------------------------------------------------------------------- ports
PORTS = {
    "test": {
        "outline": 1180, "vless_tls": 2443, "vless_ws": 28443,
        "trojan": 2444, "cdn_ws": 2083, "cdn_xhttp": 2087,
        "api": 10085,
    },
    "prod": {
        "outline": 1080, "vless_tls": 443, "vless_ws": 8443,
        "trojan": 443, "cdn_ws": 2083, "cdn_xhttp": 2087,
        "api": 10085,
    },
}


def get_mode(mode: str | None = None) -> str:
    if mode:
        return "test" if mode == "test" else "prod"
    return "test" if os.environ.get("KHP_XRAY_MODE", "prod") == "test" else "prod"


def ports_for(mode: str | None = None) -> dict:
    return dict(PORTS[get_mode(mode)])


def random_path(n: int = 8) -> str:
    return secrets.token_hex(n // 2)


# ------------------------------------------------------------ cert (test)
def ensure_test_cert(cert_dir: Path) -> tuple[str, str]:
    """Self-signed cert for the test-mode TLS inbound. Returns (crt, key)."""
    cert_dir = Path(cert_dir)
    cert_dir.mkdir(parents=True, exist_ok=True)
    crt, key = cert_dir / "test.crt", cert_dir / "test.key"
    if crt.exists() and key.exists():
        return str(crt), str(key)
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    import datetime
    pk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(pk.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName("localhost"), x509.IPAddress(__import__("ipaddress").ip_address("127.0.0.1"))]),
            critical=False)
        .sign(pk, hashes.SHA256())
    )
    crt.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key.write_bytes(pk.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption()))
    return str(crt), str(key)


# ------------------------------------------------------------ config build
def filter_active_keys(keys, now_ms: int | None = None) -> list:
    """Enabled, not expired, not over GB limit (when usage is known).

    Keys without a `used_total` field are judged on enabled/expiry only;
    the panel filters by GB limit before pushing (db.key_is_active).
    """
    now = now_ms if now_ms is not None else int(time.time() * 1000)
    out = []
    for k in keys or []:
        if not k.get("enabled", True):
            continue
        expiry = int(k.get("expiry_ms") or 0)
        if expiry and expiry <= now:
            continue
        limit = int(k.get("gb_limit_bytes") or 0)
        used = k.get("used_total")
        if limit and used is not None and int(used) >= limit:
            continue
        out.append(k)
    return out


def build_config(keys, settings=None, mode: str | None = None,
                 domain: str | None = None, ws_path: str | None = None,
                 xhttp_path: str | None = None,
                 cert_file: str | None = None, key_file: str | None = None,
                 log_dir: str | None = None,
                 cert_dir: str | None = None) -> dict:
    settings = dict(settings or {})
    mode = get_mode(mode)
    ports = ports_for(mode)
    active = filter_active_keys(keys)

    domain = domain or settings.get("domain") or settings.get("panel_domain") or "localhost"
    ws_path = ws_path or settings.get("ws_path") or random_path()
    xhttp_path = xhttp_path or settings.get("xhttp_path") or random_path()

    if log_dir is None:
        log_dir = os.environ.get("KHP_XRAY_LOG_DIR") or (
            str(Path.cwd() / "logs") if mode == "test" else "/var/log/khp-xray")

    # TLS cert: test mode gets a self-signed cert; production uses the
    # panel domain cert (paths from settings, else Caddy-style defaults).
    # cdn_tls: when the panel holds a Cloudflare Origin Certificate
    # (tls_cert_file set in settings), the CDN inbounds ALSO terminate
    # TLS with it (Cloudflare Full-strict origin TLS). When unset the
    # CDN inbounds stay security=none exactly as before — Cloudflare
    # terminates TLS and talks plain HTTP to the origin.
    cdn_tls = bool(str(settings.get("tls_cert_file") or "").strip())
    if cert_file is None:
        cert_file = settings.get("tls_cert_file")
        key_file = settings.get("tls_key_file")
    if mode == "test" and not cert_file:
        cdir = Path(cert_dir or os.environ.get("KHP_XRAY_CERT_DIR")
                    or Path.cwd() / "certs")
        cert_file, key_file = ensure_test_cert(cdir)
    if not cert_file:
        cert_file = f"/etc/ssl/certs/{domain}.crt"
        key_file = key_file or f"/etc/ssl/private/{domain}.key"

    def clients_for(protocol: str):
        out = []
        for k in active:
            protos = k.get("protocols_list")
            if protos is None:
                raw = k.get("protocols") or ""
                # Accept a list as well as a comma string (a raw list
                # stringifies to "['a', 'b']" and splits wrong).
                protos = raw if isinstance(raw, list) else [
                    p.strip() for p in str(raw).split(",") if p.strip()]
            if protocol not in protos:
                continue
            email = str(k.get("name") or k.get("email") or f"key-{k.get('id')}")
            if protocol == "outline":
                if k.get("password"):
                    out.append({"method": "chacha20-ietf-poly1305",
                                "password": k["password"], "email": email})
            elif protocol == "trojan":
                if k.get("password"):
                    out.append({"password": k["password"], "email": email})
            else:  # vless
                if k.get("uuid"):
                    out.append({"id": k["uuid"], "email": email, "flow": ""})
        return out

    ss_clients = clients_for("outline")
    vless_clients = clients_for("vless")
    trojan_clients = clients_for("trojan")

    # Prod: VLESS TLS (443) and Trojan share port 443 via Xray fallback.
    # Fallbacks live in the VLESS *settings* (verified live: fallbacks in
    # streamSettings are silently ignored). Trojan really listens only on
    # 127.0.0.1:12444; clients still connect to 443. Test mode keeps
    # separate ports and no fallback.
    trojan_port = ports["trojan"]
    trojan_listen = "0.0.0.0"
    vless_tls_settings: dict = {"clients": vless_clients, "decryption": "none"}
    if mode == "prod":
        trojan_port = 12444
        trojan_listen = "127.0.0.1"
        vless_tls_settings["fallbacks"] = [{"dest": 12444}]

    inbounds = [
        {
            "port": ports["outline"], "protocol": "shadowsocks",
            "tag": "outline",
            "settings": {
                "method": "chacha20-ietf-poly1305",
                "network": "tcp,udp",
                "clients": ss_clients,
            },
            "sniffing": {"enabled": True, "destOverride": ["http", "tls"]},
        },
        {
            "port": ports["vless_tls"], "protocol": "vless", "tag": "vless-tls",
            "settings": vless_tls_settings,
            "streamSettings": {
                "network": "tcp",
                "security": "tls",
                "tlsSettings": {
                    "certificates": [{"certificateFile": cert_file,
                                      "keyFile": key_file}],
                    "alpn": ["h2", "http/1.1"],
                },
            },
            "sniffing": {"enabled": True, "destOverride": ["http", "tls"]},
        },
        {
            "port": ports["vless_ws"], "protocol": "vless", "tag": "vless-ws",
            "settings": {"clients": vless_clients, "decryption": "none"},
            "streamSettings": {
                "network": "ws",
                "security": "tls",
                "tlsSettings": {
                    "certificates": [{"certificateFile": cert_file,
                                      "keyFile": key_file}],
                },
                "wsSettings": {"path": f"/{ws_path}"},
            },
        },
        {
            "port": trojan_port, "listen": trojan_listen,
            "protocol": "trojan", "tag": "trojan",
            "settings": {"clients": trojan_clients},
            "streamSettings": {
                "network": "tcp", "security": "tls",
                "tlsSettings": {
                    "certificates": [{"certificateFile": cert_file,
                                      "keyFile": key_file}],
                    "alpn": ["h2", "http/1.1"],
                },
            },
            "sniffing": {"enabled": True, "destOverride": ["http", "tls"]},
        },
        {
            "port": ports["cdn_ws"], "protocol": "vless", "tag": "vless-cdn-ws",
            "settings": {"clients": vless_clients, "decryption": "none"},
            "streamSettings": {
                "network": "ws",
                "security": "tls" if cdn_tls else "none",
                **({"tlsSettings": {
                    "certificates": [{"certificateFile": cert_file,
                                      "keyFile": key_file}],
                }} if cdn_tls else {}),
                "wsSettings": {"path": f"/{ws_path}"},
            },
        },
        {
            "port": ports["cdn_xhttp"], "protocol": "vless", "tag": "vless-cdn-xhttp",
            "settings": {"clients": vless_clients, "decryption": "none"},
            "streamSettings": {
                "network": "xhttp",
                "security": "tls" if cdn_tls else "none",
                **({"tlsSettings": {
                    "certificates": [{"certificateFile": cert_file,
                                      "keyFile": key_file}],
                }} if cdn_tls else {}),
                "xhttpSettings": {"path": f"/{xhttp_path}"},
            },
        },
    ]

    # Routing, in order (ARCHITECTURE.md). The API rule MUST come
    # first: traffic arriving on the api inbound is routed to the
    # outbound tagged "api" — an internal outbound Xray creates for
    # its gRPC API (StatsService). Without this rule the api inbound's
    # dokodemo-door forwards to itself in a loop and the stats port
    # resets every connection. Do NOT add an explicit "api" outbound:
    # dokodemo-door is inbound-only and Xray rejects it as an
    # outbound ("unknown config id: dokodemo-door").
    rules = [{"type": "field", "inboundTag": ["api"],
              "outboundTag": "api"},
             {"type": "field", "ip": ["geoip:private"], "outboundTag": "blocked"}]
    if settings.get("torrent_block", True):
        rules.append({"type": "field", "protocol": ["bittorrent"],
                      "outboundTag": "blocked"})
    for cc in (settings.get("block_countries") or []):
        cc = str(cc).strip().lower()
        if cc:
            rules.append({"type": "field", "source": [f"geoip:{cc}"],
                          "outboundTag": "blocked"})
    if settings.get("myanmar_only"):
        rules.append({"type": "field", "ip": ["geoip:mm"],
                      "outboundTag": "direct"})
        # Catch-all needs an effective field: match every IP, then block.
        rules.append({"type": "field", "ip": ["0.0.0.0/0", "::/0"],
                      "outboundTag": "blocked"})
    # No final catch-all rule: Xray routes unmatched traffic to the first
    # outbound (direct), and a field rule with no selector is rejected.

    return {
        "log": {
            "access": str(Path(log_dir) / "access.log"),
            "error": str(Path(log_dir) / "error.log"),
            "loglevel": "warning",
        },
        # HandlerService is listed alongside StatsService so the agent's
        # gRPC user sync (AlterInbound Add/RemoveUserOperation) works
        # without a restart; /node/sync also injects it into configs
        # built before this change. StatsService stays first.
        "api": {"tag": "api", "services": ["StatsService", "HandlerService"]},
        "stats": {},
        "policy": {
            # statsUserOnline is what makes GetUsersStats report users
            # at all: without it the online-user set stays empty and
            # GetUsersStats returns zero users even while traffic
            # counters (user>>>name>>>traffic) exist and grow.
            "levels": {"0": {"statsUserUplink": True, "statsUserDownlink": True,
                             "statsUserOnline": True}},
            "system": {"statsInboundUplink": True, "statsInboundDownlink": True},
        },
        "inbounds": inbounds + [
            {"port": ports["api"], "listen": "127.0.0.1", "protocol": "dokodemo-door",
             "tag": "api", "settings": {"address": "127.0.0.1"}},
        ],
        "outbounds": [
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "blocked", "protocol": "blackhole"},
        ],
        "routing": {"domainStrategy": "IPIfNonMatch", "rules": rules},
    }


# ------------------------------------------------------------ Xray control
def config_path(env_override: str | None = None) -> Path:
    p = env_override or os.environ.get("KHP_XRAY_CONFIG")
    if p:
        return Path(p).expanduser()
    return Path("/usr/local/etc/xray/config.json")


def xray_binary() -> str:
    return (os.environ.get("KHP_XRAY_BIN")
            or shutil.which("xray")
            or str(Path.cwd() / "tests-local" / "xray" / "xray"))


def write_config(config: dict, path: str | Path | None = None) -> Path:
    p = Path(path) if path else config_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(config, indent=2))
    return p


def _systemctl_available() -> bool:
    return shutil.which("systemctl") is not None and Path("/run/systemd/system").exists()


def is_running() -> bool:
    # API port answers only when Xray is up; fall back to pgrep.
    # The pgrep must match ONLY the KHP-managed Xray (its config
    # path). A bare "xray run" also matches a co-installed 3X-UI Xray
    # (`xray run -config stdin:`) and would report our Xray as running
    # when it is down.
    try:
        with socket.create_connection(("127.0.0.1", ports_for()["api"]), ) as s:
            s.close()
            return True
    except OSError:
        pass
    return subprocess.run(
        ["pgrep", "-f", f"xray run -config {config_path()}"],
        capture_output=True).returncode == 0


def xray_version() -> str:
    try:
        out = subprocess.run([xray_binary(), "version"], capture_output=True,
                             text=True, timeout=10)
        return (out.stdout or out.stderr or "").strip().splitlines()[0] if (out.stdout or out.stderr) else ""
    except Exception:
        return ""


def start_xray(config: str | Path | None = None) -> bool:
    cfg = str(Path(config) if config else config_path())
    log_dir = Path(os.environ.get("KHP_XRAY_LOG_DIR") or Path.cwd() / "logs")
    log_dir.mkdir(parents=True, exist_ok=True)
    logf = open(log_dir / "xray-stdout.log", "ab")
    # geoip.dat / geosite.dat ship beside the Xray binary; point Xray
    # at them explicitly (otherwise geoip:XX rules fail with EOF when
    # the panel runs from another directory).
    env = _asset_env()
    try:
        subprocess.Popen(
            [xray_binary(), "run", "-config", cfg],
            stdout=logf, stderr=subprocess.STDOUT, env=env,
            start_new_session=True, close_fds=True)
    finally:
        logf.close()
    for _ in range(50):
        if is_running():
            return True
        time.sleep(0.1)
    return is_running()


def stop_xray() -> None:
    # Kill ONLY the KHP-managed Xray: the process started with our
    # config path. A broad `pkill -f "xray run"` (or the binary path)
    # would also kill a co-installed 3X-UI/Marzban Xray
    # (`xray run -config stdin:`) and break its live keys — never do
    # that. The systemd path (prod mode) restarts the khp xray.service
    # unit instead and never touches other Xrays.
    subprocess.run(["pkill", "-f", f"xray run -config {config_path()}"],
                   capture_output=True)
    time.sleep(0.5)


def restart_xray(config: str | Path | None = None) -> bool:
    """Restart Xray with the (already written) config.

    systemd when available and not in test mode; otherwise stop the
    local binary and start it again. Returns True if Xray is running.
    """
    if get_mode() != "test" and _systemctl_available():
        r = subprocess.run(["systemctl", "restart", "xray"], capture_output=True)
        if r.returncode == 0:
            time.sleep(0.5)
            return is_running()
    stop_xray()
    return start_xray(config)


def _asset_env() -> dict:
    """Env for running Xray, pointing it at the geo data.

    Xray's default asset lookup is the binary's directory, but
    install.sh keeps geoip.dat/geosite.dat in /usr/local/etc/xray (the
    same place 3X-UI keeps them). Without XRAY_LOCATION_ASSET pointing
    at a directory that actually has geoip.dat, every config with a
    geoip rule fails `xray run -test` — and the panel always adds a
    geoip:private rule — so validation fails, the push fails, and no
    key ever reaches Xray (seen live on SG-GIFT, 2026-12-05).

    Check, in order: an explicit KHP_XRAY_ASSET_DIR, the binary's
    directory, the config file's directory, /usr/local/etc/xray.
    An already-set XRAY_LOCATION_ASSET is always respected.
    """
    env = dict(os.environ)
    if env.get("XRAY_LOCATION_ASSET"):
        return env
    candidates = []
    if os.environ.get("KHP_XRAY_ASSET_DIR"):
        candidates.append(os.environ["KHP_XRAY_ASSET_DIR"])
    candidates.append(str(Path(xray_binary()).parent))
    try:
        candidates.append(str(config_path().parent))
    except Exception:
        pass
    candidates.append("/usr/local/etc/xray")
    for d in candidates:
        if d and (Path(d) / "geoip.dat").exists():
            env["XRAY_LOCATION_ASSET"] = d
            return env
    return env


def validate_config_file(path: str | Path) -> tuple[bool, str]:
    """`xray run -test -config <path>`. Returns (ok, error_tail).

    The test-mode geoip.dat shipped locally is a trimmed file (only
    CN/RU/IR/PRIVATE/... — no MM/SG/JP/TH), so a config with a
    geoip:<country> rule for a missing code fails here. That is a
    data limitation, not a config bug: the full geoip.dat ships with
    the Xray release in production.
    """
    path = Path(path)
    try:
        cfg = json.loads(path.read_text())
        for key in ("access", "error"):
            p = (cfg.get("log") or {}).get(key)
            if p:
                Path(p).parent.mkdir(parents=True, exist_ok=True)
    except Exception:
        pass
    try:
        r = subprocess.run(
            [xray_binary(), "run", "-test", "-config", str(path)],
            capture_output=True, text=True, timeout=20, env=_asset_env())
    except Exception as exc:
        return False, str(exc)
    if r.returncode == 0:
        return True, ""
    tail = (r.stderr or r.stdout or "").strip().splitlines()
    return False, " | ".join(tail[-3:]) if tail else f"xray exited {r.returncode}"


def apply_config(config: dict, path: str | Path | None = None) -> dict:
    """Validate, then write config + restart Xray.

    A config that fails `xray run -test` is NEVER applied: the running
    Xray (and all live keys) is left untouched. Returns
    {ok, xray_running, path, error}.
    """
    p = Path(path) if path else config_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".tmp.json")  # must keep a .json suffix:
    # Xray detects the config format from the file extension.
    tmp.write_text(json.dumps(config, indent=2))
    ok, error = validate_config_file(tmp)
    if not ok:
        try:
            tmp.unlink()
        except OSError:
            pass
        return {"ok": False, "xray_running": is_running(), "path": str(p),
                "error": f"config rejected by xray: {error}"}
    os.replace(tmp, p)
    running = restart_xray(p)
    return {"ok": running, "xray_running": running, "path": str(p),
            "error": "" if running else "xray did not come back up"}


# ------------------------------------------------- stats gRPC (hand-rolled)
# Protobuf wire helpers (varint + length-delimited only — all we need).
def _varint(n: int) -> bytes:
    n &= (1 << 64) - 1
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _tag(field: int, wire: int) -> bytes:
    return _varint((field << 3) | wire)


def _encode_bool_field(field: int, value: bool) -> bytes:
    return _tag(field, 0) + _varint(1 if value else 0)


def _decode(data: bytes):
    """Yield (field, wire, value) where value is int or bytes."""
    i, n = 0, len(data)
    while i < n:
        key, i = _read_varint(data, i)
        field, wire = key >> 3, key & 7
        if wire == 0:
            val, i = _read_varint(data, i)
            yield field, wire, val
        elif wire == 2:
            ln, i = _read_varint(data, i)
            yield field, wire, data[i:i + ln]
            i += ln
        elif wire == 5:
            yield field, wire, data[i:i + 4]
            i += 4
        elif wire == 1:
            yield field, wire, data[i:i + 8]
            i += 8
        else:
            raise ValueError(f"unsupported protobuf wire type {wire}")


def _read_varint(data: bytes, i: int):
    result, shift = 0, 0
    while True:
        b = data[i]
        i += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, i
        shift += 7


def _parse_user_stat(raw: bytes) -> dict:
    email, ips, traffic = "", [], {"uplink": 0, "downlink": 0}
    for field, wire, val in _decode(raw):
        if field == 1 and wire == 2:
            email = val.decode("utf-8", "replace")
        elif field == 2 and wire == 2:
            ip, last_seen = "", 0
            for f2, w2, v2 in _decode(val):
                if f2 == 1 and w2 == 2:
                    ip = v2.decode("utf-8", "replace")
                elif f2 == 2 and w2 == 0:
                    last_seen = int(v2)
            ips.append({"ip": ip, "last_seen": last_seen})
        elif field == 3 and wire == 2:
            for f2, w2, v2 in _decode(val):
                if f2 == 1:
                    traffic["uplink"] = int(v2)
                elif f2 == 2:
                    traffic["downlink"] = int(v2)
    return {"email": email, "uplink": traffic["uplink"],
            "downlink": traffic["downlink"], "ips": ips}


def _parse_users_stats(raw: bytes) -> list:
    users = []
    for field, wire, val in _decode(raw):
        if field == 1 and wire == 2:
            users.append(_parse_user_stat(val))
    return users


def _hpack_literal(name: str, value: str) -> bytes:
    """One HPACK header field, literal without indexing (0x00)."""
    nb, vb = name.encode(), value.encode()
    out = bytearray([0x00])
    for b in (nb, vb):
        out.append(len(b))
        out.extend(b)
    return bytes(out)


def _h2_frame(ftype: int, flags: int, stream: int, payload: bytes) -> bytes:
    return (len(payload).to_bytes(3, "big") + bytes([ftype, flags])
            + (stream & 0x7FFFFFFF).to_bytes(4, "big") + payload)


def _h2_read_frame(sock: socket.socket):
    """Read one HTTP/2 frame. Returns (type, flags, stream, payload)."""
    hdr = b""
    while len(hdr) < 9:
        chunk = sock.recv(9 - len(hdr))
        if not chunk:
            raise ConnectionError("HTTP/2 connection closed")
        hdr += chunk
    ln = int.from_bytes(hdr[0:3], "big")
    ftype, flags = hdr[3], hdr[4]
    stream = int.from_bytes(hdr[5:9], "big") & 0x7FFFFFFF
    payload = b""
    while len(payload) < ln:
        chunk = sock.recv(ln - len(payload))
        if not chunk:
            raise ConnectionError("HTTP/2 connection closed")
        payload += chunk
    return ftype, flags, stream, payload


def _grpc_unary_h2(address: str, method_path: str, request: bytes,
                   timeout: float = 5.0) -> bytes:
    """One unary gRPC call over a raw AF_INET socket (no grpcio).

    Fallback when grpcio cannot connect: grpcio's C-core dials via a
    dual-stack AF_INET6 socket to the IPv4-mapped address
    (::ffff:127.0.0.1), and this sandbox RSTs data on v4-mapped
    loopback connections, while plain AF_INET works fine (verified
    with strace + raw sockets). A minimal HTTP/2 client is all a
    single unary gRPC call needs: preface, SETTINGS, one HEADERS +
    one DATA frame, then read DATA frames back. Returns the raw
    protobuf response bytes.
    """
    host, _, port = address.rpartition(":")
    host = host.strip("[]") or "127.0.0.1"
    sock = socket.create_connection((host, int(port)), timeout=timeout)
    sock.settimeout(timeout)
    try:
        sock.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        sock.sendall(_h2_frame(0x04, 0x00, 0, b""))  # empty SETTINGS
        while True:
            ftype, flags, stream, payload = _h2_read_frame(sock)
            if ftype == 0x04 and not (flags & 0x01):
                sock.sendall(_h2_frame(0x04, 0x01, 0, b""))  # SETTINGS ACK
                break
        headers = b"".join([
            _hpack_literal(":method", "POST"),
            _hpack_literal(":path", method_path),
            _hpack_literal(":scheme", "http"),
            _hpack_literal(":authority", address),
            _hpack_literal("content-type", "application/grpc"),
            _hpack_literal("user-agent", "khp-xray/1.0"),
            _hpack_literal("te", "trailers"),
        ])
        sock.sendall(_h2_frame(0x01, 0x04, 1, headers))  # HEADERS, END_HEADERS
        msg = b"\x00" + len(request).to_bytes(4, "big") + request
        sock.sendall(_h2_frame(0x00, 0x01, 1, msg))  # DATA, END_STREAM
        data = bytearray()
        stream_ended = False
        while not stream_ended:
            ftype, flags, stream, payload = _h2_read_frame(sock)
            if ftype == 0x00 and stream == 1:
                data.extend(payload)
                inc = len(payload).to_bytes(4, "big")
                sock.sendall(_h2_frame(0x08, 0x00, 0, inc))
                sock.sendall(_h2_frame(0x08, 0x00, 1, inc))
                if flags & 0x01:
                    stream_ended = True
            elif ftype == 0x01 and stream == 1:
                if flags & 0x01:
                    stream_ended = True
            elif ftype == 0x06:  # PING -> ACK
                sock.sendall(_h2_frame(0x06, 0x01, 0, payload))
            elif ftype == 0x04 and not (flags & 0x01):
                sock.sendall(_h2_frame(0x04, 0x01, 0, b""))
            elif ftype == 0x07:  # GOAWAY
                raise ConnectionError("HTTP/2 GOAWAY from Xray API")
        if len(data) < 5:
            raise ConnectionError("Xray API returned no data")
        ln = int.from_bytes(data[1:5], "big")
        return bytes(data[5:5 + ln])
    finally:
        sock.close()


def _grpc_call(address: str, method: str, request: bytes,
               timeout: float = 5.0) -> bytes:
    """One StatsService call: grpcio first, raw-socket HTTP/2 fallback."""
    path = f"/xray.app.stats.command.StatsService/{method}"
    try:
        import grpc
    except ImportError:
        return _grpc_unary_h2(address, path, request, timeout)
    channel = grpc.insecure_channel(address)
    try:
        call = channel.unary_unary(
            path, request_serializer=lambda b: b,
            response_deserializer=lambda b: b)
        return call(request, timeout=timeout)
    except Exception:
        return _grpc_unary_h2(address, path, request, timeout)
    finally:
        channel.close()


def _encode_str_field(field: int, value: str) -> bytes:
    b = value.encode()
    return _tag(field, 2) + _varint(len(b)) + b


def _parse_query_stats(raw: bytes) -> list:
    """QueryStatsResponse -> [{name, value}]."""
    out = []
    for field, wire, val in _decode(raw):
        if field == 1 and wire == 2:
            name, value = "", 0
            for f2, w2, v2 in _decode(val):
                if f2 == 1 and w2 == 2:
                    name = v2.decode("utf-8", "replace")
                elif f2 == 2 and w2 == 0:
                    value = int(v2)
            out.append({"name": name, "value": value})
    return out


def _parse_online_ip_list(raw: bytes) -> list:
    """GetStatsOnlineIpListResponse -> [{ip, last_seen}]."""
    ips = []
    for field, wire, val in _decode(raw):
        if field == 2 and wire == 2:  # map entry
            ip, last_seen = "", 0
            for f2, w2, v2 in _decode(val):
                if f2 == 1 and w2 == 2:
                    ip = v2.decode("utf-8", "replace")
                elif f2 == 2 and w2 == 0:
                    last_seen = int(v2)
            if ip:
                ips.append({"ip": ip, "last_seen": last_seen})
    return ips


def _get_users_stats_h2(address: str = "127.0.0.1:10085",
                        timeout: float = 5.0,
                        include_traffic: bool = True) -> list:
    """GetUsersStats via the raw-socket HTTP/2 client."""
    req = _encode_bool_field(1, include_traffic) + _encode_bool_field(2, False)
    raw = _grpc_unary_h2(
        address, "/xray.app.stats.command.StatsService/GetUsersStats",
        req, timeout)
    return _parse_users_stats(raw)


def _get_users_stats_by_query(address: str, timeout: float = 5.0) -> list:
    """Per-user traffic via QueryStats("user>>>") + online IPs.

    Used when GetUsersStats returns nothing: on this Xray build the
    online-user set stays empty for loopback sessions, but the
    traffic counters (user>>>EMAIL>>>traffic>>>uplink|downlink)
    exist and grow, and the panel's usage poll needs those totals
    even for users with no session open right now.
    """
    req = _encode_str_field(1, "user>>>") + _encode_bool_field(2, False)
    raw = _grpc_call(address, "QueryStats", req, timeout)
    users: dict[str, dict] = {}
    for stat in _parse_query_stats(raw):
        parts = stat["name"].split(">>>")
        if len(parts) != 4 or parts[0] != "user" or parts[2] != "traffic":
            continue
        email, direction = parts[1], parts[3]
        entry = users.setdefault(email, {"email": email, "uplink": 0,
                                         "downlink": 0, "ips": []})
        if direction == "uplink":
            entry["uplink"] = stat["value"]
        elif direction == "downlink":
            entry["downlink"] = stat["value"]
    for email, entry in users.items():
        try:
            req = (_encode_str_field(1, f"user>>>{email}>>>online")
                   + _encode_bool_field(2, False))
            raw = _grpc_call(address, "GetStatsOnlineIpList", req, timeout)
            entry["ips"] = _parse_online_ip_list(raw)
        except Exception:
            entry["ips"] = []
    return list(users.values())


def get_users_stats(address: str = "127.0.0.1:10085", timeout: float = 5.0,
                    include_traffic: bool = True) -> list:
    """Per-user stats, each {email, uplink, downlink, ips}.

    Prefers GetUsersStats(include_traffic=true, reset=false) — never
    resets counters — and falls back to QueryStats composition when
    it returns nothing (see _get_users_stats_by_query).
    """
    req = _encode_bool_field(1, include_traffic) + _encode_bool_field(2, False)
    try:
        raw = _grpc_call(address, "GetUsersStats", req, timeout)
        users = _parse_users_stats(raw)
    except Exception:
        users = []
    if users:
        return users
    return _get_users_stats_by_query(address, timeout)


def get_online_users(address: str = "127.0.0.1:10085", timeout: float = 5.0) -> list:
    """Emails with any traffic / online IPs (best effort)."""
    try:
        users = get_users_stats(address, timeout=timeout)
    except Exception:
        return []
    return [u["email"] for u in users if u.get("ips") or u.get("uplink") or u.get("downlink")]
