"""Link builders + parsers for the KHP Xray Panel.

Pure functions, no I/O. Used by the panel to hand customers their
ss://, vless:// and trojan:// links and by tests to round-trip them.

LINK RULES (sacred, never break):
- Outline: base64-encode ONLY 'method:password' (standard base64,
  NO '=' padding, exactly as 3X-UI does). Host:port stays PLAIN TEXT
  after '@'.
- VLESS / Trojan: a custom share address goes ONLY in the link @host.
  SNI + Host stay the ORIGINAL panel domain -- EXCEPT CDN links
  (cdn=True), where @host, sni AND host are ALL the CDN domain,
  because Cloudflare terminates TLS there.
- When no panel domain is set, the sni= param is OMITTED entirely
  (an empty sni= breaks some clients); a WS link's host= then falls
  back to the share host.
- VLESS TLS links (tcp/ws, incl. CDN) carry fp=chrome and
  alpn=h2,http/1.1; XHTTP links carry mode=auto and
  xPaddingBytes=100-1000 (as 3X-UI issues them).
- Branding is "KHP" only.
"""

from __future__ import annotations

import base64
import binascii
import re
from urllib.parse import parse_qs, quote, unquote, urlparse

__all__ = [
    "outline_link",
    "parse_outline_link",
    "vless_link",
    "parse_vless_link",
    "trojan_link",
    "parse_trojan_link",
    "subscription_text",
]


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _b64_nopad(raw: bytes) -> str:
    """Standard base64 with the '=' padding stripped (3X-UI style)."""
    return base64.b64encode(raw).decode("ascii").rstrip("=")


def _b64_decode_nopad(text: str) -> bytes:
    """Decode standard base64 that may have had its padding stripped."""
    padded = text + "=" * (-len(text) % 4)
    return base64.b64decode(padded.encode("ascii"), validate=True)


def _frag(text: str) -> str:
    """URL-encode a '#' fragment, keeping it readable.

    Letters, digits and -_.~ pass through; spaces and anything else
    are percent-encoded.
    """
    return quote(text, safe="-_.~")


def _tag(prefix: str, name: str, suffix: str = "") -> str:
    return _frag(f"{prefix}-{name}{suffix}")


def _split_hostport(netloc_userinfo: str, netloc_hostport: str):
    """Split a netloc of the form 'userinfo@host:port'."""
    host, sep, port = netloc_hostport.rpartition(":")
    if not sep:
        raise ValueError(f"missing port in link host: {netloc_hostport!r}")
    return host, int(port)


# ---------------------------------------------------------------------------
# Outline (Shadowsocks)
# ---------------------------------------------------------------------------

def outline_link(method: str, password: str, share_host: str, port: int,
                 name: str, gb: int, days: int) -> str:
    """Build an Outline ss:// link.

    ss://base64(method:password)@SHARE_HOST:PORT?type=tcp
        #Outline-<name>-<GB>GB-<days>D

    Only 'method:password' is base64-encoded (no padding); the host
    and port stay plain text after '@'.
    """
    token = _b64_nopad(f"{method}:{password}".encode("utf-8"))
    tag = _tag("Outline", name, f"-{int(gb)}GB-{int(days)}D")
    return f"ss://{token}@{share_host}:{int(port)}?type=tcp#{tag}"


_OUTLINE_TAG_RE = re.compile(r"^Outline-(?P<name>.+)-(?P<gb>\d+)GB-(?P<days>\d+)D$")


def parse_outline_link(link: str) -> dict:
    """Inverse of outline_link(): decode an ss:// link into its fields.

    Returns {method, password, share_host, port, type, name, gb, days}.
    Raises ValueError on a malformed link.
    """
    parsed = urlparse(link)
    if parsed.scheme.lower() != "ss":
        raise ValueError(f"not an ss:// link: {link!r}")
    if "@" not in parsed.netloc:
        raise ValueError(f"ss:// link has no userinfo@host: {link!r}")
    token, _, hostport = parsed.netloc.partition("@")
    try:
        creds = _b64_decode_nopad(token).decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError) as exc:
        raise ValueError(f"ss:// link has undecodable credentials: {exc}") from exc
    if ":" not in creds:
        raise ValueError("ss:// credentials have no 'method:password' separator")
    method, _, password = creds.partition(":")
    host, port = _split_hostport(token, hostport)
    tag = unquote(parsed.fragment)
    match = _OUTLINE_TAG_RE.match(tag)
    if not match:
        raise ValueError(f"ss:// fragment is not Outline-<name>-<gb>GB-<days>D: {tag!r}")
    query = parse_qs(parsed.query)
    return {
        "method": method,
        "password": password,
        "share_host": host,
        "port": port,
        "type": query.get("type", ["tcp"])[0],
        "name": match.group("name"),
        "gb": int(match.group("gb")),
        "days": int(match.group("days")),
    }


# ---------------------------------------------------------------------------
# VLESS
# ---------------------------------------------------------------------------

def vless_link(uuid: str, share_host: str, port: int, panel_domain: str,
               ws_path: str | None = None, xhttp_path: str | None = None,
               cdn: bool = False, name: str = "",
               cdn_domain: str | None = None,
               allow_insecure: bool = False) -> str:
    """Build a vless:// link.

    TCP:   vless://uuid@SHARE_HOST:PORT?encryption=none&security=tls
               &sni=PANEL_DOMAIN&type=tcp&fp=chrome&alpn=h2,http/1.1
               #VLESS-<name>
    WS:    ...&type=ws&path=%2F<path>&host=PANEL_DOMAIN&fp=chrome
               &alpn=h2,http/1.1
    XHTTP: ...&type=xhttp&path=%2F<path>&mode=auto&xPaddingBytes=100-1000

    The share address goes ONLY in @host; sni/host stay the panel
    domain. When cdn=True, @host, sni AND host are all the CDN domain
    (Cloudflare terminates TLS). ``cdn_domain`` names that domain;
    if omitted it falls back to ``panel_domain``.

    When ``panel_domain`` is empty/blank the sni= param is OMITTED
    entirely (an empty sni= breaks some clients); a WS link's host=
    then falls back to the share host. CDN links are unaffected
    (``cdn_domain`` is always non-empty there).

    ``ws_path`` / ``xhttp_path`` are the stream paths with or without
    a leading '/'. If both are given, xhttp wins.

    ``allow_insecure`` appends &allowInsecure=1 — only for self-signed
    test certs; never for a real (Caddy/Cloudflare) certificate.
    """
    domain = (panel_domain or "").strip()
    if cdn:
        domain = (cdn_domain or domain).strip()
        host = domain
    else:
        host = share_host

    query = "encryption=none&security=tls"
    if domain:
        query += f"&sni={quote(domain, safe='')}"
    if xhttp_path is not None:
        path = xhttp_path.lstrip("/")
        query += (f"&type=xhttp&path=%2F{quote(path, safe='')}"
                  "&mode=auto&xPaddingBytes=100-1000")
    elif ws_path is not None:
        path = ws_path.lstrip("/")
        ws_host = domain or share_host
        query += (f"&type=ws&path=%2F{quote(path, safe='')}"
                  f"&host={quote(ws_host, safe='')}"
                  f"&fp=chrome&alpn={quote('h2,http/1.1', safe='')}")
    else:
        query += (f"&type=tcp&fp=chrome"
                  f"&alpn={quote('h2,http/1.1', safe='')}")
    if allow_insecure:
        query += "&allowInsecure=1"

    tag = _tag("VLESS", name) if name else "VLESS"
    return f"vless://{uuid}@{host}:{int(port)}?{query}#{tag}"


def parse_vless_link(link: str) -> dict:
    """Inverse of vless_link(): decode a vless:// link into its fields.

    Returns {uuid, share_host, port, encryption, security, sni, type,
    path, host, fp, alpn, mode, xPaddingBytes, allow_insecure, name}.
    ``path`` is the stream path with a leading '/' (or None for TCP
    links); ``host`` is the WS host header (None unless type == 'ws').
    ``sni``/``fp``/``alpn``/``mode``/``xPaddingBytes`` are None when
    the param is absent (e.g. no sni= when no panel domain was set).
    Raises ValueError on a malformed link.
    """
    parsed = urlparse(link)
    if parsed.scheme.lower() != "vless":
        raise ValueError(f"not a vless:// link: {link!r}")
    if "@" not in parsed.netloc:
        raise ValueError(f"vless:// link has no uuid@host: {link!r}")
    uuid, _, hostport = parsed.netloc.partition("@")
    if not uuid:
        raise ValueError("vless:// link has an empty uuid")
    host, port = _split_hostport(uuid, hostport)
    query = parse_qs(parsed.query)
    first = lambda key, default=None: query.get(key, [default])[0]
    raw_path = first("path")
    path = unquote(raw_path) if raw_path else None
    tag = unquote(parsed.fragment)
    name = tag[len("VLESS-"):] if tag.startswith("VLESS-") else tag
    return {
        "uuid": uuid,
        "share_host": host,
        "port": port,
        "encryption": first("encryption"),
        "security": first("security"),
        "sni": first("sni"),
        "type": first("type", "tcp"),
        "path": path,
        "host": first("host"),
        "fp": first("fp"),
        "alpn": first("alpn"),
        "mode": first("mode"),
        "xPaddingBytes": first("xPaddingBytes"),
        "allow_insecure": first("allowInsecure") == "1",
        "name": name,
    }


# ---------------------------------------------------------------------------
# Trojan
# ---------------------------------------------------------------------------

def trojan_link(password: str, share_host: str, port: int,
                panel_domain: str, name: str = "",
                allow_insecure: bool = False) -> str:
    """Build a trojan:// link.

    trojan://password@SHARE_HOST:PORT?security=tls&sni=PANEL_DOMAIN
        #Trojan-<name>

    As with VLESS, the share address goes ONLY in @host; sni stays
    the panel domain. When ``panel_domain`` is empty/blank the sni=
    param is OMITTED entirely (an empty sni= breaks some clients).
    ``allow_insecure`` appends &allowInsecure=1 —
    only for self-signed test certs.
    """
    tag = _tag("Trojan", name) if name else "Trojan"
    domain = (panel_domain or "").strip()
    query = "security=tls"
    if domain:
        query += f"&sni={quote(domain, safe='')}"
    if allow_insecure:
        query += "&allowInsecure=1"
    return (
        f"trojan://{quote(password, safe='')}@{share_host}:{int(port)}"
        f"?{query}#{tag}"
    )


def parse_trojan_link(link: str) -> dict:
    """Inverse of trojan_link().

    Returns {password, share_host, port, security, sni, name}.
    Raises ValueError on a malformed link.
    """
    parsed = urlparse(link)
    if parsed.scheme.lower() != "trojan":
        raise ValueError(f"not a trojan:// link: {link!r}")
    if "@" not in parsed.netloc:
        raise ValueError(f"trojan:// link has no password@host: {link!r}")
    password, _, hostport = parsed.netloc.partition("@")
    host, port = _split_hostport(password, hostport)
    query = parse_qs(parsed.query)
    first = lambda key, default=None: query.get(key, [default])[0]
    tag = unquote(parsed.fragment)
    name = tag[len("Trojan-"):] if tag.startswith("Trojan-") else tag
    return {
        "password": unquote(password),
        "share_host": host,
        "port": port,
        "security": first("security"),
        "sni": first("sni"),
        "allow_insecure": first("allowInsecure") == "1",
        "name": name,
    }


# ---------------------------------------------------------------------------
# Subscription text
# ---------------------------------------------------------------------------

def subscription_text(key_name: str, links_by_server: dict) -> str:
    """Plain-text subscription: one link per line, grouped by server.

    ``links_by_server`` maps a server label to one link (str) or a
    list of links. Each server group gets a '#' comment line.
    Returns the text with a trailing newline.
    """
    lines = [f"# {key_name}"]
    for label, links in links_by_server.items():
        lines.append(f"# {label}")
        if isinstance(links, str):
            links = [links]
        lines.extend(links)
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# All links for one key on one server (panel entry point)
# ---------------------------------------------------------------------------

_PROD_PORTS = {
    "outline": 1080, "vless_tls": 443, "vless_ws": 8443,
    "trojan": 443, "cdn_ws": 2083, "cdn_xhttp": 2087,
}


def build_links(key: dict, server: dict, settings: dict,
                ports: dict | None = None,
                tls_self_signed: bool = False) -> dict:
    """All links for one key on one server.

    Returns {outline, vless_tls, vless_ws, trojan, cdn_ws, cdn_xhttp},
    each a link string or None when that protocol/host is missing.
    ``key`` carries name, gb_limit_bytes, expiry_ms, uuid, password and
    protocols (list, or comma-separated string). ``server`` carries
    share_host_outline / share_host_vless / share_host_trojan /
    cdn_domain. ``settings`` carries domain/panel_domain, ws_path,
    xhttp_path, cdn_domain. ``ports`` overrides the port map (defaults
    to the production ports). ``tls_self_signed`` adds &allowInsecure=1
    to the direct TLS links only (test mode) — CDN links never get it,
    Cloudflare serves a real certificate.
    """
    import time as _time

    key = key or {}
    server = server or {}
    settings = settings or {}
    merged_ports = dict(_PROD_PORTS)
    if ports:
        merged_ports.update(ports)
    ports = merged_ports

    name = str(key.get("name") or "")
    gb = int(key.get("gb_limit_bytes") or 0) // (1024 ** 3)
    expiry = int(key.get("expiry_ms") or 0)
    days = max(0, (expiry - int(_time.time() * 1000)) // 86400000) if expiry else 0
    protos = key.get("protocols_list")
    if protos is None:
        raw = key.get("protocols") or ""
        protos = raw if isinstance(raw, list) else [p.strip() for p in str(raw).split(",") if p.strip()]
    domain = settings.get("domain") or settings.get("panel_domain") or ""
    ws_path = settings.get("ws_path") or ""
    xhttp_path = settings.get("xhttp_path") or ""
    cdn = server.get("cdn_domain") or settings.get("cdn_domain") or ""

    out = {"outline": None, "vless_tls": None, "vless_ws": None,
           "trojan": None, "cdn_ws": None, "cdn_xhttp": None}
    if "outline" in protos and server.get("share_host_outline") and key.get("password"):
        out["outline"] = outline_link(
            "chacha20-ietf-poly1305", key["password"],
            server["share_host_outline"], ports["outline"],
            name, gb, days)
    if "vless" in protos and key.get("uuid"):
        if server.get("share_host_vless"):
            out["vless_tls"] = vless_link(
                key["uuid"], server["share_host_vless"], ports["vless_tls"],
                domain, name=name, allow_insecure=tls_self_signed)
            out["vless_ws"] = vless_link(
                key["uuid"], server["share_host_vless"], ports["vless_ws"],
                domain, ws_path=ws_path or None, name=name,
                allow_insecure=tls_self_signed)
        if cdn:
            out["cdn_ws"] = vless_link(
                key["uuid"], cdn, ports["cdn_ws"], domain,
                ws_path=ws_path or None, cdn=True, name=name,
                cdn_domain=cdn)
            out["cdn_xhttp"] = vless_link(
                key["uuid"], cdn, ports["cdn_xhttp"], domain,
                xhttp_path=xhttp_path or None, cdn=True, name=name,
                cdn_domain=cdn)
    if "trojan" in protos and server.get("share_host_trojan") and key.get("password"):
        out["trojan"] = trojan_link(
            key["password"], server["share_host_trojan"], ports["trojan"],
            domain, name=name, allow_insecure=tls_self_signed)
    return out
