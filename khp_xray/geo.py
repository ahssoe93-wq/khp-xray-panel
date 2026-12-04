"""Routing rules + CDN helpers for the KHP Xray Panel.

Mostly pure functions. The one network call is verify_cdn() (DNS +
the public Cloudflare IP list); everything else is offline.

Branding is "KHP" only.
"""

from __future__ import annotations

import ipaddress
import secrets
import socket
import string
import urllib.request

__all__ = [
    "KNOWN_COUNTRIES",
    "routing_rules",
    "cdn_inbound_config",
    "verify_cdn",
    "random_path",
    "CLOUDFLARE_IPV4_FALLBACK",
    "CLOUDFLARE_IPV6_FALLBACK",
]

# Small known-country list for validating block_countries. Codes are
# ISO 3166-1 alpha-2, stored lowercase; input is normalised to
# lowercase before lookup.
KNOWN_COUNTRIES = frozenset({
    "mm", "th", "sg", "jp", "kr", "cn", "tw", "hk", "vn", "kh", "la",
    "my", "id", "ph", "in", "pk", "bd", "np", "lk", "ru", "ua", "by",
    "ir", "iq", "sy", "af", "tr", "sa", "ae", "qa", "kw", "ye", "sd",
    "eg", "us", "ca", "mx", "br", "ar", "cl", "ve", "cu", "gb", "de",
    "fr", "nl", "es", "it", "pl", "se", "no", "fi", "dk", "ch", "at",
    "be", "au", "nz", "za", "ng", "ke",
})

# Fallback Cloudflare ranges, used only when the live list at
# https://www.cloudflare.com/ips-v4 (and ips-v6) cannot be fetched.
# Main ranges; the live list is authoritative when reachable.
CLOUDFLARE_IPV4_FALLBACK = (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22",
    "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
    "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22",
    "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
)

CLOUDFLARE_IPV6_FALLBACK = (
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32",
    "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29",
    "2c0f:f248::/32",
)

_CF_IPV4_URL = "https://www.cloudflare.com/ips-v4"
_CF_IPV6_URL = "https://www.cloudflare.com/ips-v6"
_FETCH_TIMEOUT_S = 10

_PATH_ALPHABET = string.ascii_letters + string.digits


# ---------------------------------------------------------------------------
# Routing rules
# ---------------------------------------------------------------------------

def routing_rules(settings: dict) -> tuple[list[dict], list[str]]:
    """Build the ordered Xray routing rule list from panel settings.

    ``settings``: {torrent_block: bool, block_countries: [codes],
    myanmar_only: bool}. Country codes are case-insensitive and are
    normalised to lowercase; unknown codes are ignored and reported
    in the warnings list.

    Order (exactly as Xray evaluates it):
      1. geoip:private            -> blocked
      2. protocol bittorrent      -> blocked (only if torrent_block)
      3. source geoip blocklist   -> blocked
      4. myanmar_only: geoip:mm  -> direct, then rest -> blocked
      5. no final rule: Xray routes unmatched traffic to the first
         outbound (direct). A field rule with NO selector is rejected
         by Xray, so there is deliberately no catch-all "direct" rule.

    Returns (rules, warnings): rules is the list of rule dicts as
    Xray expects them ({"type": "field", ...}); warnings lists the
    ignored country codes.
    """
    settings = settings or {}
    torrent_block = bool(settings.get("torrent_block", False))
    myanmar_only = bool(settings.get("myanmar_only", False))

    warnings: list[str] = []
    blocked: list[str] = []
    for raw in settings.get("block_countries") or []:
        code = str(raw).strip().lower()
        if not code:
            continue
        if code in KNOWN_COUNTRIES:
            if code not in blocked:
                blocked.append(code)
        else:
            warnings.append(f"unknown country code ignored: {raw!r}")

    rules: list[dict] = [
        {"type": "field", "ip": ["geoip:private"], "outboundTag": "blocked"},
    ]
    if torrent_block:
        rules.append(
            {"type": "field", "protocol": ["bittorrent"], "outboundTag": "blocked"}
        )
    if blocked:
        rules.append({
            "type": "field",
            "source": [f"geoip:{code}" for code in blocked],
            "outboundTag": "blocked",
        })
    if myanmar_only:
        rules.append(
            {"type": "field", "ip": ["geoip:mm"], "outboundTag": "direct"}
        )
        # Catch-all needs a real selector: match every IP, then block.
        # (A {"type": "field"} rule with no selector is rejected by Xray.)
        rules.append({"type": "field", "ip": ["0.0.0.0/0", "::/0"],
                      "outboundTag": "blocked"})
    # No final catch-all rule: unmatched traffic goes to the first
    # outbound (direct) by default.
    return rules, warnings


# ---------------------------------------------------------------------------
# CDN inbounds
# ---------------------------------------------------------------------------

def cdn_inbound_config(kind: str, port: int, path: str, uuids: list) -> dict:
    """Return the Xray inbound dict for a CDN (Cloudflare) inbound.

    ``kind`` is "ws" or "xhttp". No TLS here -- Cloudflare terminates
    it. ``path`` is the stream path with or without a leading '/'.
    ``uuids`` is the list of client UUID strings.

    Raises ValueError for an unknown kind.
    """
    kind = str(kind).lower()
    if kind not in ("ws", "xhttp"):
        raise ValueError(f"unknown CDN inbound kind: {kind!r} (want 'ws' or 'xhttp')")
    clean_path = "/" + str(path).lstrip("/")
    clients = [{"id": str(u)} for u in uuids]
    stream_settings: dict
    if kind == "ws":
        stream_settings = {
            "network": "ws",
            "wsSettings": {"path": clean_path},
        }
    else:
        stream_settings = {
            "network": "xhttp",
            "xhttpSettings": {"path": clean_path},
        }
    return {
        "tag": f"vless-{kind}-cdn",
        "port": int(port),
        "listen": "0.0.0.0",
        "protocol": "vless",
        "settings": {
            "clients": clients,
            "decryption": "none",
        },
        "streamSettings": stream_settings,
    }


# ---------------------------------------------------------------------------
# CDN verification
# ---------------------------------------------------------------------------

def _fetch_cf_ranges(url: str, fallback: tuple) -> list:
    """Fetch one Cloudflare IP list; fall back to the embedded ranges."""
    try:
        with urllib.request.urlopen(url, timeout=_FETCH_TIMEOUT_S) as resp:
            text = resp.read().decode("utf-8", "replace")
        ranges = [line.strip() for line in text.splitlines() if line.strip()]
        if ranges:
            return ranges
    except Exception:
        pass
    return list(fallback)


def _ip_in_ranges(ip: str, ranges: list) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for entry in ranges:
        try:
            if addr in ipaddress.ip_network(entry, strict=False):
                return True
        except ValueError:
            continue
    return False


def verify_cdn(domain: str) -> dict:
    """Check whether a domain is fronted by Cloudflare.

    Resolves the domain, fetches the Cloudflare IP lists (10s
    timeout, embedded fallback ranges if the fetch fails) and
    reports whether ALL resolved IPs sit inside Cloudflare ranges.

    Returns {ok, cdn, ips, error}:
      ok    -- False only when the domain could not be resolved.
      cdn   -- True when every resolved IP is a Cloudflare IP.
      ips   -- the resolved IP strings (deduplicated, sorted).
      error -- str on DNS failure, else None.
    """
    try:
        infos = socket.getaddrinfo(domain, 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        return {"ok": False, "cdn": False, "ips": [], "error": f"DNS resolve failed: {exc}"}
    except OSError as exc:
        return {"ok": False, "cdn": False, "ips": [], "error": f"DNS resolve failed: {exc}"}

    ips = sorted({info[4][0] for info in infos})
    if not ips:
        return {"ok": False, "cdn": False, "ips": [], "error": "DNS returned no addresses"}

    v4 = [ip for ip in ips if "." in ip]
    v6 = [ip for ip in ips if ":" in ip]
    cdn = True
    if v4:
        v4_ranges = _fetch_cf_ranges(_CF_IPV4_URL, CLOUDFLARE_IPV4_FALLBACK)
        cdn = cdn and all(_ip_in_ranges(ip, v4_ranges) for ip in v4)
    if v6:
        v6_ranges = _fetch_cf_ranges(_CF_IPV6_URL, CLOUDFLARE_IPV6_FALLBACK)
        cdn = cdn and all(_ip_in_ranges(ip, v6_ranges) for ip in v6)
    return {"ok": True, "cdn": cdn, "ips": ips, "error": None}


# ---------------------------------------------------------------------------
# Random path segment
# ---------------------------------------------------------------------------

def random_path(n: int = 8) -> str:
    """URL-safe random path segment (letters + digits), default 8 chars."""
    return "".join(secrets.choice(_PATH_ALPHABET) for _ in range(int(n)))
