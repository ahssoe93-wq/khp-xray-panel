# KHP Xray Panel

One panel, many servers. A custom Xray panel by KHP — it controls Xray
directly (no 3X-UI / Marzban in between) and manages many servers from one
place, with unified keys: one customer key works on several servers.

- **Protocols (v1):** Outline (Shadowsocks), VLESS (TLS, WS), Trojan
- **Keys:** GB limit, expiry, live usage, subscription link
- **Multi-server:** one panel manages many servers; usage is summed
  across servers for the GB limit
- **Built-in controls:** Torrent Block, country-IP block, Myanmar-only mode
- **Auto backup:** database backup to Telegram, one-tap restore
- **CDN readymade:** VLESS WS / XHTTP over Cloudflare, one domain entry

Install (on an Ubuntu/Debian server, as root):

```bash
bash <(curl -Ls https://raw.githubusercontent.com/ahssoe93-wq/khp-xray-panel/main/install.sh)
```

Then open the panel and finish the setup wizard (admin login, domain,
optional Telegram bot). Each install is independent: its own server,
its own data.
