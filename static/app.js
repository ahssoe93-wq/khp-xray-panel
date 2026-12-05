/* KHP Xray Panel — single app script. Vanilla JS + fetch, no dependencies.
   Every /api/ call is defensive: if the backend endpoint is not built yet
   (404 / network error) the page shows a toast and keeps working, never
   crashes. Endpoints used are only the ones in ARCHITECTURE.md, plus
   /api/setup and /api/update which the backend owner still has to confirm
   (see README notes in the final report). */

"use strict";

const $ = (sel, el) => (el || document).querySelector(sel);
const $$ = (sel, el) => Array.from((el || document).querySelectorAll(sel));

/* ---------------- API helper ---------------- */

async function api(path, opts) {
  opts = opts || {};
  const method = opts.method || "GET";
  try {
    const fetchOpts = { method: method, credentials: "same-origin", headers: {} };
    if (opts.body !== undefined && opts.body !== null) {
      fetchOpts.headers["Content-Type"] = "application/json";
      fetchOpts.body = JSON.stringify(opts.body);
    }
    if (opts.form) { fetchOpts.body = opts.form; } // FormData: browser sets boundary
    const res = await fetch(path, fetchOpts);
    let data = null;
    const text = await res.text();
    if (text) {
      try { data = JSON.parse(text); } catch (e) { data = { raw: text }; }
    }
    if (res.status === 401 && !window.location.pathname.match(/^\/(login)?$/)) {
      window.location.href = "/login";
      return { ok: false, status: 401, data: data, redirected: true };
    }
    return { ok: res.ok, status: res.status, data: data };
  } catch (e) {
    return { ok: false, status: 0, data: null, error: String(e) };
  }
}

function apiErrorMessage(res, fallback) {
  if (res.status === 404) return "Not available yet — the backend is still building this part.";
  if (res.status === 0) return "Could not reach the panel server.";
  if (res.data && res.data.error) return String(res.data.error);
  if (res.data && res.data.message) return String(res.data.message);
  return fallback || ("Request failed (HTTP " + res.status + ").");
}

/* ---------------- Push errors ---------------- */
/* Key create/update/delete/renew/swap/toggle and settings-save all
   return push_errors: the key IS saved in the panel DB, but the push
   to a server failed, so the key is NOT on that server's Xray. Before
   v1.0.4 the UI never showed this and a failed push looked exactly
   like success — a whole night was lost to it. Always surface it. */

function pushErrorsOf(res) {
  const pe = res && res.data && res.data.push_errors;
  return Array.isArray(pe) ? pe : [];
}

function pushErrorText(res) {
  return pushErrorsOf(res).map(function (e) {
    return "Push failed on " + (e.server || "server") + ": " + (e.error || "push failed") +
      " — key saved in panel but NOT on the server.";
  }).join(" ");
}

/* Show an error toast when the response carries push errors.
   Returns true when there were errors. The success path is unchanged
   when pushes succeed. */
function warnPushErrors(res) {
  const t = pushErrorText(res);
  if (t) toast(t, "error");
  return !!t;
}

/* Red warning line for inline result screens (Add-key result). */
function pushErrorHtml(res) {
  const t = pushErrorText(res);
  return t ? '<p class="push-warn">' + esc(t) + "</p>" : "";
}

/* ---------------- Toast ---------------- */

function toast(msg, kind) {
  const root = $("#toast-root");
  if (!root) { alert(msg); return; }
  const el = document.createElement("div");
  el.className = "toast" + (kind ? " toast-" + kind : "");
  el.textContent = msg;
  root.appendChild(el);
  setTimeout(function () { el.remove(); }, 4200);
}

/* ---------------- Formatting ---------------- */

function esc(s) {
  return String(s === undefined || s === null ? "" : s)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

const GB = 1073741824; // panel GB = 2^30 bytes (400 GB = 429496729600)

function fmtGB(bytes) {
  bytes = Number(bytes) || 0;
  const gb = bytes / GB;
  if (gb >= 100) return String(Math.round(gb));
  return String(Math.round(gb * 10) / 10);
}

function fmtBytes(bytes) {
  bytes = Number(bytes) || 0;
  if (bytes >= 1099511627776) return (bytes / 1099511627776).toFixed(1).replace(/\.0$/, "") + " TB";
  if (bytes >= GB) return (bytes / GB).toFixed(1).replace(/\.0$/, "") + " GB";
  if (bytes >= 1048576) return (bytes / 1048576).toFixed(1).replace(/\.0$/, "") + " MB";
  return String(bytes) + " B";
}

const MONTHS_SHORT = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

function fmtDate(ms) {
  if (!ms) return "No expiry";
  const d = new Date(Number(ms));
  if (isNaN(d.getTime())) return "No expiry";
  return d.getDate() + " " + MONTHS_SHORT[d.getMonth()] + " " + d.getFullYear();
}

function daysUntil(ms) {
  if (!ms) return null;
  return Math.floor((Number(ms) - Date.now()) / 86400000);
}

function copyText(text, label) {
  const done = function () { toast((label || "Copied") + " copied.", "success"); };
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(done, function () { fallbackCopy(text); done(); });
  } else {
    fallbackCopy(text); done();
  }
}

function fallbackCopy(text) {
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.style.position = "fixed"; ta.style.opacity = "0";
  document.body.appendChild(ta);
  ta.select();
  try { document.execCommand("copy"); } catch (e) { /* ignore */ }
  ta.remove();
}

/* Two-tap confirm for destructive actions. First tap arms the button
   ("Tap again to confirm"), second tap within 3s runs the action. */
function armConfirm(btn, action) {
  if (btn.dataset.armed === "1") {
    delete btn.dataset.armed;
    btn.classList.remove("armed");
    btn.textContent = btn.dataset.origText || btn.textContent;
    action();
    return;
  }
  btn.dataset.armed = "1";
  btn.dataset.origText = btn.textContent;
  btn.classList.add("armed");
  btn.textContent = "Tap again to confirm";
  setTimeout(function () {
    if (btn.dataset.armed === "1") {
      delete btn.dataset.armed;
      btn.classList.remove("armed");
      btn.textContent = btn.dataset.origText || btn.textContent;
    }
  }, 3000);
}

/* ---------------- Shared state ---------------- */

let cachedServers = null;   // [{id,label,country,host,...}]
let cachedKeys = null;      // [{id,name,expiry_ms,gb_limit_bytes,used_total,...}]

async function loadServers() {
  const res = await api("/api/servers");
  if (!res.ok) { cachedServers = []; return []; }
  const list = Array.isArray(res.data) ? res.data
    : (res.data && Array.isArray(res.data.servers) ? res.data.servers : []);
  cachedServers = list;
  return list;
}

function serverLabelById(id) {
  if (!cachedServers) return String(id);
  const s = cachedServers.find(function (x) { return String(x.id) === String(id); });
  return s ? (s.label || s.host || String(id)) : String(id);
}

function keyServerIds(key) {
  if (Array.isArray(key.servers)) return key.servers;
  if (Array.isArray(key.server_ids)) return key.server_ids;
  if (typeof key.servers_json === "string") {
    try { const v = JSON.parse(key.servers_json); return Array.isArray(v) ? v : []; } catch (e) { return []; }
  }
  if (Array.isArray(key.servers_json)) return key.servers_json;
  return [];
}

function keyUsedBytes(key) {
  if (typeof key.used_total === "number") return key.used_total;
  if (typeof key.used === "number") return key.used;
  if (typeof key.used_bytes === "number") return key.used_bytes;
  return 0;
}

function keyProtocols(key) {
  if (Array.isArray(key.protocols)) return key.protocols;
  if (typeof key.protocols === "string") {
    try { const v = JSON.parse(key.protocols); return Array.isArray(v) ? v : [key.protocols]; } catch (e) { return [key.protocols]; }
  }
  return [];
}

/* ---------------- Header chip ---------------- */

function setHeaderChip(servers, downCount) {
  const chip = $("#server-chip");
  if (!chip) return;
  const enabled = (servers || []).filter(function (s) { return s.enabled !== false; });
  if (!enabled.length) { chip.hidden = true; return; }
  chip.hidden = false;
  $("#server-chip-label").textContent = enabled[0].label || enabled[0].host || "Server";
  const dot = $(".dot", chip);
  if (dot) dot.className = "dot " + ((downCount || 0) > 0 ? "dot-red" : "dot-green");
  chip.classList.toggle("down", (downCount || 0) > 0);
}

/* ---------------- Header version ---------------- */
/* The header sub-line is the panel version on every page
   ("v1.0.4" in white under the lime title). Fetched once on load;
   nothing else writes #header-sub any more. */

async function loadHeaderVersion() {
  const sub = $("#header-sub");
  if (!sub) return;
  const res = await api("/api/version");
  if (res.ok && res.data && res.data.version) {
    sub.textContent = "v" + res.data.version;
  } else {
    sub.textContent = "";
  }
}

/* ---------------- Dashboard ---------------- */

let dashProtocol = "outline"; // outline | vless | trojan
let dashSearch = "";
let expiringOnly = false; // banner filter: show only keys expiring in 3 days

/* Keys expiring within this many days count as "expiring soon". */
const EXPIRING_DAYS = 3;

function isExpiringSoon(key) {
  const d = daysUntil(key.expiry_ms);
  return key.enabled !== false && d !== null && d >= 0 && d <= EXPIRING_DAYS;
}

function keyMatchesProtocol(key, proto) {
  const protos = keyProtocols(key).map(function (p) { return String(p).toLowerCase(); });
  if (!protos.length) return true; // unknown: show under every tab
  if (proto === "outline") return protos.indexOf("outline") !== -1 || protos.indexOf("shadowsocks") !== -1;
  if (proto === "vless") return protos.indexOf("vless") !== -1;
  if (proto === "trojan") return protos.indexOf("trojan") !== -1;
  return true;
}

function keyStatus(key) {
  const used = keyUsedBytes(key);
  const limit = Number(key.gb_limit_bytes) || 0;
  const pct = limit > 0 ? (used / limit) * 100 : 0;
  if (key.enabled === false) return { cls: "muted", dot: "", text: "Disabled" };
  if (key.expiry_ms && Number(key.expiry_ms) < Date.now()) return { cls: "bad", dot: "dot-red", text: "Expired" };
  if (pct >= 90) return { cls: "warn", dot: "dot-orange", text: Math.round(pct) + "% used" };
  if (key.online === true) return { cls: "", dot: "dot-green", text: "Online" };
  return { cls: "", dot: "dot-green", text: "Active" };
}

function keyCardHtml(key) {
  const used = keyUsedBytes(key);
  const limit = Number(key.gb_limit_bytes) || 0;
  const pct = limit > 0 ? Math.min(100, (used / limit) * 100) : 0;
  const fillCls = pct >= 95 ? "gb-fill crit" : (pct >= 80 ? "gb-fill warn" : "gb-fill");
  const st = keyStatus(key);
  const dLeft = daysUntil(key.expiry_ms);
  let expText = fmtDate(key.expiry_ms);
  let expCls = "key-expiry";
  if (key.expiry_ms && Number(key.expiry_ms) < Date.now()) {
    expCls = "key-expiry expired";
  } else if (dLeft !== null && dLeft >= 0 && dLeft <= EXPIRING_DAYS) {
    // Amber "N days left" badge instead of the date.
    expCls = "key-expiry soon";
    expText = dLeft === 0 ? "Expires today"
      : dLeft + (dLeft === 1 ? " day left" : " days left");
  }
  return '<button type="button" class="key-card" data-key-id="' + esc(key.id) + '">' +
    '<span class="key-top"><span class="key-name">' + esc(key.name) + '</span>' +
    '<span class="' + expCls + '">' + esc(expText) + '</span></span>' +
    '<span class="key-bottom"><span class="key-usage">' + esc(fmtGB(used)) + " / " + esc(fmtGB(limit)) + ' GB</span>' +
    '<span class="key-status ' + st.cls + '"><span class="dot ' + st.dot + '"></span>' + esc(st.text) + "</span></span>" +
    '<span class="gb-bar"><span class="' + fillCls + '" style="width:' + Math.round(pct) + '%"></span></span>' +
    "</button>";
}

function renderDashboardKeys() {
  const listEl = $("#key-list");
  const expEl = $("#expiring-list");
  if (!listEl) return;
  const keys = cachedKeys || [];
  const q = dashSearch.trim().toLowerCase();

  // Expiring soon: expires within EXPIRING_DAYS, not already expired, enabled.
  const soon = keys.filter(isExpiringSoon)
    .sort(function (a, b) { return Number(a.expiry_ms) - Number(b.expiry_ms); });
  const soonIds = {};
  soon.forEach(function (k) { soonIds[String(k.id)] = true; });
  if (!soon.length) expiringOnly = false;

  // Slim amber banner above the list; tap to filter to expiring keys only.
  const banner = $("#expiring-banner");
  if (banner) {
    if (!soon.length) {
      banner.hidden = true;
    } else {
      banner.hidden = false;
      const n = soon.length;
      banner.textContent = expiringOnly
        ? "Showing expiring keys — tap to show all"
        : "! " + n + (n === 1 ? " key" : " keys") + " expiring within 3 days — tap to view";
    }
  }

  const filtered = keys.filter(function (k) {
    if (!keyMatchesProtocol(k, dashProtocol)) return false;
    if (expiringOnly && !soonIds[String(k.id)]) return false;
    if (q) {
      // Name match either way: typed name, OR a pasted ss:// link whose
      // tag (Outline-<name>-…GB-…D / VLESS-<name> / Trojan-<name>)
      // contains the key name.
      const name = String(k.name || "").toLowerCase();
      if (!name) return false;
      if (name.indexOf(q) === -1 && q.indexOf(name) === -1) return false;
    }
    return true;
  });

  if (!filtered.length) {
    listEl.innerHTML = '<p class="empty-note">' +
      (expiringOnly ? "No expiring keys on this tab." : 'No keys yet. Tap "+ Add Key" to create one.') + "</p>";
  } else {
    listEl.innerHTML = filtered.map(keyCardHtml).join("");
    $$(".key-card", listEl).forEach(function (card) {
      card.addEventListener("click", function () { openKeyDetail(card.dataset.keyId); });
    });
  }

  // Expiring soon section below the list (same 3-day window).
  if (expEl) {
    const sec = $("#expiring-section");
    if (!soon.length) {
      if (sec) sec.hidden = true;
      expEl.innerHTML = "";
    } else {
      if (sec) sec.hidden = false;
      expEl.innerHTML = soon.map(keyCardHtml).join("");
      $$(".key-card", expEl).forEach(function (card) {
        card.addEventListener("click", function () { openKeyDetail(card.dataset.keyId); });
      });
    }
  }
}

/* ---------------- Online list (tap the Online stat card) ---------------- */

let onlineListOpen = false;

function onlineRowHtml(u) {
  const protos = Array.isArray(u.protocols) ? u.protocols : [];
  const protoText = protos.map(function (p) {
    const s = String(p).toLowerCase();
    return s === "vless" ? "VLESS" : s.charAt(0).toUpperCase() + s.slice(1);
  }).join(", ");
  const where = [protoText, u.server].filter(Boolean).join(" • ");
  return '<div class="online-row">' +
    '<div class="online-row-top"><span class="online-row-name"><span class="dot dot-green"></span>' + esc(u.name || "?") + '</span>' +
    '<span class="online-row-state">Online</span></div>' +
    (u.ip ? '<div class="online-row-meta">IP&nbsp;&nbsp;' + esc(u.ip) + "</div>" : "") +
    '<div class="online-row-meta">Used&nbsp;&nbsp;' + esc(fmtBytes(u.usage)) + "</div>" +
    (where ? '<div class="online-row-meta">' + esc(where) + "</div>" : "") +
    "</div>";
}

function closeOnlineList() {
  onlineListOpen = false;
  const box = $("#online-list");
  if (box) { box.hidden = true; box.innerHTML = ""; }
  const card = $("#stat-online-card");
  if (card) { card.classList.remove("active"); card.setAttribute("aria-expanded", "false"); }
}

async function toggleOnlineList() {
  if (onlineListOpen) { closeOnlineList(); return; }
  const res = await api("/api/online");
  if (!res.ok) {
    if (res.status === 404) toast("Online list is not available yet.", "error");
    else toast(apiErrorMessage(res, "Could not load the online list."), "error");
    return;
  }
  const list = Array.isArray(res.data && res.data.online) ? res.data.online : [];
  const box = $("#online-list");
  if (!box) return;
  box.innerHTML = '<div class="online-list-title">ONLINE NOW&nbsp;&nbsp;(' + list.length + ")</div>" +
    (list.length ? list.map(onlineRowHtml).join("") : '<p class="empty-note">No users online right now.</p>');
  box.hidden = false;
  onlineListOpen = true;
  const card = $("#stat-online-card");
  if (card) { card.classList.add("active"); card.setAttribute("aria-expanded", "true"); }
}

async function initDashboard() {
  // Online stat card -> online list
  const onlineCard = $("#stat-online-card");
  if (onlineCard) {
    onlineCard.addEventListener("click", toggleOnlineList);
    onlineCard.addEventListener("keydown", function (e) {
      if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggleOnlineList(); }
    });
  }
  // Expiring banner -> filter the list to expiring keys only
  const banner = $("#expiring-banner");
  if (banner) {
    banner.addEventListener("click", function () {
      expiringOnly = !expiringOnly;
      renderDashboardKeys();
    });
  }

  // Tabs
  $$(".tab").forEach(function (tab) {
    tab.addEventListener("click", function () {
      dashProtocol = tab.dataset.protocol;
      $$(".tab").forEach(function (t) { t.classList.toggle("active", t === tab); });
      renderDashboardKeys();
    });
  });
  const search = $("#key-search");
  if (search) {
    search.addEventListener("input", function () { dashSearch = search.value; renderDashboardKeys(); });
  }

  // Overview stats (the header sub-line is the version, set by loadHeaderVersion)
  const ov = await api("/api/overview");
  if (ov.ok && ov.data) {
    const d = ov.data;
    const set = function (id, v) { const el = $(id); if (el) el.textContent = v; };
    set("#stat-keys", d.keys !== undefined ? String(d.keys) : "—");
    set("#stat-online", d.online !== undefined ? String(d.online) : "—");
    set("#stat-used", d.used !== undefined ? fmtBytes(d.used) : "—");
    var downCount = d.down || 0;
    const servers = await loadServers();
    setHeaderChip(servers, downCount);
  } else {
    toast(apiErrorMessage(ov, "Overview not available."), "error");
    const servers = await loadServers();
    setHeaderChip(servers, 0);
  }

  // Keys
  const kr = await api("/api/keys");
  if (kr.ok && kr.data) {
    cachedKeys = Array.isArray(kr.data) ? kr.data
      : (Array.isArray(kr.data.keys) ? kr.data.keys : []);
  } else {
    cachedKeys = [];
    toast(apiErrorMessage(kr, "Key list not available."), "error");
  }
  renderDashboardKeys();

  const addBtn = $("#add-key-btn");
  if (addBtn) addBtn.addEventListener("click", openAddKey);
}

/* ---------------- Key detail modal ---------------- */

function openModal(id) {
  const ov = $(id);
  if (ov) ov.hidden = false;
  document.body.style.overflow = "hidden";
}
function closeModal(id) {
  const ov = $(id);
  if (ov) ov.hidden = true;
  document.body.style.overflow = "";
}

function linkRowHtml(label, value) {
  if (!value) {
    return '<div class="link-row"><div class="link-label">' + esc(label) + '</div>' +
      '<div class="link-value missing">Not available for this server</div></div>';
  }
  return '<div class="link-row"><div class="link-label">' + esc(label) + '</div>' +
    '<div class="link-value">' + esc(value) + '</div>' +
    '<button type="button" class="btn btn-ghost btn-small copy-btn" data-copy="' + esc(value) + '">Copy</button></div>';
}

function unwrapLinks(data, serverLabel) {
  // GET /api/keys/<id>/links returns {ok, links: {<label>: {...}}}.
  // Unwrap the per-server dict; fall back to the first server's links,
  // then to the body itself (older/flat shape).
  var links = (data && data.links) || null;
  if (links) {
    if (serverLabel && links[serverLabel]) return links[serverLabel];
    var labels = Object.keys(links);
    if (labels.length) return links[labels[0]];
    return {};
  }
  return data || {};
}

async function fillKeyLinks(keyId, serverLabel) {
  const box = $("#key-links");
  if (!box) return;
  box.innerHTML = '<p class="section-note">Loading links…</p>';
  const res = await api("/api/keys/" + encodeURIComponent(keyId) + "/links?server=" + encodeURIComponent(serverLabel));
  if (!res.ok || !res.data) {
    box.innerHTML = '<p class="section-note">' + esc(apiErrorMessage(res, "Links not available.")) + "</p>";
    return;
  }
  const d = unwrapLinks(res.data, serverLabel);
  box.innerHTML =
    linkRowHtml("Outline", d.outline) +
    linkRowHtml("VLESS TLS", d.vless_tls) +
    linkRowHtml("VLESS WS", d.vless_ws) +
    linkRowHtml("Trojan", d.trojan) +
    linkRowHtml("CDN WS", d.cdn_ws) +
    linkRowHtml("CDN XHTTP", d.cdn_xhttp);
  $$(".copy-btn", box).forEach(function (b) {
    b.addEventListener("click", function () { copyText(b.dataset.copy, "Link"); });
  });
}

async function openKeyDetail(keyId) {
  let key = (cachedKeys || []).find(function (k) { return String(k.id) === String(keyId); });
  if (!key) {
    const res = await api("/api/keys/" + encodeURIComponent(keyId));
    if (res.ok && res.data) key = res.data.key || res.data;
  }
  if (!key) { toast("Could not load this key.", "error"); return; }

  $("#key-detail-title").textContent = key.name || "Key";
  const used = keyUsedBytes(key);
  const limit = Number(key.gb_limit_bytes) || 0;
  const st = keyStatus(key);
  $("#key-detail-meta").innerHTML =
    '<div class="kv"><span class="k">Status</span><span class="v">' + esc(st.text) + "</span></div>" +
    '<div class="kv"><span class="k">Expiry</span><span class="v">' + esc(fmtDate(key.expiry_ms)) + "</span></div>" +
    '<div class="kv"><span class="k">Usage</span><span class="v">' + esc(fmtGB(used)) + " / " + esc(fmtGB(limit)) + " GB</span></div>" +
    '<div class="kv"><span class="k">Protocols</span><span class="v">' + esc(keyProtocols(key).join(", ") || "—") + "</span></div>" +
    '<div class="kv"><span class="k">Servers</span><span class="v">' + esc(keyServerIds(key).map(serverLabelById).join(", ") || "—") + "</span></div>";

  // Server selector for links (keys can live on several servers)
  const sel = $("#key-link-server");
  const selField = $("#key-link-server-field");
  const ids = keyServerIds(key);
  if (sel) {
    if (ids.length > 1) {
      if (selField) selField.hidden = false;
      sel.innerHTML = ids.map(function (id) {
        return '<option value="' + esc(serverLabelById(id)) + '">' + esc(serverLabelById(id)) + "</option>";
      }).join("");
      sel.onchange = function () { fillKeyLinks(key.id, sel.value); };
    } else {
      if (selField) selField.hidden = true;
    }
  }
  const firstLabel = ids.length ? serverLabelById(ids[0]) : "";
  fillKeyLinks(key.id, firstLabel);

  // Subscription link
  const subBtn = $("#key-sub-copy");
  if (subBtn) {
    const token = key.subscription_token || key.token || key.sub_token;
    subBtn.style.display = token ? "" : "none";
    subBtn.onclick = function () { copyText(window.location.origin + "/api/subscription/" + token, "Subscription link"); };
  }

  // Wire actions
  const renew = function (months) {
    return async function () {
      const res = await api("/api/keys/" + encodeURIComponent(key.id) + "/renew", { method: "POST", body: { months: months } });
      if (!res.ok) { toast(apiErrorMessage(res, "Renew failed."), "error"); return; }
      toast("Key renewed by " + months + " month" + (months > 1 ? "s" : "") + ".", "success");
      warnPushErrors(res);
      closeModal("#key-modal");
      refreshKeysAfterChange();
    };
  };
  const r1 = $("#key-renew-1"); if (r1) r1.onclick = renew(1);
  const r2 = $("#key-renew-2"); if (r2) r2.onclick = renew(2);
  const r3 = $("#key-renew-3"); if (r3) r3.onclick = renew(3);

  const swapBtn = $("#key-swap");
  if (swapBtn) {
    swapBtn.onclick = function () {
      armConfirm(swapBtn, async function () {
        const res = await api("/api/keys/" + encodeURIComponent(key.id) + "/swap", { method: "POST", body: {} });
        if (!res.ok) { toast(apiErrorMessage(res, "Swap failed."), "error"); return; }
        toast("Key swapped — old link no longer works.", "success");
        warnPushErrors(res);
        closeModal("#key-modal");
        refreshKeysAfterChange();
      });
    };
  }

  const toggleBtn = $("#key-toggle");
  if (toggleBtn) {
    toggleBtn.textContent = key.enabled === false ? "Enable key" : "Disable key";
    toggleBtn.onclick = async function () {
      const res = await api("/api/keys/" + encodeURIComponent(key.id) + "/toggle", { method: "POST", body: {} });
      if (!res.ok) { toast(apiErrorMessage(res, "Could not change key state."), "error"); return; }
      toast(key.enabled === false ? "Key enabled." : "Key disabled.", "success");
      warnPushErrors(res);
      closeModal("#key-modal");
      refreshKeysAfterChange();
    };
  }

  const editBtn = $("#key-edit-gb");
  if (editBtn) {
    editBtn.onclick = async function () {
      const box = $("#key-edit-gb-box");
      if (!box) return;
      if (box.hidden) {
        box.hidden = false;
        const inp = $("#key-edit-gb-input");
        if (inp) { inp.value = fmtGB(limit); inp.focus(); }
        return;
      }
      const inp = $("#key-edit-gb-input");
      const gb = parseFloat(inp ? inp.value : "");
      if (!gb || gb <= 0) { toast("Enter a GB limit above 0.", "error"); return; }
      const res = await api("/api/keys/" + encodeURIComponent(key.id), { method: "PUT", body: { gb_limit_bytes: Math.round(gb * GB) } });
      if (!res.ok) { toast(apiErrorMessage(res, "Could not update GB limit."), "error"); return; }
      toast("GB limit updated to " + gb + " GB.", "success");
      warnPushErrors(res);
      box.hidden = true;
      closeModal("#key-modal");
      refreshKeysAfterChange();
    };
  }

  const delBtn = $("#key-delete");
  if (delBtn) {
    delBtn.onclick = function () {
      armConfirm(delBtn, async function () {
        const res = await api("/api/keys/" + encodeURIComponent(key.id), { method: "DELETE" });
        if (!res.ok) { toast(apiErrorMessage(res, "Delete failed."), "error"); return; }
        toast("Key deleted.", "success");
        warnPushErrors(res);
        closeModal("#key-modal");
        refreshKeysAfterChange();
      });
    };
  }

  openModal("#key-modal");
}

async function refreshKeysAfterChange() {
  const kr = await api("/api/keys");
  if (kr.ok && kr.data) {
    cachedKeys = Array.isArray(kr.data) ? kr.data : (Array.isArray(kr.data.keys) ? kr.data.keys : []);
  }
  if ($("#key-list")) renderDashboardKeys();
  if ($("#server-keys")) renderServerKeys();
}

/* ---------------- Add Key ---------------- */

const MONTH_GB = { 1: 400, 2: 1000, 3: 1500 };
let addKeyMonths = 1;

async function openAddKey() {
  // Server checkboxes
  const box = $("#add-servers");
  if (box) {
    if (!cachedServers) await loadServers();
    const servers = (cachedServers || []).filter(function (s) { return s.enabled !== false; });
    if (!servers.length) {
      box.innerHTML = '<p class="section-note">No servers yet — add a server in Settings first.</p>';
    } else {
      box.innerHTML = servers.map(function (s) {
        return '<label class="check-row"><input type="checkbox" name="add-server" value="' + esc(s.id) + '" checked> ' +
          esc(s.label || s.host) + ' <span class="section-note">(' + esc(s.country || "") + ")</span></label>";
      }).join("");
    }
  }
  const nameInput = $("#add-name");
  if (nameInput) nameInput.value = "";
  setAddMonths(1);
  const result = $("#add-result");
  if (result) { result.hidden = true; result.innerHTML = ""; }
  const form = $("#add-form");
  if (form) form.hidden = false;
  openModal("#add-modal");
}

function setAddMonths(m) {
  addKeyMonths = m;
  $$("#add-months .seg").forEach(function (seg) {
    seg.classList.toggle("active", Number(seg.dataset.months) === m);
  });
  const gb = $("#add-gb");
  if (gb) gb.value = MONTH_GB[m];
}

async function submitAddKey() {
  const name = ($("#add-name") || {}).value || "";
  if (!name.trim()) { toast("Enter a customer name.", "error"); return; }
  const gbVal = parseFloat(($("#add-gb") || {}).value || "");
  if (!gbVal || gbVal <= 0) { toast("Enter a GB limit above 0.", "error"); return; }
  const protocols = $$('input[name="add-protocol"]:checked').map(function (c) { return c.value; });
  if (!protocols.length) { toast("Pick at least one protocol.", "error"); return; }
  const servers = $$('input[name="add-server"]:checked').map(function (c) { return c.value; });
  if (!servers.length) { toast("Pick at least one server.", "error"); return; }

  const btn = $("#add-submit");
  if (btn) btn.disabled = true;
  const res = await api("/api/keys", {
    method: "POST",
    body: {
      name: name.trim(),
      months: addKeyMonths,
      gb_limit_bytes: Math.round(gbVal * GB),
      protocols: protocols,
      servers: servers
    }
  });
  if (btn) btn.disabled = false;
  if (!res.ok) { toast(apiErrorMessage(res, "Could not create key."), "error"); return; }

  const created = (res.data && (res.data.key || res.data)) || {};
  const keyId = created.id;
  const form = $("#add-form");
  const result = $("#add-result");
  if (form) form.hidden = true;
  if (result) {
    result.hidden = false;
    result.innerHTML = '<h3>Key created: ' + esc(name.trim()) + "</h3>" +
      pushErrorHtml(res) +
      '<p class="section-note">Send the links below to the customer. Each link is copied with its Copy button.</p>' +
      '<div id="add-links"><p class="section-note">Loading links…</p></div>';
  }
  toast("Key created.", "success");
  refreshKeysAfterChange();

  // Load links for the first chosen server
  if (keyId) {
    const firstLabel = serverLabelById(servers[0]);
    const lr = await api("/api/keys/" + encodeURIComponent(keyId) + "/links?server=" + encodeURIComponent(firstLabel));
    const box = $("#add-links");
    if (box) {
      if (!lr.ok || !lr.data) {
        box.innerHTML = '<p class="section-note">' + esc(apiErrorMessage(lr, "Links not available.")) + "</p>";
      } else {
        const d = unwrapLinks(lr.data, firstLabel);
        box.innerHTML =
          linkRowHtml("Outline", d.outline) +
          linkRowHtml("VLESS TLS", d.vless_tls) +
          linkRowHtml("VLESS WS", d.vless_ws) +
          linkRowHtml("Trojan", d.trojan) +
          linkRowHtml("CDN WS", d.cdn_ws) +
          linkRowHtml("CDN XHTTP", d.cdn_xhttp);
        $$(".copy-btn", box).forEach(function (b) {
          b.addEventListener("click", function () { copyText(b.dataset.copy, "Link"); });
        });
      }
    }
  }
}

/* ---------------- Servers page ---------------- */

async function renderServerKeys() {
  const wrap = $("#server-keys");
  if (!wrap) return;
  const keys = cachedKeys || [];
  const servers = cachedServers || [];
  wrap.innerHTML = servers.map(function (s) {
    const skeys = keys.filter(function (k) { return keyServerIds(k).map(String).indexOf(String(s.id)) !== -1; });
    const rows = skeys.length ? skeys.map(function (k) {
      const used = keyUsedBytes(k);
      const limit = Number(k.gb_limit_bytes) || 0;
      const st = keyStatus(k);
      return '<div class="mini-key" data-key-id="' + esc(k.id) + '">' +
        '<div class="mini-key-top"><span class="mini-key-name">' + esc(k.name) + '</span>' +
        '<span class="mini-key-meta">' + esc(fmtDate(k.expiry_ms)) + " • " + esc(fmtGB(used)) + " / " + esc(fmtGB(limit)) + " GB</span></div>" +
        '<div class="mini-key-actions">' +
        '<button type="button" class="mini-btn act-copy">Copy link</button>' +
        '<button type="button" class="mini-btn act-renew" data-months="1">Renew +1 mo</button>' +
        '<button type="button" class="mini-btn act-renew" data-months="2">Renew +2 mo</button>' +
        '<button type="button" class="mini-btn act-renew" data-months="3">Renew +3 mo</button>' +
        '<button type="button" class="mini-btn act-swap">Swap</button>' +
        '<button type="button" class="mini-btn act-toggle">' + (k.enabled === false ? "Enable" : "Disable") + "</button>" +
        '<button type="button" class="mini-btn act-gb">Edit GB</button>' +
        '<button type="button" class="mini-btn danger act-delete">Delete</button>' +
        "</div></div>";
    }).join("") : '<p class="section-note">No keys on this server yet.</p>';
    return '<div class="server-row"><div class="server-head"><div>' +
      '<div class="server-name">' + esc(s.label || s.host) + "</div>" +
      '<div class="server-meta">' + esc(s.country || "") + " • " + esc(s.host || "") + " • " + skeys.length + " keys</div></div>" +
      '<span class="pill ' + (s.enabled === false ? "pill-grey" : "pill-green") + '">' + (s.enabled === false ? "Disabled" : "Active") + "</span></div>" +
      '<div class="server-actions">' +
      '<button type="button" class="btn btn-ghost btn-small srv-test" data-server-id="' + esc(s.id) + '">Test connection</button>' +
      '<span class="srv-test-result section-note" data-server-id="' + esc(s.id) + '"></span>' +
      "</div>" + rows + "</div>";
  }).join("");

  // Wire test buttons
  $$(".srv-test", wrap).forEach(function (btn) {
    btn.addEventListener("click", async function () {
      const out = $('.srv-test-result[data-server-id="' + btn.dataset.serverId + '"]', wrap);
      if (out) out.textContent = "Testing…";
      const res = await api("/api/servers/" + encodeURIComponent(btn.dataset.serverId) + "/test", { method: "POST", body: {} });
      if (!res.ok) { if (out) out.textContent = apiErrorMessage(res, "Test failed."); return; }
      const d = res.data || {};
      const st = (d.status || {});
      if (out) out.textContent = st.xray_running === false ? "Agent reachable, Xray NOT running." : (d.ok === false ? "Unreachable." : "OK — agent reachable, Xray running.");
    });
  });

  // Wire per-key actions
  $$(".mini-key", wrap).forEach(function (row) {
    const id = row.dataset.keyId;
    $(".act-copy", row).addEventListener("click", function () { openKeyDetail(id); });
    $$(".act-renew", row).forEach(function (b) {
      b.addEventListener("click", async function () {
        const months = Number(b.dataset.months);
        const res = await api("/api/keys/" + encodeURIComponent(id) + "/renew", { method: "POST", body: { months: months } });
        if (!res.ok) { toast(apiErrorMessage(res, "Renew failed."), "error"); return; }
        toast("Key renewed by " + months + " month" + (months > 1 ? "s" : "") + ".", "success");
        warnPushErrors(res);
        refreshKeysAfterChange();
      });
    });
    $(".act-swap", row).addEventListener("click", function () {
      armConfirm($(".act-swap", row), async function () {
        const res = await api("/api/keys/" + encodeURIComponent(id) + "/swap", { method: "POST", body: {} });
        if (!res.ok) { toast(apiErrorMessage(res, "Swap failed."), "error"); return; }
        toast("Key swapped — old link no longer works.", "success");
        warnPushErrors(res);
        refreshKeysAfterChange();
      });
    });
    $(".act-toggle", row).addEventListener("click", async function () {
      const res = await api("/api/keys/" + encodeURIComponent(id) + "/toggle", { method: "POST", body: {} });
      if (!res.ok) { toast(apiErrorMessage(res, "Could not change key state."), "error"); return; }
      toast("Key state changed.", "success");
      warnPushErrors(res);
      refreshKeysAfterChange();
    });
    $(".act-gb", row).addEventListener("click", function () { openKeyDetail(id); });
    $(".act-delete", row).addEventListener("click", function () {
      armConfirm($(".act-delete", row), async function () {
        const res = await api("/api/keys/" + encodeURIComponent(id), { method: "DELETE" });
        if (!res.ok) { toast(apiErrorMessage(res, "Delete failed."), "error"); return; }
        toast("Key deleted.", "success");
        warnPushErrors(res);
        refreshKeysAfterChange();
      });
    });
  });
}

async function initServersPage() {
  await loadServers();
  const kr = await api("/api/keys");
  if (kr.ok && kr.data) {
    cachedKeys = Array.isArray(kr.data) ? kr.data : (Array.isArray(kr.data.keys) ? kr.data.keys : []);
  } else {
    cachedKeys = [];
    if (kr.status !== 404) toast(apiErrorMessage(kr, "Key list not available."), "error");
  }
  const servers = cachedServers || [];
  setHeaderChip(servers, 0);
  if (!servers.length) {
    $("#server-keys").innerHTML = '<p class="empty-note">No servers yet. Add one in Settings.</p>';
  } else {
    renderServerKeys();
  }
  const addBtn = $("#add-key-btn");
  if (addBtn) addBtn.addEventListener("click", openAddKey);
}

/* ---------------- Settings page ---------------- */

let settingsData = null;

function fillSettingsForm(d) {
  settingsData = d || {};
  const setToggle = function (id, v) { const el = $(id); if (el) el.checked = !!v; };
  const setVal = function (id, v) { const el = $(id); if (el) el.value = v === undefined || v === null ? "" : v; };
  setToggle("#set-torrent", d.torrent_block);
  setToggle("#set-myanmar-only", d.myanmar_only);
  setVal("#set-cdn-domain", d.cdn_domain);
  setVal("#set-tls-cert", d.tls_cert_file);
  setVal("#set-tls-key", d.tls_key_file);
  setVal("#set-bot-token", d.backup_bot_token || d.telegram_bot_token);
  setVal("#set-chat-ids", Array.isArray(d.backup_chat_ids) ? d.backup_chat_ids.join(", ") : (d.backup_chat_ids || d.telegram_chat_ids || ""));
  setVal("#set-backup-hour", d.backup_hour !== undefined ? d.backup_hour : "");
  const countries = Array.isArray(d.block_countries) ? d.block_countries.map(function (c) { return String(c).toUpperCase(); }) : [];
  $$('input[name="block-country"]').forEach(function (c) {
    c.checked = countries.indexOf(c.value.toUpperCase()) !== -1;
  });
  updateCdnStatus();
}

function updateCdnStatus() {
  const pill = $("#cdn-status");
  if (!pill) return;
  const domain = (($("#set-cdn-domain") || {}).value || "").trim();
  if (domain) {
    pill.className = "pill pill-green";
    pill.textContent = "CDN ON — " + domain;
  } else {
    pill.className = "pill pill-grey";
    pill.textContent = "CDN OFF";
  }
}

async function saveSettingsSection(fields) {
  const res = await api("/api/settings", { method: "PUT", body: fields });
  if (!res.ok) { toast(apiErrorMessage(res, "Could not save settings."), "error"); return false; }
  toast("Settings saved.", "success");
  warnPushErrors(res);
  return true;
}

function renderSettingsServers(servers) {
  const wrap = $("#settings-servers");
  if (!wrap) return;
  if (!servers.length) {
    wrap.innerHTML = '<p class="empty-note">No servers yet.</p>';
    return;
  }
  wrap.innerHTML = servers.map(function (s) {
    return '<div class="server-row"><div class="server-head"><div>' +
      '<div class="server-name">' + esc(s.label || s.host) + "</div>" +
      '<div class="server-meta">' + esc(s.country || "") + " • " + esc(s.host || "") + (s.agent_port ? ":" + esc(s.agent_port) : "") + "</div></div>" +
      '<span class="pill ' + (s.enabled === false ? "pill-grey" : "pill-green") + '">' + (s.enabled === false ? "Disabled" : "Active") + "</span></div>" +
      '<div class="server-actions">' +
      '<button type="button" class="btn btn-ghost btn-small srv-test" data-server-id="' + esc(s.id) + '">Test connection</button>' +
      '<button type="button" class="btn btn-ghost btn-small srv-edit" data-server-id="' + esc(s.id) + '">Edit</button>' +
      '<button type="button" class="btn btn-danger btn-small srv-delete" data-server-id="' + esc(s.id) + '">Delete</button>' +
      '<span class="srv-test-result section-note" data-server-id="' + esc(s.id) + '"></span>' +
      "</div></div>";
  }).join("");

  $$(".srv-test", wrap).forEach(function (btn) {
    btn.addEventListener("click", async function () {
      const out = $('.srv-test-result[data-server-id="' + btn.dataset.serverId + '"]', wrap);
      if (out) out.textContent = "Testing…";
      const res = await api("/api/servers/" + encodeURIComponent(btn.dataset.serverId) + "/test", { method: "POST", body: {} });
      if (!res.ok) { if (out) out.textContent = apiErrorMessage(res, "Test failed."); return; }
      const d = res.data || {};
      const st = (d.status || {});
      if (out) out.textContent = st.xray_running === false ? "Agent reachable, Xray NOT running." : (d.ok === false ? "Unreachable." : "OK — agent reachable, Xray running.");
    });
  });
  $$(".srv-edit", wrap).forEach(function (btn) {
    btn.addEventListener("click", function () {
      const s = (cachedServers || []).find(function (x) { return String(x.id) === String(btn.dataset.serverId); });
      if (s) openServerForm(s);
    });
  });
  $$(".srv-delete", wrap).forEach(function (btn) {
    btn.addEventListener("click", function () {
      armConfirm(btn, async function () {
        const res = await api("/api/servers/" + encodeURIComponent(btn.dataset.serverId), { method: "DELETE" });
        if (!res.ok) { toast(apiErrorMessage(res, "Delete failed."), "error"); return; }
        toast("Server deleted.", "success");
        cachedServers = await loadServers();
        renderSettingsServers(cachedServers);
      });
    });
  });
}

function openServerForm(server) {
  const isEdit = !!server;
  $("#server-form-title").textContent = isEdit ? "Edit server" : "Add server";
  $("#srv-label").value = server ? (server.label || "") : "";
  $("#srv-country").value = server ? (server.country || "SG") : "SG";
  $("#srv-host").value = server ? (server.host || "") : "";
  $("#srv-agent-port").value = server ? (server.agent_port || 2054) : 2054;
  $("#srv-agent-token").value = "";
  $("#srv-share-outline").value = server ? (server.share_host_outline || "") : "";
  $("#srv-share-vless").value = server ? (server.share_host_vless || "") : "";
  $("#srv-share-trojan").value = server ? (server.share_host_trojan || "") : "";
  $("#srv-cdn-domain").value = server ? (server.cdn_domain || "") : "";
  $("#server-form").dataset.editId = isEdit ? String(server.id) : "";
  openModal("#server-modal");
}

async function submitServerForm() {
  const form = $("#server-form");
  const editId = form ? form.dataset.editId : "";
  const label = ($("#srv-label") || {}).value || "";
  const host = ($("#srv-host") || {}).value || "";
  if (!label.trim() || !host.trim()) { toast("Server label and host are required.", "error"); return; }
  const body = {
    label: label.trim(),
    country: ($("#srv-country") || {}).value || "SG",
    host: host.trim(),
    agent_port: parseInt((($("#srv-agent-port") || {}).value || "2054"), 10) || 2054,
    share_host_outline: ($("#srv-share-outline") || {}).value || "",
    share_host_vless: ($("#srv-share-vless") || {}).value || "",
    share_host_trojan: ($("#srv-share-trojan") || {}).value || "",
    cdn_domain: ($("#srv-cdn-domain") || {}).value || ""
  };
  const token = ($("#srv-agent-token") || {}).value || "";
  if (token) body.agent_token = token;
  const path = editId ? "/api/servers/" + encodeURIComponent(editId) : "/api/servers";
  const res = await api(path, { method: editId ? "PUT" : "POST", body: body });
  if (!res.ok) { toast(apiErrorMessage(res, "Could not save server."), "error"); return; }
  toast(editId ? "Server updated." : "Server added.", "success");
  closeModal("#server-modal");
  cachedServers = await loadServers();
  renderSettingsServers(cachedServers);
}

async function initSettingsPage() {
  const servers = await loadServers();
  setHeaderChip(servers, 0);
  renderSettingsServers(servers);

  const addSrv = $("#add-server-btn");
  if (addSrv) addSrv.addEventListener("click", function () { openServerForm(null); });
  const srvSubmit = $("#server-submit");
  if (srvSubmit) srvSubmit.addEventListener("click", submitServerForm);

  // Settings values
  const sr = await api("/api/settings");
  if (sr.ok && sr.data) {
    fillSettingsForm(sr.data.settings || sr.data);
  } else {
    toast(apiErrorMessage(sr, "Settings not available yet."), "error");
  }

  const cdnInput = $("#set-cdn-domain");
  if (cdnInput) cdnInput.addEventListener("input", updateCdnStatus);

  // Traffic controls save
  const saveTraffic = $("#save-traffic");
  if (saveTraffic) {
    saveTraffic.addEventListener("click", function () {
      const countries = $$('input[name="block-country"]:checked').map(function (c) { return c.value; });
      saveSettingsSection({
        torrent_block: !!($("#set-torrent") || {}).checked,
        block_countries: countries,
        myanmar_only: !!($("#set-myanmar-only") || {}).checked
      });
    });
  }

  // CDN save + verify
  const saveCdn = $("#save-cdn");
  if (saveCdn) {
    saveCdn.addEventListener("click", function () {
      saveSettingsSection({ cdn_domain: (($("#set-cdn-domain") || {}).value || "").trim() }).then(function (ok) {
        if (ok) updateCdnStatus();
      });
    });
  }
  const verifyCdn = $("#verify-cdn");
  if (verifyCdn) {
    verifyCdn.addEventListener("click", async function () {
      const domain = (($("#set-cdn-domain") || {}).value || "").trim();
      if (!domain) { toast("Enter a CDN domain first.", "error"); return; }
      // No dedicated verify endpoint in the API contract yet: re-read saved
      // settings and report whether the CDN domain is configured.
      const sr2 = await api("/api/settings");
      if (!sr2.ok) { toast(apiErrorMessage(sr2, "Could not verify CDN."), "error"); return; }
      const d = sr2.data.settings || sr2.data;
      const saved = (d.cdn_domain || "").trim();
      updateCdnStatus();
      if (saved) toast("CDN ON — " + saved + " is set. Full live check comes with the backend verify step.", "success");
      else toast("CDN OFF — domain is not saved yet. Save it first.", "error");
    });
  }

  // TLS certificate save
  const saveTls = $("#save-tls");
  if (saveTls) {
    saveTls.addEventListener("click", function () {
      saveSettingsSection({
        tls_cert_file: (($("#set-tls-cert") || {}).value || "").trim(),
        tls_key_file: (($("#set-tls-key") || {}).value || "").trim()
      });
    });
  }

  // Backup settings save
  const saveBackup = $("#save-backup");
  if (saveBackup) {
    saveBackup.addEventListener("click", function () {
      const chatIds = (($("#set-chat-ids") || {}).value || "").split(",").map(function (s) { return s.trim(); }).filter(Boolean);
      const hour = parseInt((($("#set-backup-hour") || {}).value || ""), 10);
      saveSettingsSection({
        backup_bot_token: (($("#set-bot-token") || {}).value || "").trim(),
        backup_chat_ids: chatIds,
        backup_hour: isNaN(hour) ? null : hour
      });
    });
  }

  // Backup now
  const backupNow = $("#backup-now");
  if (backupNow) {
    backupNow.addEventListener("click", async function () {
      backupNow.disabled = true;
      const res = await api("/api/backup", { method: "POST", body: {} });
      backupNow.disabled = false;
      if (!res.ok) { toast(apiErrorMessage(res, "Backup failed."), "error"); return; }
      toast("Backup built and sent to Telegram.", "success");
    });
  }

  // Restore upload
  const restoreInput = $("#restore-file");
  const restoreBtn = $("#restore-btn");
  if (restoreBtn && restoreInput) {
    restoreBtn.addEventListener("click", async function () {
      if (!restoreInput.files.length) { toast("Choose a backup file first.", "error"); return; }
      const fd = new FormData();
      fd.append("file", restoreInput.files[0]);
      restoreBtn.disabled = true;
      const res = await api("/api/restore", { method: "POST", form: fd });
      restoreBtn.disabled = false;
      if (!res.ok) { toast(apiErrorMessage(res, "Restore failed."), "error"); return; }
      toast("Restore complete.", "success");
    });
  }

  // Import upload (preview + confirm)
  const importInput = $("#import-file");
  const importBtn = $("#import-btn");
  const importBox = $("#import-preview");
  if (importBtn && importInput) {
    importBtn.addEventListener("click", async function () {
      if (!importInput.files.length) { toast("Choose a 3X-UI or Marzban .db file first.", "error"); return; }
      const fd = new FormData();
      fd.append("file", importInput.files[0]);
      importBtn.disabled = true;
      const res = await api("/api/import", { method: "POST", form: fd });
      importBtn.disabled = false;
      if (!res.ok) { toast(apiErrorMessage(res, "Import failed."), "error"); return; }
      if (importBox) {
        importBox.hidden = false;
        const d = res.data || {};
        importBox.innerHTML = "<pre class=\"result-box\">" + esc(JSON.stringify(d, null, 2)) + "</pre>" +
          (d.preview ? "" : "") +
          '<button type="button" class="btn btn-small" id="import-confirm" style="margin-top:10px">Confirm import</button>';
        const confirmBtn = $("#import-confirm");
        if (confirmBtn) {
          confirmBtn.addEventListener("click", async function () {
            const fd2 = new FormData();
            fd2.append("file", importInput.files[0]);
            fd2.append("confirm", "true");
            const res2 = await api("/api/import", { method: "POST", form: fd2 });
            if (!res2.ok) { toast(apiErrorMessage(res2, "Import confirm failed."), "error"); return; }
            toast("Import complete.", "success");
            warnPushErrors(res2);
            importBox.hidden = true;
          });
        }
      } else {
        toast("Import preview received.", "success");
      }
    });
  }

  // Update check + version
  const verEl = $("#version-current");
  const upd = await api("/api/update-check");
  if (upd.ok && upd.data) {
    const d = upd.data;
    if (verEl) verEl.textContent = d.current || d.version || "—";
    const latestEl = $("#version-latest");
    if (latestEl) latestEl.textContent = d.latest || "—";
    const availEl = $("#update-available");
    if (availEl) {
      availEl.textContent = d.update_available ? "Update available" : "Up to date";
      availEl.className = "pill " + (d.update_available ? "pill-lime" : "pill-green");
    }
    const updBtn = $("#update-btn");
    if (updBtn) updBtn.style.display = d.update_available ? "" : "none";
  } else {
    const vr = await api("/api/version");
    if (vr.ok && vr.data && verEl) verEl.textContent = vr.data.version || "—";
    if (upd.status !== 404) toast(apiErrorMessage(upd, "Update check not available."), "error");
  }
  const updateBtn = $("#update-btn");
  if (updateBtn) {
    updateBtn.addEventListener("click", function () {
      armConfirm(updateBtn, async function () {
        const res = await api("/api/update", { method: "POST", body: {} });
        if (!res.ok) { toast(apiErrorMessage(res, "Update not available yet."), "error"); return; }
        toast("Update started — the panel will restart.", "success");
      });
    });
  }
  const checkBtn = $("#check-update-btn");
  if (checkBtn) {
    checkBtn.addEventListener("click", async function () {
      const r = await api("/api/update-check");
      if (!r.ok) { toast(apiErrorMessage(r, "Update check failed."), "error"); return; }
      toast(r.data && r.data.update_available ? "Update available: " + (r.data.latest || "") : "You are up to date.", r.data && r.data.update_available ? "info" : "success");
    });
  }
}

/* ---------------- Login / setup wizard ---------------- */

function initLoginPage() {
  const form = $("#login-form");
  if (form) {
    form.addEventListener("submit", async function (e) {
      e.preventDefault();
      const err = $("#login-error");
      if (err) err.hidden = true;
      const btn = $("#login-submit");
      if (btn) btn.disabled = true;
      const res = await api("/login", {
        method: "POST",
        body: {
          username: ($("#login-username") || {}).value || "",
          password: ($("#login-password") || {}).value || ""
        }
      });
      if (btn) btn.disabled = false;
      if (!res.ok) {
        if (err) {
          err.hidden = false;
          err.textContent = res.status === 401 ? "Wrong username or password." : apiErrorMessage(res, "Login failed.");
        }
        return;
      }
      window.location.href = "/";
    });
  }

  const wizard = $("#setup-form");
  if (wizard) {
    wizard.addEventListener("submit", async function (e) {
      e.preventDefault();
      const err = $("#setup-error");
      if (err) err.hidden = true;
      const pw = ($("#setup-password") || {}).value || "";
      const pw2 = ($("#setup-password2") || {}).value || "";
      if (pw.length < 8) {
        if (err) { err.hidden = false; err.textContent = "Admin password must be at least 8 characters."; }
        return;
      }
      if (pw !== pw2) {
        if (err) { err.hidden = false; err.textContent = "Passwords do not match."; }
        return;
      }
      const chatIds = (($("#setup-chat-ids") || {}).value || "").split(",").map(function (s) { return s.trim(); }).filter(Boolean);
      const hour = parseInt((($("#setup-backup-hour") || {}).value || ""), 10);
      const btn = $("#setup-submit");
      if (btn) btn.disabled = true;
      // NOTE: /api/setup is not listed in ARCHITECTURE.md yet — the backend
      // owner confirms the first-run endpoint. Handled defensively here.
      const res = await api("/api/setup", {
        method: "POST",
        body: {
          admin_password: pw,
          domain: (($("#setup-domain") || {}).value || "").trim(),
          telegram_bot_token: (($("#setup-bot-token") || {}).value || "").trim(),
          telegram_chat_ids: chatIds,
          backup_hour: isNaN(hour) ? null : hour
        }
      });
      if (btn) btn.disabled = false;
      if (!res.ok) {
        if (err) {
          err.hidden = false;
          err.textContent = res.status === 404
            ? "Setup endpoint is not available yet — the backend is still building first-run setup."
            : apiErrorMessage(res, "Setup failed.");
        }
        return;
      }
      window.location.href = "/";
    });
  }
}

/* ---------------- Modal close wiring (all pages) ---------------- */

document.addEventListener("DOMContentLoaded", function () {
  $$(".modal-overlay").forEach(function (ov) {
    ov.addEventListener("click", function (e) {
      if (e.target === ov) { ov.hidden = true; document.body.style.overflow = ""; }
    });
  });
  $$("[data-close-modal]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      const ov = btn.closest(".modal-overlay");
      if (ov) { ov.hidden = true; document.body.style.overflow = ""; }
    });
  });

  // Add-key modal wiring
  $$("#add-months .seg").forEach(function (seg) {
    seg.addEventListener("click", function () { setAddMonths(Number(seg.dataset.months)); });
  });
  const addSubmit = $("#add-submit");
  if (addSubmit) addSubmit.addEventListener("click", submitAddKey);

  loadHeaderVersion(); // version sub-line under the title, on every page

  const page = (document.querySelector("main") || {}).dataset
    ? document.querySelector("main").dataset.page : "";
  if (page === "dashboard") initDashboard();
  else if (page === "servers") initServersPage();
  else if (page === "settings") initSettingsPage();
  else if (page === "login") initLoginPage();
});
