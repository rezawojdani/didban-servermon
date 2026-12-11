"use strict";
// =============== helpers ===============
const $ = id => document.getElementById(id);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));
async function api(path, opts = {}, _retried) {
  if (current && TABS[current] && TABS[current].global && !(opts.headers && opts.headers["X-SM-Node"]))
    opts = Object.assign({}, opts, {headers: Object.assign({}, opts.headers || {}, {"X-SM-Node": "0"})});
  const o = Object.assign({}, opts, {headers: Object.assign({"Content-Type": "application/json", "X-Requested-With": "didban"}, opts.headers || {})});
  if (o.body && typeof o.body !== "string") o.body = JSON.stringify(o.body);
  const r = await fetch(location.origin + path, o);
  if (r.status === 401) { location.href = "/login"; throw new Error("login required"); }
  if (!r.ok) {
    let d = {}; try { d = await r.json(); } catch (e) { d = {detail: r.statusText}; }
    if (d.node_missing) setScope("all");               // selected server was removed
    if (r.status === 403 && String(d.detail).startsWith("REAUTH") && !_retried) {   // sensitive action: confirm password (+2FA)
      await reauth();
      return api(path, opts, true);
    }
    throw new Error(d.detail || ("HTTP " + r.status));
  }
  return r.json();
}
function reauth() {
  return new Promise((resolve, reject) => {
    const box = document.createElement("div");
    box.className = "modal reauth";
    box.innerHTML = `<div class="modal-box" style="max-width:380px"><div class="modal-head"><h3>🔐 Confirm it's you</h3></div>
      <p class="muted">Sensitive action. Enter your password${ME && ME.totp ? " and 2FA code" : ""} (valid 10 minutes).</p>
      <div class="form"><label class="full">Password<input type="password" id="raPw" autocomplete="current-password"></label>
      ${ME && ME.totp ? '<label class="full">2FA code<input id="raCode" inputmode="numeric" maxlength="6" placeholder="123456"></label>' : ""}</div>
      <div id="raErr" class="banner err hidden"></div>
      <div class="row" style="margin-top:10px"><button class="btn primary" id="raOk">Confirm</button><button class="btn" id="raNo">Cancel</button></div></div>`;
    document.body.appendChild(box);
    const done = (ok, err) => { box.remove(); ok ? resolve() : reject(err || new Error("cancelled")); };
    box.querySelector("#raPw").focus();
    box.querySelector("#raNo").onclick = () => done(false);
    const go = async () => {
      try {
        await api("/api/auth/reauth", {method: "POST", body: {password: box.querySelector("#raPw").value, totp: box.querySelector("#raCode")?.value || ""}}, true);
        done(true);
      } catch (e) { const er = box.querySelector("#raErr"); er.textContent = e.message; er.classList.remove("hidden"); }
    };
    box.querySelector("#raOk").onclick = go;
    box.addEventListener("keydown", e => { if (e.key === "Enter") go(); if (e.key === "Escape") done(false); });
  });
}
const post = (p, b) => api(p, {method: "POST", body: b || {}});
function toast(msg, ms = 3500) { const t = $("toast"); t.textContent = msg; t.classList.remove("hidden"); clearTimeout(t._h); t._h = setTimeout(() => t.classList.add("hidden"), ms); }
function fmtBytes(b) { if (b == null) return "–"; const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0; while (b >= 1024 && i < 4) { b /= 1024; i++; } return b.toFixed(i ? 1 : 0) + " " + u[i]; }
const fmtRate = b => fmtBytes(b) + "/s";
function fmtDur(s) { s = Math.max(0, Math.floor(s)); const d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60); return (d ? d + "d " : "") + (d || h ? h + "h " : "") + m + "m"; }
const pad = n => String(n).padStart(2, "0");
function fmtTime(ts) { const d = new Date(ts * 1000); return pad(d.getHours()) + ":" + pad(d.getMinutes()) + ":" + pad(d.getSeconds()); }
function fmtDate(ts) { const d = new Date(ts * 1000); return d.getFullYear() + "-" + pad(d.getMonth() + 1) + "-" + pad(d.getDate()); }
const fmtDT = ts => ts ? fmtDate(ts) + " " + fmtTime(ts) : "–";
function ago(ts) { const s = Date.now() / 1000 - ts; if (s < 60) return "just now"; if (s < 3600) return Math.floor(s / 60) + "m ago"; if (s < 86400) return Math.floor(s / 3600) + "h ago"; return Math.floor(s / 86400) + "d ago"; }
const sev = (s, txt) => `<span class="sev ${esc(s)}">${esc(txt ?? s)}</span>`;
const dtVal = id => { const v = $(id).value; return v ? new Date(v).getTime() / 1000 : ""; };
function qs(o) { return Object.entries(o).filter(([, v]) => v !== "" && v != null && v !== false).map(([k, v]) => k + "=" + encodeURIComponent(v)).join("&"); }
const pctColor = p => p >= 90 ? "var(--crit)" : p >= 75 ? "var(--warn)" : "var(--ok)";
const css = v => getComputedStyle(document.documentElement).getPropertyValue(v).trim();
function table(id, head, rows) {
  const labels = head.map(h => h.replace(/^>/, ""));
  const fixed = rows.map(r => r.replace(/<td(?=[\s>])/g, (() => { let i = 0; return () => `<td data-label="${esc(labels[i++] || "")}"`; })()));
  $(id).innerHTML = "<thead><tr>" + head.map(h => `<th${h.startsWith(">") ? ' class="r"' : ""}>${esc(h.replace(">", ""))}</th>`).join("") + "</tr></thead><tbody>" +
    (fixed.length ? fixed.join("") : `<tr><td colspan="${head.length}" class="muted" data-label="">no data</td></tr>`) + "</tbody>";
}
function pager(id, res, cb) {
  const p = $(id), from = res.total ? res.offset + 1 : 0, to = res.offset + res.rows.length;
  p.innerHTML = `<span>${from}–${to} of ${res.total}</span>`;
  if (res.offset > 0) { const b = document.createElement("button"); b.className = "btn sm"; b.textContent = "‹ newer"; b.onclick = () => cb(Math.max(0, res.offset - res.limit)); p.appendChild(b); }
  if (to < res.total) { const b = document.createElement("button"); b.className = "btn sm"; b.textContent = "older ›"; b.onclick = () => cb(res.offset + res.limit); p.appendChild(b); }
}
function md(text) {   // tiny safe markdown: code blocks, inline code, bold, headings, lists
  const blocks = String(text || "").split(/```/);
  return '<div class="md" dir="auto">' + blocks.map((b, i) => {
    if (i % 2) return "<pre><code>" + esc(b.replace(/^\w*\n/, "")) + "</code></pre>";
    let html = "", list = null;
    for (let line of esc(b).split("\n")) {
      line = line.replace(/`([^`]+)`/g, "<code>$1</code>").replace(/\*\*([^*]+)\*\*/g, "<b>$1</b>");
      const ul = line.match(/^\s*[-*] (.*)/), ol = line.match(/^\s*\d+[.)] (.*)/), h = line.match(/^#{1,4} (.*)/);
      const want = ul ? "ul" : ol ? "ol" : null;
      if (list && want !== list) { html += `</${list}>`; list = null; }
      if (want) { if (!list) { html += `<${want}>`; list = want; } html += `<li>${(ul || ol)[1]}</li>`; }
      else if (h) html += `<p><b>${h[1]}</b></p>`;
      else if (line.trim()) html += `<p>${line}</p>`;
    }
    if (list) html += `</${list}>`;
    return html;
  }).join("") + "</div>";
}
function modal(title, html) { $("modalTitle").textContent = title; $("modalBody").innerHTML = html; $("modal").classList.remove("hidden"); document.body.style.overflow = "hidden"; return $("modalBody"); }
function closeModal() { $("modal").classList.add("hidden"); document.body.style.overflow = ""; modalOnClose && modalOnClose(); modalOnClose = null; }
let modalOnClose = null;
$("modalClose").onclick = closeModal;
$("modal").onclick = e => { if (e.target === $("modal")) closeModal(); };
document.addEventListener("keydown", e => { if (e.key === "Escape" && !$("modal").classList.contains("hidden")) closeModal(); });
function segValue(id) { const b = $(id).querySelector("button.on"); return b ? b.dataset.v : ""; }
function bindSeg(id, cb) { $$("button", $(id)).forEach(b => b.onclick = () => { $$("button", $(id)).forEach(x => x.classList.toggle("on", x === b)); cb(b.dataset.v); }); }
async function busy(btn, fn) { btn.disabled = true; try { await fn(); } catch (e) { toast("Error: " + e.message, 6000); } btn.disabled = false; }

// =============== charts (canvas, no libraries) ===============
function drawChart(cv, series, opt = {}) {
  const dpr = window.devicePixelRatio || 1, W = cv.clientWidth;
  if (!W) return;
  if (!cv._h) cv._h = cv.height;
  const h = cv._h;
  cv.width = W * dpr; cv.height = h * dpr; cv.style.height = h + "px";
  const c = cv.getContext("2d"); c.scale(dpr, dpr);
  const L = 46, R = 8, T = 8, B = 20, pw = W - L - R, ph = h - T - B;
  c.clearRect(0, 0, W, h);
  let max = opt.max || 0;
  if (!opt.max) series.forEach(s => s.data.forEach(v => { if (v != null && v > max) max = v; }));
  if (max <= 0) max = 1; if (!opt.max) max *= 1.12;
  c.font = "11px system-ui"; c.fillStyle = css("--muted"); c.strokeStyle = css("--border"); c.lineWidth = 1;
  for (let i = 0; i <= 4; i++) { const y = T + ph - ph * i / 4; c.beginPath(); c.moveTo(L, y); c.lineTo(W - R, y); c.stroke(); c.fillText((opt.fmt || (v => Math.round(v)))(max * i / 4), 2, y + 4); }
  const xs = opt.xs, n = Math.max(1, ...series.map(s => s.data.length));
  const x0 = xs ? xs[0] : 0, x1 = xs ? xs[xs.length - 1] : n - 1;
  const X = i => L + (x1 === x0 ? 0 : ((xs ? xs[i] : i) - x0) / (x1 - x0)) * pw;
  if (xs && xs.length > 1) for (let k = 0; k <= 4; k++) { const t = x0 + (x1 - x0) * k / 4; c.fillText((x1 - x0) > 172800 ? fmtDate(t).slice(5) : fmtTime(t).slice(0, 5), L + pw * k / 4 - (k ? 28 : 0), h - 4); }
  series.forEach(s => {
    const pts = []; s.data.forEach((v, i) => { if (v != null) pts.push([X(i), T + ph - Math.min(v, max) / max * ph]); });
    if (!pts.length) return;
    const g = c.createLinearGradient(0, T, 0, T + ph); g.addColorStop(0, s.color + "55"); g.addColorStop(1, s.color + "00");
    c.beginPath(); pts.forEach((p, i) => i ? c.lineTo(p[0], p[1]) : c.moveTo(p[0], p[1]));
    if (opt.fill !== false) { c.lineTo(pts[pts.length - 1][0], T + ph); c.lineTo(pts[0][0], T + ph); c.closePath(); c.fillStyle = g; c.fill(); }
    c.beginPath(); pts.forEach((p, i) => i ? c.lineTo(p[0], p[1]) : c.moveTo(p[0], p[1])); c.strokeStyle = s.color; c.lineWidth = 1.8; c.stroke();
  });
}
function drawBars(cv, buckets, keys, colors) {
  const dpr = window.devicePixelRatio || 1, W = cv.clientWidth; if (!W) return;
  if (!cv._h) cv._h = cv.height; const h = cv._h;
  cv.width = W * dpr; cv.height = h * dpr; cv.style.height = h + "px";
  const c = cv.getContext("2d"); c.scale(dpr, dpr); c.clearRect(0, 0, W, h);
  const L = 30, B = 18, ph = h - B - 6, n = buckets.length || 1, bw = (W - L) / n;
  const max = Math.max(1, ...buckets.map(b => keys.reduce((a, k) => a + (b[k] || 0), 0)));
  c.font = "11px system-ui"; c.fillStyle = css("--muted"); c.fillText(max, 2, 12); c.fillText("0", 2, ph + 6);
  buckets.forEach((b, i) => {
    let y = ph + 6;
    keys.forEach((k, j) => { const v = b[k] || 0; if (!v) return; const hh = v / max * ph; c.fillStyle = colors[j]; c.fillRect(L + i * bw + 1, y - hh, Math.max(1, bw - 2), hh); y -= hh; });
    if (i % 4 === 0) { c.fillStyle = css("--muted"); c.fillText(fmtTime(b.h).slice(0, 2) + "h", L + i * bw, h - 3); }
  });
}
function gauge(el, label, pct, text, sub) {
  const r = 38, C = 2 * Math.PI * r, p = Math.max(0, Math.min(100, pct || 0));
  el.innerHTML = `<svg viewBox="0 0 100 100"><circle class="g-bg" cx="50" cy="50" r="${r}" fill="none" stroke-width="9"/>
    <circle class="g-fg" cx="50" cy="50" r="${r}" fill="none" stroke-width="9" stroke-linecap="round" stroke="${pct == null ? "var(--border)" : pctColor(p)}"
      stroke-dasharray="${C}" stroke-dashoffset="${C * (1 - p / 100)}" transform="rotate(-90 50 50)"/>
    <text class="g-val" x="50" y="56" text-anchor="middle">${esc(text)}</text></svg>
    <div><div class="g-lbl">${esc(label)}</div><div class="g-sub">${sub}</div></div>`;
}

// =============== session, navigation, theme ===============
let ME = null, PERMS = {}, ME_VERSION = "";
const can = p => ME && (ME.role === "admin" || (p !== "admin" && ME.perms.includes(p)));
// Navigation: 6 sections in the sidebar; a section with several pages shows them as tabs under the top bar.
const TABS = {
  overview: {title: "Overview", group: "overview", perm: "overview"},
  gpu: {title: "GPU", group: "overview", perm: "overview"},
  inbox: {title: "Problems", group: "problems", perm: "alerts"},
  issues: {title: "Issues & AI", group: "problems", perm: "issues", hidden: true},
  docker: {title: "Containers", group: "docker", perm: "docker", server: true},
  system: {title: "Management", group: "system", perm: "system_view", server: true},
  backups: {title: "Backups", group: "system", perm: "backups", server: true},
  timeline: {title: "Timeline", group: "history", perm: "timeline", server: true},
  activity: {title: "Logins & commands", group: "history", perm: "activity", server: true},
  network: {title: "Network", group: "history", perm: "network", server: true},
  audit: {title: "Dashboard audit log", group: "history", perm: "admin", global: true},
  settings: {title: "Settings", group: "settings", perm: "admin", global: true},
  users: {title: "Users", group: "settings", perm: "admin", global: true},
  servers: {title: "Servers", group: "settings", perm: "nodes", global: true},
};
const GROUP_TITLES = {overview: "Overview", problems: "Problems", docker: "Docker", system: "System", history: "History", settings: "Settings"};
const TITLES = Object.fromEntries(Object.entries(TABS).map(([k, v]) => [k, v.title]));
let current = null;
const loaders = {};
const tabOk = t => TABS[t] && can(TABS[t].perm) && !(t === "gpu" && !gpuSeen);
const groupTabs = g => Object.keys(TABS).filter(t => TABS[t].group === g && tabOk(t) && !TABS[t].hidden);
let gpuSeen = false;
// scope = the server tab on top: "all" or a server id ("0" = this dashboard's own server)
let scope = localStorage.getItem("sm-scope") || "all";
const scoped = () => scope !== "all";
function renderNav() {
  $$("#nav a[data-group]").forEach(a => a.classList.toggle("hidden", !groupTabs(a.dataset.group).length));
}
function go(tab) {
  if (GROUP_TITLES[tab] && !TABS[tab]) tab = localStorage.getItem("sm-last-" + tab) || groupTabs(tab)[0];
  if (!tabOk(tab)) {
    const g = TABS[tab] && groupTabs(TABS[tab].group)[0];
    tab = g || Object.keys(TABS).find(tabOk);
  }
  if (!tab) return;
  current = tab;
  const g = TABS[tab].group, sibs = groupTabs(g);
  localStorage.setItem("sm-last-" + g, tab);
  $$("#nav a[data-group]").forEach(a => a.classList.toggle("active", a.dataset.group === g));
  // "All servers" shows the fleet on Overview; pages about one server ask which one
  let shown = tab;
  if (!scoped() && TABS[tab].group === "overview") shown = "fleet";
  else if (!scoped() && TABS[tab].server && NODES.length > 1) shown = "pick";
  $$(".tab").forEach(t => t.classList.toggle("active", t.id === "tab-" + shown));
  $("pageTitle").textContent = GROUP_TITLES[g];
  const sub = $("subnav");
  sub.classList.toggle("hidden", sibs.length < 2);
  sub.innerHTML = sibs.map(t => `<a data-tab="${t}" class="${t === tab ? "on" : ""}">${esc(TABS[t].title)}${t === "inbox" ? '<span class="badge" id="bInboxSub"></span>' : ""}</a>`).join("");
  $$("a", sub).forEach(a => a.onclick = () => go(a.dataset.tab));
  if (location.hash.slice(1) !== tab) history.replaceState(null, "", "#" + tab);
  document.body.classList.remove("nav-open");
  $("bellPanel").classList.add("hidden");
  if (shown === "fleet") renderFleet();
  else if (shown === "pick") renderPick(TABS[tab].title);
  else if (loaders[tab]) loaders[tab]();
  paintBadges();
}
$$("#nav a[data-group]").forEach(a => a.onclick = () => go(a.dataset.group));
document.addEventListener("click", e => { const g = e.target.closest("[data-goto]"); if (g) go(g.dataset.goto); });
$("menuBtn").onclick = () => document.body.classList.toggle("nav-open");
$("scrim").onclick = () => document.body.classList.remove("nav-open");
window.addEventListener("hashchange", () => { const t = location.hash.slice(1); if (t && t !== current) go(t); });function applyTheme(t) { document.documentElement.dataset.theme = t; localStorage.setItem("sm-theme", t); }
applyTheme(localStorage.getItem("sm-theme") || (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark"));
$("themeBtn").onclick = () => { applyTheme(document.documentElement.dataset.theme === "light" ? "dark" : "light"); if (current === "overview") loadHist(); };
$("logoutBtn").onclick = async () => { await post("/api/auth/logout"); location.href = "/login"; };

// =============== live polling / overview ===============
const liveBuf = {cpu: [], mem: [], rx: [], tx: []};
async function pollLive() {
  let d;
  try { d = await api("/api/live"); $("liveDot").classList.remove("off"); }
  catch (e) { $("liveDot").classList.add("off"); $("clock").textContent = "offline"; return; }
  if (d.gpu && d.gpu.available && !gpuSeen) { gpuSeen = true; renderNav(); if (current && TABS[current].group === "overview") go(current); }
  const pc = $("pendingChip"); pc.textContent = "⏳ " + d.pending_actions + " fix" + (d.pending_actions > 1 ? "es" : "") + " to approve";
  pc.classList.toggle("hidden", !d.pending_actions); pc.onclick = () => go("issues");
  if (d.version && getNode() === "0") { $("verLine").textContent = "Didban ServerMon v" + d.version; ME_VERSION = d.version; }
  const m = d.metrics;
  if (!m || !m.cpu) return;
  $("host").textContent = m.hostname + " · " + m.os;
  $("clock").textContent = new Date(m.ts * 1000).toLocaleTimeString();
  for (const [k, v] of [["cpu", m.cpu.percent], ["mem", m.mem.percent], ["rx", m.net.rx_rate], ["tx", m.net.tx_rate]]) { liveBuf[k].push(v); if (liveBuf[k].length > 150) liveBuf[k].shift(); }
  if (d.gpu) gpuIngest(d.gpu);
  if (current === "gpu") renderGpu();
  if (current !== "overview") return;
  renderGpuOverview(d.gpu);
  gauge($("gCpu"), "CPU", m.cpu.percent, m.cpu.percent.toFixed(0) + "%", `load ${m.cpu.load.map(x => x.toFixed(2)).join(" ")}<br>${m.cores} cores · iowait ${m.cpu.iowait.toFixed(1)}%`);
  gauge($("gMem"), "Memory", m.mem.percent, m.mem.percent.toFixed(0) + "%", `${fmtBytes(m.mem.used)} / ${fmtBytes(m.mem.total)}<br>swap ${m.mem.swap_percent.toFixed(0)}%`);
  const root = m.disks.find(x => x.mount === "/") || m.disks[0];
  if (root) gauge($("gDisk"), "Disk /", root.percent, root.percent.toFixed(0) + "%", `${fmtBytes(root.free)} free<br>R ${fmtRate(m.disk_io.read)} · W ${fmtRate(m.disk_io.write)}`);
  gauge($("gTemp"), "Temperature", m.temp_max == null ? null : m.temp_max, m.temp_max == null ? "N/A" : m.temp_max.toFixed(0) + "°", m.temps.length ? m.temps.length + " sensors" : "no sensors (VM)");
  $("sNet").textContent = "↓ " + fmtRate(m.net.rx_rate) + "  ↑ " + fmtRate(m.net.tx_rate);
  const n = d.network || {}; $("sNetSub").textContent = n.states ? `${n.states.ESTABLISHED || 0} established · ${(n.listening || []).length} listening` : "";
  $("sUp").textContent = fmtDur(m.uptime); $("sUpSub").textContent = `${m.kernel} · ${m.procs.total} procs · ${m.users.length} logged in`;
  $("sIssues").textContent = d.open_issues ?? "–";
  const dk = d.docker || {}; $("sDocker").textContent = dk.available ? `${dk.running}/${dk.total}` : "—";
  $("sDockerSub").textContent = dk.available ? (dk.unhealthy ? `${dk.unhealthy} unhealthy` : "running / total") : "docker not found";
  drawChart($("chLive"), [{data: liveBuf.cpu, color: css("--c1")}, {data: liveBuf.mem, color: css("--c2")}], {max: 100});
  drawChart($("chNet"), [{data: liveBuf.rx, color: css("--c1")}, {data: liveBuf.tx, color: css("--c2")}], {fmt: v => fmtBytes(v)});
  $("cores").innerHTML = m.cpu.per_core.map((p, i) => `<div class="core">#${i} <b>${p.toFixed(0)}%</b><div class="bar"><i style="width:${p}%;background:${pctColor(p)}"></i></div></div>`).join("");
  table("disksTbl", ["Mount", "FS", ">Size", ">Free", ">Use", ">Inodes"], m.disks.map(x =>
    `<tr><td>${esc(x.mount)}<div class="muted mono">${esc(x.device)}</div></td><td>${esc(x.fs)}</td><td class="r">${fmtBytes(x.total)}</td><td class="r">${fmtBytes(x.free)}</td><td class="r" style="color:${pctColor(x.percent)}"><b>${x.percent}%</b></td><td class="r">${x.inodes ?? "–"}%</td></tr>`));
  table("tempsTbl", ["Chip", "Sensor", ">Temp", ">High", ">Critical"], m.temps.map(t =>
    `<tr><td>${esc(t.chip)}</td><td>${esc(t.label)}</td><td class="r" style="color:${t.current >= 80 ? "var(--err)" : ""}"><b>${t.current}°C</b></td><td class="r">${t.high ?? "–"}</td><td class="r">${t.critical ?? "–"}</td></tr>`));
  table("ifTbl", ["Iface", "State", "Addresses", ">RX", ">TX", ">Err/Drop"], m.net.interfaces.map(i =>
    `<tr><td>${esc(i.name)}</td><td>${i.up ? sev("ok", "up") : sev("error", "down")}</td><td class="mono">${esc(i.addrs.join(" "))}</td><td class="r">${fmtRate(i.rx_rate)}</td><td class="r">${fmtRate(i.tx_rate)}</td><td class="r">${i.errors}/${i.drops}</td></tr>`));
  $("procSum").textContent = Object.entries(m.procs.status).map(([k, v]) => k + " " + v).join(" · ");
  if ($("procLive").checked) loadProcs();
}
// ----- sortable process list -----
let procDir = "desc";
const PROC_COLS = [["pid", ">PID"], ["user", "User"], ["cpu", ">CPU%"], ["mem", ">MEM%"], ["rss", ">RSS"], ["io_read", ">Disk R/s"],
  ["io_write", ">Disk W/s"], ["conns", ">Net conns"], ["threads", ">Thr"], ["status", "State"], ["name", "Command"]];
const procQuery = () => ({sort: $("procSort").value, dir: procDir, q: $("procFilter").value, user: $("procUser").value, limit: $("procLimit").value});
async function loadProcs() {
  if (!can("overview")) return;
  const d = await api("/api/processes?" + qs(procQuery()));
  const sel = $("procUser"), cur = sel.value;
  if (sel.options.length - 1 !== d.users.length) sel.innerHTML = '<option value="">All users</option>' + d.users.map(u => `<option${u === cur ? " selected" : ""}>${esc(u)}</option>`).join("");
  const key = $("procSort").value, arrow = procDir === "desc" ? " ▼" : " ▲";
  table("procTbl", PROC_COLS.map(([k, h]) => h + (k === key ? arrow : "")), d.rows.map(p =>
    `<tr><td class="r">${p.pid}</td><td>${esc(p.user)}</td><td class="r"><b>${p.cpu}</b></td><td class="r">${p.mem}</td><td class="r">${fmtBytes(p.rss)}</td>
     <td class="r">${p.io_read ? fmtRate(p.io_read) : "–"}</td><td class="r">${p.io_write ? fmtRate(p.io_write) : "–"}</td>
     <td class="r">${p.conns ? `${p.conns}${p.conns_est ? ` <small class="muted">(${p.conns_est} est)</small>` : ""}` : "–"}</td>
     <td class="r">${p.threads ?? ""}</td><td>${esc(p.status)}</td><td class="mono" title="${esc(p.cmd)}">${esc(p.cmd)}</td></tr>`));
  $$("#procTbl th").forEach((th, i) => { th.style.cursor = "pointer"; th.title = "sort"; th.onclick = () => {
    const k = PROC_COLS[i][0];
    if ($("procSort").value === k) procDir = procDir === "desc" ? "asc" : "desc"; else { $("procSort").value = k; procDir = ["pid", "name", "user", "status"].includes(k) ? "asc" : "desc"; }
    $("procDir").textContent = procDir === "desc" ? "↓ desc" : "↑ asc"; loadProcs();
  }; });
  $("procSum").title = `${d.shown} of ${d.total} processes`;
}
$("procSort").onchange = () => loadProcs();
$("procUser").onchange = () => loadProcs();
$("procLimit").onchange = () => loadProcs();
$("procFilter").oninput = () => loadProcs();
$("procDir").onclick = () => { procDir = procDir === "desc" ? "asc" : "desc"; $("procDir").textContent = procDir === "desc" ? "↓ desc" : "↑ asc"; loadProcs(); };
async function loadHist() {
  if (!can("overview")) return;
  const rows = await api("/api/metrics/history?hours=" + segValue("histRange"));
  drawChart($("chHist"), [{data: rows.map(r => r.cpu), color: css("--c1")}, {data: rows.map(r => r.mem), color: css("--c2")},
    {data: rows.map(r => r.disk), color: css("--c3")}, {data: rows.map(r => r.temp), color: css("--c4")}], {max: 100, xs: rows.map(r => r.ts), fill: false});
}
bindSeg("histRange", loadHist);
loaders.overview = () => { pollLive(); loadHist(); };

// =============== movable / resizable widgets (saved per user) ===============
const WIDGET_DEFAULTS = [["cpu", 3], ["mem", 3], ["disk", 3], ["temp", 3], ["net", 3], ["uptime", 3], ["issues", 3], ["docker", 3],
  ["gpuGauge", 3, true], ["gpu", 12], ["liveChart", 6], ["netChart", 6], ["history", 12], ["cores", 6], ["disks", 6],
  ["sensors", 6], ["ifaces", 6], ["processes", 12]];
const SIZES = [3, 4, 6, 8, 12];
let layout = null, layoutCustom = false, layoutSaveT = null;
const defaultLayout = () => WIDGET_DEFAULTS.map(([id, size, hidden]) => ({id, size, hidden: !!hidden}));
function widgetEl(id) { return document.querySelector(`#widgets .widget[data-w="${id}"]`); }
function applyLayout() {
  const box = $("widgets");
  const known = new Set(layout.map(w => w.id));
  for (const [id, size, hidden] of WIDGET_DEFAULTS) if (!known.has(id)) layout.push({id, size, hidden: !!hidden});   // widgets added in newer versions
  layout = layout.filter(w => widgetEl(w.id));
  for (const w of layout) { const el = widgetEl(w.id); el.dataset.size = w.size; el.classList.toggle("w-hidden", !!w.hidden); box.appendChild(el); }
  const sel = $("addWidget");
  sel.innerHTML = '<option value="">+ Show hidden widget…</option>' + layout.filter(w => w.hidden).map(w => `<option value="${w.id}">${esc(widgetEl(w.id).dataset.title)}</option>`).join("");
  redrawCharts();
}
function redrawCharts() { setTimeout(() => { if (current === "overview") { loadHist(); pollLive(); } }, 60); }
function saveLayout() {
  layoutCustom = true;
  clearTimeout(layoutSaveT);
  layoutSaveT = setTimeout(() => api("/api/me/prefs/layout", {method: "PUT", body: {value: layout}}).catch(e => toast("Layout not saved: " + e.message)), 400);
}
async function loadLayout() {
  try { const r = await api("/api/me/prefs/layout"); if (Array.isArray(r.value)) { layout = r.value; layoutCustom = true; } } catch (e) { /* default */ }
  if (!layout) layout = defaultLayout();
  applyLayout();
}
function setEditing(on) {
  $("widgets").classList.toggle("editing", on);
  $("layoutTools").classList.toggle("hidden", !on);
  $("editLayout").classList.toggle("hidden", on);
  $$("#widgets .widget").forEach(el => {
    el.draggable = on;
    if (on && !el.querySelector(".w-bar")) {
      el.insertAdjacentHTML("afterbegin", `<div class="w-bar"><span class="handle" title="drag">⠿⠿</span><span class="w-title">${esc(el.dataset.title)}</span>
        <button data-a="size" title="width">◧ ${el.dataset.size}/12</button><button data-a="up" title="move up">↑</button><button data-a="down" title="move down">↓</button><button data-a="hide" title="hide">✕</button></div>`);
      $$("button", el.querySelector(".w-bar")).forEach(b => b.onclick = ev => { ev.stopPropagation(); widgetAction(el.dataset.w, b.dataset.a); });
    }
  });
}
function widgetAction(id, a) {
  const i = layout.findIndex(w => w.id === id), w = layout[i];
  if (a === "size") w.size = SIZES[(SIZES.indexOf(+w.size) + 1) % SIZES.length];
  if (a === "hide") w.hidden = true;
  if (a === "up" || a === "down") {
    const vis = layout.map((x, k) => k).filter(k => !layout[k].hidden), pos = vis.indexOf(i), j = vis[pos + (a === "up" ? -1 : 1)];
    if (j === undefined) return;
    [layout[i], layout[j]] = [layout[j], layout[i]];
  }
  applyLayout(); refreshBars(); saveLayout();
}
function refreshBars() { $$("#widgets .widget").forEach(el => { const b = el.querySelector('.w-bar button[data-a="size"]'); if (b) b.textContent = "◧ " + el.dataset.size + "/12"; }); }
let dragId = null;
$("widgets").addEventListener("dragstart", e => { const el = e.target.closest(".widget"); if (!el || !$("widgets").classList.contains("editing")) return; dragId = el.dataset.w; el.classList.add("dragging"); e.dataTransfer.effectAllowed = "move"; e.dataTransfer.setData("text/plain", dragId); });
$("widgets").addEventListener("dragend", () => { $$("#widgets .widget").forEach(x => x.classList.remove("dragging", "drop-before")); dragId = null; });
$("widgets").addEventListener("dragover", e => {
  if (!dragId) return; e.preventDefault();
  const el = e.target.closest(".widget"); $$("#widgets .widget").forEach(x => x.classList.remove("drop-before"));
  if (el && el.dataset.w !== dragId) el.classList.add("drop-before");
});
$("widgets").addEventListener("drop", e => {
  if (!dragId) return; e.preventDefault();
  const el = e.target.closest(".widget"); if (!el || el.dataset.w === dragId) return;
  const r = el.getBoundingClientRect(), after = (e.clientX - r.left) > r.width * 0.6 && (e.clientY - r.top) > r.height * 0.3;
  const from = layout.findIndex(w => w.id === dragId), item = layout.splice(from, 1)[0];
  let to = layout.findIndex(w => w.id === el.dataset.w); if (after) to += 1;
  layout.splice(to, 0, item);
  applyLayout(); saveLayout();
});
$("editLayout").onclick = () => setEditing(true);
$("doneLayout").onclick = () => { setEditing(false); toast("Layout saved"); };
$("resetLayout").onclick = async () => { layout = defaultLayout(); layoutCustom = false; await api("/api/me/prefs/layout", {method: "PUT", body: {value: null}}); applyLayout(); refreshBars(); toast("Layout reset"); };
$("addWidget").onchange = () => { const w = layout.find(x => x.id === $("addWidget").value); if (w) { w.hidden = false; applyLayout(); setEditing(true); saveLayout(); } };

// =============== GPU ===============
const gpuBuf = {};          // idx -> {util:[], vram:[], temp:[], power:[], memutil:[]}
let gpuLast = null;
const fmtMiB = v => v == null ? "–" : (v >= 1024 ? (v / 1024).toFixed(1) + " GB" : Math.round(v) + " MB");
function gpuIngest(g) {
  gpuLast = g;
  for (const x of g.gpus || []) {
    const b = gpuBuf[x.index] = gpuBuf[x.index] || {util: [], vram: [], temp: [], power: [], memutil: []};
    for (const [k, v] of [["util", x.util], ["vram", x.mem_percent], ["temp", x.temp], ["power", x.power], ["memutil", x.mem_util]]) { b[k].push(v ?? null); if (b[k].length > 150) b[k].shift(); }
  }
}
function meter(label, pct, text) {
  const p = pct == null ? 0 : Math.max(0, Math.min(100, pct));
  return `<div class="meter"><span class="muted">${label}</span><div class="bar"><i style="width:${p}%;background:${pctColor(p)}"></i></div><b>${text}</b></div>`;
}
function gpuMeters(x) {
  const tl = x.temp_tlimit != null && x.temp != null ? x.temp + x.temp_tlimit : 95;   // tlimit = degrees left before slowdown
  return meter("GPU", x.util, x.util != null ? x.util + "%" : "–") +
    meter("VRAM", x.mem_percent, x.mem_total ? `${fmtMiB(x.mem_used)} / ${fmtMiB(x.mem_total)}` : "–") +
    meter("Temp", x.temp != null ? x.temp / tl * 100 : null, x.temp != null ? x.temp + "°C" : "–") +
    meter("Power", x.power != null && x.power_limit ? x.power / x.power_limit * 100 : null, x.power != null ? `${x.power} W${x.power_limit ? " / " + x.power_limit : ""}` : "–") +
    (x.fan != null ? meter("Fan", x.fan, x.fan + "%") : "");
}
function renderGpuOverview(g) {
  if (!g) return;
  if (!g.available) {
    $("gpuMini").innerHTML = `<p class="muted">${esc(g.hint || "No GPU detected")}</p>`; $("gpuSum").textContent = "";
    gauge($("gGpu"), "GPU", null, "N/A", "no GPU"); 
    if (!layoutCustom && layout) { const w = layout.find(x => x.id === "gpu"); if (w && !w.hidden) { w.hidden = true; applyLayout(); } }
    return;
  }
  const x0 = g.gpus[0];
  gauge($("gGpu"), "GPU" + (g.gpus.length > 1 ? " 0" : ""), x0.util, (x0.util ?? "–") + "%", `${fmtMiB(x0.mem_used)} / ${fmtMiB(x0.mem_total)}<br>${x0.temp ?? "–"}°C · ${x0.power ?? "–"} W`);
  $("gpuSum").textContent = `${g.gpus.length} × ${g.vendor.toUpperCase()} · ${g.processes.length} process(es)`;
  $("gpuMini").innerHTML = `<div class="gpu-mini">${g.gpus.map(x => `<div class="gpu-box"><h4>#${x.index} ${esc(x.name)} ${x.pstate ? `<span class="tag">${esc(x.pstate)}</span>` : ""}
    ${(x.throttle || []).map(t => `<span class="tag ${/HW|thermal|brake/.test(t) ? "bad" : ""}">${esc(t)}</span>`).join("")}</h4>${gpuMeters(x)}
    <div class="muted">${x.clk_sm != null ? `SM ${x.clk_sm} MHz` : ""}${x.clk_mem != null ? ` · MEM ${x.clk_mem} MHz` : ""}${x.enc_util ? ` · ENC ${x.enc_util}%` : ""}${x.dec_util ? ` · DEC ${x.dec_util}%` : ""}</div></div>`).join("")}</div>`;
}
const GPU_KV = [["Vendor", "vendor"], ["Driver", "driver"], ["VBIOS", "vbios"], ["Bus", "bus_id"], ["P-state", "pstate"],
  ["GPU util", "util", "%"], ["Memory util", "mem_util", "%"], ["Encoder", "enc_util", "%"], ["Decoder", "dec_util", "%"],
  ["VRAM used", "mem_used", "MiB"], ["VRAM free", "mem_free", "MiB"], ["VRAM total", "mem_total", "MiB"],
  ["Temperature", "temp", "°C"], ["Memory temp", "temp_mem", "°C"], ["To slowdown", "temp_tlimit", "°C"],
  ["Power", "power", "W"], ["Power limit", "power_limit", "W"], ["Max power", "power_max", "W"], ["Fan", "fan", "%"], ["Fan", "fan_rpm", "RPM"],
  ["SM clock", "clk_sm", "MHz"], ["Graphics clock", "clk_gr", "MHz"], ["Memory clock", "clk_mem", "MHz"], ["Max SM clock", "clk_sm_max", "MHz"], ["Max mem clock", "clk_mem_max", "MHz"],
  ["PCIe gen", "pcie_gen"], ["PCIe gen max", "pcie_gen_max"], ["PCIe width", "pcie_width", "x"], ["PCIe width max", "pcie_width_max", "x"],
  ["ECC uncorrected", "ecc_uncorrected"], ["ECC corrected", "ecc_corrected"], ["Compute mode", "compute_mode"], ["Persistence", "persistence"],
  ["Display", "display"], ["MIG", "mig"], ["UUID", "uuid"]];
let gpuHist = {};
async function loadGpuHistory() { try { gpuHist = await api("/api/gpu/history?hours=" + segValue("gpuRange")); } catch (e) { gpuHist = {}; } renderGpu(); }
function renderGpu() {
  const g = gpuLast;
  if (!g) return;
  $("gpuNone").classList.toggle("hidden", g.available);
  $("gpuNone").textContent = g.hint || "No GPU detected.";
  const cards = $("gpuCards");
  for (const x of g.gpus || []) {
    let c = $("gpuCard" + x.index);
    if (!c) {
      cards.insertAdjacentHTML("beforeend", `<div class="card gpu-card" id="gpuCard${x.index}"><h3 id="gpuH${x.index}"></h3><div id="gpuM${x.index}"></div>
        <div class="gpu-charts">
          <div><div class="muted">Utilization % (live)</div><canvas id="gpuC1_${x.index}" height="140"></canvas><div class="legend"><span class="c1">GPU</span><span class="c2">Memory controller</span><span class="c3">VRAM used</span></div></div>
          <div><div class="muted">Temperature °C / Power W (live)</div><canvas id="gpuC2_${x.index}" height="140"></canvas><div class="legend"><span class="c4">Temp</span><span class="c5">Power</span></div></div>
          <div style="grid-column:1/-1"><div class="muted">History</div><canvas id="gpuC3_${x.index}" height="150"></canvas><div class="legend"><span class="c1">GPU %</span><span class="c3">VRAM %</span><span class="c4">Temp °C</span><span class="c5">Power W</span></div></div>
        </div><div class="kv" id="gpuKV${x.index}"></div></div>`);
    }
    $("gpuH" + x.index).innerHTML = `#${x.index} ${esc(x.name)} <span class="tag">${esc(x.vendor)}</span>${x.pstate ? `<span class="tag">${esc(x.pstate)}</span>` : ""}
      ${(x.throttle || []).map(t => `<span class="tag ${/HW|thermal|brake/.test(t) ? "bad" : ""}">${esc(t)}</span>`).join("")}`;
    $("gpuM" + x.index).innerHTML = gpuMeters(x);
    $("gpuKV" + x.index).innerHTML = GPU_KV.filter(([, k]) => x[k] != null && x[k] !== "").map(([l, k, u]) => `<div><span>${l}</span><b>${esc(x[k])}${u ? " " + u : ""}</b></div>`).join("");
    const b = gpuBuf[x.index] || {util: [], vram: [], temp: [], power: [], memutil: []};
    drawChart($("gpuC1_" + x.index), [{data: b.util, color: css("--c1")}, {data: b.memutil, color: css("--c2")}, {data: b.vram, color: css("--c3")}], {max: 100});
    drawChart($("gpuC2_" + x.index), [{data: b.temp, color: css("--c4")}, {data: b.power, color: css("--c5")}], {});
    const h = gpuHist[String(x.index)] || [];
    drawChart($("gpuC3_" + x.index), [{data: h.map(r => r.util), color: css("--c1")}, {data: h.map(r => r.mem_total ? r.mem_used / r.mem_total * 100 : null), color: css("--c3")},
      {data: h.map(r => r.temp), color: css("--c4")}, {data: h.map(r => r.power), color: css("--c5")}], {xs: h.map(r => r.ts), fill: false});
  }
  table("gpuProcTbl", ["GPU", ">PID", "User", "Container", "Process", ">VRAM", "Command"], (g.processes || []).sort((a, b) => (b.mem || 0) - (a.mem || 0)).map(p =>
    `<tr><td>#${p.gpu ?? "?"}</td><td class="r">${p.pid}</td><td>${esc(p.user)}</td><td>${p.container ? `<b>${esc(p.container)}</b>` : "–"}</td><td>${esc(p.name)}</td>
     <td class="r">${fmtMiB(p.mem)}</td><td class="mono" title="${esc(p.cmd)}">${esc((p.cmd || "").slice(0, 160))}</td></tr>`));
}
bindSeg("gpuRange", loadGpuHistory);
loaders.gpu = () => { renderGpu(); loadGpuHistory(); };
$("tfaLink").onclick = () => openAccount();

// =============== issues & AI ===============
let isOffset = 0, aiStatus = null;
async function loadIssues(offset = 0) {
  isOffset = offset;
  const [res, st] = await Promise.all([
    api("/api/issues?" + qs({status: segValue("isStatus"), category: $("isCat").value, severity: $("isSev").value, q: $("isQ").value, limit: 50, offset})),
    api("/api/ai/status")]);
  aiStatus = st;
  const b = $("aiStatus");
  if (!st.sdk) { b.className = "banner warn"; b.innerHTML = "AI disabled: the <code>anthropic</code> Python package is not installed (needs Python 3.10+)."; }
  else if (!st.configured) { b.className = "banner"; b.innerHTML = "✦ AI analysis is off. " + (can("admin") ? 'Turn it on in <a data-goto="settings">Settings → AI</a> (API key needed).' : "Ask an admin to enable it."); }
  else { b.className = "banner"; b.innerHTML = `✦ AI: <b>${esc(st.model)}</b> · mode <b>${st.mode === "auto" ? "AUTO-FIX (low-risk)" : "approval required"}</b> · ${st.runs_24h} analyses / 24h · ${(st.tokens_24h.tin / 1000).toFixed(0)}k in / ${(st.tokens_24h.tout / 1000).toFixed(0)}k out tokens`; }
  b.classList.remove("hidden");
  $("askCard").classList.toggle("hidden", !(can("admin") && st.configured));
  const cat = $("isCat"), cur = cat.value;
  cat.innerHTML = '<option value="">All categories</option>' + res.categories.map(c => `<option${c === cur ? " selected" : ""}>${esc(c)}</option>`).join("");
  const cnt = s => res.stats.filter(x => s.includes(x.status)).reduce((a, x) => a + x.n, 0);
  const crit = res.stats.filter(x => ["open", "analyzing", "analyzed"].includes(x.status) && x.severity === "critical").reduce((a, x) => a + x.n, 0);
  $("issueStats").innerHTML = `<div class="card stat"><span>Active</span><b>${cnt(["open", "analyzing", "analyzed"])}</b><small>${crit} critical</small></div>
    <div class="card stat"><span>Analyzed by AI</span><b>${cnt(["analyzed"])}</b><small>waiting for decision</small></div>
    <div class="card stat"><span>Fixed</span><b>${cnt(["fixed"])}</b><small>reopen on recurrence</small></div>
    <div class="card stat"><span>Ignored</span><b>${cnt(["ignored"])}</b><small>muted</small></div>`;
  $("issueList").innerHTML = res.rows.map(i => `<div class="issue ${esc(i.severity)}" data-id="${i.id}">
      <div class="issue-top">${sev(i.severity)} <span class="issue-title" dir="auto">${esc(i.title)}</span> ${sev(i.status)}</div>
      <div class="issue-meta">${esc(i.category)} · ${esc(i.source)} · <b>×${i.count}</b> · last ${ago(i.last_seen)} · first ${fmtDT(i.first_seen)}</div>
      ${i.ai_summary ? `<div class="issue-ai" dir="auto">✦ ${esc(i.ai_summary)}</div>` : ""}</div>`).join("") || '<div class="card muted">No issues here 🎉</div>';
  $$(".issue", $("issueList")).forEach(el => el.onclick = () => openIssue(+el.dataset.id));
  pager("isPager", res, loadIssues);
  loadPending();
}
async function loadPending() {
  if (!can("admin")) { $("pendingCard").classList.add("hidden"); return; }
  const res = await api("/api/ai/actions?status=pending&limit=20");
  $("pendingCard").classList.toggle("hidden", !res.rows.length);
  $("pendingList").innerHTML = res.rows.map(actionHtml).join("");
  bindActions($("pendingList"), loadIssues);
}
function actionHtml(a) {
  const can_ = can("admin") && a.status === "pending";
  return `<div class="action"><div class="grow">
      <div><code>${esc(a.label)}</code> ${sev(a.risk, a.risk + " risk")} ${sev(a.status)}</div>
      <div class="muted">${esc(a.desc)}</div>
      ${a.reason ? `<div dir="auto" style="margin-top:4px">${esc(a.reason)}</div>` : ""}
      ${a.decided_by ? `<div class="muted">by ${esc(a.decided_by)} · ${fmtDT(a.decided_ts)}</div>` : ""}
      ${a.result ? `<pre class="mono">${esc(a.result)}</pre>` : ""}</div>
      ${can_ ? `<div class="row"><button class="btn ok sm" data-act="${a.id}" data-d="approve">✓ Approve & run</button><button class="btn danger sm" data-act="${a.id}" data-d="reject">✕ Reject</button></div>` : ""}</div>`;
}
function bindActions(root, after) {
  $$("button[data-act]", root).forEach(b => b.onclick = () => busy(b, async () => {
    const d = b.dataset.d;
    if (d === "approve" && !confirm("Run this action on the server now?")) return;
    const r = await api(`/api/ai/actions/${b.dataset.act}/${d}`, Object.assign({method: "POST", body: {}}, issueNode && root.closest("#modal") ? {headers: {"X-SM-Node": String(issueNode)}} : {}));
    toast(d === "approve" ? "Running… result will appear in a few seconds" : "Rejected");
    setTimeout(after, d === "approve" ? 4000 : 300);
  }));
}
function progressHtml(run) {
  const p = run.progress, queued = run.status === "queued" && !p;
  const start = p ? Date.now() / 1000 - p.elapsed : run.ts;
  const steps = p ? p.steps : [];
  return `<div class="ai-box ai-live">
    <div class="ai-live-head"><span class="ai-orb"><i></i><i></i><i></i></span>
      <b>${queued ? "Waiting in queue" : esc(p ? p.phase : "Starting")}</b><span class="ai-dots"><i>.</i><i>.</i><i>.</i></span>
      <span class="grow"></span><span class="muted mono ai-elapsed" data-start="${start}">${fmtDur0(Date.now() / 1000 - start)}</span>
      ${run.id && can("ai_run") ? `<button class="btn sm ai-cancel" data-cancel="${run.id}" title="Stop this analysis (stops paying for tokens)">Cancel</button>` : ""}</div>
    <div class="ai-bar"><i></i></div>
    ${steps.length ? `<div class="ai-steps">${steps.map(s => `<div><span class="muted mono">+${s.t.toFixed(0)}s</span> <code>${esc(s.text)}</code></div>`).join("")}</div>` : ""}
    ${p && p.turns ? `<div class="muted">${p.turns} model turn${p.turns > 1 ? "s" : ""}</div>` : ""}</div>`;
}
const fmtDur0 = s => { s = Math.max(0, Math.floor(s)); return Math.floor(s / 60) + ":" + pad(s % 60); };
document.addEventListener("click", async e => {
  const b = e.target.closest("button[data-cancel]"); if (!b) return;
  b.disabled = true;
  try {
    const o = {method: "POST", body: {}};
    if (issueNode && b.closest("#modal")) o.headers = {"X-SM-Node": String(issueNode)};
    const r = await api(`/api/ai/runs/${b.dataset.cancel}/cancel`, o);
    toast(r.status === "cancelled" ? "Cancelled" : "Stopping after the current model call…");
  } catch (err) { toast("Error: " + err.message, 6000); b.disabled = false; }
});
setInterval(() => $$(".ai-elapsed[data-start]").forEach(el => el.textContent = fmtDur0(Date.now() / 1000 - +el.dataset.start)), 1000);
function runHtml(run, actions) {
  if (!run) return "";
  if (run.status === "queued" || run.status === "running") return progressHtml(run);
  if (run.status === "failed") return `<div class="banner err">AI ${run.trigger === "fix" ? "fix" : "analysis"} failed: ${esc(run.error)}</div>`;
  const tr = Array.isArray(run.transcript) ? run.transcript : [];
  if (run.trigger === "fix") {
    const FS = {fixed: ["ok", "✔ Fixed"], already_ok: ["ok", "✔ Already OK — nothing to fix"], partially_fixed: ["warn", "◐ Partially fixed"], not_fixed: ["err", "✘ Not fixed"]};
    const [cls, txt] = FS[run.fix_status] || FS.not_fixed;
    return `<div class="ai-box fix-${cls}">
      <div class="fix-head ${cls}">${txt}</div>
      <div class="muted">🛠 Fix with AI · ${esc(run.model)} · ${fmtDT(run.finished_ts)} · by ${esc(run.requested_by)}</div>
      ${md(run.summary)}
      ${run.root_cause ? `<h4>What was done</h4>${md(run.root_cause)}` : ""}
      ${run.solution ? `<h4>Do manually</h4>${md(run.solution)}` : ""}
      ${actions && actions.length ? `<h4>Applied fixes</h4>${actions.map(actionHtml).join("")}` : ""}
      ${tr.length ? `<h4>Steps (${tr.length})</h4><div class="transcript">${tr.map(t => `<details><summary>${t.command.startsWith("🛠") ? "" : "$ "}${esc(t.command)}</summary><div class="muted" dir="auto">${esc(t.reason)}</div><pre>${esc(t.output)}</pre></details>`).join("")}</div>` : ""}
    </div>`;
  }
  const V = {no_action: ["v-ok", "✓ No action needed"], action_needed: ["v-act", "⚠ Action needed"], unclear: ["v-unk", "? Unclear — not confirmed"]};
  const [vc, vt] = V[run.verdict] || [];
  return `<div class="ai-box">
    <div class="row">${vt ? `<span class="verdict ${vc}">${vt}</span>` : sev(run.severity)} <span class="muted">${esc(run.category)} · confidence: ${esc(run.confidence)} · ${esc(run.model)} · ${fmtDT(run.finished_ts)} · by ${esc(run.requested_by)}</span></div>
    ${run.question ? `<h4>Question</h4><div dir="auto">${esc(run.question)}</div>` : ""}
    <div class="ai-sum" dir="auto">${md(run.summary)}</div>
    ${run.evidence ? `<div class="evid ${run.evidence_ok ? "" : "bad"}"><div class="evid-h">${run.evidence_ok ? "✓ Evidence (found in the logs)" : "⚠ Evidence NOT found in the logs — treat this answer with care"}</div><pre>${esc(run.evidence)}</pre></div>` : ""}
    ${run.root_cause ? `<h4>Root cause</h4>${md(run.root_cause)}` : ""}
    ${run.solution ? `<h4>Solution</h4>${md(run.solution)}` : ""}
    ${actions && actions.length ? `<h4>Proposed fixes</h4>${actions.map(actionHtml).join("")}` : ""}
    ${tr.length ? `<h4>Investigation (${tr.length} commands)</h4><div class="transcript">${tr.map(t => `<details><summary>$ ${esc(t.command)}</summary><div class="muted" dir="auto">${esc(t.reason)}</div><pre>${esc(t.output)}</pre></details>`).join("")}</div>` : ""}
  </div>`;
}
let issueTimer = null, issueNode = null;
async function openIssue(id, node, box) {
  if (box && !box.isConnected) return;
  issueNode = node || null;
  const iapi = (p, o = {}) => api(p, issueNode ? Object.assign({}, o, {headers: {"X-SM-Node": String(issueNode)}}) : o);
  const ipost = (p, b) => iapi(p, {method: "POST", body: b || {}});
  clearTimeout(issueTimer);
  const d = await iapi("/api/issues/" + id);
  const i = d.issue, last = d.runs[0];
  const runActions = last ? d.actions.filter(a => a.run_id === last.id) : [];
  const busyRun = last && (last.status === "queued" || last.status === "running");
  const html = `
    ${box ? "" : `<div class="row">${sev(i.severity)} ${sev(i.status)} <b dir="auto">${esc(i.title)}</b></div>`}
    <div class="muted">${box ? sev(i.status) + " · " : ""}${esc(i.category)} · ${esc(i.source)} · ×${i.count} · first ${fmtDT(i.first_seen)} · last ${fmtDT(i.last_seen)}</div>
    <div class="row" style="margin-top:12px">
      ${can("ai_run") ? `<button class="btn primary sm" id="anBtn" ${busyRun ? "disabled" : ""}>✦ ${last ? "Re-analyze" : "Analyze with AI"}</button>
        ${can("admin") && d.runs.some(r => r.status === "done" && r.trigger !== "fix") ? `<button class="btn ok sm" id="fixBtn" ${busyRun ? "disabled" : ""}>🛠 Fix with AI</button>` : ""}
        ${i.status !== "fixed" ? '<button class="btn sm" data-st="fixed">✓ Mark fixed</button>' : ""}
        ${i.status !== "ignored" ? '<button class="btn sm" data-st="ignored">🔕 Ignore</button>' : '<button class="btn sm" data-st="open">↺ Reopen</button>'}` : ""}
    </div>
    <div id="runBox">${last ? (last.status === "done" ? "" : runHtml(last)) : ""}</div>
    <h4 class="muted">Log samples</h4>
    <div class="transcript">${d.events.slice(0, 12).map(e => `<details><summary>${fmtDT(e.ts)} · ${esc(e.source)} ${e.count > 1 ? "×" + e.count : ""}</summary><pre>${esc(e.message || e.title)}</pre></details>`).join("")}</div>
    ${d.runs.length > 1 ? `<h4 class="muted">Earlier analyses</h4>` + d.runs.slice(1).map(r => `<div class="muted">${fmtDT(r.ts)} · ${esc(r.status)} · <span dir="auto">${esc((r.summary || r.error || "").slice(0, 200))}</span></div>`).join("") : ""}`;
  const body = box ? (box.innerHTML = html, box) : modal((node ? nodeName(node) + " · " : "") + "Issue #" + i.id, html);
  const again = () => openIssue(id, node, box);
  if (last && last.status === "done") {
    const full = await iapi("/api/ai/runs/" + last.id);
    $("runBox").innerHTML = runHtml(full.run, full.actions);
    bindActions($("runBox"), again);
  }
  if ($("anBtn")) $("anBtn").onclick = () => busy($("anBtn"), async () => { await ipost(`/api/issues/${id}/analyze`); toast("AI analysis started"); again(); });
  if ($("fixBtn")) $("fixBtn").onclick = () => busy($("fixBtn"), async () => {
    if (!confirm("Fix with AI\n\nThe AI will apply safe fixes from the catalog (low / medium risk: restart a service or container, free disk space, …) on " +
      (getNode() !== "0" ? nodeName(getNode()) : "this server") + " now, then check whether the problem is gone.\nHigh-risk changes are never applied; they are listed for you to do manually.\n\nContinue?")) return;
    await ipost(`/api/issues/${id}/fix`); toast("🛠 AI is fixing…"); again();
  });
  $$("button[data-st]", body).forEach(b => b.onclick = () => busy(b, async () => { await ipost(`/api/issues/${id}/status`, {status: b.dataset.st}); toast("Updated"); if (box) { loadInbox(ibOffset); } else closeModal(); }));
  if (busyRun) {                       // refresh only the progress box; reload the whole issue once it finishes
    const tick = async () => {
      if ((box ? !box.isConnected : $("modal").classList.contains("hidden")) || !$("runBox")) return;
      let r; try { r = await iapi("/api/ai/runs/" + last.id); } catch (e) { issueTimer = setTimeout(tick, 4000); return; }
      if (["queued", "running"].includes(r.run.status)) { $("runBox").innerHTML = runHtml(r.run); issueTimer = setTimeout(tick, 2000); }
      else again();
    };
    issueTimer = setTimeout(tick, 1500);
  }
  if (!box) modalOnClose = () => { clearTimeout(issueTimer); if (current === "issues") loadIssues(isOffset); if (current === "inbox") loadInbox(ibOffset); };
}
$("askGo").onclick = () => busy($("askGo"), async () => {
  const q = $("askQ").value.trim(); if (!q) return;
  const r = await post("/api/ai/ask", {question: q});
  $("askOut").innerHTML = runHtml({status: "queued", ts: Date.now() / 1000});
  const poll = async () => {
    const d = await api("/api/ai/runs/" + r.run_id);
    $("askOut").innerHTML = runHtml(d.run, d.actions); bindActions($("askOut"), poll);
    if (["queued", "running"].includes(d.run.status)) setTimeout(poll, 2000);
  };
  setTimeout(poll, 2000);
});
bindSeg("isStatus", () => loadIssues(0));
["isCat", "isSev"].forEach(id => $(id).onchange = () => loadIssues(0));
$("isQ").onkeydown = e => { if (e.key === "Enter") loadIssues(0); };
loaders.issues = () => loadIssues(isOffset);

// =============== timeline ===============
let tlOffset = 0;
async function loadTimeline(offset = 0) {
  tlOffset = offset;
  const q = qs({since: dtVal("tlSince"), until: dtVal("tlUntil"), category: $("tlCat").value, severity: $("tlSev").value, q: $("tlQ").value, limit: 300, offset});
  const [res, sum] = await Promise.all([api("/api/events?" + q), api("/api/events/summary?hours=24")]);
  const cat = $("tlCat"), cur = cat.value;
  cat.innerHTML = '<option value="">All categories</option>' + sum.categories.map(c => `<option${c === cur ? " selected" : ""}>${esc(c)}</option>`).join("");
  $("tlSummary").innerHTML = sum.by_category.map(c => `<span class="chip" data-c="${esc(c.category)}">${esc(c.category)}<b>${c.n}</b></span>`).join("");
  $$(".chip", $("tlSummary")).forEach(ch => ch.onclick = () => { $("tlCat").value = ch.dataset.c; loadTimeline(0); });
  const now = Math.floor(Date.now() / 3600000) * 3600, buckets = [];
  for (let t = now - 23 * 3600; t <= now; t += 3600) buckets.push({h: t});
  sum.hourly.forEach(x => { const b = buckets.find(b => b.h === x.h); if (b) b[x.severity] = x.n; });
  drawBars($("chTl"), buckets, ["warning", "error", "critical"], [css("--c4"), css("--c5"), css("--c6")]);
  let html = "", day = "";
  for (const e of res.rows) {
    const d = fmtDate(e.ts);
    if (d !== day) { day = d; html += `<div class="tl-day">${d}</div>`; }
    html += `<div class="tl-item ${esc(e.severity)}"><span class="tl-time">${fmtTime(e.ts)}</span>
      <div class="tl-title" dir="auto">→ ${esc(e.title)}${e.count > 1 ? `<span class="cnt">×${e.count}</span>` : ""}</div>
      <div class="tl-meta">${sev(e.severity)} ${esc(e.category)} · ${esc(e.source)}${e.unit ? " · " + esc(e.unit) : ""}</div>
      <div class="tl-msg">${esc(e.message)}</div></div>`;
  }
  $("timeline").innerHTML = html || '<p class="muted">No events for this filter.</p>';
  $$(".tl-item", $("timeline")).forEach(i => i.onclick = () => i.classList.toggle("open"));
  pager("tlPager", res, loadTimeline);
}
$("tlGo").onclick = () => loadTimeline(0);
$("tlQ").onkeydown = e => { if (e.key === "Enter") loadTimeline(0); };
loaders.timeline = () => loadTimeline(tlOffset);

// =============== docker ===============
async function loadDocker() {
  const d = await api("/api/docker");
  $("dkNone").classList.toggle("hidden", !!d.available);
  const cs = d.containers || [];
  const run = cs.filter(c => c.state === "running").length, unh = cs.filter(c => c.health === "unhealthy").length;
  $("dkStats").innerHTML = `<div class="card stat"><span>Running</span><b>${run}</b><small>of ${cs.length}</small></div>
    <div class="card stat"><span>Stopped</span><b>${cs.length - run}</b><small>exited / created</small></div>
    <div class="card stat"><span>Unhealthy</span><b style="color:${unh ? "var(--err)" : ""}">${unh}</b><small>healthcheck failing</small></div>
    <div class="card stat"><span>Engine</span><b>${esc(d.version || "—")}</b><small>docker version</small></div>`;
  const ctl = can("docker_control");
  $("dkList").innerHTML = cs.map(c => {
    const memP = c.mem && c.mem_limit ? c.mem / c.mem_limit * 100 : 0;
    return `<div class="dk"><div class="dk-head"><span class="dot ${esc(c.state)}"></span><span class="dk-name">${esc(c.name)}</span>
        ${c.health ? sev(c.health === "healthy" ? "ok" : c.health === "unhealthy" ? "error" : "warning", c.health) : ""}</div>
      <div class="dk-meta">${esc(c.image)}<br>${esc(c.status)}${c.compose ? " · compose: " + esc(c.compose) : ""}</div>
      ${c.state === "running" ? `<div class="dk-bars"><div>CPU <b>${c.cpu ?? "…"}%</b><div class="bar"><i style="width:${Math.min(100, c.cpu || 0)}%;background:${pctColor(c.cpu || 0)}"></i></div></div>
        <div>MEM <b>${fmtBytes(c.mem)}</b><div class="bar"><i style="width:${memP}%;background:${pctColor(memP)}"></i></div></div></div>` : `<div class="dk-meta">exit code ${c.exit_code ?? "–"}${c.oom ? " · <b style='color:var(--err)'>OOM killed</b>" : ""}</div>`}
      <div class="dk-meta">restarts: <b style="color:${c.restarts > 2 ? "var(--err)" : ""}">${c.restarts}</b>${c.restart_policy ? " · policy " + esc(c.restart_policy) : ""}${c.ports.length ? "<br>" + esc(c.ports.join(", ")) : ""}</div>
      <div class="dk-actions"><button class="btn sm" data-logs="${esc(c.name)}">Logs</button>
        ${ctl ? (c.state === "running" ? `<button class="btn sm" data-dk="${esc(c.name)}" data-a="restart">Restart</button><button class="btn sm danger" data-dk="${esc(c.name)}" data-a="stop">Stop</button>` : `<button class="btn sm ok" data-dk="${esc(c.name)}" data-a="start">Start</button>`) : ""}</div></div>`;
  }).join("");
  $$("button[data-logs]").forEach(b => b.onclick = () => dockerLogs(b.dataset.logs));
  $$("button[data-dk]").forEach(b => b.onclick = () => busy(b, async () => {
    if (!confirm(`${b.dataset.a} container ${b.dataset.dk}?`)) return;
    await post(`/api/docker/${encodeURIComponent(b.dataset.dk)}/${b.dataset.a}`); toast(b.dataset.a + " done"); loadDocker();
  }));
  if (can("timeline")) {
    const ev = await api("/api/events?" + qs({category: "Docker", severity: "error,critical", limit: 50}));
    table("dkErrTbl", ["Time", "Severity", "Container", "Message"], ev.rows.map(e => `<tr><td>${fmtDT(e.ts)}</td><td>${sev(e.severity)}</td><td>${esc(e.source.replace("docker/", ""))}</td><td class="mono">${esc(e.title)}${e.count > 1 ? " ×" + e.count : ""}</td></tr>`));
  }
}
async function dockerLogs(name) {
  const body = modal("Logs: " + name, `<div class="row"><select id="lgTail"><option>200</option><option selected>500</option><option>2000</option></select><input id="lgF" class="grow" placeholder="filter…"><label class="chk"><input type="checkbox" id="lgErr"> errors only</label></div><pre id="lgOut" class="mono" style="max-height:65vh;overflow:auto">loading…</pre>`);
  let text = "";
  const render = () => {
    const f = $("lgF").value.toLowerCase(), eo = $("lgErr").checked;
    $("lgOut").textContent = text.split("\n").filter(l => (!f || l.toLowerCase().includes(f)) && (!eo || /error|exception|fatal|panic|fail|critical|traceback/i.test(l))).join("\n");
    $("lgOut").scrollTop = $("lgOut").scrollHeight;
  };
  const load = async () => { text = (await api(`/api/docker/${encodeURIComponent(name)}/logs?tail=${$("lgTail").value}`)).logs; render(); };
  $("lgTail").onchange = load; $("lgF").oninput = render; $("lgErr").onchange = render;
  load().catch(e => $("lgOut").textContent = e.message);
}
loaders.docker = loadDocker;

// =============== user activity ===============
let cmdOffset = 0, sesFilter = "";
async function loadActivity() {
  const [users, st] = await Promise.all([api("/api/audit/users"), api("/api/activity-status")]);
  const sel = $("uUser"), cur = sel.value;
  sel.innerHTML = '<option value="">All users</option>' + users.map(u => `<option${u === cur ? " selected" : ""}>${esc(u)}</option>`).join("");
  $("auditWarn").classList.toggle("hidden", st.audit_available);
  $("auditWarn").textContent = "auditd is not active — only the shell-history fallback is recorded. Check: systemctl status auditd ; auditctl -l";
  const s = await api("/api/audit/sessions?" + qs({since: dtVal("uSince"), until: dtVal("uUntil"), user: $("uUser").value, ip: $("uIp").value, open: $("uOpen").checked ? "1" : "", limit: 300}));
  table("sesTbl", ["Login", "Logout", "Duration", "User", "Method", "Remote IP", ">Cmds", ""], s.rows.map(r =>
    `<tr><td>${fmtDT(r.start_ts)}</td><td>${r.end_ts ? fmtDT(r.end_ts) : sev("ok", "● active")}</td><td>${fmtDur((r.end_ts || Date.now() / 1000) - r.start_ts)}</td>
     <td><b>${esc(r.user)}</b></td><td>${esc(r.method)}</td><td class="mono">${esc(r.remote_ip || "local")}</td><td class="r">${r.commands ?? "–"}</td>
     <td>${r.ses ? `<a data-ses="${esc(r.ses)}" data-from="${r.start_ts}" data-to="${r.end_ts || ""}">commands ›</a>` : ""}</td></tr>`));
  $$("a[data-ses]", $("sesTbl")).forEach(a => a.onclick = () => { sesFilter = {ses: a.dataset.ses, since: a.dataset.from - 1, until: a.dataset.to || ""}; loadCommands(0); $("cmdTbl").scrollIntoView({behavior: "smooth"}); });
  loadCommands(cmdOffset);
}
async function loadCommands(offset = 0) {
  cmdOffset = offset;
  const f = sesFilter || {since: dtVal("uSince"), until: dtVal("uUntil")};
  const res = await api("/api/audit/commands?" + qs(Object.assign({user: $("uUser").value, ip: $("uIp").value, q: $("uQ").value, kind: $("uKind").value,
    interactive: $("uInter").checked ? "1" : "", limit: 300, offset}, f)));
  $("cmdTitle").innerHTML = sesFilter ? `session ${esc(sesFilter.ses)} <a id="clrSes">✕ clear</a>` : "";
  if (sesFilter) $("clrSes").onclick = () => { sesFilter = ""; loadCommands(0); };
  table("cmdTbl", ["Time", "User", "As", "From", "TTY", "Dir", "Command"], res.rows.map(r =>
    `<tr><td>${fmtDT(r.ts)}</td><td><b>${esc(r.user)}</b></td><td>${r.run_as !== r.user ? `<b style="color:var(--warn)">${esc(r.run_as)}</b>` : esc(r.run_as)}</td>
     <td class="mono">${esc(r.remote_ip || "")}</td><td>${esc(r.tty)}</td><td class="mono">${esc(r.cwd)}</td>
     <td class="mono">${r.kind === "tty" ? "⌨ " : ""}${esc(r.cmd)}${r.success === 0 ? ' <span style="color:var(--err)">✗</span>' : ""}</td></tr>`));
  pager("cmdPager", res, loadCommands);
}
$("uGo").onclick = () => { sesFilter = ""; cmdOffset = 0; loadActivity(); };
$("uOpen").onchange = loadActivity;
loaders.activity = loadActivity;

// =============== network ===============
let netOffset = 0;
async function loadNetLive() {
  const n = await api("/api/network/live");
  if (!n.states) return;
  $("nMbps").textContent = n.mbps.toFixed(2) + " Mbps"; $("nEst").textContent = n.states.ESTABLISHED || 0;
  $("nListen").textContent = n.listening.length; $("nSyn").textContent = (n.states.SYN_RECV || 0) + " / " + (n.states.TIME_WAIT || 0);
  table("listenTbl", [">Port", "Proto", "Process"], n.listening.map(l => `<tr><td class="r"><b>${l.port}</b></td><td>${l.proto}</td><td>${esc(l.process)}</td></tr>`));
  table("topIpTbl", ["Remote IP", ">Connections"], n.top_remote.map(([ip, c]) => `<tr><td class="mono">${esc(ip)}</td><td class="r">${c}</td></tr>`));
  const f = $("connFilter").value.toLowerCase();
  table("connTbl", ["Proto", "Dir", "Local", "Remote", "State", "Process", "User"], n.connections.filter(c => !f || JSON.stringify(c).toLowerCase().includes(f)).slice(0, 300).map(c =>
    `<tr><td>${c.proto}</td><td>${c.dir}</td><td class="mono">${esc(c.local)}</td><td class="mono">${esc(c.remote)}</td><td>${esc(c.status)}</td><td>${esc(c.process)}</td><td>${esc(c.user)}</td></tr>`));
}
async function loadNetEvents(offset = 0) {
  netOffset = offset;
  const res = await api("/api/network/events?" + qs({type: $("nType").value, q: $("nQ").value, limit: 200, offset}));
  table("netEvTbl", ["Time", "Severity", "Type", "Remote", "Process", "Detail"], res.rows.map(r =>
    `<tr><td>${fmtDT(r.ts)}</td><td>${sev(r.severity)}</td><td>${esc(r.type)}</td><td class="mono">${esc(r.remote)}</td><td>${esc(r.process)}</td><td>${esc(r.detail)}</td></tr>`));
  pager("netPager", res, loadNetEvents);
}
$("nType").onchange = () => loadNetEvents(0);
$("nQ").onkeydown = e => { if (e.key === "Enter") loadNetEvents(0); };
loaders.network = () => { loadNetLive(); loadNetEvents(netOffset); };

// =============== backups ===============
let bkSnap = "";
async function loadBackups() {
  const b = await api("/api/backups?limit=100");
  const st = b.status;
  $("bkStatus").textContent = `state: ${st.state}${st.warning ? " · " + st.warning : ""}${st.error ? " · " + st.error : ""} · pending changes: ${b.pending.length}`;
  table("snapTbl", ["Version", ""], b.snapshots.map(s => `<tr><td class="mono">${esc(s)}</td><td><a data-snap="${esc(s)}">browse ›</a></td></tr>`));
  $$("a[data-snap]", $("snapTbl")).forEach(a => a.onclick = () => { bkSnap = a.dataset.snap; browse("/"); });
  table("bkTbl", ["Time", "Status", "Reason", ">Files", ">Size", "Changes"], b.rows.map(r =>
    `<tr><td>${fmtDT(r.ts)}</td><td>${sev(r.status === "ok" ? "ok" : "critical", r.status)}</td><td>${esc(r.reason)}</td><td class="r">${r.files ?? ""}</td><td class="r">${r.bytes != null ? fmtBytes(r.bytes) : ""}</td>
     <td class="mono" title="${esc(r.changes)}">${esc(r.message || (r.changes || "").split("\n").slice(0, 3).join(" | "))}</td></tr>`));
  if (!bkSnap && b.snapshots.length) { bkSnap = b.snapshots[0]; browse("/"); }
}
async function browse(dir) {
  const items = await api("/api/backups/browse?" + qs({snap: bkSnap, path: dir}));
  $("bkPath").textContent = bkSnap + " : " + dir;
  const rest = can("backups_restore");
  const up = dir !== "/" ? `<tr><td colspan="4"><a data-dir="${esc(dir.replace(/\/[^/]+\/?$/, "") || "/")}">⬑ ..</a></td></tr>` : "";
  table("browseTbl", ["Name", ">Size", "Modified", ""], [up].concat(items.map(i => {
    const p = (dir.endsWith("/") ? dir : dir + "/") + i.name;
    return i.dir ? `<tr><td>📁 <a data-dir="${esc(p)}">${esc(i.name)}</a></td><td></td><td>${fmtDT(i.mtime)}</td><td>${rest ? `<a data-restore="${esc(p)}">restore folder</a>` : ""}</td></tr>`
      : `<tr><td>📄 ${esc(i.name)}</td><td class="r">${fmtBytes(i.size)}</td><td>${fmtDT(i.mtime)}</td>
         <td><a data-hist="${esc(p)}">versions</a>${rest ? ` · <a href="/api/backups/download?${qs({snap: bkSnap, path: p})}">download</a> · <a data-restore="${esc(p)}">restore</a>` : ""}</td></tr>`;
  })));
  bindBrowse($("browseTbl"));
}
function bindBrowse(root) {
  $$("a[data-dir]", root).forEach(a => a.onclick = () => browse(a.dataset.dir));
  $$("a[data-hist]", root).forEach(a => a.onclick = () => { $("histPath").value = a.dataset.hist; fileHistory(); });
  $$("a[data-restore]", root).forEach(a => a.onclick = () => restore(a.dataset.snap || bkSnap, a.dataset.restore));
}
async function restore(snap, path) {
  if (!confirm(`Restore\n${path}\nfrom version ${snap}?\n\nThe current file is kept as ${path}.didban-<time>.bak`)) return;
  try { const r = await post("/api/backups/restore", {snap, path}); toast("Restored " + r.restored + (r.previous_saved_as ? " (old: " + r.previous_saved_as + ")" : ""), 7000); }
  catch (e) { toast("Restore failed: " + e.message, 7000); }
}
async function fileHistory() {
  const path = $("histPath").value.trim(); if (!path) return;
  try {
    const v = await api("/api/backups/history?path=" + encodeURIComponent(path)), rest = can("backups_restore");
    table("histTbl", ["Version", ">Size", "File modified", ""], v.map(x => x.deleted ? `<tr><td class="mono">${esc(x.snapshot)}</td><td colspan="3" style="color:var(--err)">deleted</td></tr>` :
      `<tr><td class="mono">${esc(x.snapshot)}</td><td class="r">${fmtBytes(x.size)}</td><td>${fmtDT(x.mtime)}</td>
       <td>${rest ? `<a href="/api/backups/download?${qs({snap: x.snapshot, path})}">download</a> · <a data-restore="${esc(path)}" data-snap="${esc(x.snapshot)}">restore this</a>` : ""}</td></tr>`));
    bindBrowse($("histTbl"));
  } catch (e) { toast(e.message); }
}
$("histGo").onclick = fileHistory;
$("bkRun").onclick = () => busy($("bkRun"), async () => { await post("/api/backups/run"); toast("Backup started"); setTimeout(loadBackups, 3000); });
loaders.backups = loadBackups;

// =============== inbox + bell (alerts, issues, logins, security … from every server) ===============
const KINDS = {issue: ["Problems", "i-alert"], login: ["Logins", "i-key"], security: ["Security", "i-shield"], docker: ["Docker", "i-box"],
  resource: ["Resources", "i-cpu"], hardware: ["Hardware", "i-disk"], server: ["Servers", "i-servers"], system: ["System", "i-gear"], ai: ["AI", "i-spark"]};
const icon = (id, cls = "") => `<svg class="ic ${cls}"><use href="#${id}"/></svg>`;
let ibKind = "", ibOffset = 0, ibRows = {}, bellLast = null, bellTop = 0;
const ibQuery = (offset = 0) => qs({state: segValue("ibState"), kind: ibKind, severity: $("ibSev").value, node: scope === "all" ? "" : scope,
  q: $("ibQ").value, limit: 50, offset});
async function loadInbox(offset = 0) {
  ibOffset = offset;
  const res = await api("/api/inbox?" + ibQuery(offset));
  res.rows.forEach(r => ibRows[r.id] = r);
  const total = Object.values(res.counts).reduce((a, b) => a + b, 0);
  $("inboxKinds").innerHTML = `<a data-k="" class="${ibKind ? "" : "on"}"><span>All</span><b>${total || ""}</b></a>` +
    Object.entries(KINDS).filter(([k]) => res.counts[k] || ibKind === k).map(([k, [lbl, ic]]) => `<a data-k="${k}" class="${ibKind === k ? "on" : ""}">${icon(ic)}<span>${lbl}</span><b>${res.counts[k] || ""}</b></a>`).join("");
  $$("a", $("inboxKinds")).forEach(a => a.onclick = () => { ibKind = a.dataset.k; loadInbox(0); });
  const st = segValue("ibState");
  $("ibList").innerHTML = res.rows.map(ibItem).join("") || `<div class="empty">${icon("i-check", "big")}<b>${st === "unread" ? "All caught up" : "Nothing here"}</b>
    <span class="muted">${st === "unread" ? "No unread notifications" + (ibKind ? " in " + KINDS[ibKind][0] : "") + "." : "Try another filter."}</span></div>`;
  bindInbox($("ibList"), () => loadInbox(ibOffset));
  pager("ibPager", res, loadInbox);
  bellApply(res.unread);
}
function ibItem(r) {
  const [klbl, kic] = KINDS[r.kind] || KINDS.system, m = r.meta || {};
  const login = r.kind === "login" && m.ip;
  const acts = [];
  if (login && can("admin") && !r.acked) acts.push(`<button class="btn sm" data-ib="trust" title="Expected login: trust ${esc(m.ip)} (no more alerts for it)">${icon("i-check")}It was me</button>`);
  if (login && can("system_manage") && !r.acked) acts.push(`<button class="btn sm danger" data-ib="block" title="Block ${esc(m.ip)} in the firewall">${icon("i-ban")}Block IP</button>`);
  if (can("ai_run") && aiReady) acts.push(`<button class="btn sm" data-ib="analyze" title="Ask the AI what this means and how to fix it">${icon("i-spark")}Analyze</button>`);
  acts.push(r.acked ? `<button class="icon-btn" data-ib="unack" title="Mark as unread">${icon("i-inbox")}</button>`
                    : `<button class="icon-btn" data-ib="ack" title="Mark as read (acknowledge)">${icon("i-check")}</button>`);
  acts.push(`<button class="icon-btn" data-ib="menu" title="More">${icon("i-dots")}</button>`);
  const msg = r.message && r.message !== r.title ? `<div class="ib-msg" dir="auto">${esc(r.message.slice(0, 300))}</div>` : "";
  return `<div class="ib-item s-${esc(r.severity)} ${r.acked ? "read" : ""}" data-id="${r.id}">
    <div class="ib-ic k-${esc(r.kind)}">${icon(kic)}</div>
    <div class="ib-body"><div class="ib-title" dir="auto">${esc(r.title || r.message)}${r.count > 1 ? `<span class="ib-count">×${r.count}</span>` : ""}</div>
      <div class="ib-meta">${sev(r.severity)}<span>${klbl}</span>${r.node_name ? `<span>${icon("i-servers")}${esc(r.node_name)}</span>` : ""}<span>${esc(r.source)}</span>
        <span title="${fmtDT(r.ts)}">${ago(r.last_ts || r.ts)}</span>${r.acked && r.acked_by ? `<span>✓ ${esc(r.acked_by)}</span>` : ""}${r.snooze_until > Date.now() / 1000 ? `<span>${icon("i-clock")}until ${fmtTime(r.snooze_until)}</span>` : ""}</div>
      ${msg}</div>
    <div class="ib-actions">${acts.join("")}</div></div>`;
}
let aiReady = false;
function bindInbox(root, after) {
  $$(".ib-item", root).forEach(el => {
    const r = ibRows[el.dataset.id];
    el.onclick = e => { if (e.target.closest("button")) return; root === $("ibList") ? expandEntry(r, el, after) : openEntry(r, after); };
    $$("button[data-ib]", el).forEach(b => b.onclick = e => { e.stopPropagation(); ibAction(b.dataset.ib, r, after, b); });
  });
}
async function ibAction(a, r, after, btn) {
  try {
    if (a === "ack" || a === "unack") { await post("/api/inbox/" + a, {ids: [r.id]}); }
    else if (a === "snooze1" || a === "snooze24") { await post(`/api/inbox/${r.id}/snooze`, {hours: a === "snooze1" ? 1 : 24}); toast("Snoozed"); }
    else if (a === "mute") {
      if (!confirm(`Mute similar notifications for 30 days?\n\n“${(r.title || "").slice(0, 120)}”\n\nThey are still recorded (Done), but no longer shown as unread or sent to Telegram.`)) return;
      const x = await post(`/api/inbox/${r.id}/mute`, {days: 30}); toast(`Muted · ${x.acked} entr${x.acked === 1 ? "y" : "ies"} marked read`);
    } else if (a === "trust") {
      if (!confirm(`Trust ${r.meta.ip}?\n\nLogins from this address are still recorded, but no longer alert you (Settings → Logins → trusted networks).`)) return;
      await post(`/api/inbox/${r.id}/trust`); toast(r.meta.ip + " is trusted now");
    } else if (a === "block") {
      if (!confirm(`Block ${r.meta.ip}?\n\nAll traffic from this address is dropped by the firewall on ${r.node_name || "this server"}.\nYour own address and trusted networks are never blocked.\nUndo: System → Firewall.`)) return;
      const x = await post(`/api/inbox/${r.id}/block`); toast(`${x.ip || r.meta.ip} blocked` + (x.active === false ? " (rule added, but the firewall is OFF — turn it on in System → Firewall)" : ""), 7000);
    } else if (a === "analyze" || a === "fix") {
      if (a === "fix" && !confirm("Fix with AI\n\nThe AI investigates this notification and applies safe fixes (low / medium risk) on " + (r.node_name || "this server") + ", then checks the result. High-risk changes are never applied.\n\nContinue?")) return;
      const x = await post(`/api/inbox/${r.id}/analyze`, {fix: a === "fix"});
      if (!r.acked) post("/api/inbox/ack", {ids: [r.id]}).catch(() => {});
      const row = current === "inbox" && $(`#ibList .ib-item[data-id="${r.id}"]`);
      if (row) {
        r.issue_id = x.node_id ? r.issue_id : x.issue_id;
        if (x.node_id) r.meta.remote_issue_id = x.issue_id;
        $$(".ib-panel", $("ibList")).forEach(p => p.remove());
        const panel = document.createElement("div"); panel.className = "ib-panel"; row.classList.add("open"); row.after(panel);
        openIssue(x.issue_id, x.node_id, panel);
      } else openIssue(x.issue_id, x.node_id);
      return;
    } else if (a === "issue") { openEntry(r, after); return; }
    else if (a === "menu") { ibMenu(r, after, btn); return; }
  } catch (e) { toast("Error: " + e.message, 6000); return; }
  after(); pollBell();
}
function ibMenu(r, after, btn) {
  document.querySelector(".pop")?.remove();
  const items = [["snooze1", "i-clock", "Snooze 1 hour"], ["snooze24", "i-clock", "Snooze until tomorrow"], ["mute", "i-mute", "Mute similar (30 days)"]];
  if (can("admin") && aiReady) items.push(["fix", "i-wrench", "Fix with AI"]);
  const pop = document.createElement("div"); pop.className = "pop";
  pop.innerHTML = items.map(([a, ic, t]) => `<button data-a="${a}">${icon(ic)}${t}</button>`).join("");
  document.body.appendChild(pop);
  const b = btn.getBoundingClientRect();
  pop.style.top = (b.bottom + 4 + scrollY) + "px"; pop.style.left = Math.max(8, b.right - pop.offsetWidth + scrollX) + "px";
  $$("button", pop).forEach(x => x.onclick = () => { pop.remove(); ibAction(x.dataset.a, r, after); });
  setTimeout(() => document.addEventListener("click", function h(e) { if (!pop.contains(e.target)) { pop.remove(); document.removeEventListener("click", h); } }), 0);
}
// Problems page: the details + AI result open right under the row (one at a time)
async function expandEntry(r, el, after) {
  const open = el.nextElementSibling && el.nextElementSibling.classList.contains("ib-panel");
  $$(".ib-panel", $("ibList")).forEach(p => p.remove());
  $$(".ib-item.open", $("ibList")).forEach(x => x.classList.remove("open"));
  clearTimeout(issueTimer);
  if (open) return;
  el.classList.add("open");
  const panel = document.createElement("div"); panel.className = "ib-panel"; panel.innerHTML = '<div class="muted">Loading…</div>';
  el.after(panel);
  if (!r.acked) post("/api/inbox/ack", {ids: [r.id]}).then(() => { el.classList.add("read"); r.acked = 1; pollBell(); }).catch(() => {});
  const iid = r.issue_id && !r.node_id ? r.issue_id : r.node_id && r.meta.remote_issue_id ? r.meta.remote_issue_id : null;
  if (iid) return openIssue(iid, r.node_id || null, panel).catch(e => panel.innerHTML = `<div class="banner err">${esc(e.message)}</div>`);
  const m = r.meta || {}, [klbl] = KINDS[r.kind] || KINDS.system;
  const facts = [["Type", klbl], ["Server", esc(r.node_name || nodeName(0))], ["Source", esc(r.source)], ["First", fmtDT(r.ts)], ["Last", fmtDT(r.last_ts || r.ts)], ["Count", "×" + (r.count || 1)]];
  if (m.user) facts.push(["User", esc(m.user)]);
  if (m.ip) facts.push(["IP address", `<code>${esc(m.ip)}</code>${m.new_ip ? " " + sev("warning", "new") : ""}`]);
  panel.innerHTML = `<div class="kv">${facts.map(([k, v]) => `<span>${k}</span><div>${v}</div>`).join("")}</div>
    <pre class="mono entry-msg" dir="auto">${esc(r.message)}</pre><div class="row" id="panelActs"></div>`;
  const acts = $("panelActs");
  acts.innerHTML = ibItem(r).match(/<div class="ib-actions">([\s\S]*)<\/div><\/div>$/)[1].replace(/<button class="icon-btn" data-ib="(un)?ack"[\s\S]*?<\/button>/, "");
  $$("button[data-ib]", acts).forEach(b => b.onclick = () => ibAction(b.dataset.ib, r, after, b));
}
function openEntry(r, after) {
  if (!r.acked) post("/api/inbox/ack", {ids: [r.id]}).then(() => { pollBell(); after && after(); }).catch(() => {});
  if (r.issue_id && !r.node_id) return openIssue(r.issue_id);
  if (r.node_id && r.meta.remote_issue_id) return openIssue(r.meta.remote_issue_id, r.node_id);
  const m = r.meta || {}, [klbl] = KINDS[r.kind] || KINDS.system;
  const facts = [["Severity", sev(r.severity)], ["Type", klbl], ["Server", esc(r.node_name || "this server")], ["Source", esc(r.source)],
    ["First", fmtDT(r.ts)], ["Last", fmtDT(r.last_ts || r.ts)], ["Count", "×" + (r.count || 1)]];
  if (m.user) facts.push(["User", esc(m.user)]);
  if (m.ip) facts.push(["IP address", `<code>${esc(m.ip)}</code>${m.new_ip ? " " + sev("warning", "new") : ""}`]);
  if (m.method) facts.push(["Method", esc(m.method)]);
  const body = modal(r.title || "Notification", `<div class="kv">${facts.map(([k, v]) => `<span>${k}</span><div>${v}</div>`).join("")}</div>
    <pre class="mono entry-msg" dir="auto">${esc(r.message)}</pre>
    <div class="row" id="entryActs"></div>`);
  const acts = $("entryActs");
  acts.innerHTML = ibItem(r).match(/<div class="ib-actions">([\s\S]*)<\/div><\/div>$/)[1].replace(/<button class="icon-btn" data-ib="(un)?ack"[\s\S]*?<\/button>/, "");
  $$("button[data-ib]", acts).forEach(b => b.onclick = () => { if (b.dataset.ib !== "menu") closeModal(); ibAction(b.dataset.ib, r, after || (() => {}), b); });
  return body;
}
// bell
function bellApply(n) {
  bellLast = n;
  paintBadges();
}
function paintBadges() {
  const n = bellLast ? (bellLast > 99 ? "99+" : String(bellLast)) : "";
  $("bellCount").textContent = n; $("bInbox").textContent = n;
  if ($("bInboxSub")) $("bInboxSub").textContent = n;
}
async function pollBell() {
  if (!can("alerts")) return;
  let res; try { res = await api("/api/inbox?state=unread&limit=8"); } catch (e) { return; }
  res.rows.forEach(r => ibRows[r.id] = r);
  const top = res.rows[0];
  if (top && bellTop && top.id > bellTop && !document.hidden && ["warning", "error", "critical"].includes(top.severity))
    toast("🔔 " + (top.node_name ? top.node_name + ": " : "") + (top.title || top.message).slice(0, 140), 6000);
  bellTop = Math.max(bellTop, top ? top.id : 0) || -1;
  bellApply(res.unread);
  $("bellList").innerHTML = res.rows.map(r => {
    const [, kic] = KINDS[r.kind] || KINDS.system;
    return `<div class="bell-item s-${esc(r.severity)}" data-id="${r.id}"><div class="ib-ic k-${esc(r.kind)}">${icon(kic)}</div>
      <div class="grow"><div class="ib-title" dir="auto">${esc((r.title || r.message).slice(0, 120))}</div>
      <div class="muted">${r.node_name ? esc(r.node_name) + " · " : ""}${ago(r.last_ts || r.ts)}${r.count > 1 ? " · ×" + r.count : ""}</div></div>
      <button class="icon-btn" data-ib="ack" title="Mark as read">${icon("i-check")}</button></div>`;
  }).join("") || `<div class="empty small">${icon("i-check", "big")}<b>All caught up</b></div>`;
  $$(".bell-item", $("bellList")).forEach(el => {
    const r = ibRows[el.dataset.id];
    el.onclick = e => { if (e.target.closest("button")) return; $("bellPanel").classList.add("hidden"); openEntry(r, () => current === "inbox" && loadInbox(ibOffset)); };
    el.querySelector("button").onclick = async e => { e.stopPropagation(); await post("/api/inbox/ack", {ids: [r.id]}); pollBell(); if (current === "inbox") loadInbox(ibOffset); };
  });
}
$("bellBtn").onclick = e => { e.stopPropagation(); $("bellPanel").classList.toggle("hidden"); if (!$("bellPanel").classList.contains("hidden")) pollBell(); };
document.addEventListener("click", e => { if (!e.target.closest(".bell-wrap")) $("bellPanel").classList.add("hidden"); });
$("bellAll").onclick = async () => { await post("/api/inbox/ack", {}); pollBell(); if (current === "inbox") loadInbox(0); };
$("ibAckAll").onclick = () => busy($("ibAckAll"), async () => {
  const x = await post("/api/inbox/ack", {kind: ibKind, severity: $("ibSev").value, node: $("ibNode").value, q: $("ibQ").value});
  toast(x.acked + " marked as read"); loadInbox(0); pollBell();
});
bindSeg("ibState", () => loadInbox(0));
["ibSev", "ibNode"].forEach(id => $(id).onchange = () => loadInbox(0));
$("ibQ").onkeydown = e => { if (e.key === "Enter") loadInbox(0); };
loaders.inbox = () => loadInbox(0);
$("ibAsk").onclick = () => {
  const where = scope === "all" ? nodeName(0) : nodeName(scope);
  modal("Ask the AI", `<p class="muted">About <b>${esc(where)}</b>${scope === "all" && NODES.length > 1 ? " (choose another server with the tabs on top)" : ""}. The AI may run read-only diagnostic commands there.</p>
    <div class="row"><input id="askQ2" class="grow" dir="auto" placeholder="e.g. Why is the disk filling up? Is nginx healthy?"><button class="btn primary" id="askGo2">Ask</button></div><div id="askOut2"></div>`);
  $("askQ2").focus();
  const go2 = () => busy($("askGo2"), async () => {
    const q = $("askQ2").value.trim(); if (!q) return;
    const r = await post("/api/ai/ask", {question: q});
    $("askOut2").innerHTML = runHtml({status: "queued", ts: Date.now() / 1000, id: r.run_id});
    const poll = async () => {
      if ($("modal").classList.contains("hidden")) return;
      const d = await api("/api/ai/runs/" + r.run_id);
      $("askOut2").innerHTML = runHtml(d.run, d.actions); bindActions($("askOut2"), poll);
      if (["queued", "running"].includes(d.run.status)) setTimeout(poll, 2000);
    };
    setTimeout(poll, 1500);
  });
  $("askGo2").onclick = go2; $("askQ2").onkeydown = e => { if (e.key === "Enter") go2(); };
};// =============== users & audit (admin) ===============
async function loadUsers() {
  const d = await api("/api/users");
  PERMS = d.permissions;
  table("usersTbl", ["User", "Role", "Permissions", "2FA", "Last login", "Status", ""], d.users.map(u =>
    `<tr><td><b>${esc(u.username)}</b></td><td>${sev(u.role === "admin" ? "critical" : "info", u.role)}</td>
     <td class="muted">${u.role === "admin" ? "everything" : esc(u.perms.join(", ") || "none")}</td><td>${u.totp ? "✓" : "–"}</td>
     <td>${u.last_login ? ago(u.last_login) : "never"}</td><td>${u.disabled ? sev("error", "disabled") : sev("ok", "active")}</td>
     <td><button class="btn sm" data-edit="${u.id}">Edit</button></td></tr>`));
  $$("button[data-edit]").forEach(b => b.onclick = () => editUser(d.users.find(u => u.id === +b.dataset.edit)));
  loadAuditLog(0);
}
function permBoxes(sel) { return `<div class="perm-grid">${Object.entries(PERMS).map(([k, v]) => `<label><input type="checkbox" value="${k}" ${sel.includes(k) ? "checked" : ""}> <span><b>${k}</b><br><small class="muted">${esc(v)}</small></span></label>`).join("")}</div>`; }
function editUser(u) {
  const isNew = !u;
  u = u || {username: "", role: "user", perms: ["overview", "issues", "timeline", "docker", "network", "alerts"], disabled: false, telegram_chat: ""};
  const body = modal(isNew ? "Add user" : "Edit " + u.username, `
    <div class="form">
      ${isNew ? '<label>Username<input id="euName" autocomplete="off"></label>' : ""}
      <label>Role<select id="euRole"><option value="user">user</option><option value="admin">admin</option></select></label>
      <label>${isNew ? "Password" : "New password (optional)"}<input id="euPw" type="password" autocomplete="new-password" placeholder="min 10 chars, Aa1"></label>
      <label>Telegram chat id (admins get alerts)<input id="euTg" value="${esc(u.telegram_chat || "")}"></label>
      ${!isNew ? `<label class="chk"><input type="checkbox" id="euDis" ${u.disabled ? "checked" : ""}> disabled</label>` : ""}
    </div>
    <div id="euPerms"><h4 class="muted">Permissions (for role "user")</h4>${permBoxes(u.perms)}</div>
    <div class="row" style="margin-top:12px"><button class="btn primary" id="euSave">${isNew ? "Create" : "Save"}</button>
      ${!isNew && u.totp ? '<button class="btn" id="euTfa">Reset 2FA</button>' : ""}${!isNew ? '<button class="btn danger" id="euDel">Delete</button>' : ""}</div>`);
  $("euRole").value = u.role;
  const sync = () => $("euPerms").classList.toggle("hidden", $("euRole").value === "admin");
  $("euRole").onchange = sync; sync();
  const perms = () => $$("#euPerms input:checked").map(i => i.value);
  $("euSave").onclick = () => busy($("euSave"), async () => {
    if (isNew) {
      const nu = await post("/api/users", {username: $("euName").value, password: $("euPw").value, role: $("euRole").value, perms: perms()});
      if ($("euTg").value) await api("/api/users/" + nu.id, {method: "PUT", body: {telegram_chat: $("euTg").value}});
    } else await api("/api/users/" + u.id, {method: "PUT", body: Object.assign({role: $("euRole").value, perms: perms(), disabled: $("euDis").checked, telegram_chat: $("euTg").value}, $("euPw").value ? {password: $("euPw").value} : {})});
    toast("Saved"); closeModal(); loadUsers();
  });
  if ($("euTfa")) $("euTfa").onclick = () => busy($("euTfa"), async () => { await api("/api/users/" + u.id, {method: "PUT", body: {reset_2fa: true}}); toast("2FA reset"); closeModal(); loadUsers(); });
  if ($("euDel")) $("euDel").onclick = () => busy($("euDel"), async () => { if (!confirm("Delete " + u.username + "?")) return; await api("/api/users/" + u.id, {method: "DELETE"}); toast("Deleted"); closeModal(); loadUsers(); });
}
$("addUser").onclick = () => editUser(null);
async function loadAuditLog(offset = 0) {
  const res = await api("/api/audit-log?" + qs({q: $("auQ").value, limit: 100, offset}));
  table("auditTbl", ["Time", "User", "IP", "Action", "Detail"], res.rows.map(r => `<tr><td>${fmtDT(r.ts)}</td><td><b>${esc(r.user)}</b></td><td class="mono">${esc(r.ip)}</td><td>${esc(r.action)}</td><td class="mono">${esc(r.detail)}</td></tr>`));
  pager("auPager", res, loadAuditLog);
}
$("auQ").onkeydown = e => { if (e.key === "Enter") loadAuditLog(0); };
loaders.users = loadUsers;
loaders.audit = () => loadAuditLog(0);

// =============== account (own) ===============
function openAccount() {
  const body = modal("My account: " + ME.username, `
    <h4 class="muted">Change password</h4>
    <div class="form"><label>Current<input type="password" id="acOld" autocomplete="current-password"></label><label>New<input type="password" id="acNew" autocomplete="new-password" placeholder="min 10 chars, Aa1"></label></div>
    <div class="row" style="margin-top:8px"><button class="btn primary sm" id="acPw">Change password</button></div>
    <h4 class="muted">Two-factor authentication (TOTP)</h4>
    <div id="acTfa">${ME.totp ? '<p>✓ 2FA is enabled.</p><div class="row"><input type="password" id="acTfaPw" placeholder="password to disable"><button class="btn danger sm" id="acTfaOff">Disable 2FA</button></div>'
      : '<p class="muted">Use Google Authenticator, Microsoft Authenticator, Aegis, 2FAS…</p><button class="btn primary sm" id="acTfaOn">Enable 2FA</button>'}</div>`);
  $("acPw").onclick = () => busy($("acPw"), async () => { await post("/api/auth/password", {old: $("acOld").value, new: $("acNew").value}); toast("Password changed"); $("acOld").value = $("acNew").value = ""; });
  if ($("acTfaOff")) $("acTfaOff").onclick = () => busy($("acTfaOff"), async () => { await post("/api/auth/2fa/disable", {password: $("acTfaPw").value}); ME.totp = false; toast("2FA disabled"); openAccount(); });
  if ($("acTfaOn")) $("acTfaOn").onclick = () => busy($("acTfaOn"), async () => {
    const r = await post("/api/auth/2fa/begin");
    $("acTfa").innerHTML = `<p>1. In your authenticator app choose <b>Enter a setup key</b> and type this key (time based):</p><div class="qr">${esc(r.secret.replace(/(.{4})/g, "$1 "))}</div>
      <p class="muted">or open this link on the phone: <span class="mono">${esc(r.uri)}</span></p>
      <p>2. Enter the 6-digit code from the app:</p><div class="row"><input id="acCode" inputmode="numeric" maxlength="6" placeholder="123456"><button class="btn primary sm" id="acConfirm">Confirm</button></div>`;
    $("acConfirm").onclick = () => busy($("acConfirm"), async () => { await post("/api/auth/2fa/confirm", {code: $("acCode").value}); ME.totp = true; $("mustTfa").classList.add("hidden"); toast("2FA enabled ✓"); openAccount(); });
  });
}
$("accountBtn").onclick = openAccount;

// =============== settings (admin) ===============
let settings = null, catalog = {};
const SEVS = ["info", "warning", "error", "critical"];
const SECTIONS = [
  ["general", "General", "", {app_name: "Application name (sidebar, login page, Telegram, exports)"}],
  ["retention_days", "Log retention (days)", "Older records are deleted automatically every hour. 180 ≈ 6 months, 365 = 1 year.", {
    events: "Timeline events", issues: "Issues", audit: "User commands", sessions: "Login sessions", net_events: "Network events", metrics: "Metrics history",
    alerts: "Alerts", backups: "Backup log", ai_runs: "AI analyses", ai_actions: "AI actions", ui_audit: "Dashboard audit log"}],
  ["ai", "✦ AI assistant", "The AI reads problem logs, investigates with read-only commands and proposes fixes. Providers: Anthropic Claude, any OpenAI-compatible API (OpenAI, OpenRouter, vLLM, LM Studio, …) or a local Ollama. Secrets are redacted before sending. In Auto mode only low-risk actions you tick below run without asking.", {
    enabled: "Enabled", provider: ["Provider", ["anthropic", "openai", "ollama"]], base_url: ["Base URL"], api_key: "API key", model: ["Model"],
    effort: ["Effort", ["low", "medium", "high", "xhigh"]], request_timeout: "Timeout per model call (s)", max_run_minutes: "Max minutes per analysis / fix (then it stops)", language: ["Answer language", ["en", "fa"]],
    mode: ["Mode", ["approve", "auto"]], auto_max_risk: ["Auto mode: max risk", ["low", "medium"]],
    auto_analyze: "Analyze new issues automatically", auto_analyze_min_severity: ["Auto-analyze from severity", ["warning", "error", "critical"]],
    max_runs_per_hour: "Max automatic analyses / hour", max_diagnostics: "Max diagnostic commands per analysis",
    redact_secrets: "Redact secrets before sending", refusal_fallback: "Server-side fallback if the model declines",
    allow_custom_commands: "Allow AI to propose custom shell commands (always need approval)", auto_actions: ["Actions allowed in Auto mode", "catalog"]}],
  ["alerts", "Telegram & webhook", "One bot for all servers. Create it with @BotFather, paste the token, send /start to the bot and /id to get the chat id (several: comma separated). Webhook: any URL that accepts JSON (Slack, Discord, n8n…).", {
    telegram_token: "Telegram bot token", telegram_chat_id: "Telegram chat id(s)", telegram_proxy: "Telegram HTTP proxy (optional)", webhook_url: "Webhook URL (optional)"}],
  ["mattermost", "Mattermost", "Notifications only. In Mattermost: Integrations → Incoming Webhooks → Add Incoming Webhook, then paste its URL here. Nothing has to reach this dashboard from Mattermost.", {
    enabled: "Send to Mattermost", webhook_url: "Incoming webhook URL", channel: "Channel (optional, e.g. ops)", username: "Post as (optional)", proxy: "HTTP proxy (optional)"}],
  ["notifications", "What goes where", "The Inbox always gets everything. Choose which kinds of entries are also sent to each channel. Each Telegram user can additionally narrow down their own messages in the bot (🔔 Notifications).", {
    daily_hour: "Daily summary at (hour 0-23, -1 = off)"}],
  ["logins", "Login notifications", "SSH / RDP / console logins always appear in the Inbox. 'new' notifies only the ones worth a look — a new IP for that user, root, or outside the trusted networks (channels: the table above). Logins from trusted networks are recorded quietly. Quiet hours (e.g. 23-7) hold back routine logins at night; unusual ones still come through. Repeated logins of the same user + IP are grouped.", {
    enabled: "Record logins in the Inbox", telegram: ["Notify about logins", ["new", "off"]], trusted_networks: "Trusted networks (IP or CIDR, one per line)",
    quiet_hours: "Quiet hours (e.g. 23-7, empty = off)", group_minutes: "Group repeated logins within (minutes)"}],
  ["security", "Security", "Allowed networks: only these IPs/CIDRs may open the dashboard (empty = everyone). Locked out? run: python -m app.cli clear-allowlist", {
    session_hours: "Session lifetime (hours)", idle_minutes: "Logout after idle (minutes)", require_2fa_admin: "Require 2FA for admins", allowed_networks: "Allowed networks (one per line)"}],
  ["docker", "Docker", "", {enabled: "Monitor Docker", watch_logs: "Watch container logs for errors", crashloop_restarts: "Crash-loop: restarts in 10 min",
    log_error_pattern: ["Error pattern (regex)"], log_ignore_pattern: ["Ignore pattern (regex)"]}],
  ["backup", "Backup", "", {enabled: "Enabled", sources: "Folders to protect (one per line)", dest: "Backup destination", exclude: "Exclude patterns (one per line)",
    debounce_seconds: "Wait after last change (s)", max_wait_seconds: "Max wait during constant changes (s)", periodic_hours: "Scheduled backup every (hours, 0=off)",
    keep_versions: "Keep last N versions", keep_daily: "Also keep 1/day for N days"}],
  ["network", "Network detection", "", {interval: "Scan interval (s)", log_outbound: "Log outbound new connections", new_conn_dedupe_minutes: "Re-log same connection after (min)",
    traffic_alert_mbps: "Traffic alert (Mbps)", conn_per_ip_alert: "Connections per IP alert", syn_recv_alert: "SYN_RECV alert", suspicious_ports: "Suspicious ports", trusted_ips: "Trusted IPs (one per line)"}],
  ["thresholds", "Thresholds", "", {cpu: "CPU alert %", mem: "Memory alert %", disk: "Disk alert %", temp: "Temperature alert °C", gpu_temp: "GPU temperature alert °C", gpu_mem: "GPU memory (VRAM) alert %", sustain_samples: "Must last N samples"}],
  ["metrics", "Sampling", "", {live_interval: "Live refresh (s)", history_interval: "History sample every (s)"}],
  ["logs", "Timeline", "", {ignore_patterns: "Ignore patterns (regex, one per line)", bruteforce_threshold: "SSH brute-force: failures", bruteforce_window: "…within seconds", backfill_hours: "Initial import (hours)"}],
  ["audit", "User activity", "", {ignore_patterns: "Ignore commands (regex, one per line)"}],
];
function fieldHtml(sec, k, spec, v) {
  const id = `s_${sec}_${k}`;
  const [label, opts] = Array.isArray(spec) ? spec : [spec, null];
  if (opts === "catalog") return `<label class="full">${esc(label)}<div class="perm-grid">${Object.entries(catalog).map(([a, c]) =>
    `<label><input type="checkbox" class="${id}" value="${a}" ${v.includes(a) ? "checked" : ""} ${c.risk === "high" ? "disabled" : ""}> <span><b>${a}</b> ${sev(c.risk, c.risk)}<br><small class="muted">${esc(c.desc)}</small></span></label>`).join("")}</div></label>`;
  if (Array.isArray(opts)) return `<label>${esc(label)}<select id="${id}">${opts.map(o => `<option ${o === v ? "selected" : ""}>${o}</option>`).join("")}</select></label>`;
  if (typeof v === "boolean") return `<label class="chk"><input type="checkbox" id="${id}" ${v ? "checked" : ""}> ${esc(label)}</label>`;
  if (Array.isArray(v)) return `<label class="full">${esc(label)}<textarea id="${id}">${esc(v.join("\n"))}</textarea></label>`;
  const type = typeof v === "number" ? "number" : /token|api_key/.test(k) ? "password" : "text";
  return `<label${String(v).length > 40 || opts !== null ? ' class="full"' : ""}>${esc(label)}<input id="${id}" type="${type}" value="${esc(v)}" autocomplete="off"></label>`;
}
// Settings are grouped: one category at a time
const SET_CATS = [["notifications", "Notifications", ["alerts", "mattermost", "notifications", "logins"]], ["ai", "AI assistant", ["ai"]],
  ["security", "Security", ["security", "network"]], ["general", "General", ["general", "retention_days"]],
  ["advanced", "Advanced", ["thresholds", "docker", "backup", "logs", "audit", "metrics"]]];
const ROUTE_CATS = [["down", "Server down / back up"], ["critical", "Critical problems"], ["error", "Errors"], ["warning", "Warnings"],
  ["login_new", "SSH login — new IP / root"], ["login_routine", "SSH login — routine"], ["ai", "AI reports, fixes to approve"], ["daily", "Daily summary"]];
let setCat = localStorage.getItem("sm-setcat") || "notifications";
function routingCard() {
  const r = settings.routing || {};
  return `<div class="card" id="set-routing"><h3>Channels per kind</h3><table class="rtable route"><tr><th></th><th>Inbox</th><th>Telegram</th><th>Mattermost</th><th>Webhook</th></tr>
    ${ROUTE_CATS.map(([c, lbl]) => `<tr><td>${lbl}</td><td><span class="tgl on dis" title="always"><i></i></span></td>${["telegram", "mattermost", "webhook"].map(ch =>
      `<td><span class="tgl rt ${(r[c] || {})[ch] ? "on" : ""}" data-c="${c}" data-ch="${ch}"><i></i></span></td>`).join("")}</tr>`).join("")}</table></div>`;
}
function renderSettings() {
  const remote = getNode() !== "0" ? `<div class="banner warn">You are editing the settings of <b>${esc(nodeName(getNode()))}</b>. Its AI settings are copied from this dashboard automatically (edit them on <a id="toLocal">this server</a>); alerts are sent by this dashboard.</div>` : "";
  if (!SET_CATS.some(c => c[0] === setCat)) setCat = "notifications";
  const inCat = SET_CATS.find(c => c[0] === setCat)[2];
  $("settingsForms").innerHTML = remote + `<nav class="set-nav">${SET_CATS.map(([c, t]) => `<a data-cat="${c}" class="${c === setCat ? "on" : ""}">${t}</a>`).join("")}</nav>` +
    SECTIONS.map(([sec, title, hint, fields]) => `<div class="card ${inCat.includes(sec) ? "" : "hidden"}" id="set-${sec}"><h3>${esc(title)}${sec === "alerts" ? '<span class="grow"></span><button class="btn sm" id="testAlert2" type="button">Send test alert</button>' : ""}</h3>
    <div class="form">${hint ? `<p class="hint">${esc(hint)}</p>` : ""}${Object.entries(fields).map(([k, spec]) => fieldHtml(sec, k, spec, settings[sec][k])).join("")}</div></div>` +
    (sec === "notifications" ? `<div class="${inCat.includes(sec) ? "" : "hidden"}">${routingCard()}</div>` : "")).join("");
  $("testAlert2").onclick = async () => { await post("/api/alerts/test"); toast("Test alert sent to the channels that get critical problems"); };
  $$(".set-nav a").forEach(a => a.onclick = () => { settings = collectSettings(); setCat = a.dataset.cat; localStorage.setItem("sm-setcat", setCat); renderSettings(); });
  $$(".tgl.rt").forEach(t => t.onclick = () => t.classList.toggle("on"));
  if ($("toLocal")) $("toLocal").onclick = () => setNode("0");
  augmentAI();
}
// ----- AI provider helpers: model list, test, Ollama detection (always the admin's choice) -----
const AI_DEFAULTS = {
  anthropic: {model: "claude-opus-5-5", base: "", hint: "Optional: relay/proxy URL for the Anthropic API. Key from console.anthropic.com"},
  openai: {model: "", base: "https://api.openai.com/v1", hint: "Any OpenAI-compatible API: https://api.openai.com/v1, https://openrouter.ai/api/v1, http://HOST:8000/v1 (vLLM), http://HOST:1234/v1 (LM Studio)…"},
  ollama: {model: "", base: "http://127.0.0.1:11434", hint: "Local Ollama — no API key needed. Use a model with tool support (e.g. qwen2.5, llama3.1, mistral-nemo)."},
};
function augmentAI() {
  const prov = $("s_ai_provider"), base = $("s_ai_base_url"), model = $("s_ai_model"), key = $("s_ai_api_key");
  if (!prov) return;
  model.setAttribute("list", "aiModels");
  model.insertAdjacentHTML("afterend", '<datalist id="aiModels"></datalist>');
  const card = prov.closest(".form");
  card.insertAdjacentHTML("afterbegin", `<div class="full hint" id="aiHint"></div><div id="ollamaBox" class="full"></div>`);
  card.insertAdjacentHTML("beforeend", `<div class="full row"><button type="button" class="btn sm" id="aiModelsBtn">↻ Load models</button>
    <button type="button" class="btn sm" id="aiTestBtn">⚡ Save &amp; test connection</button><button type="button" class="btn sm" id="aiDetectBtn">🔍 Detect Ollama</button>
    <span id="aiTestOut" class="muted"></span></div>`);
  const sync = changed => {
    const d = AI_DEFAULTS[prov.value];
    $("aiHint").textContent = d.hint;
    base.placeholder = d.base || "(default)";
    key.closest("label").classList.toggle("hidden", prov.value === "ollama");
    if (changed) { base.value = d.base && prov.value !== "anthropic" ? d.base : ""; model.value = d.model; $("aiModels").innerHTML = ""; }
  };
  prov.onchange = () => sync(true); sync(false);
  const loadModels = async () => {
    const r = await api("/api/ai/models?" + qs({provider: prov.value, base_url: base.value, api_key: key.value}));
    $("aiModels").innerHTML = r.models.map(m => `<option value="${esc(m)}">`).join("");
    if (!model.value && r.models.length) model.value = r.models[0];
    toast(r.models.length + " models found");
  };
  $("aiModelsBtn").onclick = () => busy($("aiModelsBtn"), loadModels);
  $("aiTestBtn").onclick = () => busy($("aiTestBtn"), async () => {
    settings = await api("/api/settings", {method: "PUT", body: collectSettings()});
    $("aiTestOut").textContent = "testing…";
    try { const r = await post("/api/ai/test"); $("aiTestOut").innerHTML = `<span style="color:var(--ok)">✔ OK in ${r.seconds}s — “${esc(r.reply)}”</span>`; }
    catch (e) { $("aiTestOut").innerHTML = `<span style="color:var(--err)">✘ ${esc(e.message)}</span>`; }
  });
  const detect = async (manual) => {
    const r = await api("/api/ai/ollama/detect");
    const box = $("ollamaBox");
    if (!r.found) { box.innerHTML = manual ? '<div class="banner">No Ollama found on this server (port 11434).</div>' : ""; return; }
    if (prov.value === "ollama" && !manual) { box.innerHTML = ""; return; }
    box.innerHTML = `<div class="banner">🦙 Ollama found at <b>${esc(r.url)}</b> with ${r.models.length} model(s): ${esc(r.models.slice(0, 6).join(", ")) || "none pulled yet"}.
      It runs on this server, so log data stays local. <button type="button" class="btn sm primary" id="useOllama">Use Ollama</button></div>`;
    $("useOllama").onclick = () => {
      prov.value = "ollama"; sync(true); base.value = r.url;
      $("aiModels").innerHTML = r.models.map(m => `<option value="${esc(m)}">`).join(""); model.value = r.models[0] || "";
      box.innerHTML = '<div class="banner">Ollama selected — choose a model and press <b>Save settings</b>.</div>';
    };
  };
  $("aiDetectBtn").onclick = () => busy($("aiDetectBtn"), () => detect(true));
  detect(false).catch(() => {});
}
function collectSettings() {
  const out = JSON.parse(JSON.stringify(settings));
  for (const [sec, , , fields] of SECTIONS) for (const [k, spec] of Object.entries(fields)) {
    const id = `s_${sec}_${k}`, v = settings[sec][k];
    if (Array.isArray(spec) && spec[1] === "catalog") { out[sec][k] = $$("." + id).filter(i => i.checked).map(i => i.value); continue; }
    const el = $(id);
    out[sec][k] = typeof v === "boolean" ? el.checked : Array.isArray(v) ? el.value.split("\n").map(x => x.trim()).filter(Boolean) : typeof v === "number" ? Number(el.value) : el.value;
  }
  if ($$(".tgl.rt").length) { out.routing = JSON.parse(JSON.stringify(settings.routing || {}));
    $$(".tgl.rt").forEach(t => { (out.routing[t.dataset.c] = out.routing[t.dataset.c] || {})[t.dataset.ch] = t.classList.contains("on"); }); }
  return out;
}
async function loadSettings() {
  const [s, ai] = await Promise.all([api("/api/settings"), api("/api/ai/status")]);
  settings = s; catalog = ai.catalog; renderSettings();
  const st = await api("/api/status");
  const lines = [`Didban ${st.version} · ${st.hostname} · HTTPS ${st.tls ? "on" : "OFF"} · auditd ${st.audit_available ? "OK" : "NOT ACTIVE"} · AI SDK ${ai.sdk ? "OK" : "missing"}`,
    `database ${st.db_path}: ${fmtBytes(st.db_size)}`, ""];
  for (const [t, c] of Object.entries(st.counts)) lines.push(`${t.padEnd(11)} ${String(c).padStart(9)} rows`);
  lines.push("");
  for (const [n, w] of Object.entries(st.workers)) lines.push(`${n.padEnd(10)} ${w.alive ? "alive" : "DEAD "} ${String(w.state).padEnd(9)} last ok ${w.last_ok ? fmtDT(w.last_ok) : "–"}${w.error ? "  ERROR: " + w.error : ""}${w.warning ? "  WARN: " + w.warning : ""}`);
  $("statusBox").textContent = lines.join("\n");
}
$("saveSettings").onclick = () => busy($("saveSettings"), async () => {
  settings = await api("/api/settings", {method: "PUT", body: collectSettings()}); renderSettings();
  $("saveMsg").textContent = "saved " + new Date().toLocaleTimeString(); toast("Settings saved");
});
$("runRetention").onclick = async () => { const r = await post("/api/retention/run"); toast("Deleted: " + JSON.stringify(r.deleted), 7000); };
loaders.settings = loadSettings;


// =============== System: server management (services, updates, users, firewall, disks, cron, power) ===============
let sysPart = "services", sysCache = {};
const canSys = () => can("system_manage");
const where = () => getNode() !== "0" ? nodeName(getNode()) : "this server";
async function loadSystem() {
  const body = $("sysBody");
  try { sysCache.info = await api("/api/system/info"); } catch (e) { body.innerHTML = `<div class="banner err">${esc(e.message)}</div>`; return; }
  const i = sysCache.info;
  $("sysNote").innerHTML = i.reboot.required ? '<span class="sev warning">⟳ reboot required</span>' : "";
  $("bSystem").textContent = i.reboot.required ? "⟳" : "";
  await ({services: sysServices, updates: sysUpdates, users: sysUsers, firewall: sysFirewall, disks: sysDisks, cron: sysCron, power: sysPower}[sysPart])()
    .catch(e => body.innerHTML = `<div class="banner err">${esc(e.message)}</div>`);
}
bindSeg("sysPart", v => { sysPart = v; $("sysBody").innerHTML = '<p class="muted">loading…</p>'; loadSystem(); });
loaders.system = loadSystem;
const actBtn = (label, attrs, cls = "") => `<button class="btn sm ${cls}" ${attrs}>${label}</button>`;

// ----- services & timers -----
let svcType = "service";
async function sysServices() {
  const d = await api("/api/system/services?type=" + svcType);
  const f = ($("svcQ") || {}).value || "", st = ($("svcSt") || {}).value || "";
  $("sysBody").innerHTML = `<div class="card"><div class="filters">
      <span class="seg" id="svcType"><button data-v="service" class="${svcType === "service" ? "on" : ""}">Services</button><button data-v="timer" class="${svcType === "timer" ? "on" : ""}">Timers</button></span>
      ${svcType === "service" ? `<input id="svcQ" class="grow" placeholder="filter…" value="${esc(f)}"><select id="svcSt"><option value="">all</option><option value="running">running</option><option value="failed">failed</option><option value="inactive">inactive</option><option value="enabled">enabled at boot</option></select>` : ""}
    </div><div class="scroll"><table id="svcTbl" class="rtable"></table></div></div>`;
  bindSeg("svcType", v => { svcType = v; sysServices(); });
  if (svcType === "timer") {
    table("svcTbl", ["Timer", "Runs", "Next", "Last"], (d.timers || []).map(t => `<tr><td><b>${esc(t.unit)}</b></td><td class="mono">${esc(t.activates)}</td><td>${t.next ? fmtDT(t.next) : "–"}</td><td>${t.last ? fmtDT(t.last) : "–"}</td></tr>`));
    if (d.raw) $("svcTbl").insertAdjacentHTML("afterend", `<pre class="mono">${esc(d.raw)}</pre>`);
    return;
  }
  if ($("svcSt")) $("svcSt").value = st;
  const render = () => {
    const q = $("svcQ").value.toLowerCase(), s = $("svcSt").value;
    const rows = d.services.filter(x => (!q || (x.unit + " " + x.description).toLowerCase().includes(q)) &&
      (!s || (s === "running" ? x.sub === "running" : s === "failed" ? x.active === "failed" : s === "inactive" ? x.active === "inactive" : x.enabled === "enabled")));
    table("svcTbl", ["Service", "Description", "State", "At boot", ""], rows.slice(0, 400).map(x => {
      const run = x.active === "active", tmpl = x.unit.includes("@.");
      return `<tr class="svc-row"><td><a data-svc="${esc(x.unit)}">${esc(x.unit.replace(/\.service$/, ""))}</a>${x.protected ? ' <span class="tag" title="protected: cannot be stopped/disabled here">🔒</span>' : ""}</td>
        <td class="muted">${esc(x.description)}</td>
        <td>${sev(x.active === "failed" ? "error" : run ? "ok" : "info", x.sub || x.active)}</td><td>${esc(x.enabled || "–")}</td>
        <td>${canSys() && !tmpl ? `<span class="svc-act">${run ? (x.no_restart ? "" : actBtn("↻", `data-sa="restart" data-u="${esc(x.unit)}" title="restart"`)) + (x.protected ? "" : actBtn("■", `data-sa="stop" data-u="${esc(x.unit)}" title="stop"`, "danger")) : actBtn("▶", `data-sa="start" data-u="${esc(x.unit)}" title="start"`, "ok")}
          ${x.enabled === "enabled" ? (x.protected ? "" : actBtn("boot off", `data-sa="disable" data-u="${esc(x.unit)}"`)) : x.enabled === "disabled" ? actBtn("boot on", `data-sa="enable" data-u="${esc(x.unit)}"`) : ""}</span>` : ""}</td></tr>`;
    }));
    $$("a[data-svc]").forEach(a => a.onclick = () => serviceDetail(a.dataset.svc));
    $$("button[data-sa]").forEach(b => b.onclick = () => busy(b, () => serviceAction(b.dataset.u, b.dataset.sa)));
  };
  $("svcQ").oninput = render; $("svcSt").onchange = render; render();
}
async function serviceAction(unit, action, after) {
  if (["stop", "disable", "restart"].includes(action) && !confirm(`${action} ${unit} on ${where()}?`)) return;
  const r = await post(`/api/system/services/${encodeURIComponent(unit)}/${action}`);
  toast(`${unit}: ${action} → ${r.active}`); (after || sysServices)();
}
async function serviceDetail(unit) {
  const d = await api("/api/system/services/" + encodeURIComponent(unit));
  const kv = [["State", d.ActiveState + " (" + d.SubState + ")"], ["Result", d.Result], ["At boot", d.UnitFileState], ["Since", d.ActiveEnterTimestamp],
    ["Main PID", d.MainPID], ["Memory", +d.MemoryCurrent > 0 && +d.MemoryCurrent < 1e15 ? fmtBytes(+d.MemoryCurrent) : "–"], ["CPU time", +d.CPUUsageNSec > 0 && +d.CPUUsageNSec < 1e18 ? fmtDur(+d.CPUUsageNSec / 1e9) : "–"],
    ["Restarts", d.NRestarts], ["Tasks", d.TasksCurrent], ["Restart policy", d.Restart], ["Unit file", d.FragmentPath]];
  const run = d.ActiveState === "active";
  modal(unit, `<div class="muted">${esc(d.Description)}</div>
    <div class="kv">${kv.filter(([, v]) => v).map(([k, v]) => `<div><span>${k}</span><b>${esc(v)}</b></div>`).join("")}</div>
    <div class="row" style="margin:10px 0">${canSys() ? (run ? (d.protected_restart ? "" : actBtn("↻ Restart", 'data-m="restart"')) + actBtn("⟳ Reload", 'data-m="reload"') + (d.protected_stop ? "" : actBtn("■ Stop", 'data-m="stop"', "danger"))
      : actBtn("▶ Start", 'data-m="start"', "ok")) + (d.UnitFileState === "enabled" ? (d.protected_stop ? "" : actBtn("Disable at boot", 'data-m="disable"')) : d.UnitFileState === "disabled" ? actBtn("Enable at boot", 'data-m="enable"') : "") : ""}
      ${can("admin") ? actBtn("✦ Ask AI about it", 'id="svcAi"', "primary") : ""}${d.protected_stop ? '<span class="muted">🔒 protected service</span>' : ""}</div>
    <h4 class="muted">Log (last 200 lines)</h4><pre class="mono job-log">${esc(d.logs || "(empty)")}</pre>`);
  $$("#modalBody button[data-m]").forEach(b => b.onclick = () => busy(b, () => serviceAction(unit, b.dataset.m, () => { serviceDetail(unit); })));
  if ($("svcAi")) $("svcAi").onclick = () => busy($("svcAi"), async () => {
    await post("/api/ai/ask", {question: `Check the systemd service ${unit}: is it healthy? If it has problems, find the cause and the fix.`});
    toast("Asked the AI — see Issues & AI"); closeModal(); go("issues");
  });
}

// ----- updates -----
async function sysUpdates() {
  const d = await api("/api/system/updates"), jobsList = sysCache.info.jobs || [];
  const running = jobsList.find(j => j.state === "running" && j.kind.startsWith("updates"));
  $("sysBody").innerHTML = `<div class="stats">
      <div class="card stat"><span>Updates</span><b>${d.packages.length}</b><small>${esc(d.manager || "no package manager")}</small></div>
      <div class="card stat"><span>Security</span><b style="color:${d.security ? "var(--err)" : ""}">${d.security}</b><small>security updates</small></div>
      <div class="card stat"><span>Reboot</span><b>${d.reboot.required ? "⟳ needed" : "no"}</b><small>${esc((d.reboot.packages || []).slice(0, 4).join(", "))}</small></div>
      <div class="card stat"><span>Package list</span><b style="font-size:15px">${d.last_refresh ? ago(d.last_refresh) : "–"}</b><small>last refresh</small></div></div>
    ${running ? `<div class="banner">⚙ Update job running… <a data-job="${running.id}">show progress</a></div>` : ""}
    <div class="card"><div class="row">
      ${canSys() ? actBtn("↻ Check for updates", 'id="upRefresh"') + actBtn("⬆ Install all", 'id="upAll"', "primary") + (d.security ? actBtn("🛡 Security only", 'id="upSec"', "ok") : "") + actBtn("Install selected", 'id="upSel"') : '<span class="muted">view only</span>'}
      <span class="grow"></span><span class="muted">Installs run on the host and continue even if this dashboard restarts.</span></div>
      <div class="scroll"><table id="upTbl" class="rtable"></table></div></div>
    ${jobsList.length ? `<div class="card"><h3>Recent jobs</h3><table id="jobTbl" class="rtable"></table></div>` : ""}`;
  table("upTbl", ["", "Package", "Current", "New", "Repository"], d.packages.map(p => `<tr><td><input type="checkbox" class="upChk" value="${esc(p.name)}"></td>
    <td><b>${esc(p.name)}</b> ${p.security ? sev("error", "security") : ""}</td><td class="mono">${esc(p.current || "")}</td><td class="mono">${esc(p.version)}</td><td class="muted">${esc(p.repo)}</td></tr>`));
  if (jobsList.length) table("jobTbl", ["Started", "Job", "By", "State", ""], jobsList.map(j => `<tr><td>${fmtDT(j.started)}</td><td>${esc(j.kind)}</td><td>${esc(j.by)}</td>
    <td>${sev(j.state === "ok" ? "ok" : j.state === "running" ? "warning" : "error", j.state)}</td><td><a data-job="${j.id}">log</a></td></tr>`));
  $$("a[data-job]").forEach(a => a.onclick = () => showJob(a.dataset.job));
  const start = async (mode, packages) => {
    if (mode !== "refresh" && !confirm(`Install ${mode === "packages" ? packages.length + " selected package(s)" : mode === "security" ? "security updates" : "ALL updates"} on ${where()}?`)) return;
    const j = mode === "refresh" ? await post("/api/system/updates/refresh") : await post("/api/system/updates/apply", {mode, packages});
    showJob(j.id);
  };
  if ($("upRefresh")) {
    $("upRefresh").onclick = () => busy($("upRefresh"), () => start("refresh"));
    $("upAll").onclick = () => busy($("upAll"), () => start("all"));
    if ($("upSec")) $("upSec").onclick = () => busy($("upSec"), () => start("security"));
    $("upSel").onclick = () => busy($("upSel"), () => { const p = $$(".upChk:checked").map(c => c.value); if (!p.length) throw new Error("tick packages first"); return start("packages", p); });
  }
}
async function showJob(id) {
  modal("Job " + id, `<div id="jobHead"></div><pre class="mono job-log" id="jobLog">…</pre>`);
  const tick = async () => {
    if ($("modal").classList.contains("hidden") || !$("jobLog")) return;
    let j; try { j = await api("/api/system/jobs/" + id); } catch (e) { $("jobHead").textContent = e.message; return; }
    $("jobHead").innerHTML = `${j.state === "running" ? progressHtml({status: "running", ts: j.started, progress: {phase: "Running", elapsed: Date.now() / 1000 - j.started, steps: [], turns: 0}})
      : sev(j.state === "ok" ? "ok" : "error", j.state === "ok" ? "✔ finished" : "✘ failed (exit " + j.exit + ")")} <span class="mono muted">${esc(j.cmd)}</span>`;
    const el = $("jobLog"), atEnd = el.scrollTop + el.clientHeight >= el.scrollHeight - 30;
    el.textContent = j.log || "(waiting for output…)"; if (atEnd) el.scrollTop = el.scrollHeight;
    if (j.state === "running") setTimeout(tick, 2000); else if (current === "system") loadSystem();
  };
  tick();
}

// ----- users & SSH keys -----
async function sysUsers() {
  const showSys = $("usSys") ? $("usSys").checked : false;
  const d = await api("/api/system/users?system=" + (showSys ? 1 : 0)), adm = can("admin");
  $("sysBody").innerHTML = `<div class="card"><div class="filters"><label class="chk"><input type="checkbox" id="usSys" ${showSys ? "checked" : ""}> show system accounts</label>
    <span class="grow"></span><span class="muted">Lock = password AND SSH-key logins blocked. root cannot be locked.</span></div>
    <div class="scroll"><table id="usTbl" class="rtable"></table></div></div>`;
  table("usTbl", ["User", "UID", "Groups", "Shell", ">SSH keys", "Last login", "Status", ""], d.users.map(u => `<tr>
    <td><b>${esc(u.name)}</b>${u.sudo ? ' <span class="tag bad" title="can become root">sudo</span>' : ""}<div class="muted">${esc(u.gecos)}</div></td><td class="r">${u.uid}</td>
    <td class="muted">${esc(u.groups.join(", "))}</td><td class="mono">${esc(u.shell)}</td><td class="r"><a data-keys="${esc(u.name)}">${u.ssh_keys} ›</a></td>
    <td>${u.last_login ? ago(u.last_login) : "–"}</td><td>${u.locked ? sev("error", "locked") : u.login_shell ? sev("ok", "active") : sev("info", "no login")}</td>
    <td>${adm && u.uid !== 0 ? (u.locked ? actBtn("Unlock", `data-ul="unlock" data-n="${esc(u.name)}"`) : actBtn("Lock", `data-ul="lock" data-n="${esc(u.name)}"`, "danger")) : ""}</td></tr>`));
  $("usSys").onchange = sysUsers;
  $$("a[data-keys]").forEach(a => a.onclick = () => userKeys(a.dataset.keys));
  $$("button[data-ul]").forEach(b => b.onclick = () => busy(b, async () => {
    if (!confirm(`${b.dataset.ul} Linux user "${b.dataset.n}" on ${where()}?`)) return;
    await post(`/api/system/users/${encodeURIComponent(b.dataset.n)}/${b.dataset.ul}`); toast(`${b.dataset.n} ${b.dataset.ul}ed`); sysUsers();
  }));
}
async function userKeys(name) {
  const d = await api(`/api/system/users/${encodeURIComponent(name)}/keys`), adm = can("admin");
  modal("SSH keys: " + name, `<div class="muted mono">${esc(d.path)}</div>
    ${d.keys.map(k => `<div class="key-row"><span class="tag">${esc(k.type)}</span><div class="grow"><b>${esc(k.comment || "(no comment)")}</b><div class="mono muted">${esc(k.fingerprint || "invalid line")}${k.options ? " · options: " + esc(k.options) : ""}</div></div>
      ${adm && k.fingerprint ? actBtn("Remove", `data-kd="${esc(k.fingerprint)}"`, "danger") : ""}</div>`).join("") || '<p class="muted">No authorized keys.</p>'}
    ${adm ? `<h4>Add a public key</h4><textarea id="kNew" rows="3" placeholder="ssh-ed25519 AAAAC3Nza… user@laptop"></textarea><div class="row" style="margin-top:6px">${actBtn("+ Add key", 'id="kAdd"', "primary")}</div>` : ""}`);
  $$("#modalBody button[data-kd]").forEach(b => b.onclick = () => busy(b, async () => {
    if (!confirm("Remove this key? Whoever uses it can no longer log in as " + name + ".")) return;
    await api(`/api/system/users/${encodeURIComponent(name)}/keys?fp=${encodeURIComponent(b.dataset.kd)}`, {method: "DELETE"}); toast("Key removed"); userKeys(name);
  }));
  if ($("kAdd")) $("kAdd").onclick = () => busy($("kAdd"), async () => {
    const k = await post(`/api/system/users/${encodeURIComponent(name)}/keys`, {key: $("kNew").value}); toast("Key added: " + k.fingerprint, 6000); userKeys(name);
  });
}

// ----- firewall -----
async function sysFirewall() {
  const d = await api("/api/system/firewall"), adm = can("admin"), manageable = ["ufw", "firewalld"].includes(d.backend);
  $("sysBody").innerHTML = `<div class="card"><h3>${esc(d.backend || "No firewall found")} ${d.backend ? sev(d.active ? "ok" : "warning", d.active ? "active" : "inactive") : ""}<span class="grow"></span>
      ${adm && manageable ? (d.active ? actBtn("Disable firewall", 'id="fwOff"', "danger") : actBtn("Enable firewall", 'id="fwOn"', "ok")) : ""}</h3>
    <p class="hint">🔒 Protected (never blocked): SSH ${esc(d.protected_ports.join(", "))} — enabling the firewall allows them first; rules that would cut them off are refused.</p>
    ${!d.backend ? '<p class="muted">Install one to manage it here: <code>apt-get install ufw</code></p>' : ""}
    ${manageable ? `<div class="scroll"><table id="fwTbl" class="rtable"></table></div>` : ""}
    ${d.raw && !manageable ? `<pre class="mono job-log">${esc(d.raw)}</pre>` : ""}</div>
    ${adm && manageable ? `<div class="card"><h3>Add rule</h3><div class="filters">
      <select id="fwAct"><option>allow</option><option>deny</option><option>reject</option><option>limit</option></select>
      <input id="fwPort" placeholder="port, e.g. 443 or 8000:8100" style="width:200px"><select id="fwProto"><option>tcp</option><option>udp</option><option>any</option></select>
      <input id="fwSrc" placeholder="from IP/CIDR (empty = anywhere)" style="width:230px">${actBtn("+ Add", 'id="fwAdd"', "primary")}</div></div>` : ""}`;
  if (manageable) table("fwTbl", ["#", "To", "Action", "Dir", "From", ""], d.rules.map(r => `<tr><td>${esc(r.id.length > 6 ? "" : r.id)}</td><td class="mono">${esc(r.to)}</td>
    <td>${sev(r.action === "ALLOW" ? "ok" : r.action === "LIMIT" || r.action === "RULE" ? "info" : "error", r.action)}</td><td>${esc(r.dir)}</td><td class="mono">${esc(r.from)}</td>
    <td>${adm ? actBtn("✕", `data-fd="${esc(r.id)}"`, "danger") : ""}</td></tr>`));
  $$("button[data-fd]").forEach(b => b.onclick = () => busy(b, async () => {
    if (!confirm("Delete this firewall rule on " + where() + "?")) return;
    await api("/api/system/firewall/rules?rid=" + encodeURIComponent(b.dataset.fd), {method: "DELETE"}); toast("Rule deleted"); sysFirewall();
  }));
  if ($("fwAdd")) $("fwAdd").onclick = () => busy($("fwAdd"), async () => {
    await post("/api/system/firewall/rules", {action: $("fwAct").value, port: $("fwPort").value, proto: $("fwProto").value, source: $("fwSrc").value}); toast("Rule added"); sysFirewall();
  });
  if ($("fwOn")) $("fwOn").onclick = () => busy($("fwOn"), async () => { if (!confirm("Enable the firewall on " + where() + "? SSH and dashboard ports are allowed first.")) return; await post("/api/system/firewall/enable"); toast("Firewall enabled"); sysFirewall(); });
  if ($("fwOff")) $("fwOff").onclick = () => busy($("fwOff"), async () => { if (!confirm("DISABLE the firewall on " + where() + "? All ports become reachable.")) return; await post("/api/system/firewall/disable"); toast("Firewall disabled"); sysFirewall(); });
}

// ----- disks & SMART -----
async function sysDisks(refresh) {
  const d = await api("/api/system/disks" + (refresh ? "?refresh=1" : ""));
  $("sysBody").innerHTML = `<div class="row" style="margin-bottom:10px">${actBtn("↻ Re-check SMART", 'id="dkRe"')}<span class="muted">${d.smartctl ? "SMART checked " + (d.checked ? ago(d.checked) : "–") + " · automatic check every 6 h, alerts on problems" : "smartctl not installed → no health data (apt-get install smartmontools)"}</span></div>
    <div class="sys-grid">${d.disks.map(x => {
      const s = x.smart || {};
      return `<div class="card disk-card"><h3>${esc(x.name)} <small class="muted">${fmtBytes(x.size)} · ${x.rotational ? "HDD" : "SSD"}${x.transport ? " · " + esc(x.transport) : ""}</small><span class="grow"></span>
        ${!x.smart ? "" : !s.available ? sev("info", "no SMART") : x.problem ? sev("critical", "⚠ problem") : sev("ok", "healthy")}</h3>
        <div class="muted">${esc(x.model || s.model || "")}${x.serial ? " · " + esc(x.serial) : ""}</div>
        ${x.problem ? `<div class="banner err">${esc(x.problem)} — back up this disk and plan a replacement.</div>` : ""}
        ${s.available ? `<div class="kv">${[["Temperature", s.temp != null ? s.temp + " °C" : null], ["Power-on", s.hours != null ? s.hours + " h (" + (s.hours / 24 / 365).toFixed(1) + " y)" : null],
          ["Reallocated", s.reallocated], ["Pending", s.pending], ["Uncorrectable", s.uncorrectable], ["NVMe wear", s.nvme_used_pct != null ? s.nvme_used_pct + "%" : null],
          ["Media errors", s.nvme_media_errors], ["Firmware", s.firmware]].filter(([, v]) => v != null).map(([k, v]) => `<div><span>${k}</span><b class="${(/Realloc|Pending|Uncorr|Media/.test(k) && v > 0) ? "bad" : ""}">${esc(v)}</b></div>`).join("")}</div>` : s.error ? `<div class="muted">${esc(s.error)}</div>` : ""}
        <table class="rtable">${x.partitions.map(p => `<tr><td class="mono">${"&nbsp;&nbsp;".repeat(p.depth)}${esc(p.name)}</td><td>${fmtBytes(p.size)}</td><td>${esc(p.fstype || p.type || "")}</td><td class="mono">${esc(p.mounts.join(" "))}</td></tr>`).join("")}</table></div>`;
    }).join("") || '<p class="muted">No disks found.</p>'}</div>`;
  $("dkRe").onclick = () => busy($("dkRe"), () => sysDisks(true));
}

// ----- cron -----
async function sysCron() {
  const d = await api("/api/system/cron");
  $("sysBody").innerHTML = `<div class="card"><div class="filters"><input id="crQ" class="grow" placeholder="filter…"></div><div class="scroll"><table id="crTbl" class="rtable"></table></div></div>
    <div class="card"><h3>Periodic scripts</h3><div class="kv">${Object.entries(d.periodic).map(([k, v]) => `<div><span>cron.${k}</span><b>${esc(v.join(", ") || "–")}</b></div>`).join("")}</div></div>`;
  const render = () => {
    const q = $("crQ").value.toLowerCase();
    table("crTbl", ["On", "Schedule", "User", "Command", "File"], d.jobs.filter(j => !q || JSON.stringify(j).toLowerCase().includes(q)).map(j => `<tr style="${j.enabled ? "" : "opacity:.55"}">
      <td>${canSys() ? `<input type="checkbox" class="crChk" ${j.enabled ? "checked" : ""} data-f="${esc(j.file)}" data-l="${j.line}" data-h="${j.hash}">` : (j.enabled ? "✓" : "–")}</td>
      <td class="mono" title="${esc(j.human)}">${esc(j.schedule)}<div class="muted">${esc(j.human)}</div></td><td>${esc(j.user || "")}</td><td class="mono">${esc(j.command)}</td><td class="muted mono">${esc(j.file)}</td></tr>`));
    $$(".crChk").forEach(c => c.onchange = async () => {
      try { await post("/api/system/cron/toggle", {file: c.dataset.f, line: +c.dataset.l, hash: c.dataset.h, enable: c.checked}); toast(c.checked ? "Cron job enabled" : "Cron job disabled"); sysCron(); }
      catch (e) { toast("Error: " + e.message, 6000); c.checked = !c.checked; }
    });
  };
  $("crQ").oninput = render; render();
}

// ----- power -----
async function sysPower() {
  const i = sysCache.info, adm = can("admin");
  $("sysBody").innerHTML = `${i.reboot.required ? `<div class="banner warn">⟳ A reboot is required to finish updates${i.reboot.packages.length ? " (" + esc(i.reboot.packages.join(", ")) + ")" : ""}.</div>` : ""}
    ${adm ? `<div class="power-box">
      <div class="card"><h3>⟳ Reboot</h3><p class="muted">Restarts ${esc(where())}. Services and containers with a restart policy come back automatically.</p>
        <div class="row"><select id="pwMin"><option value="0">now</option><option value="1">in 1 min</option><option value="5">in 5 min</option><option value="15">in 15 min</option><option value="60">in 1 hour</option></select>${actBtn("Reboot", 'id="pwReboot"', "danger")}</div></div>
      <div class="card"><h3>⏻ Shut down</h3><p class="muted">Turns ${esc(where())} OFF. You need physical / provider-panel access to start it again.</p>
        <div class="row">${actBtn("Shut down now", 'id="pwOff"', "danger")}</div></div>
      <div class="card"><h3>✕ Cancel</h3><p class="muted">Cancels a scheduled reboot or shutdown.</p>${actBtn("Cancel scheduled", 'id="pwCancel"')}</div></div>`
      : '<p class="muted">Only admins can reboot or shut down.</p>'}`;
  if (!adm) return;
  $("pwReboot").onclick = () => busy($("pwReboot"), async () => {
    const m = +$("pwMin").value; if (!confirm(`REBOOT ${where()} ${m ? "in " + m + " min" : "NOW"}?`)) return;
    await post("/api/system/power", {action: "reboot", minutes: m}); toast(m ? "Reboot scheduled" : "Rebooting… the page reconnects when it is back", 8000);
  });
  $("pwOff").onclick = () => busy($("pwOff"), async () => {
    if (!confirm(`SHUT DOWN ${where()}? It will stay off until someone turns it on.`) || prompt('Type the server name to confirm: ' + where()) !== where()) return;
    await post("/api/system/power", {action: "poweroff", minutes: 0}); toast("Shutting down…", 8000);
  });
  $("pwCancel").onclick = () => busy($("pwCancel"), async () => { await post("/api/system/power/cancel"); toast("Cancelled"); });
}

// =============== servers (multi-node) ===============
// The chosen server is a cookie, so API calls AND plain download links go to it; the hub forwards them.
const getNode = () => (document.cookie.match(/(?:^|; )sm_node=(\d+)/) || [])[1] || "0";
function setNode(id, reload = true) {
  document.cookie = `sm_node=${id}; path=/; SameSite=Strict${location.protocol === "https:" ? "; Secure" : ""}`;
  if (reload) location.reload();
}
// switch the server tab on top without reloading the page
function setScope(id) {
  id = String(id);
  if (id !== "all" && !NODES.some(n => String(n.id) === id)) id = "all";
  scope = id; localStorage.setItem("sm-scope", id);
  setNode(id === "all" ? "0" : id, false);
  for (const k of Object.keys(liveBuf)) liveBuf[k].length = 0;           // charts belong to the previous server
  for (const k of Object.keys(gpuBuf)) Reflect.deleteProperty(gpuBuf, k);
  gpuSeen = false;
  if (current === "inbox") $("ibNode").value = id === "all" ? "" : id;
  renderSrvTabs(); renderNav();
  go(current || "overview");
  pollLive();
}
const nodeState = n => n.local ? (n.worst >= 3 ? "err" : n.worst ? "warn" : "ok")
  : n.online === false ? "off" : n.online == null ? "unk" : n.worst >= 3 ? "err" : n.worst ? "warn" : "ok";
function renderSrvTabs() {
  const show = NODES.length > 1;
  $("srvTabs").innerHTML = show ? [`<a class="srv-tab ${scope === "all" ? "on" : ""}" data-scope="all"><svg class="ic"><use href="#i-grid"/></svg>All servers</a>`]
    .concat(NODES.map(n => `<a class="srv-tab ${scope === String(n.id) ? "on" : ""}" data-scope="${n.id}" title="${esc(n.hostname || n.name)}">
      <span class="sdot s-${nodeState(n)}"></span>${esc(n.name)}${n.mode === "outbound" ? '<span class="via">remote</span>' : ""}</a>`)).join("")
    : `<b class="single-title">${esc(GROUP_TITLES[(TABS[current] || {}).group] || "")}</b>`;
  $$("[data-scope]", $("srvTabs")).forEach(a => a.onclick = () => setScope(a.dataset.scope));
}
// ---------- "All servers": what is going on, at one look ----------
function sparkSvg(vals, color, w = 96, h = 24) {
  const v = vals.filter(x => x != null);
  if (v.length < 2) return `<svg width="${w}" height="${h}"></svg>`;
  const d = vals.map((y, i) => y == null ? "" : (i && vals[i - 1] != null ? "L" : "M") + (i * w / (vals.length - 1)).toFixed(1) + " " + (h - 1 - y / 100 * (h - 2)).toFixed(1)).join("");
  return `<svg width="${w}" height="${h}"><path d="${d}" fill="none" stroke="${color}" stroke-width="1.6"/></svg>`;
}
function fleetCard(n, compact) {
  const l = n.live || {}, st = nodeState(n), h = n.hist || [];
  const head = `<div class="fc-head"><span class="sdot s-${st}"></span><b>${esc(n.name)}</b><span class="grow"></span>
    ${st === "off" ? sev("critical", "offline") : n.problems ? sev(n.worst >= 3 ? "critical" : n.worst >= 2 ? "error" : "warning", n.problems + " problem" + (n.problems > 1 ? "s" : "")) : '<span class="muted">✓ all good</span>'}</div>
    <div class="muted fc-sub">${esc(l.os || n.hostname || "")}${n.local ? " · this dashboard" : n.mode === "outbound" ? " · remote" : ""}</div>`;
  if (st === "off") return `<div class="card fc bad" data-scope="${n.id}">${head}
    <div class="fc-off">No contact for ${n.down_since ? fmtDur(Date.now() / 1000 - n.down_since) : "a while"}.<br><span class="muted">${esc((n.error || "").slice(0, 140))}</span></div>
    <div class="fc-foot"><span>last seen <b>${n.last_seen ? ago(n.last_seen) : "never"}</b></span></div></div>`;
  const row = (lbl, val, idx) => val == null ? "" : `<div class="fc-m"><span class="muted">${lbl}</span><div class="bar"><i style="width:${val}%;background:${pctColor(val)}"></i></div>
    ${compact ? "" : sparkSvg(h.map(x => x[idx]), pctColor(val))}<b style="color:${pctColor(val)}">${Math.round(val)}%</b></div>`;
  return `<div class="card fc ${st === "err" ? "bad" : st === "warn" ? "warn" : ""}" data-scope="${n.id}">${head}
    ${row("CPU", l.cpu, 1)}${row("RAM", l.mem, 2)}${row("Disk", l.disk, 3)}${row("GPU", l.gpu, 4)}
    ${compact ? "" : `<div class="fc-foot"><span>containers <b>${l.docker && l.docker.available ? l.docker.running + "/" + l.docker.total : "–"}</b></span>
      <span>temp <b>${l.temp != null ? Math.round(l.temp) + "°" : "–"}</b></span><span>up <b>${l.uptime ? fmtDur(l.uptime).split(" ")[0] : "–"}</b></span>
      <span class="grow"></span><span>${n.local || n.online ? "live" : ""}</span></div>`}</div>`;
}
async function renderFleet() {
  if (!NODES.length) await loadNodes();
  const order = {err: 0, off: 1, warn: 2, unk: 3, ok: 4};
  const ns = [...NODES].sort((a, b) => order[nodeState(a)] - order[nodeState(b)] || a.name.localeCompare(b.name));
  const cnt = k => NODES.filter(n => k.includes(nodeState(n))).length;
  $("fleetSum").innerHTML = `<span class="big">${NODES.length} server${NODES.length > 1 ? "s" : ""}</span>
    <span class="pill"><span class="sdot s-ok"></span>${cnt(["ok"])} healthy</span>
    ${cnt(["warn", "err"]) ? `<span class="pill"><span class="sdot s-warn"></span>${cnt(["warn", "err"])} need attention</span>` : ""}
    ${cnt(["off"]) ? `<span class="pill"><span class="sdot s-off"></span>${cnt(["off"])} offline</span>` : ""}`;
  $("fleetGrid").innerHTML = ns.map(n => fleetCard(n)).join("");
  $$("[data-scope]", $("fleetGrid")).forEach(el => el.onclick = () => setScope(el.dataset.scope));
  // needs attention: unread warning+ problems across all servers, plus offline servers
  let rows = [];
  if (can("alerts")) try { rows = (await api("/api/inbox?state=unread&severity=warning,error,critical&limit=6")).rows; } catch (e) {}
  rows.forEach(r => ibRows[r.id] = r);
  const off = NODES.filter(n => nodeState(n) === "off");
  $("fleetAttn").classList.toggle("hidden", !rows.length && !off.length);
  $("fleetAttnList").innerHTML = off.map(n => `<div class="attn-row" data-scope="${n.id}"><span class="sdot s-off"></span><b>${esc(n.name)}</b><span>offline for ${n.down_since ? fmtDur(Date.now() / 1000 - n.down_since) : "a while"}</span><span class="grow"></span></div>`).join("") +
    rows.map(r => `<div class="attn-row" data-entry="${r.id}">${sev(r.severity)}<b>${esc(r.node_name || nodeName(0))}</b><span class="t" dir="auto">${esc(r.title || r.message)}</span><span class="grow"></span><span class="muted">${ago(r.last_ts || r.ts)}</span></div>`).join("");
  $$("[data-entry]", $("fleetAttnList")).forEach(el => el.onclick = () => openEntry(ibRows[el.dataset.entry], () => renderFleet()));
  $$("[data-scope]", $("fleetAttnList")).forEach(el => el.onclick = () => setScope(el.dataset.scope));
}
function renderPick(title) {
  $("pickTitle").textContent = title + " — choose a server";
  $("pickGrid").innerHTML = NODES.map(n => fleetCard(n, true)).join("");
  $$("[data-scope]", $("pickGrid")).forEach(el => el.onclick = () => setScope(el.dataset.scope));
}
let NODES = [];
const nodeName = id => (NODES.find(n => String(n.id) === String(id)) || {}).name || "server #" + id;
async function loadNodes() {
  if (!can("nodes")) return;
  let d; try { d = await api("/api/nodes"); } catch (e) { return; }
  NODES = d.nodes;
  if (NODES.length <= 1 && scope !== "0") { scope = "0"; localStorage.setItem("sm-scope", "0"); }   // one server: no tabs, no fleet page
  const cur = getNode();
  if (cur !== "0" && !NODES.some(n => String(n.id) === cur)) setNode("0", false);
  if (scope !== "all" && !NODES.some(n => String(n.id) === scope)) { setScope("all"); return; }
  renderSrvTabs();
  const off = NODES.filter(n => n.online === false).length; $("bNodes").textContent = off ? off + " offline" : "";
  const ib = $("ibNode"), icur = ib.value;
  ib.innerHTML = '<option value="">All servers</option>' + NODES.map(n => `<option value="${n.local ? 0 : n.id}" ${String(n.local ? 0 : n.id) === icur ? "selected" : ""}>${esc(n.name)}</option>`).join("");
  ib.classList.add("hidden");                       // the server tab on top decides which server's problems are shown
  if (current === "servers") renderNodes();
  if (current && TABS[current].group === "overview" && !scoped()) renderFleet();
}
function renderNodes() {
  const admin = can("admin"), cur = getNode();
  $("nodeGrid").innerHTML = NODES.map(n => {
    const l = n.live || {}, st = n.local ? "ok" : n.online ? "ok" : n.online === false ? "critical" : "info";
    const bar = (lbl, p) => p == null ? "" : `<div class="meter"><span class="muted">${lbl}</span><div class="bar"><i style="width:${p}%;background:${pctColor(p)}"></i></div><b>${Math.round(p)}%</b></div>`;
    return `<div class="card node ${String(n.id) === cur ? "current" : ""}" data-open="${n.id}">
      <div class="node-head"><span class="dot ${n.local || n.online ? "running" : "exited"}"></span><b>${esc(n.name)}</b>
        ${sev(st, n.local ? "this server" : n.online ? "online" : n.online === false ? "offline" : "checking…")}${n.mode === "outbound" ? '<span class="tag">connects out</span>' : ""}${String(n.id) === cur ? '<span class="tag">viewing</span>' : ""}</div>
      <div class="muted">${esc(l.hostname || n.hostname || "")}${l.os ? " · " + esc(l.os) : ""}${n.address ? ` · <span class="mono">${esc(n.address)}:${n.port}</span>` : ""}${n.version ? " · v" + esc(n.version) : ""}</div>
      ${n.online === false && !n.local ? `<div class="banner err">${esc(n.error || "unreachable")}<br><small>last seen ${n.last_seen ? ago(n.last_seen) : "never"}</small></div>` : `
      ${bar("CPU", l.cpu)}${bar("RAM", l.mem)}${bar("Disk /", l.disk)}
      <div class="node-stats"><span>Issues <b>${l.open_issues ?? "–"}</b></span><span>Alerts <b>${l.unacked_alerts ?? "–"}</b></span>
        <span>Fixes to approve <b>${l.pending_actions ?? "–"}</b></span><span>Containers <b>${l.docker && l.docker.available ? l.docker.running + "/" + l.docker.total : "–"}</b></span>
        ${l.gpus ? `<span>GPUs <b>${l.gpus}</b></span>` : ""}${l.uptime ? `<span>Up <b>${fmtDur(l.uptime)}</b></span>` : ""}</div>`}
      ${admin && !n.local ? `<div class="row node-act">${n.version && ME_VERSION && n.version !== ME_VERSION ? `<button class="btn sm ok" data-upd="${n.id}">⬆ Update to v${esc(ME_VERSION)}</button>` : ""}
        <button class="btn sm" data-ren="${n.id}">Rename / address</button><button class="btn sm danger" data-del="${n.id}">Remove</button></div>` : ""}
    </div>`;
  }).join("");
  $$("[data-open]", $("nodeGrid")).forEach(el => el.onclick = e => { if (e.target.closest("button")) return; setScope(el.dataset.open); go("overview"); });
  $$("[data-del]").forEach(b => b.onclick = () => busy(b, async () => {
    if (!confirm(`Remove server "${nodeName(b.dataset.del)}"?\nThe hub forgets its certificate; the agent is told to wipe its keys.`)) return;
    const r = await api("/api/nodes/" + b.dataset.del, {method: "DELETE"});
    toast(`Removed ${r.removed}${r.agent_wiped ? "" : " (agent was offline: uninstall it there)"}`, 6000); loadNodes();
  }));
  $$("[data-ren]").forEach(b => b.onclick = () => editNode(NODES.find(n => String(n.id) === b.dataset.ren)));
  $$("[data-upd]").forEach(b => b.onclick = () => busy(b, () => updateCommand(NODES.find(n => String(n.id) === b.dataset.upd))));
}
function editNode(n) {
  modal("Server: " + n.name, `<div class="form">
    <label>Name<input id="enName" value="${esc(n.name)}"></label>
    <label>Address (IP / host the hub connects to)<input id="enAddr" value="${esc(n.address)}"></label>
    <label>Agent port<input id="enPort" type="number" value="${n.port}"></label>
    <p class="hint full">Certificate fingerprint (pinned): <span class="mono">${esc(n.fingerprint)}</span></p></div>
    <div class="row"><button class="btn primary" id="enSave">Save</button></div>`);
  $("enSave").onclick = () => busy($("enSave"), async () => {
    await api("/api/nodes/" + n.id, {method: "PUT", body: {name: $("enName").value, address: $("enAddr").value, port: +$("enPort").value}});
    toast("Saved"); closeModal(); loadNodes();
  });
}
$("addSrvBtn").onclick = () => $("addNode").click();
$("addNode").onclick = () => {
  modal("Add a server", `<p>The new server gets Didban as an <b>agent</b> (no dashboard of its own). Its data, problems and AI analyses all come to this dashboard.</p>
    <div class="modes"><div class="mode on" data-m="direct"><b>Same network (LAN)</b><span class="muted">This dashboard connects to the server. Port 8444 is opened there, only for this dashboard.</span></div>
      <div class="mode" data-m="outbound"><b>Anywhere (Internet / NAT)</b><span class="muted">The server connects <i>out</i> to this dashboard. Nothing is opened on the server. This dashboard needs an address the server can reach.</span></div></div>
    <div class="form"><label>Name<input id="anName" placeholder="e.g. db-server-1"></label>
    <label class="full"><span id="anUrlLbl">This dashboard's address, as the new server reaches it (LAN IP)</span><input id="anUrl" value="${esc(location.origin)}"></label></div>
    <div class="row"><button class="btn primary" id="anGo">Create join command</button></div><div id="anOut"></div>`);
  let mode = "direct";
  $$(".mode", $("modalBody")).forEach(m => m.onclick = () => {
    mode = m.dataset.m; $$(".mode", $("modalBody")).forEach(x => x.classList.toggle("on", x === m)); $("anOut").innerHTML = "";
    $("anUrlLbl").textContent = mode === "outbound" ? "This dashboard's address as the server reaches it (public IP / domain, e.g. https://mon.example.com:8443)"
      : "This dashboard's address, as the new server reaches it (LAN IP)";
  });
  $("anGo").onclick = () => busy($("anGo"), async () => {
    const url = $("anUrl").value.trim().replace(/\/+$/, "");
    if (!/^https:\/\//.test(url)) throw new Error("the address must start with https://");
    const t = await post("/api/nodes/token", {name: $("anName").value, mode});
    const out = mode === "outbound" ? " --outbound" : "";
    const cmd = `curl -fsSk --pinnedpubkey '${t.pin}' '${url}/api/public/agent/install.sh?t=${t.token}' | sudo bash`;
    const manual = `sudo bash install.sh --join '${url}' --token '${t.token}' --fp '${t.fp}'${out}`;
    const gh = `curl -fsSL https://raw.githubusercontent.com/rezawojdani/didban-servermon/main/get.sh | sudo bash -s -- --join '${url}' --token '${t.token}' --fp '${t.fp}'${out}`;
    $("anOut").innerHTML = `<h4>Run this on the new server <span class="muted">(valid for 1 hour, works once)</span></h4>
      <pre class="mono" id="anCmd">${esc(cmd)}</pre><div class="row"><button class="btn sm primary" id="anCopy">Copy command</button></div>
      <p class="hint">Downloads Didban <b>from this dashboard</b> (no internet and no file copying needed), installs it as an agent and joins.
        The download is pinned to this dashboard's HTTPS key, so nobody in between can swap it.${mode === "outbound" ? " The server then keeps one outgoing, encrypted connection to this dashboard." : ""}</p>
      <details><summary class="muted">Install from GitHub instead, or from a copied folder / offline bundle</summary>
        <p class="hint">From GitHub (the new server needs internet):</p><pre class="mono">${esc(gh)}</pre>
        <p class="hint">Inside a Didban folder or offline bundle on the new server:</p><pre class="mono">${esc(manual)}</pre></details>
      <p class="muted">Waiting for the server to join…</p>`;
    $("anCopy").onclick = () => navigator.clipboard.writeText(cmd).then(() => toast("Copied"), () => toast("Select the text and copy it"));
    const before = NODES.length, until = Date.now() + 3600e3;
    const wait = async () => { if ($("modal").classList.contains("hidden") || Date.now() > until) return; await loadNodes();
      if (NODES.length > before) { toast("✔ Server joined: " + NODES[NODES.length - 1].name, 6000); closeModal(); setScope(NODES[NODES.length - 1].id); go("overview"); return; } setTimeout(wait, 4000); };
    setTimeout(wait, 4000);
  });
};
// agents on an older version: one command updates them (it keeps them joined)
async function updateCommand(n) {
  const t = await post("/api/nodes/token", {name: "update " + n.name, mode: n.mode});
  const cmd = `curl -fsSk --pinnedpubkey '${t.pin}' '${location.origin}/api/public/agent/install.sh?t=${t.token}' | sudo bash`;
  modal("Update " + n.name, `<p>Run on <b>${esc(n.name)}</b> (it has v${esc(n.version || "?")}, this dashboard v${esc(ME_VERSION)}). It installs this dashboard's version and stays joined. Valid for 1 hour.</p>
    <pre class="mono">${esc(cmd)}</pre><div class="row"><button class="btn sm primary" id="upCopy">Copy command</button></div>
    <p class="hint">If the server cannot reach this address, use the address it can reach, or update from GitHub:<br><code>curl -fsSL https://raw.githubusercontent.com/rezawojdani/didban-servermon/main/get.sh | sudo bash</code></p>`);
  $("upCopy").onclick = () => navigator.clipboard.writeText(cmd).then(() => toast("Copied"));
}
loaders.servers = () => { renderNodes(); loadNodes(); };

// =============== export (JSON / Markdown / CSV) ===============
const EXPORT_PERM = {activity: "activity", sessions: "activity", events: "timeline", issues: "issues", network: "network", alerts: "alerts", "audit-log": "admin", processes: "overview"};
const EXPORT_QUERY = {
  activity: () => Object.assign({user: $("uUser").value, ip: $("uIp").value, q: $("uQ").value, kind: $("uKind").value, interactive: $("uInter").checked ? "1" : ""},
    sesFilter || {since: dtVal("uSince"), until: dtVal("uUntil")}),
  sessions: () => ({since: dtVal("uSince"), until: dtVal("uUntil"), user: $("uUser").value, ip: $("uIp").value, open: $("uOpen").checked ? "1" : ""}),
  events: () => ({since: dtVal("tlSince"), until: dtVal("tlUntil"), category: $("tlCat").value, severity: $("tlSev").value, q: $("tlQ").value}),
  issues: () => ({status: segValue("isStatus"), category: $("isCat").value, severity: $("isSev").value, q: $("isQ").value}),
  network: () => ({type: $("nType").value, q: $("nQ").value}),
  alerts: () => ({severity: $("ibSev").value.split(",")[0] || "", unacked: segValue("ibState") === "unread" ? "1" : ""}),
  "audit-log": () => ({q: $("auQ").value}),
  processes: () => { const q = procQuery(); delete q.limit; return q; },
};
function setupExports() {
  $$(".exp[data-export]").forEach(el => {
    const kind = el.dataset.export;
    if (!can(EXPORT_PERM[kind])) { el.remove(); return; }
    el.innerHTML = `<span class="seg" title="Export (current filters)"><button data-f="json">⬇ JSON</button><button data-f="md">MD</button><button data-f="csv">CSV</button></span>`;
    $$("button", el).forEach(b => b.onclick = () => {
      const a = document.createElement("a");
      a.href = `/api/export/${kind}?` + qs(Object.assign({fmt: b.dataset.f}, EXPORT_QUERY[kind]()));
      document.body.appendChild(a); a.click(); a.remove();
      toast("Exporting " + kind + " as " + b.dataset.f.toUpperCase());
    });
  });
}
// =============== boot ===============
(async () => {
  const me = await api("/api/auth/me");
  ME = me.user; PERMS = me.permissions;
  $("appName").textContent = me.app_name; document.title = me.app_name;
  if (!can("nodes")) { scope = "0"; setNode("0", false); }
  await loadNodes();
  if (scope !== "all" && !NODES.some(n => String(n.id) === scope)) scope = NODES.length > 1 ? "all" : "0";
  setNode(scope === "all" ? "0" : scope, false);
  renderSrvTabs();
  setupExports();
  await loadLayout();
  $("me").textContent = ME.username;
  $$("[data-perm]").forEach(el => el.classList.toggle("hidden", !can(el.dataset.perm)));
  renderNav();
  $("mustTfa").classList.toggle("hidden", !me.must_setup_2fa);
  go(location.hash.slice(1) || "overview");
  pollLive();
  setInterval(pollLive, 2500);
  if (can("issues")) api("/api/ai/status").then(st => { aiReady = !!st.configured; if (current === "inbox") loadInbox(ibOffset); }).catch(() => {});
  pollBell();
  setInterval(() => { if (!document.hidden) pollBell(); }, 10000);
  setInterval(() => { if (current === "overview") loadHist(); }, 60000);
  setInterval(() => {
    if (document.hidden || !$("modal").classList.contains("hidden")) return;
    if (current === "network") loadNetLive();
    if (current === "timeline" && $("tlAuto").checked && tlOffset === 0) loadTimeline(0);
    if (current === "docker") loadDocker();
    if (current === "issues" && isOffset === 0) loadIssues(0);
    if (current === "inbox" && ibOffset === 0) loadInbox(0);
    if (current === "backups") loadBackups();
    if (current === "servers" || NODES.length > 1) loadNodes();
  }, 10000);
  window.addEventListener("resize", () => current === "overview" && loadHist());
})();
