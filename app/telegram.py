"""Telegram bot — one bot for every server.

Interactive menu (one message that is edited in place, so the chat stays clean):
  📊 Status · ⚠️ Problems · 🖥 Servers (details, containers + restart, chart, silence) · 📈 Charts (PNG)
  🔔 My notifications (per chat: kinds, quiet hours, mute) · 🤖 AI (auto-analyze on/off) · ☀️ daily summary
Notifications come with buttons: Acknowledge, Analyze, Fix, and for logins Trust IP / Block IP.

Only chats listed in Settings → Notifications → Telegram chat id(s), or set on an admin user, are accepted.
"""
from __future__ import annotations

import html
import json
import logging
import time
import urllib.parse
import urllib.request
import uuid

from .core import Worker, in_hours

log = logging.getLogger("didban.telegram")
ICON = {"info": "ℹ️", "warning": "⚠️", "error": "❌", "critical": "🚨"}
DOT = {"ok": "🟢", "warn": "🟡", "err": "🔴", "off": "⚫", "unk": "⚪"}
PREF_CATS = [("down", "Server down / up"), ("critical", "Critical"), ("error", "Errors"), ("warning", "Warnings"),
             ("login_new", "Logins: unusual"), ("login_routine", "Logins: routine"), ("ai", "AI reports"), ("daily", "Daily summary")]
e = html.escape


def pct(v):
    return "–" if v is None else "{}%".format(int(round(v)))


class TelegramBot(Worker):
    name = "telegram"

    def __init__(self, core):
        super().__init__(core)
        core.telegram = self
        core.notifier = self.alert

    # ================= transport =================
    def _cfg(self):
        return self.core.settings()["alerts"]

    def _opener(self):
        proxy = self._cfg()["telegram_proxy"]
        if proxy:
            return urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
        return urllib.request.build_opener()

    def _url(self, method):
        return "https://api.telegram.org/bot{}/{}".format(self._cfg()["telegram_token"], method)

    def call(self, method, _timeout=20, **params):
        if not self._cfg()["telegram_token"]:
            return None
        data = urllib.parse.urlencode({k: (json.dumps(v) if isinstance(v, (dict, list)) else v)
                                       for k, v in params.items() if v is not None}).encode()
        with self._opener().open(self._url(method), data=data, timeout=_timeout) as r:
            res = json.loads(r.read())
        if not res.get("ok"):
            raise RuntimeError(res.get("description"))
        return res.get("result")

    def send_photo(self, chat, png, caption="", buttons=None):
        b = uuid.uuid4().hex
        parts = []
        for k, v in (("chat_id", chat), ("caption", caption[:1000]), ("parse_mode", "HTML"),
                     ("reply_markup", json.dumps({"inline_keyboard": buttons}) if buttons else None)):
            if v is not None:
                parts.append('--{}\r\nContent-Disposition: form-data; name="{}"\r\n\r\n{}\r\n'.format(b, k, v).encode())
        parts.append('--{}\r\nContent-Disposition: form-data; name="photo"; filename="chart.png"\r\nContent-Type: image/png\r\n\r\n'
                     .format(b).encode() + png + b"\r\n")
        parts.append("--{}--\r\n".format(b).encode())
        req = urllib.request.Request(self._url("sendPhoto"), data=b"".join(parts),
                                     headers={"Content-Type": "multipart/form-data; boundary=" + b})
        with self._opener().open(req, timeout=60) as r:
            return json.loads(r.read())

    def chats(self):
        ids = {c.strip() for c in str(self._cfg()["telegram_chat_id"]).split(",") if c.strip()}
        for r in self.core.db.query("SELECT telegram_chat FROM users WHERE role='admin' AND disabled=0 AND telegram_chat IS NOT NULL"):
            ids.add(str(r["telegram_chat"]))
        return ids

    # ----- per-chat preferences (🔔 My notifications) -----
    def prefs(self, chat):
        p = (self.core.db.kv_get("tg_prefs", {}) or {}).get(str(chat)) or {}
        p.setdefault("off", [])
        p.setdefault("quiet", False)
        p.setdefault("mute_until", 0)
        return p

    def set_prefs(self, chat, p):
        allp = self.core.db.kv_get("tg_prefs", {}) or {}
        allp[str(chat)] = p
        self.core.db.kv_set("tg_prefs", allp)

    def _chat_wants(self, chat, category):
        p = self.prefs(chat)
        if p["mute_until"] > time.time() and category not in ("down", "critical"):
            return False
        if category in p["off"]:
            return False
        if p["quiet"] and category not in ("down", "critical", "login_new") and \
                in_hours(self.core.settings()["logins"]["quiet_hours"] or "23-7"):
            return False
        return True

    def send(self, text, buttons=None, category=None):
        if not self._cfg()["telegram_token"]:
            return
        markup = {"inline_keyboard": buttons} if buttons else None
        for chat in self.chats():
            if category and not self._chat_wants(chat, category):
                continue
            try:
                self.call("sendMessage", chat_id=chat, text=text[:4000], parse_mode="HTML",
                          disable_web_page_preview="true", reply_markup=markup)
            except Exception as ex:
                log.warning("telegram send to %s failed: %s", chat, ex)
                self.status["warning"] = str(ex)[:200]

    # ================= outgoing messages =================
    def digest(self, text):
        self.send(text, [[{"text": "📊 Open the menu", "callback_data": "m:home"}]], category="daily")

    def alert(self, severity, source, message, detail=None, buttons=None, alert_id=None, category=None):
        """One Inbox entry. Buttons act on it directly: acknowledge, ask the AI, and for logins trust / block the IP."""
        icon = "🔐" if buttons == "login" else ICON.get(severity, "")
        server = source.split("/")[0] if "/" in source else self.core.hostname
        text = "{} <b>{}</b>\n<i>{} · {}</i>".format(icon, e(message[:300]), e(server), e(source.split("/")[-1]))
        if detail and detail != message:
            text += "\n" + e(detail[:1200])
        kb = None
        if alert_id:
            row = [{"text": "✓ Acknowledge", "callback_data": "ack:{}".format(alert_id)}]
            if self.core.ai and self.core.ai.configured() and buttons != "login":
                row.append({"text": "🤖 Analyze", "callback_data": "an:{}".format(alert_id)})
            kb = [row]
            if buttons == "login":
                kb.insert(0, [{"text": "👍 It was me — trust IP", "callback_data": "lt:{}".format(alert_id)},
                              {"text": "⛔ Not me — block IP", "callback_data": "lb:{}".format(alert_id)}])
        self.send(text, kb, category=category)

    def analysis(self, rid, issue_id, r, action_ids):
        core = self.core
        title = ""
        if issue_id:
            t = core.db.query("SELECT title FROM issues WHERE id=?", (issue_id,))
            title = t[0]["title"] if t else ""
        lines = ["🤖 <b>AI analysis</b> · {}".format(e(core.hostname))]
        if title:
            lines.append("<b>{}</b>".format(e(title[:200])))
        v = r.get("verdict")
        lines.append({"no_action": "✅ <b>No action needed</b>", "action_needed": "⚠️ <b>Action needed</b>",
                      "unclear": "❔ <b>Unclear</b> — could not be confirmed"}.get(v, ""))
        if r.get("evidence"):
            lines.append("<code>{}</code>{}".format(e(r["evidence"][:500]), "" if r.get("evidence_ok") else "\n⚠️ evidence not found in the logs"))
        lines += ["", "📝 " + e(r["summary"][:800])]
        if r.get("root_cause") and v != "no_action":
            lines += ["", "🔍 <b>Cause:</b> " + e(r["root_cause"][:900])]
        if r.get("solution") and v != "no_action":
            lines += ["", "🛠 <b>Fix:</b> " + e(r["solution"][:1200])]
        buttons = []
        from .ai.actions import label
        for aid in action_ids:
            a = core.db.query("SELECT * FROM ai_actions WHERE id=?", (aid,))[0]
            lbl = label(a["type"], json.loads(a["params"] or "{}"))
            state = {"pending": "⏳ needs approval", "executed": "✅ auto-executed", "failed": "❌ auto-fix failed",
                     "invalid": "⛔ not executable", "running": "⚙️ running"}.get(a["status"], a["status"])
            lines.append("\n▶️ <code>{}</code> [{} risk] — {}".format(e(lbl), a["risk"], state))
            if a["status"] == "pending":
                buttons.append([{"text": "✅ Approve #{}".format(aid), "callback_data": "act:{}:y".format(aid)},
                                {"text": "✖️ Reject #{}".format(aid), "callback_data": "act:{}:n".format(aid)}])
        if issue_id and v != "no_action":
            buttons.append([{"text": "🛠 Fix with AI (apply + verify)", "callback_data": "fix:{}".format(issue_id)}])
        self.send("\n".join(l for l in lines if l is not None), buttons or None, category="ai")

    def fix_report(self, issue_id, title, r, by):
        icon = {"fixed": "✅", "already_ok": "✅", "partially_fixed": "⚠️"}.get(r["status"], "❌")
        lines = ["{} <b>Fix with AI: {}</b> · {}".format(icon, e(r["status"].replace("_", " ")), e(self.core.hostname)),
                 "#{} {}".format(issue_id, e(title[:200])), "", e(r["summary"][:600])]
        if r.get("done"):
            lines += ["", "🛠 " + e(r["done"][:900])]
        if r.get("manual_steps"):
            lines += ["", "👉 <b>Manual:</b>\n" + e(r["manual_steps"][:900])]
        lines.append("\n(by {})".format(e(str(by))))
        self.send("\n".join(lines), category="ai")

    def node_action(self, node, a):
        """An AI fix waiting for approval on another server (relayed by the hub)."""
        self.send("🖥 <b>{}</b> · 🤖 fix waiting for approval\n#{} <code>{}</code> [{} risk]\n{}".format(
            e(node["name"]), a["id"], e(a.get("label") or a["type"]), e(a["risk"]), e((a.get("reason") or "")[:600])),
            [[{"text": "✅ Approve", "callback_data": "nact:{}:{}:y".format(node["id"], a["id"])},
              {"text": "✖️ Reject", "callback_data": "nact:{}:{}:n".format(node["id"], a["id"])}]], category="ai")

    def action_result(self, aid, lbl, status, out, by):
        self.send("{} Action #{} <b>{}</b> (by {})\n<code>{}</code>\n<pre>{}</pre>".format(
            "✅" if status == "executed" else "❌", aid, e(status), e(str(by)), e(lbl), e((out or "")[-1500:])), category="ai")

    # ================= servers (this one + agents) =================
    def servers(self):
        out = [{"id": 0, "name": self.core.hostname, "online": True, "live": self._local_live(), "local": True}]
        if self.core.nodes:
            for n in self.core.nodes.public_list(False):
                out.append({"id": n["id"], "name": n["name"], "online": n.get("online"), "live": n.get("live") or {},
                            "down_since": n.get("down_since")})
        problems = {r["n"]: r["c"] for r in self.core.db.query(
            "SELECT COALESCE(node_id,0) n, COUNT(*) c FROM alerts WHERE acked=0 AND severity IN ('warning','error','critical') GROUP BY 1")}
        for s in out:
            s["problems"] = problems.get(s["id"], 0)
            l = s["live"] or {}
            worst = max([v for v in (l.get("cpu"), l.get("mem"), l.get("disk")) if v is not None] or [0])
            s["state"] = "off" if s["online"] is False else "err" if worst >= 90 else "warn" if worst >= 75 or s["problems"] else "ok"
        return out

    def _local_live(self):
        m = self.core.live or {}
        disks = m.get("disks") or []
        root = next((d for d in disks if d.get("mount") == "/"), disks[0] if disks else {})
        dk = self.core.docker_live.get("containers", [])
        g = self.core.gpu_live or {}
        return {"cpu": (m.get("cpu") or {}).get("percent"), "mem": (m.get("mem") or {}).get("percent"), "disk": root.get("percent"),
                "temp": m.get("temp_max"), "uptime": m.get("uptime"), "os": m.get("os"),
                "gpu": max([x.get("util") or 0 for x in g.get("gpus") or []]) if g.get("gpus") else None,
                "docker": {"available": self.core.docker_live.get("available"), "total": len(dk),
                           "running": sum(1 for c in dk if c["state"] == "running")}}

    def _node_api(self, sid, method, path, body=None, who="telegram"):
        """Call an agent's API as an admin (sid = node id)."""
        node = self.core.nodes.get(int(sid)) if self.core.nodes else None
        if not node:
            raise ValueError("that server was removed")
        return self.core.nodes.json(node, method, path, body, {"username": "telegram:" + who, "role": "admin", "perms": [], "elevated": True})[0]

    def _history(self, sid, hours):
        if not sid:
            since = time.time() - hours * 3600
            rows = self.core.db.query("SELECT ts, cpu, mem, disk, net_rx, net_tx FROM metrics WHERE ts >= ? ORDER BY ts", (since,))
            step = max(1, len(rows) // 400)
            return rows[::step]
        return self._node_api(sid, "GET", "/api/metrics/history?hours={}".format(hours)) or []

    def _containers(self, sid):
        if not sid:
            return self.core.docker_live.get("containers", [])
        return (self._node_api(sid, "GET", "/api/docker") or {}).get("containers", [])

    def _silenced(self):
        return {k: v for k, v in (self.core.db.kv_get("silenced", {}) or {}).items() if v > time.time()}

    # ================= interactive menu =================
    def screen(self, chat, key):
        """-> (html text, inline keyboard rows). key: 'home', 'srv:<id>', 'probs', …"""
        parts = key.split(":")
        k = parts[0]
        back = [{"text": "⬅ Menu", "callback_data": "m:home"}]
        if k == "home":
            ss = self.servers()
            cnt = lambda st: sum(1 for s in ss if s["state"] == st)
            unread = self.core.unacked_count()
            text = "<b>{}</b> · {} server{}\n🟢 {} healthy · 🟡 {} attention · 🔴 {} critical · ⚫ {} offline".format(
                e(self.core.app_name), len(ss), "s" if len(ss) > 1 else "", cnt("ok"), cnt("warn"), cnt("err"), cnt("off"))
            return text, [[{"text": "📊 Status", "callback_data": "m:status"}, {"text": "⚠️ Problems ({})".format(unread), "callback_data": "m:probs"}],
                          [{"text": "🖥 Servers", "callback_data": "m:servers"}, {"text": "📈 Charts", "callback_data": "m:charts:0:cpu:24"}],
                          [{"text": "🔔 My notifications", "callback_data": "m:notif"}, {"text": "🤖 AI", "callback_data": "m:ai"}]]
        if k == "status":
            lines = []
            for s in self.servers():
                l = s["live"] or {}
                if s["state"] == "off":
                    lines.append("⚫ <b>{}</b>  offline".format(e(s["name"])))
                else:
                    lines.append("{} <b>{}</b>  CPU {} · RAM {} · Disk {}{}{}".format(
                        DOT[s["state"]], e(s["name"]), pct(l.get("cpu")), pct(l.get("mem")), pct(l.get("disk")),
                        " · GPU " + pct(l.get("gpu")) if l.get("gpu") is not None else "",
                        "  ⚠️{}".format(s["problems"]) if s["problems"] else ""))
            return "📊 <b>Status</b> · {}\n\n{}".format(time.strftime("%H:%M"), "\n".join(lines)), \
                [[{"text": "🔄 Refresh", "callback_data": "m:status"}, back[0]]]
        if k == "probs":
            join = "LEFT JOIN nodes n ON n.id=a.node_id" if self.core.nodes else ""
            name = "n.name" if self.core.nodes else "NULL"
            rows = self.core.db.query("SELECT a.*, {} AS node_name FROM alerts a {} WHERE a.acked=0 "
                                      "AND (a.snooze_until IS NULL OR a.snooze_until < ?) AND a.severity IN ('warning','error','critical') "
                                      "ORDER BY COALESCE(a.last_ts,a.ts) DESC LIMIT 8".format(name, join), (time.time(),))
            if not rows:
                return "⚠️ <b>Problems</b>\n\nNothing open — all good ✅", [back]
            lines = ["⚠️ <b>Open problems</b> (newest first)", ""]
            kb = []
            for i, r in enumerate(rows, 1):
                lines.append("{}. {} <b>{}</b> · {}".format(i, ICON.get(r["severity"], ""), e(r["node_name"] or self.core.hostname),
                                                        e((r["title"] or r["message"])[:90])))
                kb.append({"text": "{} #{}".format(i, r["id"]), "callback_data": "m:p:{}".format(r["id"])})
            rows_kb = [kb[i:i + 4] for i in range(0, len(kb), 4)]
            return "\n".join(lines), rows_kb + [[{"text": "✓ Mark all read", "callback_data": "ackall"}, back[0]]]
        if k == "p":
            r = self.core.db.query("SELECT * FROM alerts WHERE id=?", (int(parts[1]),))
            if not r:
                return "Entry not found.", [back]
            r = r[0]
            meta = json.loads(r["meta"]) if r.get("meta") else {}
            text = "{} <b>{}</b>\n<i>{} · ×{} · {}</i>\n\n{}".format(ICON.get(r["severity"], ""), e((r["title"] or "")[:300]), e(r["source"]),
                                                                  r["count"] or 1, time.strftime("%m-%d %H:%M", time.localtime(r["last_ts"] or r["ts"])),
                                                                  e((r["message"] or "")[:1200]))
            kb = [[{"text": "✓ Acknowledge", "callback_data": "ack:{}".format(r["id"])}]]
            if self.core.ai and self.core.ai.configured():
                kb[0].append({"text": "🤖 Analyze", "callback_data": "an:{}".format(r["id"])})
            if meta.get("ip") and r["kind"] == "login":
                kb.append([{"text": "👍 Trust IP", "callback_data": "lt:{}".format(r["id"])}, {"text": "⛔ Block IP", "callback_data": "lb:{}".format(r["id"])}])
            kb.append([{"text": "⬅ Problems", "callback_data": "m:probs"}])
            return text, kb
        if k == "servers":
            ss = self.servers()
            kb = [{"text": "{} {}".format(DOT[s["state"]], s["name"][:20]), "callback_data": "m:srv:{}".format(s["id"])} for s in ss]
            return "🖥 <b>Choose a server</b>", [kb[i:i + 2] for i in range(0, len(kb), 2)] + [back]
        if k == "srv":
            sid = int(parts[1])
            s = next((x for x in self.servers() if x["id"] == sid), None)
            if not s:
                return "Server not found.", [back]
            l = s["live"] or {}
            dk = l.get("docker") or {}
            sil = self._silenced().get(str(sid))
            if s["state"] == "off":
                text = "⚫ <b>{}</b> — offline".format(e(s["name"]))
            else:
                text = "{} <b>{}</b>{}\nCPU {} · RAM {} · Disk {}{}\nContainers {} · Temp {} · Up {}\nOpen problems: {}".format(
                    DOT[s["state"]], e(s["name"]), " · " + e(l.get("os") or "") if l.get("os") else "",
                    pct(l.get("cpu")), pct(l.get("mem")), pct(l.get("disk")),
                    " · GPU " + pct(l.get("gpu")) if l.get("gpu") is not None else "",
                    "{}/{}".format(dk.get("running"), dk.get("total")) if dk.get("available") else "–",
                    "{}°".format(int(l["temp"])) if l.get("temp") else "–",
                    "{}d".format(int(l["uptime"] // 86400)) if l.get("uptime") else "–", s["problems"])
            if sil:
                text += "\n🔕 silenced until {}".format(time.strftime("%H:%M", time.localtime(sil)))
            return text, [[{"text": "📈 Chart", "callback_data": "m:charts:{}:cpu:24".format(sid)}, {"text": "🐳 Containers", "callback_data": "m:dk:{}".format(sid)}],
                          [{"text": "🔔 Unsilence" if sil else "🔕 Silence 1h", "callback_data": "sil:{}:{}".format(sid, 0 if sil else 60)},
                           {"text": "🔄 Refresh", "callback_data": "m:srv:{}".format(sid)}],
                          [{"text": "⬅ Servers", "callback_data": "m:servers"}]]
        if k == "dk":
            sid = int(parts[1])
            try:
                cs = self._containers(sid)
            except Exception as ex:
                return "🐳 Could not read containers: {}".format(e(str(ex))), [[{"text": "⬅ Back", "callback_data": "m:srv:{}".format(sid)}]]
            if not cs:
                return "🐳 No containers.", [[{"text": "⬅ Back", "callback_data": "m:srv:{}".format(sid)}]]
            cs = sorted(cs, key=lambda c: (c.get("state") == "running" and c.get("health") != "unhealthy", c.get("name")))
            lines = ["🐳 <b>Containers</b>", ""]
            for c in cs[:25]:
                bad = c.get("state") != "running" or c.get("health") == "unhealthy"
                lines.append("{} {}{}".format("🔴" if bad else "🟢", e(c["name"]), " ({})".format(e(c.get("health") or c.get("state"))) if bad else ""))
            kb = [{"text": "🔄 " + c["name"][:22], "callback_data": "m:rsq:{}:{}".format(sid, c["name"][:40])} for c in cs[:10]]
            return "\n".join(lines) + "\n\nTap a container to restart it:", \
                [kb[i:i + 2] for i in range(0, len(kb), 2)] + [[{"text": "⬅ Back", "callback_data": "m:srv:{}".format(sid)}]]
        if k == "rsq":
            sid, name = int(parts[1]), ":".join(parts[2:])
            return "🔄 Restart <b>{}</b>?".format(e(name)), [[{"text": "✅ Yes, restart", "callback_data": "rs:{}:{}".format(sid, name)},
                                                             {"text": "✖ No", "callback_data": "m:dk:{}".format(sid)}]]
        if k == "charts":
            sid, metric, hours = int(parts[1]), parts[2], int(parts[3])
            names = {s["id"]: s["name"] for s in self.servers()}
            mk = lambda m, lbl: {"text": ("✓ " if m == metric else "") + lbl, "callback_data": "m:charts:{}:{}:{}".format(sid, m, hours)}
            hk = lambda h, lbl: {"text": ("✓ " if h == hours else "") + lbl, "callback_data": "m:charts:{}:{}:{}".format(sid, metric, h)}
            srv = [{"text": ("✓ " if i == sid else "") + n[:16], "callback_data": "m:charts:{}:{}:{}".format(i, metric, hours)} for i, n in names.items()]
            return "📈 <b>Charts</b> — {} · {} · last {}\nChoose, then tap <b>Send chart</b>.".format(
                e(names.get(sid, "?")), metric.upper(), "{}h".format(hours) if hours < 48 else "{}d".format(hours // 24)), \
                [[mk("cpu", "CPU"), mk("mem", "RAM"), mk("disk", "Disk"), mk("net", "Net")],
                 [hk(1, "1h"), hk(24, "24h"), hk(168, "7d")]] + [srv[i:i + 3] for i in range(0, len(srv), 3)] + \
                [[{"text": "🖼 Send chart", "callback_data": "chart:{}:{}:{}".format(sid, metric, hours)}], back]
        if k == "notif":
            p = self.prefs(chat)
            kb, row = [], []
            for c, lbl in PREF_CATS:
                row.append({"text": ("⬜ " if c in p["off"] else "✅ ") + lbl, "callback_data": "pf:{}".format(c)})
                if len(row) == 2:
                    kb.append(row)
                    row = []
            if row:
                kb.append(row)
            muted = p["mute_until"] > time.time()
            kb.append([{"text": ("✅ " if p["quiet"] else "⬜ ") + "Quiet hours ({})".format(self.core.settings()["logins"]["quiet_hours"] or "23-7"),
                        "callback_data": "pf:quiet"},
                       {"text": "🔔 Unmute" if muted else "🔕 Mute 1h", "callback_data": "pf:mute"}])
            kb.append(back)
            note = "\n🔕 muted until {} (server down and critical still come)".format(time.strftime("%H:%M", time.localtime(p["mute_until"]))) if muted else ""
            return "🔔 <b>My notifications</b> — only for this chat.\nWhat the dashboard sends at all is set in Settings → Notifications." + note, kb
        if k == "ai":
            a = self.core.settings()["ai"]
            return "🤖 <b>AI</b> · {} · {} · {}\nAuto-analyze new problems: <b>{}</b>".format(
                e(a["provider"]), e(a["model"] or "-"), "enabled" if a["enabled"] else "disabled (Settings → AI)",
                "ON" if a["auto_analyze"] else "OFF"), \
                [[{"text": "Turn auto-analyze " + ("OFF" if a["auto_analyze"] else "ON"), "callback_data": "aiauto"}], back]
        return "?", [back]

    def show(self, chat, key, message_id=None):
        text, kb = self.screen(chat, key)
        markup = {"inline_keyboard": kb}
        if message_id:
            try:
                return self.call("editMessageText", chat_id=chat, message_id=message_id, text=text[:4000], parse_mode="HTML",
                                 disable_web_page_preview="true", reply_markup=markup)
            except RuntimeError as ex:
                if "not modified" in str(ex):
                    return None
        return self.call("sendMessage", chat_id=chat, text=text[:4000], parse_mode="HTML", disable_web_page_preview="true",
                         reply_markup=markup)

    def chart_png(self, sid, metric, hours):
        from .chart import line_chart
        rows = self._history(sid, hours)
        names = {s["id"]: s["name"] for s in self.servers()}
        t1 = time.time()
        t0 = t1 - hours * 3600
        span = "{}h".format(hours) if hours < 48 else "{}d".format(hours // 24)
        if metric == "net":
            series = [("RX", [(r["ts"], (r.get("net_rx") or 0) / 1048576) for r in rows]),
                      ("TX", [(r["ts"], (r.get("net_tx") or 0) / 1048576) for r in rows])]
            return line_chart("{} - network MB/s - last {}".format(names.get(sid, ""), span), series, t0, t1, unit=""), names.get(sid, "")
        lbl = {"cpu": "CPU", "mem": "RAM", "disk": "DISK"}[metric]
        series = [(lbl, [(r["ts"], r.get(metric)) for r in rows])]
        return line_chart("{} - {} - last {}".format(names.get(sid, ""), lbl, span), series, t0, t1, ymax=100), names.get(sid, "")

    def send_chart(self, chat, sid, metric, hours):
        png, name = self.chart_png(sid, metric, hours)
        self.send_photo(chat, png, "📈 {} · {}".format(e(name), metric.upper()),
                        [[{"text": "📈 Another chart", "callback_data": "m:charts:{}:{}:{}".format(sid, metric, hours)},
                          {"text": "⬅ Menu", "callback_data": "m:home"}]])

    # ================= polling (commands + button callbacks) =================
    def loop(self):
        offset = None
        commands_set = False
        while True:
            if not self._cfg()["telegram_token"]:
                self.status.update(state="idle")
                time.sleep(15)
                continue
            if not commands_set:
                try:
                    self.call("setMyCommands", commands=[{"command": "menu", "description": "Main menu"},
                                                         {"command": "status", "description": "All servers at a glance"},
                                                         {"command": "problems", "description": "Open problems"},
                                                         {"command": "id", "description": "Show this chat's id"}])
                    commands_set = True
                except Exception:
                    pass
            try:
                ups = self.call("getUpdates", _timeout=65, offset=offset, timeout=50,
                                allowed_updates=["message", "callback_query"]) or []
            except Exception as ex:
                self.status.update(state="error", error=str(ex)[:300])
                time.sleep(20)
                continue
            self.ok()
            for u in ups:
                offset = u["update_id"] + 1
                try:
                    self._handle(u)
                except Exception as ex:
                    log.warning("telegram update failed: %s", ex)

    def _inbox_action(self, act, aid, who):
        """Buttons on an Inbox entry (the entry may come from another server: then it runs there)."""
        core = self.core
        r = core.db.query("SELECT * FROM alerts WHERE id=?", (aid,))
        if not r:
            return "entry not found (deleted by retention?)"
        r = r[0]
        meta = json.loads(r["meta"]) if r.get("meta") else {}
        user = {"username": "telegram:" + who, "role": "admin", "perms": [], "_elevated": True}
        node = core.nodes.get(r["node_id"]) if (core.nodes and r.get("node_id")) else None
        if r.get("node_id") and not node:
            return "that server was removed"
        if act == "ack":
            core.ack_alerts([aid], by="telegram:" + who)
            if node and r.get("ref"):
                core.nodes.json(node, "POST", "/api/inbox/ack", {"ids": [int(r["ref"])]}, user)
            return "Acknowledged ✓"
        if node and r.get("ref"):
            path = {"an": "/api/inbox/{}/analyze", "lt": "/api/inbox/{}/trust", "lb": "/api/inbox/{}/block"}[act]
            core.nodes.json(node, "POST", path.format(int(r["ref"])), {}, dict(user, elevated=True))
            if act != "an":
                core.ack_alerts([aid], by="telegram:" + who)
            return {"an": "AI is analyzing — the report follows here", "lt": "IP trusted ✓", "lb": "IP blocked ⛔"}[act]
        if act == "an":
            iid = core.issue_for_alert(aid)
            core.ai.request_issue(iid, "manual", "telegram:" + who)
            return "AI is analyzing — the report follows here"
        ip = meta.get("ip")
        if not ip:
            return "no IP address in this entry"
        if act == "lt":
            core.trust_network(ip)
            core.ack_alerts([aid], by="telegram:" + who)
            return "{} trusted ✓ (Settings → Logins)".format(ip)
        from . import sysadmin
        sysadmin.block_ip(core, ip)
        core.ack_alerts([aid], by="telegram:" + who)
        core.add_event(time.time(), "didban", "Security", "warning", "IP {} blocked via Telegram by {}".format(ip, who))
        return "{} blocked ⛔".format(ip)

    def _answer(self, cq, text="", alert=False):
        try:
            self.call("answerCallbackQuery", callback_query_id=cq["id"], text=str(text)[:190], show_alert=alert)
        except Exception:
            pass

    def handle_callback(self, chat, mid, who, data, cq=None, is_photo=False):
        """One button press from an allowed chat. Returns nothing; replies via Telegram."""
        core = self.core
        cq = cq or {"id": "0"}
        parts = data.split(":")
        if parts[0] == "m":                                   # menu navigation: edit the same message
            self._answer(cq)
            return self.show(chat, ":".join(parts[1:]), None if is_photo else mid)
        if parts[0] == "chart":
            self._answer(cq, "Drawing the chart…")
            try:
                self.send_chart(chat, int(parts[1]), parts[2], int(parts[3]))
            except Exception as ex:
                self.call("sendMessage", chat_id=chat, text="Chart failed: {}".format(ex))
            return
        if parts[0] == "pf":
            p = self.prefs(chat)
            if parts[1] == "quiet":
                p["quiet"] = not p["quiet"]
            elif parts[1] == "mute":
                p["mute_until"] = 0 if p["mute_until"] > time.time() else time.time() + 3600
            else:
                p["off"] = [c for c in p["off"] if c != parts[1]] if parts[1] in p["off"] else p["off"] + [parts[1]]
            self.set_prefs(chat, p)
            self._answer(cq, "Saved")
            return self.show(chat, "notif", mid)
        if parts[0] == "sil":
            sid, minutes = parts[1], int(parts[2])
            sil = self._silenced()
            if minutes:
                sil[sid] = time.time() + minutes * 60
            else:
                sil.pop(sid, None)
            core.db.kv_set("silenced", sil)
            core.audit_ui("telegram:" + who, "telegram", "silence_server", "{} {}min".format(sid, minutes))
            self._answer(cq, "Silenced for 1 hour (still recorded in the Inbox)" if minutes else "Notifications back on")
            return self.show(chat, "srv:{}".format(sid), mid)
        if parts[0] == "rs":
            sid, name = int(parts[1]), ":".join(parts[2:])
            try:
                if sid:
                    self._node_api(sid, "POST", "/api/docker/{}/restart".format(urllib.parse.quote(name)), {}, who)
                else:
                    core.docker.control(name, "restart")
                core.audit_ui("telegram:" + who, "telegram", "docker_restart", "{} {}".format(sid, name))
                self._answer(cq, "{} restarted ✓".format(name))
            except Exception as ex:
                self._answer(cq, "Failed: {}".format(ex), True)
            return self.show(chat, "dk:{}".format(sid), mid)
        if parts[0] == "aiauto":
            core.update_settings({"ai": {"auto_analyze": not core.settings()["ai"]["auto_analyze"]}})
            core.audit_ui("telegram:" + who, "telegram", "ai_auto_analyze", str(core.settings()["ai"]["auto_analyze"]))
            self._answer(cq, "Saved")
            return self.show(chat, "ai", mid)
        if parts[0] == "ackall":
            n = core.ack_alerts(by="telegram:" + who, where=("severity IN ('warning','error','critical')", []))
            self._answer(cq, "{} marked as read".format(n))
            return self.show(chat, "probs", mid)
        if parts == ["noop"]:
            return self._answer(cq)
        if len(parts) == 2 and parts[0] in ("ack", "an", "lt", "lb"):   # buttons on notifications
            try:
                res = self._inbox_action(parts[0], int(parts[1]), who)
            except Exception as ex:
                res = "Failed: {}".format(ex)
            core.audit_ui("telegram:" + who, "telegram", "inbox_" + parts[0], parts[1])
            self._answer(cq, res, parts[0] == "lb")
            if mid and not str(res).startswith("Failed"):
                try:                                      # show the outcome under the message, drop the buttons
                    self.call("editMessageReplyMarkup", chat_id=chat, message_id=mid,
                              reply_markup={"inline_keyboard": [[{"text": str(res)[:60] + " · " + who, "callback_data": "noop"}]]})
                except Exception:
                    pass
            return
        if len(parts) == 4 and parts[0] == "nact" and core.nodes:
            approve = parts[3] == "y"
            node = core.nodes.get(int(parts[1]))
            try:
                if not node:
                    raise ValueError("server was removed")
                core.nodes.json(node, "POST", "/api/ai/actions/{}/{}".format(int(parts[2]), "approve" if approve else "reject"),
                                {}, {"username": "telegram:" + who, "role": "admin", "perms": []})
                res = "Approved, running…" if approve else "Rejected"
            except Exception as ex:
                res = str(ex)
            core.audit_ui("telegram:" + who, "telegram", "ai_action_" + ("approve" if approve else "reject"),
                          "node {} action {}".format(parts[1], parts[2]))
            self._answer(cq, res)
            self.send("{} · action #{}: {} (by {})".format(e(node["name"] if node else "?"), parts[2], e(res), e(who)))
            return
        if len(parts) == 2 and parts[0] == "fix" and core.ai:
            try:
                core.ai.request_fix(int(parts[1]), "telegram:" + who)
                res = "Fixing… the report follows here"
            except ValueError as ex:
                res = str(ex)
            core.audit_ui("telegram:" + who, "telegram", "ai_fix", parts[1])
            return self._answer(cq, res)
        if len(parts) == 3 and parts[0] == "act" and core.ai:
            try:
                r = core.ai.decide(int(parts[1]), parts[2] == "y", "telegram:" + who)
                res = "Approved, running…" if r["status"] == "running" else "Rejected"
            except ValueError as ex:
                res = str(ex)
            core.audit_ui("telegram:" + who, "telegram", "ai_action_" + ("approve" if parts[2] == "y" else "reject"), parts[1])
            self._answer(cq, res)
            self.send("Action #{}: {} (by {})".format(parts[1], e(res), e(who)))

    def _handle(self, u):
        core = self.core
        allowed = self.chats()
        if "callback_query" in u:
            cq = u["callback_query"]
            msg = cq.get("message") or {}
            chat = str(msg.get("chat", {}).get("id"))
            who = cq.get("from", {}).get("username") or str(cq.get("from", {}).get("id"))
            if chat not in allowed:
                return self._answer(cq, "Not authorized")
            return self.handle_callback(chat, msg.get("message_id"), who, cq.get("data") or "", cq, bool(msg.get("photo")))
        m = u.get("message") or {}
        chat = str(m.get("chat", {}).get("id"))
        text = (m.get("text") or "").strip()
        if text.startswith("/id"):
            self.call("sendMessage", chat_id=chat, text="Your chat id: {}".format(chat))
            return
        if chat not in allowed:
            return
        cmd = text.split()[0].split("@")[0] if text else ""
        if cmd in ("/start", "/menu", "/help"):
            self.show(chat, "home")
        elif cmd == "/status":
            self.show(chat, "status")
        elif cmd in ("/problems", "/issues"):
            self.show(chat, "probs")
        elif cmd == "/analyze":
            try:
                iid = int(text.split()[1])
                rid = core.ai.request_issue(iid, "manual", "telegram")
                self.call("sendMessage", chat_id=chat, text="Analyzing issue #{} (run {})…".format(iid, rid))
            except Exception as ex:
                self.call("sendMessage", chat_id=chat, text="Usage: /analyze <issue id>  ({})".format(ex))
        elif cmd == "/pending":
            rows = core.db.query("SELECT * FROM ai_actions WHERE status='pending' ORDER BY ts DESC LIMIT 10")
            from .ai.actions import label
            for a in rows:
                self.call("sendMessage", chat_id=chat, parse_mode="HTML",
                          text="#{} <code>{}</code> [{} risk]\n{}".format(a["id"], e(label(a["type"], json.loads(a["params"]))),
                                                                     a["risk"], e(a["reason"] or "")[:500]),
                          reply_markup={"inline_keyboard": [[{"text": "✅ Approve", "callback_data": "act:{}:y".format(a["id"])},
                                                             {"text": "✖️ Reject", "callback_data": "act:{}:n".format(a["id"])}]]})
            if not rows:
                self.call("sendMessage", chat_id=chat, text="No pending actions")
        else:
            self.show(chat, "home")
