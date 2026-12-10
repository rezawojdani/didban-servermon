"""Telegram bot: alerts to admins, AI analysis reports with Approve/Reject buttons, /status /issues commands.

Only chats listed in Settings → Alerts → Telegram chat id (comma separated) or set on an admin user
are accepted; every other chat is ignored.
"""
from __future__ import annotations

import html
import json
import logging
import time
import urllib.parse
import urllib.request

from .core import Worker

log = logging.getLogger("didban.telegram")
ICON = {"info": "ℹ️", "warning": "⚠️", "error": "❌", "critical": "🚨"}


class TelegramBot(Worker):
    name = "telegram"

    def __init__(self, core):
        super().__init__(core)
        core.telegram = self
        core.notifier = self.alert

    # ---------- transport ----------
    def _cfg(self):
        return self.core.settings()["alerts"]

    def _opener(self):
        proxy = self._cfg()["telegram_proxy"]
        if proxy:
            return urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
        return urllib.request.build_opener()

    def call(self, method, _timeout=20, **params):
        token = self._cfg()["telegram_token"]
        if not token:
            return None
        data = urllib.parse.urlencode({k: (json.dumps(v) if isinstance(v, (dict, list)) else v)
                                       for k, v in params.items() if v is not None}).encode()
        with self._opener().open("https://api.telegram.org/bot{}/{}".format(token, method), data=data, timeout=_timeout) as r:
            res = json.loads(r.read())
        if not res.get("ok"):
            raise RuntimeError(res.get("description"))
        return res.get("result")

    def chats(self):
        ids = {c.strip() for c in str(self._cfg()["telegram_chat_id"]).split(",") if c.strip()}
        for r in self.core.db.query("SELECT telegram_chat FROM users WHERE role='admin' AND disabled=0 AND telegram_chat IS NOT NULL"):
            ids.add(str(r["telegram_chat"]))
        return ids

    def send(self, text, buttons=None):
        if not self._cfg()["telegram_token"]:
            return
        markup = {"inline_keyboard": buttons} if buttons else None
        for chat in self.chats():
            try:
                self.call("sendMessage", chat_id=chat, text=text[:4000], parse_mode="HTML",
                          disable_web_page_preview="true", reply_markup=markup)
            except Exception as e:
                log.warning("telegram send to %s failed: %s", chat, e)
                self.status["warning"] = str(e)[:200]

    # ---------- messages ----------
    def alert(self, severity, source, message, detail=None, buttons=None, alert_id=None):
        """One Inbox entry. Buttons act on it directly: acknowledge, ask the AI, and for logins trust / block the IP."""
        icon = "🔐" if buttons == "login" else ICON.get(severity, "")
        text = "{} <b>{}</b>\n<i>{} · {}</i>".format(icon, html.escape(message[:300]), html.escape(self.core.hostname),
                                                    html.escape(source))
        if detail and detail != message:
            text += "\n" + html.escape(detail[:1200])
        kb = None
        if alert_id:
            row = [{"text": "✓ Acknowledge", "callback_data": "ack:{}".format(alert_id)}]
            if self.core.ai and self.core.ai.configured() and buttons != "login":
                row.append({"text": "🤖 Analyze", "callback_data": "an:{}".format(alert_id)})
            kb = [row]
            if buttons == "login":
                kb.insert(0, [{"text": "👍 It was me — trust IP", "callback_data": "lt:{}".format(alert_id)},
                              {"text": "⛔ Not me — block IP", "callback_data": "lb:{}".format(alert_id)}])
        self.send(text, kb)

    def _inbox_action(self, act, aid, who):
        """Telegram buttons on an Inbox entry (the entry may come from another server: then it runs there)."""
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

    def analysis(self, rid, issue_id, r, action_ids):
        core = self.core
        title = ""
        if issue_id:
            t = core.db.query("SELECT title FROM issues WHERE id=?", (issue_id,))
            title = t[0]["title"] if t else ""
        lines = ["🤖 <b>AI analysis</b> · {} · {}".format(html.escape(core.app_name), html.escape(core.hostname))]
        if title:
            lines.append("<b>{}</b>".format(html.escape(title[:200])))
        lines += ["{} <i>{}</i> · confidence: {}".format(ICON.get(r["severity"], ""), html.escape(r["category"]), html.escape(r["confidence"])),
                  "", "📝 " + html.escape(r["summary"][:800]),
                  "", "🔍 <b>Cause:</b> " + html.escape(r["root_cause"][:900]),
                  "", "🛠 <b>Fix:</b> " + html.escape(r["solution"][:1200])]
        buttons = []
        for aid in action_ids:
            a = core.db.query("SELECT * FROM ai_actions WHERE id=?", (aid,))[0]
            from .ai.actions import label
            lbl = label(a["type"], json.loads(a["params"] or "{}"))
            state = {"pending": "⏳ needs approval", "executed": "✅ auto-executed", "failed": "❌ auto-fix failed",
                     "invalid": "⛔ not executable", "running": "⚙️ running"}.get(a["status"], a["status"])
            lines.append("\n▶️ <code>{}</code> [{} risk] — {}".format(html.escape(lbl), a["risk"], state))
            if a["status"] == "pending":
                buttons.append([{"text": "✅ Approve #{}".format(aid), "callback_data": "act:{}:y".format(aid)},
                                {"text": "✖️ Reject #{}".format(aid), "callback_data": "act:{}:n".format(aid)}])
        if issue_id:
            buttons.append([{"text": "🛠 Fix with AI (apply + verify)", "callback_data": "fix:{}".format(issue_id)}])
        self.send("\n".join(lines), buttons or None)

    def fix_report(self, issue_id, title, r, by):
        icon = {"fixed": "✅", "already_ok": "✅", "partially_fixed": "⚠️"}.get(r["status"], "❌")
        lines = ["{} <b>Fix with AI: {}</b> · {}".format(icon, html.escape(r["status"].replace("_", " ")), html.escape(self.core.hostname)),
                 "#{} {}".format(issue_id, html.escape(title[:200])), "", html.escape(r["summary"][:600])]
        if r.get("done"):
            lines += ["", "🛠 " + html.escape(r["done"][:900])]
        if r.get("manual_steps"):
            lines += ["", "👉 <b>Manual:</b>\n" + html.escape(r["manual_steps"][:900])]
        lines.append("\n(by {})".format(html.escape(str(by))))
        self.send("\n".join(lines))

    def node_action(self, node, a):
        """An AI fix waiting for approval on another server (relayed by the hub)."""
        self.send("🖥 <b>{}</b> · 🤖 fix waiting for approval\n#{} <code>{}</code> [{} risk]\n{}".format(
            html.escape(node["name"]), a["id"], html.escape(a.get("label") or a["type"]), html.escape(a["risk"]),
            html.escape((a.get("reason") or "")[:600])),
            [[{"text": "✅ Approve", "callback_data": "nact:{}:{}:y".format(node["id"], a["id"])},
              {"text": "✖️ Reject", "callback_data": "nact:{}:{}:n".format(node["id"], a["id"])}]])

    def action_result(self, aid, lbl, status, out, by):
        self.send("{} Action #{} <b>{}</b> (by {})\n<code>{}</code>\n<pre>{}</pre>".format(
            "✅" if status == "executed" else "❌", aid, html.escape(status), html.escape(str(by)),
            html.escape(lbl), html.escape((out or "")[-1500:])))

    # ---------- polling (commands + button callbacks) ----------
    def loop(self):
        offset = None
        while True:
            if not self._cfg()["telegram_token"]:
                self.status.update(state="idle")
                time.sleep(15)
                continue
            try:
                ups = self.call("getUpdates", _timeout=65, offset=offset, timeout=50,
                                allowed_updates=["message", "callback_query"]) or []
            except Exception as e:
                self.status.update(state="error", error=str(e)[:300])
                time.sleep(20)
                continue
            self.ok()
            for u in ups:
                offset = u["update_id"] + 1
                try:
                    self._handle(u)
                except Exception as e:
                    log.warning("telegram update failed: %s", e)

    def _handle(self, u):
        core = self.core
        allowed = self.chats()
        if "callback_query" in u:
            cq = u["callback_query"]
            chat = str(cq.get("message", {}).get("chat", {}).get("id"))
            who = cq.get("from", {}).get("username") or str(cq.get("from", {}).get("id"))
            if chat not in allowed:
                self.call("answerCallbackQuery", callback_query_id=cq["id"], text="Not authorized")
                return
            parts = (cq.get("data") or "").split(":")
            if len(parts) == 2 and parts[0] in ("ack", "an", "lt", "lb"):
                try:
                    msg = self._inbox_action(parts[0], int(parts[1]), who)
                except Exception as e:
                    msg = "Failed: {}".format(e)
                core.audit_ui("telegram:" + who, "telegram", "inbox_" + parts[0], parts[1])
                self.call("answerCallbackQuery", callback_query_id=cq["id"], text=str(msg)[:190], show_alert=parts[0] == "lb")
                m = cq.get("message") or {}
                if m.get("message_id") and not str(msg).startswith("Failed"):
                    try:                                  # show the outcome under the message, drop the buttons
                        self.call("editMessageReplyMarkup", chat_id=m["chat"]["id"], message_id=m["message_id"],
                                  reply_markup={"inline_keyboard": [[{"text": str(msg)[:60] + " · " + who, "callback_data": "noop"}]]})
                    except Exception:
                        pass
                return
            if parts == ["noop"]:
                self.call("answerCallbackQuery", callback_query_id=cq["id"])
                return
            if len(parts) == 4 and parts[0] == "nact" and core.nodes:
                approve = parts[3] == "y"
                node = core.nodes.get(int(parts[1]))
                try:
                    if not node:
                        raise ValueError("server was removed")
                    core.nodes.json(node, "POST", "/api/ai/actions/{}/{}".format(int(parts[2]), "approve" if approve else "reject"),
                                    {}, {"username": "telegram:" + who, "role": "admin", "perms": []})
                    msg = "Approved, running…" if approve else "Rejected"
                except Exception as e:
                    msg = str(e)
                core.audit_ui("telegram:" + who, "telegram", "ai_action_" + ("approve" if approve else "reject"),
                              "node {} action {}".format(parts[1], parts[2]))
                self.call("answerCallbackQuery", callback_query_id=cq["id"], text=msg[:190])
                self.send("{} · action #{}: {} (by {})".format(html.escape(node["name"] if node else "?"), parts[2],
                                                               html.escape(msg), html.escape(who)))
                return
            if len(parts) == 2 and parts[0] == "fix" and core.ai:
                try:
                    core.ai.request_fix(int(parts[1]), "telegram:" + who)
                    msg = "Fixing… the report follows here"
                except ValueError as e:
                    msg = str(e)
                core.audit_ui("telegram:" + who, "telegram", "ai_fix", parts[1])
                self.call("answerCallbackQuery", callback_query_id=cq["id"], text=msg[:190])
                return
            if len(parts) == 3 and parts[0] == "act" and core.ai:
                try:
                    r = core.ai.decide(int(parts[1]), parts[2] == "y", "telegram:" + who)
                    msg = "Approved, running…" if r["status"] == "running" else "Rejected"
                except ValueError as e:
                    msg = str(e)
                core.audit_ui("telegram:" + who, "telegram", "ai_action_" + ("approve" if parts[2] == "y" else "reject"), parts[1])
                self.call("answerCallbackQuery", callback_query_id=cq["id"], text=msg[:190])
                self.send("Action #{}: {} (by {})".format(parts[1], html.escape(msg), html.escape(who)))
            return
        m = u.get("message") or {}
        chat = str(m.get("chat", {}).get("id"))
        text = (m.get("text") or "").strip()
        if text.startswith("/id"):
            self.call("sendMessage", chat_id=chat, text="Your chat id: {}".format(chat))
            return
        if chat not in allowed:
            return
        if text.startswith("/status"):
            lv = core.live or {}
            disks = ", ".join("{} {}%".format(d["mount"], d["percent"]) for d in lv.get("disks", [])[:4])
            dk = core.docker_live.get("containers", [])
            self.call("sendMessage", chat_id=chat, parse_mode="HTML", text=(
                "🖥 <b>{}</b>\nCPU {}% · RAM {}% · load {}\nDisk: {}\nTemp: {}\nContainers: {} running / {} total\nOpen issues: {}").format(
                html.escape(core.app_name + " · " + core.hostname), (lv.get("cpu") or {}).get("percent"), (lv.get("mem") or {}).get("percent"),
                " ".join("{:.2f}".format(x) for x in (lv.get("cpu") or {}).get("load", [])), disks,
                lv.get("temp_max"), sum(1 for c in dk if c["state"] == "running"), len(dk),
                core.db.scalar("SELECT COUNT(*) FROM issues WHERE status IN ('open','analyzing','analyzed')")))
        elif text.startswith("/issues"):
            rows = core.db.query("SELECT id, severity, title, count FROM issues WHERE status IN ('open','analyzing','analyzed') "
                                 "ORDER BY last_seen DESC LIMIT 10")
            self.call("sendMessage", chat_id=chat, parse_mode="HTML", text="\n".join(
                "{} #{} {} (x{})".format(ICON.get(r["severity"], ""), r["id"], html.escape(r["title"][:120]), r["count"]) for r in rows)
                or "No open issues 🎉")
        elif text.startswith("/analyze"):
            try:
                iid = int(text.split()[1])
                rid = core.ai.request_issue(iid, "manual", "telegram")
                self.call("sendMessage", chat_id=chat, text="Analyzing issue #{} (run {})…".format(iid, rid))
            except Exception as e:
                self.call("sendMessage", chat_id=chat, text="Usage: /analyze <issue id>  ({})".format(e))
        elif text.startswith("/pending"):
            rows = core.db.query("SELECT * FROM ai_actions WHERE status='pending' ORDER BY ts DESC LIMIT 10")
            from .ai.actions import label
            for a in rows:
                self.call("sendMessage", chat_id=chat, parse_mode="HTML",
                          text="#{} <code>{}</code> [{} risk]\n{}".format(a["id"], html.escape(label(a["type"], json.loads(a["params"]))),
                                                                     a["risk"], html.escape(a["reason"] or "")[:500]),
                          reply_markup={"inline_keyboard": [[{"text": "✅ Approve", "callback_data": "act:{}:y".format(a["id"])},
                                                             {"text": "✖️ Reject", "callback_data": "act:{}:n".format(a["id"])}]]})
            if not rows:
                self.call("sendMessage", chat_id=chat, text="No pending actions")
        else:
            self.call("sendMessage", chat_id=chat, text="/status /issues /pending /analyze <id> /id")
