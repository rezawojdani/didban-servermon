"""Notification routing: which kind of Inbox entry goes to which channel (Telegram, Mattermost, webhook),
plus the daily summary. Settings → Notifications holds the table; the Inbox always gets everything."""
from __future__ import annotations

import json
import logging
import time
import urllib.request

log = logging.getLogger("didban.notify")

CHANNELS = ("telegram", "mattermost", "webhook")
# category -> label (UI) ; the routing table in the settings uses these keys
CATEGORIES = {
    "down": "Server down / back up",
    "critical": "Critical problems",
    "error": "Errors",
    "warning": "Warnings",
    "login_new": "SSH login — new IP / root / outside trusted networks",
    "login_routine": "SSH login — routine",
    "ai": "AI reports and fixes waiting for approval",
    "daily": "Daily summary",
}
DEFAULT_ROUTING = {
    "down": {"telegram": True, "mattermost": True, "webhook": True},
    "critical": {"telegram": True, "mattermost": True, "webhook": True},
    "error": {"telegram": True, "mattermost": True, "webhook": True},
    "warning": {"telegram": False, "mattermost": False, "webhook": False},
    "login_new": {"telegram": True, "mattermost": True, "webhook": False},
    "login_routine": {"telegram": False, "mattermost": False, "webhook": False},
    "ai": {"telegram": True, "mattermost": False, "webhook": False},
    "daily": {"telegram": True, "mattermost": True, "webhook": False},
}
ICON = {"info": "ℹ️", "warning": "⚠️", "error": "❌", "critical": "🚨"}


def category(kind, severity, meta=None):
    if kind == "server":
        return "down"
    if kind == "login":
        return "login_new" if severity != "info" else "login_routine"
    if kind == "ai":
        return "ai"
    return severity if severity in ("critical", "error", "warning") else None


def wants(settings, cat, channel=None):
    """True if this category goes to `channel` (or to any channel when channel is None)."""
    if not cat:
        return False
    row = (settings.get("routing") or {}).get(cat) or DEFAULT_ROUTING.get(cat, {})
    return bool(row.get(channel)) if channel else any(row.values())


def _post(url, payload, timeout=10, proxy=""):
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy})) if proxy \
        else urllib.request.build_opener()
    with opener.open(req, timeout=timeout) as r:
        return r.read()


def mattermost(core, text):
    """Mattermost incoming webhook (notifications only: no buttons, nothing needs to reach Didban)."""
    c = core.settings()["mattermost"]
    if not (c["enabled"] and c["webhook_url"]):
        return False
    payload = {"text": text, "username": c["username"] or core.app_name}
    if c["channel"]:
        payload["channel"] = c["channel"]
    _post(c["webhook_url"], payload, proxy=c.get("proxy") or "")
    return True


def send(core, severity, source, title, detail=None, buttons=None, alert_id=None, kind=None, meta=None):
    """Deliver one Inbox entry to every channel its category is routed to."""
    s = core.settings()
    cat = category(kind, severity, meta)
    host = source.split("/")[0] if "/" in source else core.hostname
    if wants(s, cat, "webhook") and s["alerts"]["webhook_url"]:
        text = "[{}] {} · {} | {}: {}".format(severity.upper(), core.app_name, host, source, title)
        try:
            _post(s["alerts"]["webhook_url"], {"text": text, "content": text, "severity": severity, "source": source,
                                               "message": title, "detail": detail, "host": host, "kind": kind, "ts": time.time()})
        except Exception as e:
            log.warning("webhook failed: %s", e)
    if wants(s, cat, "mattermost"):
        md = "{} **{}**  \n_{} · {}_".format(ICON.get(severity, ""), title, host, source)
        if detail and detail != title:
            md += "\n```\n{}\n```".format(detail[:1500])
        try:
            mattermost(core, md)
        except Exception as e:
            log.warning("mattermost failed: %s", e)
    if wants(s, cat, "telegram") and core.notifier:
        try:
            core.notifier(severity, source, title, detail=detail, buttons=buttons, alert_id=alert_id, category=cat)
        except Exception as e:
            log.warning("telegram failed: %s", e)


def summary_text(core, markdown=False):
    """Fleet summary for the daily message (and the Telegram 'Status' button)."""
    b = (lambda t: "**{}**".format(t)) if markdown else (lambda t: "<b>{}</b>".format(t))
    rows = []
    servers = [{"name": core.hostname, "online": True, "live": _local_summary(core)}]
    if core.nodes:
        servers += [{"name": n["name"], "online": n.get("online"), "live": n.get("live") or {}} for n in core.nodes.public_list(False)]
    for n in servers:
        l = n["live"] or {}
        if n["online"] is False:
            rows.append("⚫ {}  offline".format(b(n["name"])))
            continue
        bad = max([v for v in (l.get("cpu"), l.get("mem"), l.get("disk")) if v is not None] or [0])
        dot = "🔴" if bad >= 90 else "🟡" if bad >= 75 else "🟢"
        rows.append("{} {}  CPU {} · RAM {} · Disk {}".format(dot, b(n["name"]), _r(l.get("cpu")), _r(l.get("mem")), _r(l.get("disk"))))
    since = time.time() - 86400
    new = core.db.scalar("SELECT COUNT(*) FROM alerts WHERE ts >= ? AND severity IN ('error','critical')", (since,)) or 0
    unread = core.unacked_count()
    logins = core.db.scalar("SELECT COUNT(*) FROM alerts WHERE ts >= ? AND kind='login'", (since,)) or 0
    head = "☀️ {} · {} server{}".format(b(core.app_name), len(servers), "s" if len(servers) > 1 else "")
    tail = "Last 24h: {} error/critical · {} logins · {} unread in the Inbox".format(new, logins, unread)
    return "\n".join([head, ""] + rows + ["", tail])


def _r(v):
    return "–" if v is None else "{}%".format(int(round(v)))


def _local_summary(core):
    m = core.live or {}
    disks = m.get("disks") or []
    root = next((d for d in disks if d.get("mount") == "/"), disks[0] if disks else {})
    return {"cpu": (m.get("cpu") or {}).get("percent"), "mem": (m.get("mem") or {}).get("percent"), "disk": root.get("percent")}


class Digest:
    """Sends the daily summary once a day at Settings → Notifications → daily summary hour (local time)."""

    def __init__(self, core):
        self.core = core

    def tick(self):
        s = self.core.settings()
        hour = s["notifications"]["daily_hour"]
        lt = time.localtime()
        today = time.strftime("%Y-%m-%d", lt)
        if hour < 0 or lt.tm_hour != hour or self.core.db.kv_get("digest_day") == today or self.core.agent_mode:
            return
        self.core.db.kv_set("digest_day", today)
        self.send()

    def send(self):
        core, s = self.core, self.core.settings()
        if wants(s, "daily", "telegram") and core.telegram:
            core.telegram.digest(summary_text(core))
        if wants(s, "daily", "mattermost"):
            try:
                mattermost(core, summary_text(core, markdown=True))
            except Exception as e:
                log.warning("mattermost digest failed: %s", e)
