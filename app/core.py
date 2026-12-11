"""Shared state: config, DB, editable settings, alerts, worker base class."""
from __future__ import annotations

import copy
import hashlib
import json
import logging
import os
import re
import socket
import threading
import time
import traceback
import urllib.request

from .db import DB
from .notify import DEFAULT_ROUTING as _ROUTING

log = logging.getLogger("didban")

def _config_path():
    """DIDBAN_CONFIG env (set by the systemd unit), else the path saved by install.sh, else the default."""
    for env in ("DIDBAN_CONFIG", "SERVERMON_CONFIG"):          # SERVERMON_*: installs from before the rename
        if os.environ.get(env):
            return os.environ[env]
    for loc, key in (("/etc/default/didban", "DIDBAN_CONF="), ("/etc/default/servermon", "SERVERMON_CONF=")):
        try:
            with open(loc) as f:
                for line in f:
                    if line.startswith(key):
                        return line.split("=", 1)[1].strip()
        except OSError:
            pass
    return "/etc/didban/config.json"


CONFIG_PATH = _config_path()

BOOTSTRAP_DEFAULTS = {
    "host": "0.0.0.0",
    "port": 8080,
    "db_path": "/var/lib/didban/didban.db",
    "username": "admin",
    "password_hash": "",
    "tls_cert": "",
    "tls_key": "",
}

# Everything here is editable from the web UI (Settings tab) and stored in the DB.
DEFAULT_SETTINGS = {
    "general": {"app_name": "Didban ServerMon"},
    "retention_days": {
        "events": 180,
        "audit": 365,
        "sessions": 365,
        "net_events": 180,
        "metrics": 30,
        "gpu_metrics": 30,
        "alerts": 180,
        "backups": 365,
        "issues": 365,
        "ai_runs": 365,
        "ai_actions": 365,
        "ui_audit": 365,
    },
    "metrics": {"live_interval": 2, "history_interval": 60},
    "thresholds": {"cpu": 90, "mem": 90, "disk": 90, "temp": 85, "gpu_temp": 85, "gpu_mem": 95, "sustain_samples": 5},
    "logs": {
        "backfill_hours": 24,
        "bruteforce_threshold": 5,
        "bruteforce_window": 300,
        "ignore_patterns": [
            r"Session \d+ of [Uu]ser",
            r"user@\d+\.service",
            r"user-runtime-dir@",
            r"session-\d+\.scope",
            r"sysstat-collect",
            r"phpsessionclean",
        ],
    },
    "audit": {
        "ignore_patterns": [
            r"update-motd",
            r"^run-parts ",
            r"landscape-sysinfo",
            r"command-not-found",
            r"^(/usr/bin/)?lesspipe",
            r"^(/usr/bin/)?dircolors",
        ]
    },
    "network": {
        "interval": 5,
        "log_outbound": True,
        "new_conn_dedupe_minutes": 60,
        "traffic_alert_mbps": 100,
        "conn_per_ip_alert": 100,
        "syn_recv_alert": 50,
        "suspicious_ports": [23, 1337, 4444, 5555, 6667, 12345, 31337],
        "trusted_ips": [],
    },
    "backup": {
        "enabled": True,
        "sources": ["/etc"],
        "dest": "/var/backups/didban",
        "exclude": ["*.swp", "*.tmp", "*~", ".cache"],
        "debounce_seconds": 15,
        "max_wait_seconds": 300,
        "periodic_hours": 24,
        "keep_versions": 50,
        "keep_daily": 30,
    },
    "alerts": {
        "min_severity": "warning",
        "cooldown_seconds": 300,
        "webhook_url": "",
        "telegram_token": "",
        "telegram_chat_id": "",
        "telegram_proxy": "",
    },
    "mattermost": {
        "enabled": False,
        "webhook_url": "",                # Mattermost → Integrations → Incoming Webhooks
        "channel": "",                    # optional: override the webhook's channel
        "username": "",
        "proxy": "",
    },
    "notifications": {
        "daily_hour": 8,                  # daily summary at this local hour (-1 = off)
    },
    "routing": copy.deepcopy(_ROUTING),   # category -> {telegram, mattermost, webhook} (app/notify.py)
    "logins": {
        "enabled": True,                  # SSH/RDP/console logins appear in the Inbox
        "telegram": "new",                # off | new (new IP / root / outside trusted networks) | all
        "trusted_networks": [],           # IP or CIDR: logins from here are recorded quietly (no Telegram)
        "quiet_hours": "",                # e.g. "23-7": routine logins are not sent to Telegram at night
        "group_minutes": 30,              # repeated logins of the same user+IP are grouped into one entry
    },
    "security": {
        "session_hours": 12,
        "idle_minutes": 60,
        "require_2fa_admin": False,
        "allowed_networks": [],
    },
    "docker": {
        "enabled": True,
        "watch_logs": True,
        "log_error_pattern": r"\b(error|err|exception|fatal|panic|traceback|critical|crit|emerg|failed|failure|refused|denied|timed? ?out|oom|killed|unhealthy|segfault)\b",
        "log_ignore_pattern": r"level=(info|debug)|\b(INFO|DEBUG)\b|0 errors?|no errors?",
        "crashloop_restarts": 3,
    },
    "ai": {
        "enabled": False,
        "provider": "anthropic",          # anthropic | openai (any OpenAI-compatible API) | ollama
        "api_key": "",
        "base_url": "",                   # anthropic: optional relay; openai: required; ollama: default http://127.0.0.1:11434
        "model": "claude-opus-5-5",
        "request_timeout": 300,
        "max_run_minutes": 10,            # an analysis / fix is stopped after this (no endless token use)
        "effort": "medium",
        "refusal_fallback": True,
        "language": "en",
        "auto_analyze": False,           # analyze only when asked (saves tokens; turn on in Settings → AI)
        "auto_analyze_min_severity": "error",
        "max_runs_per_hour": 6,
        "max_diagnostics": 8,
        "redact_secrets": True,
        "mode": "approve",
        "auto_max_risk": "low",
        "auto_actions": ["restart_service", "reset_failed_service", "restart_container", "start_container",
                         "journal_vacuum", "apt_clean", "clean_tmp", "logrotate_force"],
        "allow_custom_commands": False,
    },
}

SECRET_FIELDS = [("ai", "api_key"), ("alerts", "telegram_token"), ("alerts", "webhook_url"), ("mattermost", "webhook_url")]
MASK = "••••••"

SEVERITY = {"info": 0, "warning": 1, "error": 2, "critical": 3}
# warning-level categories that still become an "issue" (problems/conflicts)
ISSUE_CATEGORIES = {"Conflict", "Resource", "Disk", "Crash", "Service Failed", "Docker", "Security", "Hardware"}
_NORM = [(re.compile(r"\b[0-9a-f]{12,64}\b"), "<id>"), (re.compile(r"\b\d{1,3}(\.\d{1,3}){3}(:\d+)?\b"), "<ip>"),
         (re.compile(r"/[\w./-]+"), "<path>"), (re.compile(r"\d+"), "#")]


# Inbox entry type by alert source
KIND_BY_SOURCE = {"access": "login", "network": "security", "nodes": "server", "docker": "docker", "backup": "system",
                  "disk": "hardware", "gpu": "hardware", "metrics": "resource", "logs": "system", "didban": "system",
                  "didban-ai": "ai"}


def ip_in(ip, nets):
    import ipaddress
    try:
        a = ipaddress.ip_address(str(ip).split("%")[0])
    except ValueError:
        return False
    for n in nets or []:
        try:
            if a in ipaddress.ip_network(str(n).strip(), strict=False):
                return True
        except ValueError:
            continue
    return False


def in_hours(spec, hour=None):
    """'23-7' -> True between 23:00 and 06:59 (local time). Empty -> False."""
    m = re.fullmatch(r"\s*(\d{1,2})\s*-\s*(\d{1,2})\s*", spec or "")
    if not m:
        return False
    a, b = int(m.group(1)) % 24, int(m.group(2)) % 24
    h = time.localtime().tm_hour if hour is None else hour
    return (a <= h < b) if a < b else (h >= a or h < b) if a != b else False


def fingerprint(source, category, title):
    t = title or ""
    for rx, rep in _NORM:
        t = rx.sub(rep, t)
    src = re.sub(r"\d+", "#", source or "")
    return hashlib.sha1("{}|{}|{}".format(src, category, t.lower()).encode()).hexdigest()[:20]


def deep_merge(base, override):
    out = copy.deepcopy(base)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def coerce_like(default, value):
    """Cast user-provided settings to the type of the default value."""
    if isinstance(default, dict):
        if not isinstance(value, dict):
            raise ValueError("expected object")
        return {k: coerce_like(default[k], value[k]) if k in value else copy.deepcopy(default[k]) for k in default}
    if isinstance(default, bool):
        if isinstance(value, str):
            return value.lower() in ("1", "true", "yes", "on")
        return bool(value)
    if isinstance(default, int):
        return int(float(value))
    if isinstance(default, float):
        return float(value)
    if isinstance(default, list):
        if isinstance(value, str):
            value = [x.strip() for x in value.replace("\n", ",").split(",") if x.strip()]
        if default and isinstance(default[0], int):
            return [int(x) for x in value]
        return [str(x) for x in value]
    return str(value)


class Core:
    def __init__(self):
        cfg = dict(BOOTSTRAP_DEFAULTS)
        if os.path.exists(CONFIG_PATH):
            with open(CONFIG_PATH) as f:
                cfg.update(json.load(f))
        self.cfg = cfg
        self.agent_mode = cfg.get("mode") == "agent"      # agent of a hub: no UI/users, alerts relayed by the hub
        self.nodes = None                                 # Hub (multi-node), only on the dashboard server
        self.db = DB(cfg["db_path"])
        self.hostname = socket.gethostname()
        self.live = {}          # metrics snapshot
        self.net_live = {}      # network snapshot
        self.workers = {}       # name -> Worker
        self.docker_live = {"available": False, "containers": []}
        self.procs_all = []     # full process list (metrics collector)
        self.gpu_live = {"available": False, "gpus": [], "processes": []}
        self.conn_by_pid = {}   # pid -> connection counts (network monitor)
        self.docker = None      # DockerMonitor
        self.ai = None          # AIAgent
        self.telegram = None    # TelegramBot
        self.audit_available = False
        self._settings_lock = threading.Lock()
        self._settings = deep_merge(DEFAULT_SETTINGS, self.db.kv_get("settings", {}))
        old = (self._settings.get("general") or {}).get("app_name") or ""
        if old == "ServerMon" or hashlib.sha256(old.encode()).hexdigest()[:16] == "b7647ab0f2bf3a8d":   # default names before the rename
            self._settings["general"]["app_name"] = DEFAULT_SETTINGS["general"]["app_name"]   # old default name
        self._listeners = []
        self._alert_last = {}
        self._alert_lock = threading.Lock()
        self._login_last = {}
        self._net_last = {}
        self._issue_listeners = []
        self.notifier = None        # set by telegram module: callable(severity, source, message, buttons)

    # ---------- settings ----------
    def settings(self):
        return self._settings

    @property
    def app_name(self):
        return (self._settings.get("general") or {}).get("app_name") or "Didban ServerMon"

    def settings_public(self):
        """Settings for the UI with secrets masked."""
        s = copy.deepcopy(self._settings)
        for sec, key in SECRET_FIELDS:
            v = s[sec][key]
            s[sec][key] = (MASK + v[-4:]) if v else ""
        return s

    def update_settings(self, new: dict):
        new = copy.deepcopy(new)
        for sec, key in SECRET_FIELDS:                       # masked value = keep the stored secret
            if isinstance(new.get(sec), dict) and str(new[sec].get(key, "")).startswith(MASK):
                new[sec].pop(key)
        merged = deep_merge(self._settings, new)
        clean = coerce_like(DEFAULT_SETTINGS, merged)
        for k, v in clean["retention_days"].items():
            if v < 1:
                raise ValueError("retention for {} must be >= 1 day".format(k))
        with self._settings_lock:
            self._settings = clean
            self.db.kv_set("settings", clean)
        for cb in self._listeners:
            try:
                cb(clean)
            except Exception:
                log.exception("settings listener failed")
        return clean

    def on_settings_change(self, cb):
        self._listeners.append(cb)

    # ---------- records ----------
    def add_event(self, ts, source, category, severity, title, message="", unit=None):
        fp = None
        if severity in ("error", "critical") or category in ISSUE_CATEGORIES:
            fp = fingerprint(source, category, title)
        rid = self.db.insert("events", {
            "ts": ts, "source": source, "category": category, "severity": severity,
            "title": title[:300], "message": (message or "")[:4000], "unit": unit, "fingerprint": fp,
        })
        if fp:
            self._upsert_issue(fp, ts, source, category, severity, title, message)
        return rid

    def append_event(self, rid, line):
        """Another line of the same burst: keep it with the event (and its issue sample), no new event / issue."""
        self.db.execute("UPDATE events SET message=substr(COALESCE(message,'') || char(10) || ?, -4000) WHERE id=?", (line[:500], rid))
        fp = self.db.scalar("SELECT fingerprint FROM events WHERE id=?", (rid,))
        if fp:
            self.db.execute("UPDATE issues SET sample=substr(COALESCE(sample,'') || char(10) || ?, -3000) WHERE fingerprint=?",
                            (line[:500], fp))

    def bump_event(self, rid):
        """Same event repeated: increase counters instead of inserting a new row."""
        self.db.execute("UPDATE events SET count=count+1 WHERE id=?", (rid,))
        fp = self.db.scalar("SELECT fingerprint FROM events WHERE id=?", (rid,))
        if fp:
            self.db.execute("UPDATE issues SET count=count+1, last_seen=? WHERE fingerprint=?", (time.time(), fp))

    def issue_for_alert(self, aid):
        """Inbox entry -> issue (so the AI can analyze / fix anything in the Inbox). Returns the issue id."""
        r = self.db.query("SELECT * FROM alerts WHERE id=?", (aid,))
        if not r:
            raise ValueError("not found")
        r = r[0]
        if r["issue_id"]:
            return r["issue_id"]
        cat = {"login": "Security", "security": "Security", "docker": "Docker", "resource": "Resource", "hardware": "Hardware",
               "server": "Service Failed"}.get(r["kind"] or "", "Other")
        title = r["title"] or r["message"]
        fp = fingerprint(r["source"], cat, title)
        iid = self._upsert_issue(fp, r["ts"], r["source"], cat, r["severity"] if r["severity"] != "info" else "warning",
                                 title, r["message"], emit=False)
        self.db.execute("UPDATE alerts SET issue_id=? WHERE id=?", (iid, aid))
        return iid

    def _upsert_issue(self, fp, ts, source, category, severity, title, message, emit=True):
        row = self.db.query("SELECT id, status, severity FROM issues WHERE fingerprint=?", (fp,))
        sample = ((message or title) or "")[:3000]
        if row:
            r = row[0]
            sev = severity if SEVERITY.get(severity, 0) > SEVERITY.get(r["severity"], 0) else r["severity"]
            reopened = r["status"] in ("fixed",)
            self.db.execute("UPDATE issues SET last_seen=MAX(last_seen, ?), count=count+1, sample=?, severity=?, "
                            "status=CASE WHEN status='fixed' THEN 'open' ELSE status END WHERE id=?",
                            (ts, sample, sev, r["id"]))
            if reopened and emit:
                self._emit_issue(r["id"], "reopened")
            return r["id"]
        iid = self.db.insert("issues", {"fingerprint": fp, "title": title[:300], "category": category,
                                        "severity": severity, "source": source, "first_seen": ts, "last_seen": ts,
                                        "count": 1, "status": "open", "sample": sample})
        if emit and time.time() - ts < 900:                  # not for old backfilled logs
            self._emit_issue(iid, "new")
        return iid

    def _emit_issue(self, iid, why):
        r = self.db.query("SELECT title, severity, category, source FROM issues WHERE id=?", (iid,))
        if r:                                                # every new / reopened problem lands in the Inbox
            r = r[0]
            self.alert(r["severity"], r["source"] or "logs", r["title"], key="issue:{}".format(iid), kind="issue",
                       title=("Reopened: " if why == "reopened" else "") + r["title"], issue_id=iid,
                       meta={"category": r["category"]})
        for cb in self._issue_listeners:
            try:
                cb(iid, why)
            except Exception:
                log.exception("issue listener failed")

    def on_issue(self, cb):
        self._issue_listeners.append(cb)

    def audit_ui(self, user, ip, action, detail=""):
        self.db.insert("ui_audit", {"ts": time.time(), "user": user, "ip": ip, "action": action,
                                    "detail": (detail if isinstance(detail, str) else json.dumps(detail))[:2000]})

    def add_net_event(self, type_, severity, detail, direction=None, local=None, remote=None, process=None, alert=True):
        # the same finding is stored at most once per 10 minutes
        now = time.time()
        dkey = (type_, remote, local, process, re.sub(r"[\d.]+", "#", detail)[:120])
        if now - self._net_last.get(dkey, 0) < 600:
            return
        self._net_last[dkey] = now
        if len(self._net_last) > 5000:
            self._net_last = {k: v for k, v in self._net_last.items() if now - v < 600}
        self.db.insert("net_events", {
            "ts": time.time(), "type": type_, "severity": severity, "direction": direction,
            "local": local, "remote": remote, "process": process, "detail": detail[:1000],
        })
        if alert and SEVERITY.get(severity, 0) >= 1:
            self.alert(severity, "network", detail, key="net:" + type_ + ":" + str(remote or local or detail))

    # ---------- alerts = the Inbox ----------
    def alert(self, severity: str, source: str, message: str, key: str = None, kind: str = None, title: str = None,
              issue_id=None, node_id=None, ref=None, meta=None, notify=None, buttons=None, group_seconds=None):
        """Add a notification to the Inbox (and Telegram/webhook when important).

        The same `key` while the previous entry is still unacknowledged only increases its counter: no new row,
        no new message (group_seconds=0 disables grouping). Muted fingerprints are stored already acknowledged.
        notify: None = by Settings → Alerts → minimum severity; True/False = forced. Returns the alert id."""
        cfg = self._settings["alerts"]
        key = (key or (source + ":" + message))[:300]
        kind = kind or KIND_BY_SOURCE.get(source.split("/")[-1], "system")
        fp = fingerprint(kind, source.split("/")[-1], title or message)
        now = time.time()
        window = cfg["cooldown_seconds"] if group_seconds is None else group_seconds
        with self._alert_lock:
            prev = self.db.query("SELECT id, last_ts FROM alerts WHERE akey=? AND acked=0 ORDER BY id DESC LIMIT 1", (key,))
            # still unread: only count it (no new row, no new message) — at most one entry per problem until acknowledged
            if prev and (window > 0 or now - (prev[0]["last_ts"] or 0) < 1):
                self.db.execute("UPDATE alerts SET count=COALESCE(count,1)+1, last_ts=?, message=? WHERE id=?",
                                (now, message[:2000], prev[0]["id"]))
                return prev[0]["id"]
            muted = (self.db.kv_get("muted", {}) or {}).get(fp, 0) > now
            if notify is None:                               # by the routing table (Settings → Notifications)
                from . import notify as _nt
                notify = _nt.wants(self._settings, _nt.category(kind, severity, meta))
            if self.agent_mode:                              # the hub relays this entry and repeats the decision
                meta = dict(meta or {}, _notify=bool(notify), _buttons=buttons)
            aid = self.db.insert("alerts", {
                "ts": now, "last_ts": now, "severity": severity, "source": source, "message": message[:2000],
                "kind": kind, "title": (title or message)[:300], "akey": key, "fp": fp, "count": 1, "issue_id": issue_id,
                "node_id": node_id, "ref": ref, "meta": json.dumps(meta) if meta else None,
                "acked": 1 if muted else 0, "acked_by": "muted" if muted else None, "acked_ts": now if muted else None})
        if muted:
            return aid
        if notify and (self.db.kv_get("silenced", {}) or {}).get(str(node_id or 0), 0) > now:
            notify = False                                    # server silenced (maintenance): Inbox only
        if notify:
            threading.Thread(target=self._notify, args=(severity, source, title or message, message, buttons, aid, kind, meta),
                             daemon=True).start()
        return aid

    def ack_alerts(self, ids=None, by="", where=None):
        """Acknowledge Inbox entries: a list of ids, or all unacknowledged ones (optionally filtered)."""
        now = time.time()
        if ids is not None:
            ids = [int(i) for i in ids][:1000]
            if not ids:
                return 0
            q = "UPDATE alerts SET acked=1, acked_by=?, acked_ts=? WHERE acked=0 AND id IN ({})".format(",".join("?" * len(ids)))
            return self.db.execute(q, [by, now] + ids).rowcount
        cond, params = where or ("1=1", [])
        return self.db.execute("UPDATE alerts SET acked=1, acked_by=?, acked_ts=? WHERE acked=0 AND " + cond,
                               [by, now] + list(params)).rowcount

    def mute_alert(self, aid, days, by=""):
        r = self.db.query("SELECT fp FROM alerts WHERE id=?", (aid,))
        if not r or not r[0]["fp"]:
            raise ValueError("not found")
        muted = {k: v for k, v in (self.db.kv_get("muted", {}) or {}).items() if v > time.time()}
        muted[r[0]["fp"]] = time.time() + 86400 * max(1, min(int(days), 3650))
        self.db.kv_set("muted", muted)
        return self.ack_alerts(where=("fp=?", [r[0]["fp"]]), by=by or "muted")

    def unacked_count(self):
        return self.db.scalar("SELECT COUNT(*) FROM alerts WHERE acked=0 AND (snooze_until IS NULL OR snooze_until < ?) "
                              "AND (severity IN ('warning','error','critical') OR kind='login')", (time.time(),)) or 0

    # ---------- logins (SSH / RDP / console) ----------
    def login(self, user, ip, method, ts):
        """A successful login. Recorded in the Inbox; sent to Telegram only when it matters (Settings → Logins)."""
        cfg = self._settings["logins"]
        now = time.time()
        if not cfg["enabled"] or now - ts > 300 or not user:
            return None
        k = (user, ip or "", method)
        if now - self._login_last.get(k, 0) < 60:              # auditd and sshd log the same login
            return None
        self._login_last[k] = now
        known = self.db.query("SELECT count FROM logins_known WHERE user=? AND ip=?", (user, ip or ""))
        first_ever = not self.db.scalar("SELECT COUNT(*) FROM logins_known")   # the very first login after install is not "new"
        self.db.execute("INSERT INTO logins_known(user, ip, first_ts, last_ts, count) VALUES(?,?,?,?,1) "
                        "ON CONFLICT(user, ip) DO UPDATE SET last_ts=excluded.last_ts, count=count+1", (user, ip or "", ts, ts))
        new_ip = not known and not first_ever
        trusted = ip_in(ip, cfg["trusted_networks"]) if ip else True
        root = user == "root"
        important = not trusted and (new_ip or root)
        # where it goes: Settings → Notifications (login_new / login_routine); "off" here or a quiet case: Inbox only
        notify = None
        if cfg["telegram"] == "off" or trusted or (in_hours(cfg["quiet_hours"]) and not important):
            notify = False
        where = ip or "local console"
        title = "{} login: {} from {}{}".format(method.upper(), user, where, " · new IP" if new_ip else "")
        msg = "{} logged in via {} from {}.{}{}".format(user, method, where, " First login from this address." if new_ip else "",
                                                       " (trusted network)" if trusted and ip else "")
        buttons = None
        if ip and not trusted:
            buttons = "login"                               # Telegram adds: trust this IP / block it
        return self.alert("warning" if important else "info", "access", msg, key="login:{}|{}".format(user, ip or ""),
                          kind="login", title=title, meta={"user": user, "ip": ip, "method": method, "new_ip": new_ip},
                          notify=notify, buttons=buttons, group_seconds=cfg["group_minutes"] * 60)

    def trust_network(self, net):
        s = copy.deepcopy(self._settings)
        nets = s["logins"]["trusted_networks"]
        if net not in nets:
            nets.append(net)
        self.update_settings({"logins": {"trusted_networks": nets}})

    def _notify(self, severity, source, message, detail=None, buttons=None, alert_id=None, kind=None, meta=None):
        if self.agent_mode:                                # the hub picks this alert up and notifies
            return
        from . import notify
        notify.send(self, severity, source, message, detail=detail, buttons=buttons, alert_id=alert_id, kind=kind, meta=meta)


class Worker(threading.Thread):
    """Background collector with auto-restart and a status record for the UI."""
    name = "worker"

    def __init__(self, core: Core):
        super().__init__(daemon=True, name=self.name)
        self.core = core
        self.status = {"state": "starting", "last_ok": None, "error": None, "restarts": 0}
        core.workers[self.name] = self

    def ok(self, **extra):
        self.status.update(state="running", last_ok=time.time(), error=None, **extra)

    def run(self):
        while True:
            try:
                self.loop()
                self.status["state"] = "stopped"
                return
            except Exception as e:
                log.error("%s crashed: %s", self.name, traceback.format_exc())
                self.status.update(state="error", error=str(e)[:500])
                self.status["restarts"] += 1
                time.sleep(10)

    def loop(self):
        raise NotImplementedError
