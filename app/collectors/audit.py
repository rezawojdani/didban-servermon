"""Remote user activity (SSH / RDP / console): sessions + every executed command.

Source: auditd (/var/log/audit/audit.log)
  * USER_START / USER_END   -> login sessions (user, remote IP, method)
  * SYSCALL+EXECVE+CWD      -> every program a logged-in user runs (rule key didban_exec)
  * TTY                     -> keystrokes from pam_tty_audit (optional)
"""
from __future__ import annotations

import os
import pwd
import re
import shutil
import subprocess
import time

from ..core import Worker
from ..hostenv import cmd, has, hp
from .tail import FileTailer

AUDIT_LOG = hp("/var/log/audit/audit.log")
HEADER = re.compile(r"^type=(\S+) msg=audit\((\d+\.\d+):(\d+)\):\s*(.*)$")
FIELD = re.compile(r"([\w\[\]-]+)=(\"[^\"]*\"|'[^']*'|\S+)")
HEX = re.compile(r"^[0-9A-Fa-f]+$")
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b[()][A-Z0-9]|\x1b.")
SINGLE = {"USER_START", "USER_END", "USER_LOGIN", "TTY", "USER_TTY"}
SKIP_SESSION_EXE = {"sudo", "su", "cron", "crond", "systemd", "runuser", "polkitd", "atd", "pkexec", "systemd-run"}
METHODS = {"sshd": "ssh", "login": "console", "xrdp-sesman": "rdp", "xrdp": "rdp", "gdm-session-worker": "gui",
           "lightdm": "gui", "sddm-helper": "gui", "cockpit-session": "cockpit", "in.telnetd": "telnet",
           "telnetd": "telnet", "vsftpd": "ftp", "proftpd": "ftp", "Xvnc": "vnc"}
UNSET = ("4294967295", "-1", "unset")


def parse_fields(s: str) -> dict:
    out = {}
    s = s.split("\x1d", 1)[0]                     # drop ENRICHED tail
    for k, v in FIELD.findall(s):
        if v.startswith("'") and v.endswith("'"):
            out.update(parse_fields(v[1:-1]))
            continue
        out[k] = v
    return out


def decode(v):
    if v is None:
        return ""
    if v.startswith('"') and v.endswith('"'):
        return v[1:-1]
    if HEX.match(v) and len(v) % 2 == 0:
        try:
            return bytes.fromhex(v).decode("utf-8", "replace")
        except ValueError:
            return v
    return v


_uid_cache = {}


def uname(uid):
    if uid is None or uid in UNSET:
        return None
    if uid not in _uid_cache:
        try:
            _uid_cache[uid] = pwd.getpwuid(int(uid)).pw_name
        except (KeyError, ValueError):
            _uid_cache[uid] = uid
    return _uid_cache[uid]


def auditd_ok() -> bool:
    if not has("auditctl"):
        return False
    try:
        r = subprocess.run(cmd(["auditctl", "-l"]), capture_output=True, text=True, timeout=10)
        return r.returncode == 0 and ("didban_exec" in r.stdout or "servermon_exec" in r.stdout)
    except Exception:
        return False


class AuditCollector(Worker):
    name = "audit"

    def loop(self):
        core = self.core
        core.audit_available = auditd_ok() and os.path.exists(AUDIT_LOG)
        if not core.audit_available:
            self.status.update(state="degraded", error="auditd not active or didban rules missing; "
                                                         "using shell-history fallback (journald tag didban-cmd)")
            while True:
                time.sleep(60)
                if auditd_ok() and os.path.exists(AUDIT_LOG):
                    core.audit_available = True
                    break
        self.ses = {}                      # ses -> {user, ip, method}
        import psutil
        boot = psutil.boot_time()          # session ids restart after reboot: close stale ones
        core.db.execute("UPDATE sessions SET end_ts=? WHERE end_ts IS NULL AND start_ts < ?", (boot, boot))
        for r in core.db.query("SELECT ses,user,remote_ip,method FROM sessions WHERE end_ts IS NULL AND ses IS NOT NULL"):
            self.ses[r["ses"]] = {"user": r["user"], "ip": r["remote_ip"], "method": r["method"]}
        self.pending = {}                  # serial -> {ts, recs:[(type, fields)]}
        self._compile_ignore()
        if not getattr(self, "_listening", False):
            core.on_settings_change(lambda s: self._compile_ignore())
            self._listening = True
        self.batch = []
        n = 0
        tailer = FileTailer(AUDIT_LOG, core.db, "tail:audit", start_at_end=False)
        for line in tailer.lines(idle_callback=self._idle):
            m = HEADER.match(line)
            if not m:
                continue
            rtype, ts, serial, rest = m.group(1), float(m.group(2)), m.group(3), m.group(4)
            if rtype == "EOE":
                self._flush(serial)
                continue
            f = parse_fields(rest)
            if rtype in SINGLE:
                self._single(rtype, ts, f)
                continue
            if rtype in ("SYSCALL", "EXECVE", "CWD", "PROCTITLE"):
                p = self.pending.setdefault(serial, {"ts": ts, "recs": {}})
                p["recs"][rtype] = f
            n += 1
            if n % 500 == 0:
                self._idle()

    def _compile_ignore(self):
        self.ignore = [re.compile(p) for p in self.core.settings()["audit"]["ignore_patterns"] if p]

    def _idle(self):
        now = time.time()
        for serial in [s for s, p in self.pending.items() if now - p["ts"] > 5]:
            self._flush(serial)
        if self.batch:
            self.core.db.executemany(
                "INSERT INTO audit(ts,kind,ses,user,run_as,tty,remote_ip,cwd,cmd,exe,pid,ppid,success) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", self.batch)
            self.batch = []
        self.ok(open_sessions=len(self.ses))

    def _flush(self, serial):
        p = self.pending.pop(serial, None)
        if not p:
            return
        sc = p["recs"].get("SYSCALL")
        if not sc or decode(sc.get("key", "")) not in ("didban_exec", "servermon_exec"):
            return
        ex = p["recs"].get("EXECVE")
        if ex:
            try:
                argc = int(ex.get("argc", "0"))
            except ValueError:
                argc = 0
            args = []
            for i in range(min(argc, 200)):
                k = "a{}".format(i)
                if k in ex:
                    args.append(decode(ex[k]))
                else:                                     # very long arg split as a1[0], a1[1]...
                    parts, j = [], 0
                    while "{}[{}]".format(k, j) in ex:
                        parts.append(ex["{}[{}]".format(k, j)])
                        j += 1
                    args.append(decode("".join(parts)))
            cmd = " ".join(args)
        else:
            cmd = decode(p["recs"].get("PROCTITLE", {}).get("proctitle")).replace("\x00", " ")
        if any(rx.search(cmd) for rx in self.ignore):
            return
        ses = sc.get("ses")
        info = self.ses.get(ses, {})
        cwd = decode(p["recs"].get("CWD", {}).get("cwd"))
        tty = sc.get("tty")
        self.batch.append((
            p["ts"], "exec", ses, uname(sc.get("auid")), uname(sc.get("euid")), tty,
            info.get("ip"), cwd, cmd[:4000], decode(sc.get("exe")),
            int(sc.get("pid", 0) or 0), int(sc.get("ppid", 0) or 0), 1 if sc.get("success") == "yes" else 0,
        ))
        if len(self.batch) >= 200:
            self._idle()

    def _single(self, rtype, ts, f):
        ses = f.get("ses")
        if rtype in ("TTY", "USER_TTY"):
            data = decode(f.get("data"))
            data = ANSI.sub("", data).replace("\r", "⏎ ").replace("\x7f", "⌫").replace("\t", "⇥")
            data = "".join(ch if ch.isprintable() or ch == " " else "" for ch in data).strip()
            if data:
                info = self.ses.get(ses, {})
                self.batch.append((ts, "tty", ses, uname(f.get("auid")), uname(f.get("uid")), f.get("tty"),
                                   info.get("ip"), None, data[:4000], decode(f.get("comm")),
                                   int(f.get("pid", 0) or 0), None, 1))
            return
        if rtype not in ("USER_START", "USER_END"):
            return
        exe = os.path.basename(decode(f.get("exe")))
        if exe in SKIP_SESSION_EXE or not ses or ses in UNSET:
            return
        op = f.get("op", "")
        if "session_open" not in op and "session_close" not in op:
            return
        if rtype == "USER_START" and f.get("res") == "success":
            ip = decode(f.get("addr"))
            if ip in ("?", ""):
                ip = decode(f.get("hostname"))
            if ip in ("?", ""):
                ip = None
            user = decode(f.get("acct")) or uname(f.get("auid"))
            method = METHODS.get(exe, exe)
            if ses in self.ses:
                old = self.ses[ses]
                if old.get("user") == user and old.get("ip") == ip:
                    return
                self.core.db.execute("UPDATE sessions SET end_ts=? WHERE ses=? AND end_ts IS NULL", (ts, ses))
            self.ses[ses] ={"user": user, "ip": ip, "method": method}
            self.core.db.insert("sessions", {"ses": ses, "user": user, "remote_ip": ip, "method": method,
                                             "tty": decode(f.get("terminal")), "start_ts": ts, "end_ts": None})
            if method != "console" or ip:
                self.core.login(user, ip, method, ts)
        elif rtype == "USER_END":
            if self.ses.pop(ses, None) is not None:
                self.core.db.execute("UPDATE sessions SET end_ts=? WHERE ses=? AND end_ts IS NULL", (ts, ses))
