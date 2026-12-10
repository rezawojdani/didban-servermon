"""Linux logs -> Timeline.

Reads `journalctl -f -o json` (falls back to /var/log/* files), keeps only
important events using the RULES below, and stores them in the `events` table.
"""
from __future__ import annotations

import collections
import json
import os
import re
import shutil
import subprocess
import time

from ..core import Worker
from ..hostenv import cmd as hcmd, has, hp
from .tail import FileTailer

IP = r"(?P<ip>[0-9a-fA-F:.]+)"

# (regex, category, severity, title template)  -- first match wins
RULES = [
    # --- authentication ---
    (r"Accepted (?P<m>\S+) for (?P<u>\S+) from " + IP, "Login", "info", "Login: {u} from {ip} ({m})"),
    (r"Failed (?:password|publickey) for (?:invalid user )?(?P<u>\S+) from " + IP, "Login Failed", "warning", "Failed login: {u} from {ip}"),
    (r"Invalid user (?P<u>\S*) from " + IP, "Login Failed", "warning", "Invalid user '{u}' from {ip}"),
    (r"maximum authentication attempts exceeded for (?:invalid user )?(?P<u>\S+) from " + IP, "Login Failed", "warning", "Max auth attempts: {u} from {ip}"),
    (r"Disconnected from (?:user|authenticating user|invalid user) (?P<u>\S+) " + IP, "Logout", "info", "Disconnected: {u} from {ip}"),
    (r"pam_unix\((?P<svc>[\w-]+):auth\): authentication failure.*?(?:user=(?P<u>\S+))?$", "Login Failed", "warning", "Auth failure ({svc})"),
    (r"FAILED (?:LOGIN|SU) .*?(?:FOR|for) '?(?P<u>[\w.-]+)", "Login Failed", "warning", "Failed console/su login: {u}"),
    (r"(?P<u>\S+) : .*?(?:incorrect password attempts|user NOT in sudoers|command not allowed)", "Sudo", "warning", "sudo denied for {u}"),
    (r"^\s*(?P<u>\S+) : .*?COMMAND=(?P<c>.+)$", "Sudo", "info", "sudo by {u}: {c}"),
    (r"pam_unix\(su(?:-l)?:session\): session opened for user (?P<t>\S+?)(?:\(uid=\d+\))? by (?P<u>\S*)", "Su", "info", "su to {t} by {u}"),
    (r"new user: name=(?P<u>[^,]+)", "Account", "warning", "User created: {u}"),
    (r"delete user '(?P<u>[^']+)'", "Account", "warning", "User deleted: {u}"),
    (r"password changed for (?P<u>\S+)", "Account", "info", "Password changed: {u}"),
    (r"new group: name=(?P<g>[^,]+)", "Account", "info", "Group created: {g}"),
    # --- conflicts / resource problems (things that break other things) ---
    (r"(?:[Aa]ddress already in use|bind\(\) to (?P<a>\S+) failed|port is already allocated|EADDRINUSE)", "Conflict", "error", "Port conflict: address already in use"),
    (r"Could not get lock (?P<f>\S+)|dpkg was interrupted|Unable to acquire the dpkg frontend lock", "Conflict", "warning", "Package manager lock / interrupted dpkg"),
    (r"[Ss]tart request repeated too quickly", "Service Failed", "error", "Crash loop: service restarted too often"),
    (r"^Dependency failed for (?P<s>.+?)\.?$", "Service Failed", "error", "Dependency failed: {s}"),
    (r"(?:Job .* has failed|ordering cycle|Found ordering cycle)", "Conflict", "error", "systemd dependency/ordering conflict"),
    (r"No space left on device|ENOSPC", "Resource", "critical", "Disk full: no space left on device"),
    (r"[Tt]oo many open files|EMFILE", "Resource", "error", "Too many open files (fd limit)"),
    (r"[Cc]annot allocate memory|ENOMEM|memory allocation failed", "Resource", "error", "Cannot allocate memory"),
    (r"nf_conntrack: table full", "Resource", "critical", "Conntrack table full: packets dropped"),
    (r"Read-only file system|remounting filesystem read-only", "Disk", "critical", "Filesystem became read-only"),
    (r"Failed to mount (?P<m>.+?)\.?$|mount error|wrong fs type", "Disk", "error", "Mount failure"),
    (r"(?:Temporary failure in name resolution|Name or service not known|SERVFAIL|DNS resolution failed)", "Network", "warning", "DNS resolution failure"),
    (r"apparmor=\"DENIED\".*?profile=\"(?P<p>[^\"]+)\"", "Security", "warning", "AppArmor denied: {p}"),
    (r"avc:\s+denied", "Security", "warning", "SELinux denied an operation"),
    (r"certificate (?:has )?expired|SSL_CTX_use_certificate|certificate verify failed", "Conflict", "warning", "TLS certificate problem"),
    (r"(?:configuration file .* test failed|emerg\].*?in /etc/|syntax error)", "Conflict", "error", "Configuration error"),
    (r"time (?:has been changed|jumped)|clock skew detected", "Conflict", "warning", "System clock changed / skew"),
    (r"level=(?:error|fatal)\s+msg=\"(?P<m>[^\"]{0,160})", "Docker", "error", "Docker daemon: {m}"),
    # --- crashes / kernel ---
    (r"Kernel panic", "Crash", "critical", "KERNEL PANIC"),
    (r"Out of memory: Killed process (?P<p>\d+) \((?P<n>[^)]+)\)", "Crash", "critical", "OOM killer: killed {n} (pid {p})"),
    (r"oom-kill|invoked oom-killer", "Crash", "critical", "Out of memory (OOM)"),
    (r"(?P<n>\S+)\[\d+\]: segfault at", "Crash", "error", "Segfault: {n}"),
    (r"general protection fault|BUG: |Oops:|kernel BUG", "Crash", "critical", "Kernel error"),
    (r"Process \d+ \((?P<n>[^)]+)\) of user \d+ dumped core", "Crash", "error", "Core dump: {n}"),
    (r"soft lockup|hung_task|blocked for more than \d+ seconds", "Crash", "error", "System hang / lockup"),
    (r"(?:I/O error|EXT4-fs error|XFS .*error|Buffer I/O error|ata\d+.*(?:failed|error)|Medium Error)", "Disk", "critical", "Disk / filesystem error"),
    (r"(?:temperature above threshold|cpu clock throttled|Package temperature)", "Hardware", "warning", "CPU thermal throttling"),
    (r"Hardware Error|Machine check|EDAC .*error", "Hardware", "critical", "Hardware error"),
    (r"NVRM: Xid \([^)]*\): (?P<x>\d+)", "Hardware", "critical", "NVIDIA GPU Xid error {x}"),
    (r"NVRM: (?:GPU at|.*fallen off the bus|.*RmInitAdapter failed)", "Hardware", "critical", "NVIDIA GPU driver error"),
    (r"amdgpu.*(?:GPU reset|ring .* timeout|GPU fault)", "Hardware", "critical", "AMD GPU reset / fault"),
    (r"New USB device found|USB disconnect", "Hardware", "info", "USB device change"),
    (r"NIC Link is (?P<s>Up|Down)|Link is (?P<s2>Up|Down)", "Network", "info", "Network link change"),
    # --- power / boot ---
    (r"Reached target .*(?:Power-Off|Shutdown|Reboot)", "Power", "warning", "System shutdown/reboot"),
    (r"^Linux version ", "Power", "info", "System boot"),
    (r"Journal started", "Power", "info", "Journal started (boot)"),
    # --- services (systemd) ---
    (r"^Failed to start (?P<s>.+?)\.?$", "Service Failed", "error", "Failed to start: {s}"),
    (r"^(?P<s>\S+): Failed with result '(?P<r>[^']+)'", "Service Failed", "error", "Service failed: {s} ({r})"),
    (r"^(?P<s>\S+): Main process exited, code=(?:killed|dumped)", "Service Failed", "error", "Service crashed: {s}"),
    (r"^Started (?P<s>.+?)\.?$", "Service Started", "info", "Started: {s}"),
    (r"^Stopped (?P<s>.+?)\.?$", "Service Stopped", "info", "Stopped: {s}"),
    (r"^(?P<s>\S+): Scheduled restart job", "Service Failed", "warning", "Service restarting: {s}"),
    # --- packages ---
    (r"(?:Installed|Upgraded|Erased|Removed): (?P<p>\S+)", "Package", "info", "Package change: {p}"),
    (r"status (?:installed|removed) (?P<p>\S+)", "Package", "info", "Package change: {p}"),
    # --- firewall ---
    (r"\[UFW BLOCK\].*SRC=(?P<ip>\S+).*DPT=(?P<port>\d+)", "Firewall", "info", "Firewall blocked {ip} -> port {port}"),
]
RULES = [(re.compile(r), c, s, t) for r, c, s, t in RULES]

SYSLOG_LINE = re.compile(r"^(?:\w{3}\s+\d+\s[\d:]{8}|\d{4}-\d\d-\d\dT[\d:.+\-]+)\s+(?P<host>\S+)\s+(?P<ident>[^\s:\[]+)(?:\[\d+\])?:\s*(?P<msg>.*)$")
GENERIC_ERR = re.compile(r"\b(error|failed|failure|critical|fatal|panic)\b", re.I)
DIGITS = re.compile(r"\d+")
FAILED_IP = re.compile(r"(?:Failed \S+ for (?:invalid user )?\S+|Invalid user \S* ) from " + IP)
ACCEPTED = re.compile(r"Accepted (?P<m>\S+) for (?P<u>\S+) from " + IP)
SHUTDOWN_MARK = re.compile(r"Reached target .*(?:Power-Off|Shutdown|Reboot|Final Step)|systemd-shutdown|Journal stopped|Stopping Journal Service")


def classify(msg: str, ident: str, priority: int):
    for rx, cat, sev, title in RULES:
        m = rx.search(msg)
        if m:
            if cat.startswith("Service") and ident != "systemd":
                continue
            if cat == "Sudo" and ident != "sudo":
                continue
            if cat == "Docker" and ident not in ("dockerd", "containerd", "docker"):
                continue
            groups = {k: (v or "") for k, v in m.groupdict().items()}
            try:
                t = title.format(**groups)
            except (KeyError, IndexError):
                t = title
            return cat, sev, t
    if priority is not None and priority <= 3:
        sev = "critical" if priority <= 2 else "error"
        return "Error", sev, "{}: {}".format(ident, msg[:140])
    return None


class LogCollector(Worker):
    name = "logs"

    def loop(self):
        self.recent = {}                                   # dedupe key -> (row id, ts)
        self.failed = collections.defaultdict(collections.deque)
        self._compile_ignore()
        if not getattr(self, "_listening", False):
            self.core.on_settings_change(lambda s: self._compile_ignore())
            self._listening = True
        if has("journalctl"):
            self._check_unclean_shutdown()
            self._journal()
        else:
            self._files()

    def _compile_ignore(self):
        pats = self.core.settings()["logs"]["ignore_patterns"]
        self.ignore = [re.compile(p) for p in pats if p]

    # ---------- journald ----------
    def _journal(self):
        db = self.core.db
        cursor = db.kv_get("journal_cursor")
        cmd = ["journalctl", "-f", "-o", "json", "--no-pager"]
        if cursor:
            cmd += ["--after-cursor", cursor]
        else:
            cmd += ["--since", "-{}h".format(self.core.settings()["logs"]["backfill_hours"])]
        proc = subprocess.Popen(hcmd(cmd), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                text=True, errors="replace", bufsize=1)
        last_save, n = time.time(), 0
        try:
            for line in proc.stdout:
                try:
                    e = json.loads(line)
                except ValueError:
                    continue
                msg = e.get("MESSAGE", "")
                if isinstance(msg, list):
                    msg = bytes(x & 0xFF for x in msg).decode("utf-8", "replace")
                ident = e.get("SYSLOG_IDENTIFIER") or e.get("_COMM") or "?"
                try:
                    ts = int(e.get("__REALTIME_TIMESTAMP", 0)) / 1e6
                    prio = int(e.get("PRIORITY", 6))
                except ValueError:
                    ts, prio = time.time(), 6
                if ident == "systemd" and e.get("_PID") != "1":
                    continue                                   # per-user systemd instances: noise
                self.handle(ts, ident, msg, prio, e.get("UNIT") or e.get("_SYSTEMD_UNIT"))
                n += 1
                now = time.time()
                if now - last_save > 3:
                    db.kv_set("journal_cursor", e.get("__CURSOR"))
                    last_save = now
                    self.ok(lines=n)
        finally:
            proc.kill()
        raise RuntimeError("journalctl exited")

    def _check_unclean_shutdown(self):
        """If the previous boot did not end with a clean shutdown -> 'System Crash' event."""
        try:
            boots = subprocess.run(hcmd(["journalctl", "--list-boots", "--no-pager", "-q"]),
                                   capture_output=True, text=True, timeout=30).stdout.strip().splitlines()
            if len(boots) < 2:
                return
            prev_id = boots[-2].split()[1]
            if self.core.db.kv_get("crash_checked_" + prev_id):
                return
            self.core.db.kv_set("crash_checked_" + prev_id, True)
            out = subprocess.run(hcmd(["journalctl", "-b", prev_id, "-n", "80", "-o", "json", "--no-pager"]),
                                 capture_output=True, text=True, timeout=30).stdout.splitlines()
            if not out:
                return
            msgs, last_ts = [], 0
            for l in out:
                try:
                    j = json.loads(l)
                except ValueError:
                    continue
                m = j.get("MESSAGE", "")
                msgs.append(m if isinstance(m, str) else "")
                last_ts = int(j.get("__REALTIME_TIMESTAMP", 0)) / 1e6
            if not any(SHUTDOWN_MARK.search(m) for m in msgs):
                self.core.add_event(last_ts or time.time(), "kernel", "Crash", "critical",
                                    "System Crash / unclean shutdown (previous boot ended unexpectedly)",
                                    "Last message of previous boot: " + (msgs[-1] if msgs else ""))
                self.core.alert("critical", "logs", "Previous boot ended without clean shutdown (crash/power loss)")
        except Exception:
            pass

    # ---------- plain files fallback ----------
    def _files(self):
        import threading
        files = [p for p in ("/var/log/syslog", "/var/log/messages", "/var/log/auth.log",
                             "/var/log/secure", "/var/log/kern.log") if os.path.exists(hp(p))]
        if not files:
            raise RuntimeError("no journalctl and no /var/log files found")

        def follow(path):
            for line in FileTailer(hp(path), self.core.db, "tail:" + path).lines():
                m = SYSLOG_LINE.match(line)
                if not m:
                    continue
                ident, msg = m.group("ident"), m.group("msg")
                prio = 3 if GENERIC_ERR.search(msg) and ident in ("kernel",) else 6
                self.handle(time.time(), ident, msg, prio, None)

        threads = [threading.Thread(target=follow, args=(p,), daemon=True) for p in files]
        for t in threads:
            t.start()
        while all(t.is_alive() for t in threads):
            self.ok(files=files)
            time.sleep(5)
        raise RuntimeError("file follower stopped")

    # ---------- common ----------
    def handle(self, ts, ident, msg, prio, unit):
        if ident in ("didban-cmd", "servermon-cmd"):                       # shell-history fallback (no auditd)
            self._shell_cmd(ts, msg)
            return
        if any(rx.search(msg) for rx in self.ignore):
            return
        r = classify(msg, ident, prio)
        if not r:
            return
        cat, sev, title = r
        core = self.core

        if cat == "Login Failed":
            m = FAILED_IP.search(msg)
            if m:
                self._bruteforce(ts, m.group("ip"))
        if cat == "Login":
            m = ACCEPTED.search(msg)
            if m:
                if not core.audit_available:
                    core.db.insert("sessions", {"ses": None, "user": m.group("u"), "remote_ip": m.group("ip"),
                                                "method": "ssh", "tty": None, "start_ts": ts, "end_ts": None})
                core.login(m.group("u"), m.group("ip"), "ssh", ts)     # same login from auditd is de-duplicated

        # collapse repeated identical events within 60s
        key = ident + "|" + DIGITS.sub("#", msg)[:200]
        prev = self.recent.get(key)
        if prev and ts - prev[1] < 60:
            core.bump_event(prev[0])
            return
        rid = core.add_event(ts, ident, cat, sev, title, msg, unit)
        self.recent[key] = (rid, ts)
        if len(self.recent) > 3000:
            self.recent = {k: v for k, v in self.recent.items() if ts - v[1] < 60}
        # error/critical lines become an issue; a new or reopened issue is put in the Inbox (and notified) by core

    def _bruteforce(self, ts, ip):
        cfg = self.core.settings()["logs"]
        dq = self.failed[ip]
        dq.append(ts)
        while dq and ts - dq[0] > cfg["bruteforce_window"]:
            dq.popleft()
        if len(dq) >= cfg["bruteforce_threshold"] and time.time() - ts < 600:
            self.core.add_net_event(
                "suspicious", "critical",
                "Suspicious Activity: possible SSH brute-force from {} ({} failures in {}s)".format(
                    ip, len(dq), cfg["bruteforce_window"]),
                direction="in", remote=ip, process="sshd")
            dq.clear()
        if len(self.failed) > 10000:
            self.failed.clear()

    def _shell_cmd(self, ts, msg):
        try:
            d = json.loads(msg)
        except ValueError:
            return
        self.core.db.insert("audit", {
            "ts": ts, "kind": "shell", "ses": d.get("ses"), "user": d.get("user"), "run_as": d.get("user"),
            "tty": d.get("tty"), "remote_ip": d.get("ip"), "cwd": d.get("cwd"), "cmd": (d.get("cmd") or "")[:4000],
            "exe": None, "pid": d.get("pid"), "ppid": None, "success": None,
        })
