"""Server management (Cockpit-like): services & timers, updates, power, users & SSH keys, firewall, disks/SMART, cron.

Everything runs on the HOST (hostenv.cmd -> nsenter in Docker mode; host files via hp()).
Safety rules live here, not in the UI:
- protected units (ssh, docker, didban, dbus, networking …) cannot be stopped/disabled;
- the firewall can never block the SSH port(s) or the dashboard/agent port, and enabling ufw first allows them;
- root cannot be locked; SSH keys are validated before they are written;
- long jobs (package updates) run as a transient HOST systemd unit, so they survive a restart of the Didban
  container (e.g. when the update itself upgrades Docker) and dpkg is never interrupted.
"""
from __future__ import annotations

import base64
import glob
import hashlib
import json
import logging
import os
import re
import shlex
import subprocess
import threading
import time

from .core import Worker
from .hostenv import cmd as hcmd, has, host_exists, hp

log = logging.getLogger("didban.sysadmin")

UNIT_RE = re.compile(r"^[A-Za-z0-9@._:\\-]{1,200}\.(service|timer|socket|target|mount|path)$")
PKG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._:-]{0,120}$")
USER_RE = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}\$?$", re.I)
# never stop/disable these (you would lock yourself out or kill the monitor)
NO_STOP = re.compile(r"^(ssh|sshd|didban|servermon|docker|containerd|dbus(-broker)?|systemd-[\w-]+|networking|NetworkManager|"
                     r"auditd|polkit|getty@[\w-]*|serial-getty@[\w-]*|user@\d+|user-runtime-dir@\d+|init|cron|crond)\.service$", re.I)
# restarting these drops the network or every container (incl. this dashboard)
NO_RESTART = re.compile(r"^(docker|containerd|dbus(-broker)?|systemd-(networkd|resolved|logind|udevd|journald)|networking|"
                        r"NetworkManager|init)\.service$", re.I)
SERVICE_ACTIONS = ("start", "stop", "restart", "reload", "enable", "disable")


class SysError(Exception):
    pass


def run(argv, timeout=60, input=None, env=None):
    """Run a command on the host. Returns (rc, stdout, stderr)."""
    try:
        r = subprocess.run(hcmd(argv), capture_output=True, text=True, errors="replace", timeout=timeout, input=input, env=env)
        return r.returncode, r.stdout, r.stderr
    except FileNotFoundError:
        return 127, "", "{}: not installed".format(argv[0])
    except subprocess.TimeoutExpired:
        return 124, "", "timed out after {}s".format(timeout)


def must(argv, timeout=60, ok=(0,)):
    rc, out, err = run(argv, timeout)
    if rc not in ok:
        raise SysError((err or out or "exit {}".format(rc)).strip()[-1500:])
    return out


def _json_or_none(text):
    try:
        return json.loads(text)
    except ValueError:
        return None


# ===================================================================== services & timers
def services():
    rc, out, _ = run(["systemctl", "list-units", "--type=service", "--all", "--no-pager", "--output=json"])
    units = _json_or_none(out) if rc == 0 else None
    if units is None:                                          # old systemd: plain text
        units = []
        for line in must(["systemctl", "list-units", "--type=service", "--all", "--no-pager", "--no-legend", "--plain"]).splitlines():
            p = line.split(None, 4)
            if len(p) >= 4:
                units.append({"unit": p[0], "load": p[1], "active": p[2], "sub": p[3], "description": p[4] if len(p) > 4 else ""})
    rc, out, _ = run(["systemctl", "list-unit-files", "--type=service", "--no-pager", "--output=json"])
    files = _json_or_none(out) if rc == 0 else None
    if files is None:
        files = []
        for line in run(["systemctl", "list-unit-files", "--type=service", "--no-pager", "--no-legend", "--plain"])[1].splitlines():
            p = line.split()
            if len(p) >= 2:
                files.append({"unit_file": p[0], "state": p[1]})
    state = {f.get("unit_file"): f.get("state") for f in files}
    out, seen = [], set()
    for u in units:
        name = u.get("unit", "")
        seen.add(name)
        out.append({"unit": name, "load": u.get("load"), "active": u.get("active"), "sub": u.get("sub"),
                    "description": u.get("description", ""), "enabled": state.get(name) or state.get(re.sub(r"@.+\.", "@.", name)),
                    "protected": bool(NO_STOP.match(name)), "no_restart": bool(NO_RESTART.match(name))})
    for name, st in state.items():
        if name not in seen and "@." not in name:
            out.append({"unit": name, "load": "loaded", "active": "inactive", "sub": "dead", "description": "",
                        "enabled": st, "protected": bool(NO_STOP.match(name))})
    return sorted(out, key=lambda x: x["unit"])


def timers():
    rc, out, err = run(["systemctl", "list-timers", "--all", "--no-pager", "--output=json"])
    data = _json_or_none(out) if rc == 0 else None
    if data is None:
        return {"raw": run(["systemctl", "list-timers", "--all", "--no-pager"])[1], "timers": []}
    us = lambda v: round(v / 1e6, 0) if isinstance(v, (int, float)) and v else None
    return {"timers": [{"unit": t.get("unit"), "activates": t.get("activates"), "next": us(t.get("next")), "last": us(t.get("last"))}
                       for t in data]}


def service_detail(unit):
    _check_unit(unit)
    props = "Id,Description,LoadState,ActiveState,SubState,UnitFileState,FragmentPath,MainPID,ActiveEnterTimestamp," \
            "ExecMainStartTimestamp,MemoryCurrent,CPUUsageNSec,NRestarts,Result,TasksCurrent,Restart"
    d = {}
    for line in must(["systemctl", "show", unit, "--no-pager", "-p", props]).splitlines():
        k, _, v = line.partition("=")
        d[k] = v
    logs = run(["journalctl", "-u", unit, "-n", "200", "--no-pager", "-o", "short-iso"], timeout=30)[1]
    d["logs"] = logs[-60000:]
    d["protected_stop"] = bool(NO_STOP.match(unit))
    d["protected_restart"] = bool(NO_RESTART.match(unit))
    return d


def _check_unit(unit):
    if not UNIT_RE.match(unit or ""):
        raise SysError("bad unit name")


def service_action(unit, action):
    _check_unit(unit)
    if action not in SERVICE_ACTIONS:
        raise SysError("action must be one of " + ", ".join(SERVICE_ACTIONS))
    if "@." in unit:
        raise SysError("this is a template unit; act on an instance (name@something.service)")
    if action in ("stop", "disable") and NO_STOP.match(unit):
        raise SysError("{} is protected: stopping/disabling it could lock you out or stop monitoring".format(unit))
    if action == "restart" and NO_RESTART.match(unit):
        raise SysError("{} is protected: restarting it would cut the network or all containers (this dashboard too)".format(unit))
    out = must(["systemctl", action, unit], timeout=120)
    st = run(["systemctl", "is-active", unit])[1].strip()
    return {"unit": unit, "action": action, "active": st, "output": out.strip()}


# ===================================================================== host-side jobs (updates)
class Jobs:
    """Long commands as transient systemd units on the host: they outlive this process/container."""

    def __init__(self, core):
        self.core = core
        self.lock = threading.Lock()

    def _all(self):
        return self.core.db.kv_get("sys_jobs", {})

    def start(self, kind, argv, by):
        with self.lock:
            jobs = self._all()
            for j in jobs.values():
                if j["kind"].startswith("updates") and kind.startswith("updates") and self._status(j)["state"] == "running":
                    raise SysError("an update job is already running")
            jid = "{}-{}".format(int(time.time()), os.getpid() % 1000)
            log_host = "/var/log/didban-job-{}.log".format(jid)
            unit = "didban-job-{}".format(jid)
            script = "{} ; echo \"__DIDBAN_EXIT__ $?\"".format(shlex.join(argv))
            if has("systemd-run"):
                must(["systemd-run", "--unit", unit, "--collect", "--quiet", "-p", "StandardOutput=append:" + log_host,
                      "-p", "StandardError=append:" + log_host, "-p", "Environment=DEBIAN_FRONTEND=noninteractive",
                      "/bin/sh", "-c", script], timeout=30)
            else:                                              # no systemd: plain background process (best effort)
                with open(hp(log_host), "a") as fh:
                    subprocess.Popen(hcmd(["/bin/sh", "-c", script]), stdout=fh, stderr=subprocess.STDOUT,
                                     env=dict(os.environ, DEBIAN_FRONTEND="noninteractive"), start_new_session=True)
            jobs[jid] = {"id": jid, "kind": kind, "cmd": " ".join(argv), "log": log_host, "unit": unit, "by": by, "started": time.time()}
            jobs = dict(sorted(jobs.items())[-30:])
            self.core.db.kv_set("sys_jobs", jobs)
            return jobs[jid]

    def _status(self, j):
        try:
            with open(hp(j["log"]), errors="replace") as fh:
                text = fh.read()[-200000:]
        except OSError:
            text = ""
        m = re.search(r"__DIDBAN_EXIT__ (\d+)", text)
        if m:
            return {"state": "ok" if m.group(1) == "0" else "failed", "exit": int(m.group(1)), "log": text.replace(m.group(0), "").rstrip()}
        alive = run(["systemctl", "is-active", j["unit"]])[1].strip() in ("active", "activating") if has("systemd-run") else True
        if not alive and time.time() - j["started"] > 20:
            return {"state": "failed", "exit": None, "log": text + "\n(job ended without an exit code)"}
        return {"state": "running", "exit": None, "log": text}

    def get(self, jid):
        j = self._all().get(jid)
        if not j:
            raise SysError("job not found")
        return dict(j, **self._status(j))

    def recent(self):
        return [dict(j, state=self._status(j)["state"]) for j in sorted(self._all().values(), key=lambda x: -x["started"])[:10]]


# ===================================================================== updates
def pkg_manager():
    if has("apt-get"):
        return "apt"
    if has("dnf"):
        return "dnf"
    if has("yum"):
        return "yum"
    return None


def reboot_required():
    if host_exists("/var/run/reboot-required") or host_exists("/run/reboot-required"):
        pk = ""
        for p in ("/run/reboot-required.pkgs", "/var/run/reboot-required.pkgs"):
            try:
                pk = open(hp(p)).read().split()
                break
            except OSError:
                pass
        return {"required": True, "packages": pk}
    if has("needs-restarting"):
        return {"required": run(["needs-restarting", "-r"])[0] == 1, "packages": []}
    return {"required": False, "packages": []}


def updates():
    pm = pkg_manager()
    res = {"manager": pm, "packages": [], "reboot": reboot_required(), "last_refresh": None}
    if pm == "apt":
        for p in ("/var/lib/apt/periodic/update-success-stamp", "/var/lib/apt/lists/partial", "/var/cache/apt/pkgcache.bin"):
            try:
                res["last_refresh"] = os.path.getmtime(hp(p))
                break
            except OSError:
                pass
        out = run(["apt", "list", "--upgradable"], timeout=120)[1]
        for line in out.splitlines():
            m = re.match(r"^([^/\s]+)/(\S+)\s+(\S+)\s+(\S+)(?:\s+\[upgradable from: (\S+)\])?", line)
            if m:
                res["packages"].append({"name": m.group(1), "repo": m.group(2), "version": m.group(3), "arch": m.group(4),
                                        "current": m.group(5), "security": "security" in m.group(2)})
    elif pm in ("dnf", "yum"):
        rc, out, _ = run([pm, "-q", "check-update"], timeout=300)
        sec = set()
        if pm == "dnf":
            for line in run(["dnf", "-q", "updateinfo", "list", "--security"], timeout=300)[1].splitlines():
                p = line.split()
                if len(p) >= 3:
                    sec.add(re.sub(r"-\d.*$", "", p[-1]))
        for line in out.splitlines():
            p = line.split()
            if len(p) == 3 and "." in p[0] and not line.startswith(" "):
                name, _, arch = p[0].rpartition(".")
                res["packages"].append({"name": name, "arch": arch, "version": p[1], "repo": p[2], "current": None,
                                        "security": name in sec})
    res["security"] = sum(1 for p in res["packages"] if p["security"])
    return res


def update_command(mode, packages=None):
    pm = pkg_manager()
    if not pm:
        raise SysError("no supported package manager (apt/dnf/yum)")
    pkgs = []
    if mode == "refresh":
        return pm, (["apt-get", "update"] if pm == "apt" else [pm, "-q", "makecache"])
    if mode == "security":
        pkgs = [p["name"] for p in updates()["packages"] if p["security"]]
        if not pkgs:
            raise SysError("no security updates pending")
        if pm == "dnf":
            return pm, ["dnf", "-y", "upgrade", "--security"]
    elif mode == "packages":
        pkgs = [p for p in (packages or []) if PKG_RE.match(str(p))]
        if not pkgs:
            raise SysError("choose packages")
    elif mode != "all":
        raise SysError("mode must be all, security, packages or refresh")
    if pm == "apt":
        base = ["apt-get", "-y", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"]
        return pm, base + (["install", "--only-upgrade"] + pkgs if pkgs else ["upgrade"])
    return pm, [pm, "-y", "upgrade"] + pkgs


# ===================================================================== power
_power_timer = None


def power(action, minutes=0):
    global _power_timer
    if action not in ("reboot", "poweroff"):
        raise SysError("action must be reboot or poweroff")
    minutes = int(minutes or 0)
    if not 0 <= minutes <= 1440:
        raise SysError("minutes: 0-1440")
    if minutes:
        must(["shutdown", "-r" if action == "reboot" else "-P", "+{}".format(minutes), "Didban: scheduled " + action])
        return {"scheduled": time.time() + minutes * 60, "action": action}
    _power_timer = threading.Timer(3.0, lambda: run(["systemctl", action], timeout=30))   # let the HTTP answer go out first
    _power_timer.start()
    return {"scheduled": time.time() + 3, "action": action}


def power_cancel():
    global _power_timer
    if _power_timer:
        _power_timer.cancel()
        _power_timer = None
    run(["shutdown", "-c"])
    return {"cancelled": True}


# ===================================================================== users & SSH keys
def _read(path):
    try:
        with open(hp(path), errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def users(core, show_system=False):
    shadow = {}
    for line in _read("/etc/shadow").splitlines():
        p = line.split(":")
        if len(p) > 7:
            shadow[p[0]] = (p[1], p[7])
    groups = {}
    for line in _read("/etc/group").splitlines():
        p = line.split(":")
        if len(p) >= 4:
            for m in filter(None, p[3].split(",")):
                groups.setdefault(m, []).append(p[0])
    out = []
    for line in _read("/etc/passwd").splitlines():
        p = line.split(":")
        if len(p) < 7:
            continue
        name, uid, gid, gecos, home, shell = p[0], int(p[2]), int(p[3]), p[4], p[5], p[6]
        system = uid != 0 and (uid < 1000 or uid >= 60000)
        if system and not show_system:
            continue
        pw, expire = shadow.get(name, ("", ""))
        g = groups.get(name, [])
        login_shell = not re.search(r"(nologin|false|sync|shutdown|halt)$", shell)
        try:
            keys = len([k for k in _read(home.rstrip("/") + "/.ssh/authorized_keys").splitlines() if k.strip() and not k.startswith("#")])
        except Exception:
            keys = 0
        last = core.db.scalar("SELECT MAX(start_ts) FROM sessions WHERE user=?", (name,)) if core else None
        out.append({"name": name, "uid": uid, "gid": gid, "gecos": gecos.split(",")[0], "home": home, "shell": shell,
                    "login_shell": login_shell, "groups": g, "sudo": uid == 0 or bool({"sudo", "wheel", "admin"} & set(g)),
                    "locked": pw.startswith("!") or expire == "1", "no_password": pw in ("*", "!*", "!!", "") or pw.startswith("!*"),
                    "ssh_keys": keys, "last_login": last, "system": system})
    return sorted(out, key=lambda u: (u["uid"] != 0, u["uid"]))


def _user(name):
    if not USER_RE.match(name or ""):
        raise SysError("bad user name")
    for u in users(None, True):
        if u["name"] == name:
            return u
    raise SysError("no such user")


def user_lock(name, lock):
    u = _user(name)
    if u["uid"] == 0 and lock:
        raise SysError("root cannot be locked here")
    # -L locks the password; expiring the account also blocks SSH-key logins
    if lock:
        must(["usermod", "-L", "-e", "1", name])
    else:
        must(["usermod", "-U", "-e", "", name], ok=(0,))
    return {"name": name, "locked": lock}


KEY_TYPES = ("ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
             "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com", "ssh-dss")


def _parse_key(line):
    """authorized_keys line -> dict (or None). Handles leading options (from="…",command="…")."""
    toks = shlex.split(line, posix=True) if '"' in line else line.split()
    for i, t in enumerate(toks):
        if t in KEY_TYPES and i + 1 < len(toks):
            try:
                blob = base64.b64decode(toks[i + 1], validate=True)
            except Exception:
                return None
            fp = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
            return {"type": t, "fingerprint": fp, "comment": " ".join(toks[i + 2:])[:200], "options": " ".join(toks[:i])[:300],
                    "bits": len(blob)}
    return None


def ssh_keys(name):
    u = _user(name)
    path = u["home"].rstrip("/") + "/.ssh/authorized_keys"
    keys = []
    for line in _read(path).splitlines():
        if line.strip() and not line.lstrip().startswith("#"):
            k = _parse_key(line)
            keys.append(k or {"type": "?", "fingerprint": None, "comment": line[:80] + "…", "options": "", "invalid": True})
    return {"user": name, "path": path, "keys": keys}


def _write_keys(u, lines):
    d = u["home"].rstrip("/") + "/.ssh"
    path = d + "/authorized_keys"
    os.makedirs(hp(d), exist_ok=True)
    os.chown(hp(d), u["uid"], u["gid"])
    os.chmod(hp(d), 0o700)
    if os.path.exists(hp(path)):
        with open(hp(path), "rb") as src, open(hp(path + ".didban.bak"), "wb") as dst:
            dst.write(src.read())
    tmp = hp(path + ".didban.tmp")
    with open(tmp, "w") as fh:
        fh.write("\n".join(lines).rstrip("\n") + "\n")
    os.chown(tmp, u["uid"], u["gid"])
    os.chmod(tmp, 0o600)
    os.replace(tmp, hp(path))


def ssh_key_add(name, key):
    u = _user(name)
    key = " ".join(str(key or "").strip().split())
    if "\n" in key or len(key) > 16000:
        raise SysError("paste exactly one public key line")
    k = _parse_key(key)
    if not k:
        raise SysError("not a valid SSH public key (expected: ssh-ed25519 AAAA… comment)")
    if key.startswith("-----") or "PRIVATE" in key:
        raise SysError("that looks like a PRIVATE key — never paste private keys")
    existing = _read(u["home"].rstrip("/") + "/.ssh/authorized_keys").splitlines()
    if any((_parse_key(l) or {}).get("fingerprint") == k["fingerprint"] for l in existing if l.strip() and not l.startswith("#")):
        raise SysError("this key is already authorized")
    _write_keys(u, [l for l in existing if l.strip()] + [key])
    return k


def ssh_key_remove(name, fp):
    u = _user(name)
    lines = _read(u["home"].rstrip("/") + "/.ssh/authorized_keys").splitlines()
    keep = [l for l in lines if not (l.strip() and not l.startswith("#") and (_parse_key(l) or {}).get("fingerprint") == fp)]
    if len(keep) == len(lines):
        raise SysError("key not found")
    _write_keys(u, keep)
    return {"removed": fp}


# ===================================================================== firewall
def ssh_ports():
    texts = [_read("/etc/ssh/sshd_config")]
    for f in sorted(glob.glob(hp("/etc/ssh/sshd_config.d/*.conf"))):          # already a readable (host) path
        try:
            texts.append(open(f, errors="replace").read())
        except OSError:
            pass
    ports = {int(m) for t in texts for m in re.findall(r"(?im)^\s*Port\s+(\d+)", t)}
    return sorted(ports or {22})


def protected_ports(core):
    return sorted(set(ssh_ports()) | {int(core.cfg.get("port") or 0)} - {0})


def firewall(core):
    res = {"backend": None, "active": False, "rules": [], "protected_ports": protected_ports(core), "raw": ""}
    if has("ufw"):
        res["backend"] = "ufw"
        out = run(["ufw", "status", "numbered"])[1]
        res["raw"] = out
        res["active"] = "Status: active" in out
        for line in out.splitlines():
            m = re.match(r"^\[\s*(\d+)\]\s+(.+?)\s{2,}(ALLOW|DENY|REJECT|LIMIT)\s*(IN|OUT|FWD)?\s+(.+)$", line.strip())
            if m:
                res["rules"].append({"id": m.group(1), "to": m.group(2).strip(), "action": m.group(3), "dir": m.group(4) or "IN",
                                     "from": m.group(5).strip()})
        return res
    if has("firewall-cmd"):
        res["backend"] = "firewalld"
        res["active"] = run(["firewall-cmd", "--state"])[0] == 0
        if res["active"]:
            out = run(["firewall-cmd", "--list-all"])[1]
            res["raw"] = out
            for line in out.splitlines():
                k, _, v = line.strip().partition(":")
                if k == "ports":
                    res["rules"] += [{"id": "port:" + p, "to": p, "action": "ALLOW", "dir": "IN", "from": "Anywhere"} for p in v.split()]
                elif k == "services":
                    res["rules"] += [{"id": "service:" + s, "to": s, "action": "ALLOW", "dir": "IN", "from": "Anywhere"} for s in v.split()]
                elif k == "rich rules" or line.startswith("\trule"):
                    pass
            rich = run(["firewall-cmd", "--list-rich-rules"])[1]
            res["rules"] += [{"id": "rich:" + r, "to": r, "action": "RULE", "dir": "IN", "from": ""} for r in rich.splitlines() if r.strip()]
        return res
    if has("nft"):
        res["backend"] = "nftables (read-only)"
        res["raw"] = run(["nft", "list", "ruleset"])[1][-60000:]
        res["active"] = bool(res["raw"].strip())
    elif has("iptables"):
        res["backend"] = "iptables (read-only)"
        res["raw"] = run(["iptables", "-S"])[1]
        res["active"] = bool(res["raw"].strip())
    return res


def _rule_ports(text):
    return {int(x) for x in re.findall(r"(?<![\d.])(\d{1,5})(?:/(?:tcp|udp))?(?![\d.])", text or "")}


def fw_add(core, action, port, proto="tcp", source=""):
    if action not in ("allow", "deny", "reject", "limit"):
        raise SysError("action: allow, deny, reject or limit")
    port = str(port).strip()
    if not re.fullmatch(r"\d{1,5}(:\d{1,5})?", port):
        raise SysError("port: number or range like 8000:8100")
    if proto not in ("tcp", "udp", "any"):
        raise SysError("proto: tcp, udp or any")
    source = (source or "").strip()
    if source and not re.fullmatch(r"[0-9a-fA-F.:/]{2,64}", source):
        raise SysError("source: IP or CIDR")
    lo, _, hi = port.partition(":")
    rng = set(range(int(lo), int(hi or lo) + 1))
    if action != "allow" and action != "limit" and rng & set(protected_ports(core)):
        raise SysError("refused: port(s) {} are SSH/dashboard ports — blocking them would lock you out".format(
            sorted(rng & set(protected_ports(core)))))
    fw = firewall(core)
    if fw["backend"] == "ufw":
        argv = ["ufw", action]
        if source:
            argv += ["from", source, "to", "any", "port", port]
            if proto != "any":
                argv += ["proto", proto]
        else:
            argv += [port + ("/" + proto if proto != "any" else "")]
        return {"output": must(argv).strip()}
    if fw["backend"] == "firewalld":
        if action != "allow" or source:
            fam = "ipv6" if ":" in source else "ipv4"
            verdict = {"allow": "accept", "deny": "drop", "reject": "reject", "limit": "accept"}[action]
            protos = ["tcp", "udp"] if proto == "any" else [proto]
            out = ""
            for pr in protos:
                rule = "rule family={}{} port port={} protocol={} {}".format(fam, ' source address="{}"'.format(source) if source else "",
                                                                            port.replace(":", "-"), pr, verdict)
                out += must(["firewall-cmd", "--permanent", "--add-rich-rule", rule])
        else:
            protos = ["tcp", "udp"] if proto == "any" else [proto]
            out = "".join(must(["firewall-cmd", "--permanent", "--add-port", "{}/{}".format(port.replace(":", "-"), pr)]) for pr in protos)
        must(["firewall-cmd", "--reload"])
        return {"output": out.strip()}
    raise SysError("no manageable firewall (ufw or firewalld) on this server")


def fw_delete(core, rid):
    fw = firewall(core)
    rule = next((r for r in fw["rules"] if r["id"] == str(rid)), None)
    if not rule:
        raise SysError("rule not found (the list changed? reload)")
    lets_in = rule["action"] in ("ALLOW", "LIMIT") or (rule["action"] == "RULE" and "accept" in rule["to"])
    if lets_in and (_rule_ports(rule["to"]) & set(protected_ports(core)) or re.search(r"\b(ssh|OpenSSH)\b", rule["to"])):
        raise SysError("refused: this rule lets in SSH/dashboard traffic — deleting it could lock you out")
    if fw["backend"] == "ufw":
        return {"output": must(["ufw", "--force", "delete", str(rid)]).strip()}
    if fw["backend"] == "firewalld":
        kind, _, val = str(rid).partition(":")
        flag = {"port": "--remove-port", "service": "--remove-service", "rich": "--remove-rich-rule"}.get(kind)
        if not flag:
            raise SysError("bad rule id")
        if kind == "service" and val in ("ssh",):
            raise SysError("refused: removing the ssh service would lock you out")
        out = must(["firewall-cmd", "--permanent", flag, val])
        must(["firewall-cmd", "--reload"])
        return {"output": out.strip()}
    raise SysError("no manageable firewall")


def block_ip(core, ip, protect=()):
    """Drop all traffic from one IP (an unwanted login / attacker). Never the caller's own or a trusted address."""
    import ipaddress
    from .core import ip_in
    try:
        a = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        raise SysError("not an IP address")
    if a.is_loopback or a.is_unspecified or a.is_multicast:
        raise SysError("refused: {} cannot be blocked".format(a))
    if str(a) in {str(p) for p in protect if p}:
        raise SysError("refused: {} is the address you are using right now — blocking it would lock you out".format(a))
    if ip_in(str(a), core.settings()["logins"]["trusted_networks"]) or ip_in(str(a), core.settings()["security"]["allowed_networks"]):
        raise SysError("refused: {} is in a trusted / allowed network (Settings)".format(a))
    fw = firewall(core)
    if fw["backend"] == "ufw":
        out = must(["ufw", "insert", "1", "deny", "from", str(a)])
        return {"output": out.strip(), "active": fw["active"]}
    if fw["backend"] == "firewalld":
        if not fw["active"]:
            raise SysError("firewalld is not running — turn the firewall on first (System → Firewall)")
        rule = 'rule family={} source address="{}" drop'.format("ipv6" if a.version == 6 else "ipv4", a)
        out = must(["firewall-cmd", "--permanent", "--add-rich-rule", rule])
        must(["firewall-cmd", "--reload"])
        return {"output": out.strip(), "active": True}
    raise SysError("no manageable firewall (ufw or firewalld) on this server")


def fw_set(core, enable):
    fw = firewall(core)
    if fw["backend"] == "ufw":
        if enable:
            for p in protected_ports(core):                      # never enable without SSH + dashboard allowed
                run(["ufw", "allow", "{}/tcp".format(p)])
            return {"output": must(["ufw", "--force", "enable"]).strip(), "allowed_first": protected_ports(core)}
        return {"output": must(["ufw", "disable"]).strip()}
    if fw["backend"] == "firewalld":
        if enable:
            must(["systemctl", "enable", "--now", "firewalld"], timeout=60)
            for p in protected_ports(core):
                run(["firewall-cmd", "--permanent", "--add-port", "{}/tcp".format(p)])
            must(["firewall-cmd", "--reload"])
            return {"output": "firewalld enabled", "allowed_first": protected_ports(core)}
        must(["systemctl", "disable", "--now", "firewalld"], timeout=60)
        return {"output": "firewalld disabled"}
    raise SysError("no manageable firewall (install ufw: apt-get install ufw)")


# ===================================================================== disks & SMART
_smart_cache = {"ts": 0, "data": None}


def _lsblk():
    for cols in ("NAME,PATH,SIZE,TYPE,MODEL,SERIAL,ROTA,TRAN,FSTYPE,MOUNTPOINTS", "NAME,PATH,SIZE,TYPE,MODEL,SERIAL,ROTA,TRAN,FSTYPE,MOUNTPOINT"):
        rc, out, _ = run(["lsblk", "-J", "-b", "-o", cols])
        d = _json_or_none(out) if rc == 0 else None
        if d:
            return d.get("blockdevices") or []
    return []


def _smart(dev):
    rc, out, err = run(["smartctl", "-j", "-a", dev], timeout=60)
    d = _json_or_none(out)
    if not d:
        return {"available": False, "error": (err or out or "no data").strip()[:200]}
    st = (d.get("smart_status") or {}).get("passed")
    attrs = {a.get("id"): a for a in ((d.get("ata_smart_attributes") or {}).get("table") or [])}
    raw = lambda i: ((attrs.get(i) or {}).get("raw") or {}).get("value")
    nv = d.get("nvme_smart_health_information_log") or {}
    msgs = [m.get("string") for m in ((d.get("smartctl") or {}).get("messages") or []) if m.get("severity") == "error"]
    if st is None and not nv and not attrs:
        return {"available": False, "error": "; ".join(filter(None, msgs)) or "SMART not supported (virtual disk?)"}
    return {"available": True, "passed": st, "temp": (d.get("temperature") or {}).get("current"),
            "hours": (d.get("power_on_time") or {}).get("hours"), "reallocated": raw(5), "pending": raw(197),
            "uncorrectable": raw(198), "nvme_used_pct": nv.get("percentage_used"), "nvme_media_errors": nv.get("media_errors"),
            "nvme_warning": nv.get("critical_warning"), "model": d.get("model_name"), "serial": d.get("serial_number"),
            "firmware": d.get("firmware_version")}


def smart_problem(s):
    if not s or not s.get("available"):
        return None
    if s.get("passed") is False:
        return "SMART overall health FAILED"
    bad = [(k, s.get(k)) for k in ("reallocated", "pending", "uncorrectable", "nvme_media_errors") if (s.get(k) or 0) > 0]
    if s.get("nvme_warning"):
        bad.append(("nvme_critical_warning", s["nvme_warning"]))
    if (s.get("nvme_used_pct") or 0) >= 90:
        bad.append(("nvme_wear_pct", s["nvme_used_pct"]))
    return ", ".join("{}={}".format(k, v) for k, v in bad) or None


def disks(refresh=False):
    devs = _lsblk()
    smart = has("smartctl")
    if smart and (refresh or time.time() - _smart_cache["ts"] > 600 or _smart_cache["data"] is None):
        data = {}
        for d in devs:
            if d.get("type") == "disk" and not re.match(r"^(loop|ram|zram|sr)", d.get("name", "")):
                data[d.get("path") or "/dev/" + d["name"]] = _smart(d.get("path") or "/dev/" + d["name"])
        _smart_cache.update(ts=time.time(), data=data)
    out = []
    for d in devs:
        if d.get("type") != "disk" or re.match(r"^(loop|ram|zram)", d.get("name", "")):
            continue
        path = d.get("path") or "/dev/" + d["name"]
        parts = []

        def walk(n, depth=0):
            for c in n.get("children") or []:
                mps = c.get("mountpoints") or ([c.get("mountpoint")] if c.get("mountpoint") else [])
                parts.append({"name": c.get("name"), "size": c.get("size"), "type": c.get("type"), "fstype": c.get("fstype"),
                              "mounts": [m for m in mps if m], "depth": depth})
                walk(c, depth + 1)
        walk(d)
        s = (_smart_cache["data"] or {}).get(path) if smart else None
        out.append({"name": d.get("name"), "path": path, "size": d.get("size"), "model": (d.get("model") or "").strip(),
                    "serial": d.get("serial"), "rotational": str(d.get("rota")) in ("1", "True", "true"), "transport": d.get("tran"),
                    "partitions": parts, "smart": s, "problem": smart_problem(s)})
    return {"smartctl": smart, "disks": out, "checked": _smart_cache["ts"] or None}


# ===================================================================== cron
OFF = "#didban-off# "
OLD_OFF = "#servermon-off# "          # marker written by releases before the rename


def _off_prefix(line):
    return OFF if line.startswith(OFF) else OLD_OFF if line.startswith(OLD_OFF) else ""


def _cron_files():
    files = []
    if host_exists("/etc/crontab"):
        files.append(("/etc/crontab", "system", None))
    for f in sorted(glob.glob(hp("/etc/cron.d/*"))):
        if os.path.isfile(f) and not f.endswith((".dpkg-dist", ".dpkg-old", "~")) and not os.path.basename(f).startswith("."):
            files.append(("/etc/cron.d/" + os.path.basename(f), "system", None))
    for spool in ("/var/spool/cron/crontabs", "/var/spool/cron"):
        for f in sorted(glob.glob(hp(spool + "/*"))):
            if os.path.isfile(f) and USER_RE.match(os.path.basename(f)):
                files.append((spool + "/" + os.path.basename(f), "user", os.path.basename(f)))
    return files


def cron():
    jobs = []
    for path, kind, owner in _cron_files():
        for i, line in enumerate(_read(path).splitlines()):
            pre = _off_prefix(line)
            off = bool(pre)
            body = line[len(pre):]
            s = body.strip()
            if not s or s.startswith("#") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*=", s):
                continue
            p = s.split(None, 5 if kind == "user" or s.startswith("@") else 6)
            if s.startswith("@"):
                sched, rest = p[0], p[1:]
            else:
                sched, rest = " ".join(p[:5]), p[5:]
            if kind == "system" and rest:
                user, command = rest[0], " ".join(rest[1:]) if len(rest) > 1 else ""
            else:
                user, command = owner, " ".join(rest)
            if not command and kind == "system" and not s.startswith("@"):
                continue
            jobs.append({"file": path, "line": i, "schedule": sched, "user": user, "command": command[:500], "enabled": not off,
                         "hash": hashlib.sha1(line.encode()).hexdigest()[:12], "human": cron_human(sched)})
    periodic = {}
    for d in ("hourly", "daily", "weekly", "monthly"):
        periodic[d] = sorted(os.path.basename(f) for f in glob.glob(hp("/etc/cron.{}/*".format(d))) if not os.path.basename(f).startswith("."))
    return {"jobs": jobs, "periodic": periodic}


def cron_human(s):
    special = {"@reboot": "at boot", "@hourly": "every hour", "@daily": "every day 00:00", "@midnight": "every day 00:00",
               "@weekly": "every Sunday 00:00", "@monthly": "1st of month 00:00", "@yearly": "every year", "@annually": "every year"}
    if s in special:
        return special[s]
    p = s.split()
    if len(p) != 5:
        return ""
    m, h, dom, mon, dow = p
    if (m, h, dom, mon, dow) == ("*", "*", "*", "*", "*"):
        return "every minute"
    if m.startswith("*/") and h == dom == mon == dow == "*":
        return "every {} min".format(m[2:])
    if m.isdigit() and h == "*" and dom == mon == dow == "*":
        return "hourly at :{:02d}".format(int(m))
    if m.isdigit() and h.isdigit() and mon == "*":
        t = "{:02d}:{:02d}".format(int(h), int(m))
        if dom == "*" and dow == "*":
            return "daily " + t
        if dom == "*":
            return "weekly ({}) {}".format(dow, t)
        if dow == "*":
            return "monthly (day {}) {}".format(dom, t)
    return ""


def cron_toggle(path, line, h, enable):
    allowed = {f[0] for f in _cron_files()}
    if path not in allowed:
        raise SysError("not a cron file")
    lines = _read(path).split("\n")
    if not 0 <= int(line) < len(lines) or hashlib.sha1(lines[int(line)].encode()).hexdigest()[:12] != h:
        raise SysError("the file changed meanwhile — reload and try again")
    cur = lines[int(line)]
    pre = _off_prefix(cur)
    if enable and pre:
        lines[int(line)] = cur[len(pre):]
    elif not enable and not pre:
        lines[int(line)] = OFF + cur
    else:
        return {"changed": False}
    hpath = hp(path)
    st = os.stat(hpath)
    with open(hpath + ".didban.bak", "w") as fh:
        fh.write("\n".join(l if i != int(line) else cur for i, l in enumerate(lines)))
    os.chmod(hpath + ".didban.bak", 0o600)
    tmp = hpath + ".didban.tmp"
    with open(tmp, "w") as fh:
        fh.write("\n".join(lines))
    os.chown(tmp, st.st_uid, st.st_gid)
    os.chmod(tmp, st.st_mode & 0o7777)
    os.replace(tmp, hpath)
    try:                                                    # cron notices changes by directory mtime
        os.utime(os.path.dirname(hpath))
    except OSError:
        pass
    return {"changed": True, "enabled": enable}


# ===================================================================== background SMART watch
class DiskWatch(Worker):
    """Checks SMART health every 6 hours and raises alerts on failing disks."""
    name = "smart"

    def loop(self):
        last = {}
        while True:
            if not has("smartctl"):
                self.status.update(state="idle", warning="smartctl not installed (apt-get install smartmontools)")
                time.sleep(3600)
                continue
            for d in disks(refresh=True)["disks"]:
                prob = d["problem"]
                if prob and last.get(d["path"]) != prob:
                    self.core.alert("critical", "disk", "Disk {} ({}) health problem: {}".format(d["path"], d["model"], prob),
                                    key="smart:" + d["path"])
                    self.core.add_event(time.time(), "smartd", "Hardware", "critical", "Disk {} health: {}".format(d["path"], prob))
                last[d["path"]] = prob
            self.ok(disks=len(last))
            time.sleep(6 * 3600)
