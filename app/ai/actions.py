"""Catalog of remediation actions the AI may PROPOSE.

The AI never runs these itself: they are executed only after admin approval,
or automatically when Auto mode is on AND the action is low risk AND allowed in settings.
Risk comes from this catalog (never from the AI).
"""
from __future__ import annotations

import os
import re
import shlex
import subprocess
import time

from ..hostenv import cmd

UNIT_RE = re.compile(r"^[A-Za-z0-9@._:\\-]{1,200}$")
PROTECTED_UNITS = re.compile(r"^(ssh|sshd|didban|systemd-|dbus|auditd|networking|NetworkManager|systemd-networkd|"
                             r"getty|user@|init|polkit)", re.I)
RISK_ORDER = {"low": 0, "medium": 1, "high": 2}

CATALOG = {
    "restart_service": {"risk": "low", "params": ["unit"], "desc": "systemctl restart <unit>"},
    "start_service": {"risk": "low", "params": ["unit"], "desc": "systemctl start <unit>"},
    "reset_failed_service": {"risk": "low", "params": ["unit"], "desc": "systemctl reset-failed <unit> then start it"},
    "stop_service": {"risk": "medium", "params": ["unit"], "desc": "systemctl stop <unit>"},
    "restart_container": {"risk": "low", "params": ["container"], "desc": "docker restart <container>"},
    "start_container": {"risk": "low", "params": ["container"], "desc": "docker start <container>"},
    "stop_container": {"risk": "medium", "params": ["container"], "desc": "docker stop <container>"},
    "journal_vacuum": {"risk": "low", "params": ["size_mb"], "desc": "journalctl --vacuum-size=<size_mb>M (free disk)"},
    "apt_clean": {"risk": "low", "params": [], "desc": "apt-get clean (delete downloaded .deb cache)"},
    "clean_tmp": {"risk": "low", "params": ["days"], "desc": "delete files in /tmp and /var/tmp older than <days> days"},
    "logrotate_force": {"risk": "low", "params": [], "desc": "logrotate -f /etc/logrotate.conf"},
    "docker_prune": {"risk": "medium", "params": [], "desc": "remove dangling docker images and build cache"},
    "dpkg_configure": {"risk": "medium", "params": [], "desc": "dpkg --configure -a (finish interrupted install)"},
    "kill_process": {"risk": "medium", "params": ["pid"], "desc": "kill -TERM <pid>"},
    "run_command": {"risk": "high", "params": ["command"], "desc": "run a custom shell command (admin approval only)"},
}


def describe_catalog() -> str:
    return "\n".join("- {} ({} risk) params={}: {}".format(k, v["risk"], v["params"], v["desc"]) for k, v in CATALOG.items())


def validate(core, type_, params: dict):
    """Return (clean_params, risk). Raises ValueError."""
    if type_ not in CATALOG:
        raise ValueError("unknown action type '{}'".format(type_))
    spec = CATALOG[type_]
    params = params or {}
    clean = {}
    risk = spec["risk"]
    if "unit" in spec["params"]:
        u = str(params.get("unit", "")).strip()
        if not UNIT_RE.match(u):
            raise ValueError("invalid unit name")
        if "." not in u:
            u += ".service"
        r = subprocess.run(cmd(["systemctl", "cat", u]), capture_output=True, text=True)
        if r.returncode != 0:
            raise ValueError("unit {} does not exist".format(u))
        if PROTECTED_UNITS.match(u):
            risk = "high"
        clean["unit"] = u
    if "container" in spec["params"]:
        name = str(params.get("container", "")).strip().lstrip("/")
        if not core.docker or not core.docker.api.available():
            raise ValueError("docker not available")
        c = core.docker.api.find(name)
        if not c:
            raise ValueError("container {} not found".format(name))
        clean["container"] = (c.get("Names") or ["/" + c["Id"][:12]])[0].lstrip("/")
        if clean["container"] == "didban":
            risk = "high"                                   # never auto-restart ourselves
    if "size_mb" in spec["params"]:
        clean["size_mb"] = max(100, min(int(params.get("size_mb", 500)), 10000))
    if "days" in spec["params"]:
        clean["days"] = max(3, min(int(params.get("days", 7)), 365))
    if "pid" in spec["params"]:
        pid = int(params.get("pid", 0))
        if pid <= 1 or pid == os.getpid() or not os.path.exists("/proc/{}".format(pid)):
            raise ValueError("invalid pid")
        with open("/proc/{}/comm".format(pid)) as f:
            comm = f.read().strip()
        if comm in ("sshd", "systemd", "init", "auditd", "dockerd", "containerd", "journald", "systemd-journal"):
            risk = "high"
        clean["pid"] = pid
        clean["process"] = comm
    if "command" in spec["params"]:
        if not core.settings()["ai"]["allow_custom_commands"]:
            raise ValueError("custom commands are disabled (Settings → AI → allow custom commands)")
        command = str(params.get("command", "")).strip()
        if not command or len(command) > 1000:
            raise ValueError("invalid command")
        clean["command"] = command
    return clean, risk


def _sh(argv, timeout=180):
    r = subprocess.run(cmd(argv), capture_output=True, text=True, errors="replace", timeout=timeout)
    out = ((r.stdout or "") + (r.stderr or "")).strip()[-4000:]
    if r.returncode != 0:
        raise RuntimeError("exit {}: {}".format(r.returncode, out))
    return out


def execute(core, type_, params: dict) -> str:
    """Execute an already-validated action. Returns output text; raises on failure."""
    p = params
    if type_ in ("restart_service", "start_service", "stop_service"):
        verb = type_.split("_")[0]
        _sh(["systemctl", verb, p["unit"]])
        time.sleep(3)
        state = subprocess.run(cmd(["systemctl", "is-active", p["unit"]]), capture_output=True, text=True).stdout.strip()
        if verb != "stop" and state != "active":
            raise RuntimeError("{} is '{}' after {}".format(p["unit"], state, verb))
        return "{} {} -> {}".format(verb, p["unit"], state)
    if type_ == "reset_failed_service":
        _sh(["systemctl", "reset-failed", p["unit"]])
        _sh(["systemctl", "start", p["unit"]])
        time.sleep(3)
        state = subprocess.run(cmd(["systemctl", "is-active", p["unit"]]), capture_output=True, text=True).stdout.strip()
        if state != "active":
            raise RuntimeError("{} is '{}'".format(p["unit"], state))
        return "{} reset and started -> active".format(p["unit"])
    if type_ in ("restart_container", "start_container", "stop_container"):
        res = core.docker.control(p["container"], type_.split("_")[0])
        if type_ != "stop_container":
            time.sleep(5)
            c = core.docker.api.find(p["container"])
            if not c or c.get("State") != "running":
                raise RuntimeError("container {} is not running after {}".format(p["container"], type_))
        return "{} {} ok".format(res["action"], res["container"])
    if type_ == "journal_vacuum":
        return _sh(["journalctl", "--vacuum-size={}M".format(p["size_mb"])])
    if type_ == "apt_clean":
        return _sh(["apt-get", "clean"]) or "apt cache cleaned"
    if type_ == "clean_tmp":
        out = []
        for d in ("/tmp", "/var/tmp"):
            out.append(_sh(["find", d, "-xdev", "-type", "f", "-mtime", "+{}".format(p["days"]), "-delete", "-print"]))
        return "deleted:\n" + "\n".join(out)[-3000:]
    if type_ == "logrotate_force":
        return _sh(["logrotate", "-f", "/etc/logrotate.conf"]) or "logs rotated"
    if type_ == "docker_prune":
        a = core.docker.api.post('/images/prune?filters=%7B%22dangling%22%3A%5B%22true%22%5D%7D', timeout=600)
        b = core.docker.api.post("/build/prune", timeout=600)
        freed = (a or {}).get("SpaceReclaimed", 0) + (b or {}).get("SpaceReclaimed", 0)
        return "reclaimed {:.1f} MB".format(freed / 1e6)
    if type_ == "dpkg_configure":
        return _sh(["dpkg", "--configure", "-a"], timeout=900)
    if type_ == "kill_process":
        os.kill(p["pid"], 15)
        return "SIGTERM sent to {} ({})".format(p["pid"], p.get("process"))
    if type_ == "run_command":
        r = subprocess.run(cmd(["/bin/bash", "-c", p["command"]]), capture_output=True, text=True, errors="replace", timeout=600)
        out = ((r.stdout or "") + (r.stderr or "")).strip()[-4000:]
        if r.returncode != 0:
            raise RuntimeError("exit {}: {}".format(r.returncode, out))
        return out
    raise ValueError("unknown action")


def label(type_, params):
    p = dict(params or {})
    if type_ == "run_command":
        return "run: " + p.get("command", "")
    return "{} {}".format(type_, " ".join("{}={}".format(k, shlex.quote(str(v))) for k, v in p.items())).strip()
