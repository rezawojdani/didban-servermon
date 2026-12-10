"""Read-only diagnostic commands the AI may run by itself.

Commands are executed WITHOUT a shell (argv list) and must match this allowlist,
so the AI can look around but cannot change anything.
"""
from __future__ import annotations

import os
import re
import shlex
import subprocess

from ..hostenv import cmd

READ_PREFIXES = ("/etc/", "/var/log/", "/proc/", "/sys/", "/run/systemd/", "/opt/", "/srv/", "/home/", "/var/lib/docker/containers/")
DENY_PATH = re.compile(r"shadow|gshadow|/ssl/private|\.pem$|\.key$|id_rsa|id_ed25519|id_ecdsa|/\.ssh/|"
                       r"didban/config|/etc/sudoers|\.env$|credentials|secret|password|/proc/\d+/environ|/proc/kcore|/proc/\d+/mem",
                       re.I)

SYSTEMCTL_OK = {"status", "is-active", "is-enabled", "is-failed", "list-units", "list-unit-files", "list-timers",
                "show", "cat", "list-dependencies"}
DOCKER_OK = {"ps", "logs", "inspect", "stats", "images", "info", "version", "top", "port", "system", "network",
             "volume", "container", "compose"}
DOCKER_SUB_OK = {"ls", "inspect", "df", "ps", "logs", "config"}
JOURNAL_DENY = {"-f", "--follow", "--vacuum-size", "--vacuum-time", "--vacuum-files", "--rotate", "--flush",
                "--relinquish-var", "--smart-relinquish-var", "--setup-keys", "--update-catalog", "--sync"}
SIMPLE = {"df", "free", "uptime", "uname", "lsblk", "findmnt", "mount", "ps", "who", "w", "last", "id", "hostname",
          "timedatectl", "hostnamectl", "systemd-analyze", "vmstat", "iostat", "nproc", "lscpu", "ulimit",
          "dpkg", "apt-cache", "rpm", "getent", "resolvectl", "lsof", "ss", "netstat", "sysctl", "ip", "dmesg",
          "nginx", "apache2ctl", "apachectl", "sshd", "named-checkconf", "cat", "head", "tail", "ls", "stat",
          "du", "wc", "top", "ping", "grep", "find", "docker", "systemctl", "journalctl", "lsmod", "crontab",
          "ufw", "iptables", "nft", "date", "env", "swapon", "zcat"}
MAX_OUT = 12000


def _check_path(p):
    rp = os.path.realpath(p)
    if not rp.startswith(READ_PREFIXES) and rp not in ("/etc", "/var/log", "/proc", "/opt", "/srv", "/home"):
        raise ValueError("path not allowed: {}".format(p))
    if DENY_PATH.search(rp):
        raise ValueError("path not allowed (sensitive): {}".format(p))


def build(command: str):
    """Validate a command string and return argv; raises ValueError if not allowed."""
    if any(ch in command for ch in "\n\r`$;|&<>"):
        raise ValueError("shell syntax is not allowed; give one plain command")
    argv = shlex.split(command)
    if not argv:
        raise ValueError("empty command")
    exe = os.path.basename(argv[0])
    args = argv[1:]
    if exe not in SIMPLE:
        raise ValueError("command '{}' is not in the read-only allowlist".format(exe))
    flags = [a for a in args if a.startswith("-")]
    pos = [a for a in args if not a.startswith("-")]

    if exe == "systemctl":
        if not pos or pos[0] not in SYSTEMCTL_OK:
            raise ValueError("systemctl: only " + ", ".join(sorted(SYSTEMCTL_OK)))
        argv += ["--no-pager"]
    elif exe == "journalctl":
        if any(f.split("=")[0] in JOURNAL_DENY for f in flags):
            raise ValueError("journalctl: follow/vacuum/rotate options not allowed")
        if not any(f in ("-n", "--lines") or f.startswith(("-n", "--lines=")) for f in flags):
            argv += ["-n", "200"]
        argv += ["--no-pager"]
    elif exe == "docker":
        if not pos or pos[0] not in DOCKER_OK:
            raise ValueError("docker: only " + ", ".join(sorted(DOCKER_OK)))
        if pos[0] in ("system", "network", "volume", "container", "compose") and (len(pos) < 2 or pos[1] not in DOCKER_SUB_OK):
            raise ValueError("docker {}: only {}".format(pos[0], ", ".join(sorted(DOCKER_SUB_OK))))
        if pos[0] == "logs" or (len(pos) > 1 and pos[1] == "logs"):
            if "-f" in flags or "--follow" in flags:
                raise ValueError("docker logs --follow not allowed")
            if not any(f.startswith("--tail") or f == "-n" for f in flags):
                argv[2:2] = ["--tail", "200"]
        if pos[0] == "stats" and "--no-stream" not in flags:
            argv += ["--no-stream"]
        if "exec" in pos or "run" in pos or "rm" in pos or "cp" in pos:
            raise ValueError("docker: read-only only")
    elif exe in ("cat", "head", "tail", "ls", "stat", "du", "wc", "zcat"):
        if not pos and exe != "ls":
            raise ValueError("give a file path")
        for p in pos:
            if exe in ("head", "tail") and re.fullmatch(r"\d+", p):
                continue
            _check_path(p)
        if exe == "tail" and ("-f" in flags or "-F" in flags or "--follow" in flags):
            raise ValueError("tail -f not allowed")
    elif exe == "grep":
        if len(pos) < 2:
            raise ValueError("grep PATTERN FILE...")
        for p in pos[1:]:
            _check_path(p)
    elif exe == "find":
        if any(f in ("-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprintf", "-fls") for f in flags):
            raise ValueError("find: actions not allowed")
        if pos:
            _check_path(pos[0])
    elif exe == "ip":
        if not pos or pos[0] not in ("addr", "a", "route", "r", "link", "l", "neigh", "-s") or \
                any(p in ("add", "del", "delete", "set", "change", "replace", "flush") for p in pos):
            raise ValueError("ip: show commands only")
    elif exe in ("iptables", "nft", "ufw"):
        if exe == "iptables" and (not (set(flags) & {"-L", "-S", "--list"}) or
                                  any(f in ("-A", "-D", "-I", "-F", "-X", "-P", "-R", "-Z", "-N") for f in flags)):
            raise ValueError("iptables: -L/-S listing only")
        if exe == "nft" and pos[:1] != ["list"]:
            raise ValueError("nft: list only")
        if exe == "ufw" and pos[:1] != ["status"]:
            raise ValueError("ufw: status only")
    elif exe == "sysctl":
        if any("=" in a for a in args) or "-w" in flags or "-p" in flags or "--system" in flags:
            raise ValueError("sysctl: read only")
    elif exe == "ping":
        argv = ["ping", "-c", "3", "-W", "2"] + [a for a in pos[:1]]
    elif exe in ("nginx", "apache2ctl", "apachectl", "sshd", "named-checkconf"):
        if exe in ("nginx", "sshd") and flags not in (["-t"], ["-T"]):
            raise ValueError("{}: only -t".format(exe))
        if exe in ("apache2ctl", "apachectl") and pos not in (["configtest"], ["-S"]) and flags != ["-S"]:
            raise ValueError("apachectl: configtest / -S only")
    elif exe == "dpkg":
        if not flags or flags[0] not in ("-l", "-s", "-L", "--audit", "-C", "--get-selections"):
            raise ValueError("dpkg: query options only")
    elif exe == "crontab":
        if flags != ["-l"] and flags[:1] != ["-l"]:
            raise ValueError("crontab: -l only")
    elif exe == "top":
        argv = ["top", "-b", "-n", "1"]
    elif exe == "lsof":
        if not any(f.startswith("-i") for f in flags) and "+D" not in args:
            argv = ["lsof", "-nP", "-i"]
    elif exe == "env":
        raise ValueError("env not allowed")
    elif exe == "ps":
        if any("e" in p for p in pos) or any(f in ("--env",) for f in flags):
            raise ValueError("ps: environment output not allowed")
    elif exe == "getent" and pos[:1] not in (["hosts"], ["passwd"], ["group"], ["services"]):
        raise ValueError("getent: hosts/passwd/group/services")
    return argv


def run(command: str, timeout=20) -> str:
    try:
        argv = build(command)
    except ValueError as e:
        return "REFUSED: {}".format(e)
    try:
        r = subprocess.run(cmd(argv), capture_output=True, text=True, errors="replace", timeout=timeout,
                           env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "SYSTEMD_COLORS": "0"})
        out = (r.stdout or "") + (("\n[stderr]\n" + r.stderr) if r.stderr.strip() else "")
        if len(out) > MAX_OUT:
            out = out[:MAX_OUT // 3] + "\n...[truncated]...\n" + out[-MAX_OUT * 2 // 3:]
        return "exit={}\n{}".format(r.returncode, out)
    except subprocess.TimeoutExpired:
        return "ERROR: timed out after {}s".format(timeout)
    except FileNotFoundError:
        return "ERROR: command not installed"
