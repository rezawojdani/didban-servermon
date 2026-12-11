"""Defensive network monitor.

Reads the same data as `ss -tunap` (/proc/net/tcp*, /proc/net/udp*) via psutil
and flags: New Connection, New Listening Port, Unusual Traffic, Suspicious Activity.
"""
from __future__ import annotations

import collections
import ipaddress
import os
import socket
import time
from urllib.parse import urlsplit

import psutil

from ..core import Worker

SHELLS = {"bash", "sh", "dash", "zsh", "ksh", "nc", "ncat", "netcat", "socat", "telnet", "perl", "python", "python3", "php", "ruby"}
BAD_DIRS = ("/tmp/", "/dev/shm/", "/var/tmp/", "/run/user/")


def own_endpoints(core):
    """Remote ip:port this program itself talks to (AI API, Telegram proxy, webhook, hub <-> agents).
    Their connections are expected, never "suspicious" (python running as root would otherwise look like a reverse shell)."""
    out = set()
    s = core.settings()
    urls = [s["ai"].get("base_url") or "", s["alerts"].get("telegram_proxy") or "", s["alerts"].get("webhook_url") or ""]
    if s["ai"].get("provider") == "ollama" and not s["ai"].get("base_url"):
        urls.append("http://127.0.0.1:11434")
    if (core.cfg.get("join") or {}).get("hub"):
        urls.append(core.cfg["join"]["hub"])
    for u in urls:
        try:
            p = urlsplit(u if "://" in u else "http://" + u)
            if not p.hostname:
                continue
            port = p.port or (443 if p.scheme == "https" else 80)
            for ai in socket.getaddrinfo(p.hostname, port, proto=socket.IPPROTO_TCP):
                out.add((ai[4][0], port))
        except (OSError, ValueError):
            continue
    if core.nodes:
        for n in core.nodes.list():
            out.add((n["address"], int(n["port"])))
    return out


def is_local(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip.split("%")[0])
        return a.is_loopback or a.is_unspecified
    except ValueError:
        return True


class NetworkMonitor(Worker):
    name = "network"

    def loop(self):
        core = self.core
        pinfo = {}                                   # pid -> (name, exe, user)
        seen = {}                                    # dedupe key -> ts
        baseline_listen = None
        prev_io = psutil.net_io_counters()
        prev_t = time.time()
        ewma = None
        try:
            with open("/proc/sys/net/ipv4/ip_local_port_range") as f:
                eph_low = int(f.read().split()[0])
        except (OSError, ValueError, IndexError):
            eph_low = 32768

        while True:
            cfg = core.settings()["network"]
            time.sleep(max(2, cfg["interval"]))
            now = time.time()
            trusted = set(cfg["trusted_ips"])
            bad_ports = set(cfg["suspicious_ports"])
            me = os.getpid()
            if now - getattr(self, "_own_ts", 0) > 300:          # refresh (DNS, settings) every 5 minutes
                self._own, self._own_ts = own_endpoints(core), now

            try:
                conns = psutil.net_connections(kind="inet")
            except psutil.AccessDenied:
                raise RuntimeError("need root to read connections")

            def proc(pid):
                if not pid:
                    return ("?", "", "")
                if pid not in pinfo:
                    try:
                        p = psutil.Process(pid)
                        pinfo[pid] = (p.name(), p.exe() or "", p.username())
                    except psutil.Error:
                        pinfo[pid] = ("?", "", "")
                return pinfo[pid]

            listen, states, per_ip, live = {}, collections.Counter(), collections.Counter(), []
            for c in conns:
                if not c.laddr:
                    continue
                if c.status == "LISTEN":
                    listen[(c.laddr.port, "tcp")] = c.pid
                elif c.type == 2 and not c.raddr and c.laddr.port < eph_low:    # UDP server (not ephemeral client)
                    listen[(c.laddr.port, "udp")] = c.pid
            listen_ports = {p for p, _ in listen}

            by_pid = {}
            for c in conns:
                states[c.status] += 1
                if c.pid:
                    d = by_pid.setdefault(c.pid, {"total": 0, "est": 0, "listen": 0})
                    d["total"] += 1
                    if c.status == "ESTABLISHED":
                        d["est"] += 1
                    elif c.status == "LISTEN":
                        d["listen"] += 1
                if not c.raddr:
                    continue
                rip, rport = c.raddr.ip, c.raddr.port
                lport = c.laddr.port if c.laddr else 0
                name, exe, user = proc(c.pid)
                inbound = lport in listen_ports
                if not is_local(rip):
                    per_ip[rip] += 1
                live.append({"proto": "tcp" if c.type == 1 else "udp", "local": "{}:{}".format(c.laddr.ip, lport),
                             "remote": "{}:{}".format(rip, rport), "status": c.status, "pid": c.pid,
                             "process": name, "user": user, "dir": "in" if inbound else "out"})
                if c.status != "ESTABLISHED" or is_local(rip) or rip in trusted:
                    continue
                if c.pid == me or (rip, rport) in self._own:        # Didban's own traffic (AI, Telegram, hub/agents)
                    continue

                where_l = "{}:{}".format(c.laddr.ip, lport)
                where_r = "{}:{}".format(rip, rport)
                # --- Suspicious Activity ---
                if (inbound and lport in bad_ports) or (not inbound and rport in bad_ports):
                    core.add_net_event("suspicious", "critical",
                                       "Suspicious Activity: connection on suspicious port {} ({} {})".format(
                                           lport if inbound else rport, name, where_r),
                                       "in" if inbound else "out", where_l, where_r, name)
                if exe.startswith(BAD_DIRS) or exe.endswith(" (deleted)"):
                    core.add_net_event("suspicious", "critical",
                                       "Suspicious Activity: process {} running from {} has network connection to {}".format(
                                           name, exe, where_r), "in" if inbound else "out", where_l, where_r, name)
                if name in SHELLS and not inbound:
                    core.add_net_event("suspicious", "critical",
                                       "Suspicious Activity: possible reverse shell — {} (user {}) connected to {}".format(
                                           name, user, where_r), "out", where_l, where_r, name)
                # --- New Connection (deduped) ---
                if inbound or cfg["log_outbound"]:
                    key = ("in", rip, lport, name) if inbound else ("out", rip, rport, name)
                    if now - seen.get(key, 0) > cfg["new_conn_dedupe_minutes"] * 60:
                        core.db.insert("net_events", {
                            "ts": now, "type": "new_connection", "severity": "info",
                            "direction": "in" if inbound else "out", "local": where_l, "remote": where_r,
                            "process": name,
                            "detail": "New Connection: {} {} {} ({})".format(
                                where_r, "->" if inbound else "<-", where_l, name)})
                    seen[key] = now

            # --- New / closed listening ports ---
            cur = {k: proc(pid)[0] for k, pid in listen.items()}
            if baseline_listen is None:
                baseline_listen = cur
            else:
                for k, name in cur.items():
                    if k not in baseline_listen and listen.get(k) != me:      # Didban's own ports are expected
                        core.add_net_event("new_listen", "warning",
                                           "New listening port {}/{} opened by {}".format(k[0], k[1], name),
                                           "in", ":{}".format(k[0]), None, name)
                for k, name in baseline_listen.items():
                    if k not in cur:
                        core.add_net_event("closed_listen", "info", "Listening port {}/{} closed ({})".format(k[0], k[1], name),
                                           "in", ":{}".format(k[0]), None, name, alert=False)
                baseline_listen = cur

            # --- Unusual Traffic ---
            for ip, n in per_ip.items():
                if n >= cfg["conn_per_ip_alert"] and ip not in trusted:
                    core.add_net_event("unusual_traffic", "warning",
                                       "Unusual Traffic: {} open connections from {}".format(n, ip), "in", None, ip)
            if states.get("SYN_RECV", 0) >= cfg["syn_recv_alert"]:
                core.add_net_event("unusual_traffic", "critical",
                                   "Unusual Traffic: {} half-open (SYN_RECV) connections — possible SYN flood".format(
                                       states["SYN_RECV"]))
            io = psutil.net_io_counters()
            dt = max(0.001, now - prev_t)
            mbps = ((io.bytes_recv - prev_io.bytes_recv) + (io.bytes_sent - prev_io.bytes_sent)) * 8 / dt / 1e6
            prev_io, prev_t = io, now
            if mbps >= cfg["traffic_alert_mbps"]:
                core.add_net_event("unusual_traffic", "warning",
                                   "Unusual Traffic: {:.1f} Mbps (limit {})".format(mbps, cfg["traffic_alert_mbps"]))
            elif ewma is not None and mbps > 10 and mbps > ewma * 8:
                core.add_net_event("unusual_traffic", "warning",
                                   "Unusual Traffic: spike {:.1f} Mbps (normal ~{:.1f})".format(mbps, ewma))
            ewma = mbps if ewma is None else ewma * 0.95 + mbps * 0.05

            # housekeeping
            if len(seen) > 20000:
                seen = {k: v for k, v in seen.items() if now - v < cfg["new_conn_dedupe_minutes"] * 60}
            alive = set(psutil.pids())
            for pid in [p for p in pinfo if p not in alive]:
                pinfo.pop(pid, None)

            core.conn_by_pid = by_pid
            core.net_live = {
                "ts": now, "mbps": mbps, "states": dict(states),
                "listening": sorted([{"port": k[0], "proto": k[1], "process": v} for k, v in cur.items()],
                                    key=lambda x: x["port"]),
                "top_remote": per_ip.most_common(15),
                "connections": sorted(live, key=lambda x: (x["status"] != "ESTABLISHED", x["process"]))[:400],
            }
            self.ok(connections=len(conns))
