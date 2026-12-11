"""Docker monitor: containers, health, stats, events (die/oom/unhealthy) and error lines in container logs.

Talks to the Docker Engine API directly over /var/run/docker.sock (no extra dependency).
"""
from __future__ import annotations

import collections
import http.client
import json
import os
import re
import socket
import struct
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

from ..core import Worker

# Lines that contain an error word but are not problems: log levels below ERROR, and messages that say so themselves
# ("this warning is normal", "fitting without it", "retrying", …). Always applied, on top of Settings → Docker.
BENIGN = re.compile(
    r"level=(info|debug|trace|warn|warning|notice)\b|\b(INFO|DEBUG|TRACE|WARN|WARNING|NOTICE)\b[\]:| ]"
    r"|\[(info|debug|warn|warning|notice)\]|\bwarning:|\bis normal\b|\bexpected\b|\bharmless\b|\bcan be ignored\b"
    r"|fitting without it|will retry|retrying in|\b0 (errors?|failures?|failed)\b|\bno errors?\b|errors?=0\b|failed=0\b",
    re.I)
BURST_SECONDS = 5           # lines of one container within this window form one event (one problem)


SOCK = os.environ.get("DOCKER_SOCK", "/var/run/docker.sock")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")


class _UnixConn(http.client.HTTPConnection):
    def __init__(self, path, timeout=30):
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self._path)
        self.sock = s


class DockerAPI:
    def __init__(self, path=SOCK):
        self.path = path

    def available(self):
        return os.path.exists(self.path)

    def request(self, method, url, timeout=30, body=None):
        c = _UnixConn(self.path, timeout)
        c.request(method, url, body=json.dumps(body) if body is not None else None,
                  headers={"Content-Type": "application/json"} if body is not None else {})
        r = c.getresponse()
        data = r.read()
        c.close()
        if r.status >= 400:
            try:
                msg = json.loads(data).get("message")
            except ValueError:
                msg = data[:300]
            raise RuntimeError("docker {} {}: {}".format(method, url.split("?")[0], msg))
        return json.loads(data) if data and data[:1] in (b"{", b"[") else data

    def get(self, url, timeout=30):
        return self.request("GET", url, timeout)

    def post(self, url, timeout=60):
        return self.request("POST", url, timeout)

    def stream(self, url, timeout=None):
        c = _UnixConn(self.path, timeout)
        c.request("GET", url)
        r = c.getresponse()
        if r.status >= 400:
            raise RuntimeError("docker stream {}: {}".format(r.status, r.read()[:200]))
        return c, r

    # ----- helpers -----
    def containers(self, all_=True):
        return self.get("/containers/json?all={}".format(1 if all_ else 0))

    def find(self, name_or_id):
        for c in self.containers():
            names = [n.lstrip("/") for n in c.get("Names", [])]
            if name_or_id in names or c["Id"].startswith(name_or_id):
                return c
        return None

    def logs_tail(self, cid, tail=200):
        info = self.get("/containers/{}/json".format(cid))
        raw = self.get("/containers/{}/logs?stdout=1&stderr=1&timestamps=1&tail={}".format(cid, int(tail)))
        return demux(raw, info["Config"].get("Tty"))


def demux(raw: bytes, tty: bool) -> str:
    """Docker multiplexed stream -> text (8-byte frame headers when the container has no TTY)."""
    if tty or not raw:
        return raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)
    out, i = [], 0
    while i + 8 <= len(raw):
        size = struct.unpack(">I", raw[i + 4:i + 8])[0]
        out.append(raw[i + 8:i + 8 + size])
        i += 8 + size
    return b"".join(out).decode("utf-8", "replace")


def short(c):
    return (c.get("Names") or ["/" + c["Id"][:12]])[0].lstrip("/")


class DockerMonitor(Worker):
    name = "docker"

    def __init__(self, core):
        super().__init__(core)
        self.api = DockerAPI()
        self.prev_cpu = {}
        self.followers = {}                 # container id -> thread
        self.deaths = collections.defaultdict(collections.deque)
        self.pool = ThreadPoolExecutor(max_workers=6)
        core.docker = self

    def loop(self):
        core = self.core
        while True:
            cfg = core.settings()["docker"]
            if not cfg["enabled"] or not self.api.available():
                core.docker_live = {"available": False, "containers": []}
                self.status.update(state="idle", error=None if not cfg["enabled"] else "docker not installed")
                time.sleep(30)
                continue
            try:
                info = self.api.get("/info", timeout=10)
            except Exception as e:
                core.docker_live = {"available": False, "containers": [], "error": str(e)}
                self.status.update(state="error", error=str(e)[:300])
                time.sleep(30)
                continue
            if not getattr(self, "_events_thread", None) or not self._events_thread.is_alive():
                self._events_thread = threading.Thread(target=self._events, daemon=True)
                self._events_thread.start()
            break
        while True:
            cfg = core.settings()["docker"]
            try:
                conts = self.api.containers()
            except Exception as e:
                self.status.update(state="error", error=str(e)[:300])
                time.sleep(15)
                continue
            rows = list(self.pool.map(self._detail, conts))
            core.docker_live = {"available": True, "version": info.get("ServerVersion"), "ts": time.time(),
                                "containers": sorted(rows, key=lambda r: (r["state"] != "running", r["name"]))}
            if cfg["watch_logs"]:
                for c in conts:
                    if c["State"] == "running" and (c["Id"] not in self.followers or not self.followers[c["Id"]].is_alive()):
                        t = threading.Thread(target=self._follow, args=(c["Id"], short(c)), daemon=True)
                        self.followers[c["Id"]] = t
                        t.start()
            for cid in [k for k, t in self.followers.items() if not t.is_alive()]:
                self.followers.pop(cid, None)
            self.ok(containers=len(rows), running=sum(1 for r in rows if r["state"] == "running"))
            time.sleep(10)

    def _detail(self, c):
        row = {"id": c["Id"][:12], "name": short(c), "image": c.get("Image"), "state": c.get("State"),
               "status": c.get("Status"), "created": c.get("Created"), "ports": sorted({
                   "{}{}->{}/{}".format(p.get("IP", "") + ":" if p.get("PublicPort") else "", p.get("PublicPort", ""),
                                        p.get("PrivatePort"), p.get("Type")) for p in c.get("Ports", [])}),
               "health": None, "restarts": 0, "oom": False, "exit_code": None,
               "cpu": None, "mem": None, "mem_limit": None, "compose": (c.get("Labels") or {}).get("com.docker.compose.project")}
        try:
            ins = self.api.get("/containers/{}/json".format(c["Id"]), timeout=10)
            st = ins.get("State", {})
            row.update(health=(st.get("Health") or {}).get("Status"), restarts=ins.get("RestartCount", 0),
                       oom=st.get("OOMKilled", False), exit_code=st.get("ExitCode"),
                       restart_policy=(ins.get("HostConfig", {}).get("RestartPolicy") or {}).get("Name"))
            if c.get("State") == "running":
                s = self.api.get("/containers/{}/stats?stream=false&one-shot=true".format(c["Id"]), timeout=10)
                cpu = s.get("cpu_stats", {})
                tot = cpu.get("cpu_usage", {}).get("total_usage", 0)
                sysu = cpu.get("system_cpu_usage", 0)
                prev = self.prev_cpu.get(c["Id"])
                if prev and sysu > prev[1]:
                    row["cpu"] = round((tot - prev[0]) / (sysu - prev[1]) * (cpu.get("online_cpus") or 1) * 100, 1)
                self.prev_cpu[c["Id"]] = (tot, sysu)
                m = s.get("memory_stats", {})
                stats = m.get("stats", {})
                row["mem"] = max(0, m.get("usage", 0) - stats.get("inactive_file", stats.get("cache", 0)))
                row["mem_limit"] = m.get("limit")
        except Exception:
            pass
        if row["health"] == "unhealthy":
            self.core.alert("error", "docker", "Container {} is UNHEALTHY".format(row["name"]), key="dk:unh:" + row["name"])
        return row

    # ----- docker events: die / oom / health -----
    def _events(self):
        core = self.core
        while True:
            try:
                filt = urllib.parse.quote(json.dumps({"type": ["container"]}))
                conn, r = self.api.stream("/events?filters=" + filt)
                while True:
                    line = r.readline()
                    if not line:
                        break
                    try:
                        e = json.loads(line)
                    except ValueError:
                        continue
                    self._on_event(e)
                conn.close()
            except Exception as ex:
                self.status["warning"] = "events: " + str(ex)[:200]
            time.sleep(5)

    def _on_event(self, e):
        core = self.core
        action = e.get("Action", "") or e.get("status", "")
        attrs = (e.get("Actor") or {}).get("Attributes", {})
        name = attrs.get("name", (e.get("id") or "")[:12])
        ts = e.get("time", time.time())
        src = "docker/" + name
        if action == "die":
            code = attrs.get("exitCode", "?")
            if code not in ("0", "143", "130"):                       # 0 normal, 143 SIGTERM, 130 SIGINT
                core.add_event(ts, src, "Docker", "error", "Container {} exited with code {}".format(name, code),
                               "image: {}".format(attrs.get("image", "")))
                core.alert("error", "docker", "Container {} died (exit code {})".format(name, code), key="dk:die:" + name)
            dq = self.deaths[name]
            dq.append(ts)
            while dq and ts - dq[0] > 600:
                dq.popleft()
            if len(dq) >= core.settings()["docker"]["crashloop_restarts"]:
                core.add_event(ts, src, "Docker", "critical",
                               "Container {} is crash-looping ({} restarts in 10 min)".format(name, len(dq)))
                core.alert("critical", "docker", "Container {} is crash-looping".format(name), key="dk:loop:" + name)
                dq.clear()
        elif action == "oom":
            core.add_event(ts, src, "Docker", "critical", "Container {} ran out of memory (OOM)".format(name))
            core.alert("critical", "docker", "Container {} OOM killed".format(name), key="dk:oom:" + name)
        elif action.startswith("health_status: unhealthy"):
            core.add_event(ts, src, "Docker", "error", "Container {} became unhealthy".format(name))
        elif action in ("start", "stop", "restart", "destroy", "create"):
            core.add_event(ts, src, "Docker", "info", "Container {}: {}".format(name, action),
                           "image: {}".format(attrs.get("image", "")))

    # ----- error lines in container logs -----
    def _follow(self, cid, name):
        core = self.core
        try:
            info = self.api.get("/containers/{}/json".format(cid), timeout=10)
            tty = info["Config"].get("Tty")
            conn, r = self.api.stream("/containers/{}/logs?follow=1&stdout=1&stderr=1&since={}".format(cid, int(time.time())))
        except Exception:
            return
        recent = {}
        burst = None                                     # (event id, last line ts) of the current burst
        context = collections.deque(maxlen=6)
        minute, count = 0, 0
        buf = b""
        try:
            while True:
                if tty:
                    chunk = r.read1(65536) if hasattr(r, "read1") else r.read(1024)
                    if not chunk:
                        break
                    buf += chunk
                else:
                    hdr = r.read(8)
                    if len(hdr) < 8:
                        break
                    size = struct.unpack(">I", hdr[4:8])[0]
                    buf += r.read(size)
                while b"\n" in buf:
                    raw, buf = buf.split(b"\n", 1)
                    line = raw.decode("utf-8", "replace").rstrip("\r")
                    if not line.strip():
                        continue
                    cfg = core.settings()["docker"]
                    if re.search(cfg["log_error_pattern"], line, re.I) and not re.search(cfg["log_ignore_pattern"], line) \
                            and not BENIGN.search(line):
                        now = time.time()
                        if burst and now - burst[1] < BURST_SECONDS:      # same burst: add the line to that event
                            core.append_event(burst[0], line)
                            burst = (burst[0], now)
                            context.append(line[:500])
                            continue
                        if int(now // 60) != minute:
                            minute, count = int(now // 60), 0
                        key = re.sub(r"\d+", "#", line)[:160]
                        prev = recent.get(key)
                        if prev and now - prev[1] < 120:
                            core.bump_event(prev[0])
                        elif count < 30:
                            count += 1
                            sev = "critical" if re.search(r"\b(fatal|panic|oom|emerg)\b", line, re.I) else "error"
                            clean = re.sub(r"^\S*\d{4}-\d\d-\d\d[T ][\d:.,]+\S*\s*", "", line)
                            rid = core.add_event(now, "docker/" + name, "Docker", sev,
                                                 "{}: {}".format(name, clean[:160]),
                                                 "\n".join(list(context) + [line])[-3000:])
                            recent[key] = (rid, now)
                            burst = (rid, now)
                            if len(recent) > 500:
                                recent = {k: v for k, v in recent.items() if now - v[1] < 120}
                            if sev == "critical":
                                core.alert("critical", "docker", "{}: {}".format(name, clean[:200]), key="dk:log:" + key)
                    context.append(line[:500])
        except Exception:
            pass
        finally:
            conn.close()

    # ----- control (API) -----
    def control(self, name, action):
        if action not in ("start", "stop", "restart"):
            raise ValueError("bad action")
        c = self.api.find(name)
        if not c:
            raise ValueError("container not found")
        self.api.post("/containers/{}/{}?t=20".format(c["Id"], action), timeout=90)
        return {"ok": True, "container": short(c), "action": action}
