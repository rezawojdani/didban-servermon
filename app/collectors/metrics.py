"""System health: CPU, RAM, disk, temperature, network interfaces, processes.

psutil reads the same kernel sources as the classic tools:
  top  -> /proc/stat, /proc/<pid>/stat     free -> /proc/meminfo
  df   -> statvfs() on mounts               sensors -> /sys/class/hwmon
"""
from __future__ import annotations

import collections
import glob
import json
import os
import platform
import shutil
import subprocess
import time

import psutil

from ..core import Worker
from ..hostenv import IN_DOCKER, cmd, has, hp

PROC_ATTRS = ["pid", "name", "username", "status", "memory_percent", "memory_info", "cmdline", "num_threads", "create_time"] + \
    [a for a in ("io_counters", "num_fds") if hasattr(psutil.Process, a)]
SKIP_FS = {"squashfs", "tmpfs", "devtmpfs", "overlay", "iso9660", "nsfs", "tracefs", "autofs"}


def os_name():
    try:
        with open(hp("/etc/os-release")) as f:
            for line in f:
                if line.startswith("PRETTY_NAME="):
                    return line.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    return platform.platform()


Part = collections.namedtuple("Part", "device mountpoint fstype")


def host_partitions():
    """Mounted disks of the host (in Docker: read the host init's mount table via pid=host)."""
    if not IN_DOCKER:
        return psutil.disk_partitions(all=False)
    out = []
    try:
        with open("/proc/1/mounts") as f:
            for line in f:
                dev, mnt, fs = line.split()[:3]
                if not dev.startswith("/dev/"):
                    continue
                out.append(Part(dev, mnt.replace("\\040", " "), fs))
    except OSError:
        pass
    return out


def host_users():
    if not IN_DOCKER:
        return [{"name": u.name, "terminal": u.terminal, "host": u.host, "started": u.started} for u in psutil.users()]
    try:
        out = subprocess.run(cmd(["who"]), capture_output=True, text=True, timeout=5).stdout
    except Exception:
        return []
    users = []
    for line in out.splitlines():
        p = line.split()
        if len(p) >= 2:
            host = line[line.find("(") + 1:line.find(")")] if "(" in line else ""
            users.append({"name": p[0], "terminal": p[1], "host": host, "started": None})
    return users


def read_temps():
    out = []
    try:
        temps = psutil.sensors_temperatures() if hasattr(psutil, "sensors_temperatures") else {}
    except Exception:
        temps = {}
    for chip, entries in temps.items():
        for e in entries:
            if e.current is None or e.current <= 0 or e.current > 150:
                continue
            out.append({"chip": chip, "label": e.label or chip, "current": round(e.current, 1),
                        "high": e.high, "critical": e.critical})
    if not out and has("sensors"):
        try:
            data = json.loads(subprocess.run(cmd(["sensors", "-j"]), capture_output=True, text=True, timeout=5).stdout or "{}")
            for chip, feats in data.items():
                for label, vals in feats.items():
                    if not isinstance(vals, dict):
                        continue
                    for k, v in vals.items():
                        if k.endswith("_input") and k.startswith("temp") and 0 < v < 150:
                            out.append({"chip": chip, "label": label, "current": round(v, 1), "high": None, "critical": None})
        except Exception:
            pass
    if not out:
        for zone in glob.glob("/sys/class/thermal/thermal_zone*/temp"):
            try:
                with open(zone) as f:
                    v = int(f.read().strip()) / 1000.0
                with open(os.path.join(os.path.dirname(zone), "type")) as f:
                    label = f.read().strip()
                if 0 < v < 150:
                    out.append({"chip": "thermal", "label": label, "current": round(v, 1), "high": None, "critical": None})
            except (OSError, ValueError):
                pass
    return out


class MetricsCollector(Worker):
    name = "metrics"

    def loop(self):
        core = self.core
        ncpu = psutil.cpu_count() or 1
        psutil.cpu_percent(percpu=True)
        psutil.cpu_times_percent()
        for p in psutil.process_iter():
            try:
                p.cpu_percent()
            except psutil.Error:
                pass
        last_net = psutil.net_io_counters(pernic=True)
        last_disk = psutil.disk_io_counters()
        last_t = time.time()
        last_hist = 0.0
        high = {"cpu": 0, "mem": 0, "temp": 0}
        static = {"hostname": core.hostname, "os": os_name(), "kernel": platform.release(),
                  "arch": platform.machine(), "cores": ncpu, "boot_time": psutil.boot_time()}
        slow_cache = {"t": 0, "temps": [], "disks": []}
        prev_if_up = {}
        prev_io = {}

        while True:
            st = core.settings()
            time.sleep(max(1, st["metrics"]["live_interval"]))
            now = time.time()
            dt = max(0.001, now - last_t)
            last_t = now

            per_core = psutil.cpu_percent(percpu=True)
            cpu = round(sum(per_core) / max(1, len(per_core)), 1)
            ct = psutil.cpu_times_percent()
            vm = psutil.virtual_memory()
            sw = psutil.swap_memory()
            load = psutil.getloadavg()

            # disks + temps are slower; refresh every 10s
            if now - slow_cache["t"] > 10:
                slow_cache["temps"] = read_temps()
                disks, seen = [], set()
                for part in host_partitions():
                    if part.fstype in SKIP_FS or part.device in seen or "/snap/" in part.mountpoint or part.device.startswith("/dev/loop"):
                        continue
                    seen.add(part.device)
                    try:
                        u = psutil.disk_usage(hp(part.mountpoint))
                    except OSError:
                        continue
                    inode_pct = None
                    try:
                        sv = os.statvfs(hp(part.mountpoint))
                        if sv.f_files:
                            inode_pct = round(100.0 * (sv.f_files - sv.f_ffree) / sv.f_files, 1)
                    except (OSError, AttributeError):
                        pass
                    disks.append({"mount": part.mountpoint, "device": part.device, "fs": part.fstype,
                                  "total": u.total, "used": u.used, "free": u.free, "percent": u.percent,
                                  "inodes": inode_pct})
                slow_cache["disks"] = disks
                slow_cache["t"] = now

            temps = slow_cache["temps"]
            disks = slow_cache["disks"]
            temp_max = max([t["current"] for t in temps], default=None)

            # network interfaces
            net = psutil.net_io_counters(pernic=True)
            stats = psutil.net_if_stats()
            addrs = psutil.net_if_addrs()
            ifaces, rx_total, tx_total = [], 0.0, 0.0
            for name, c in net.items():
                prev = last_net.get(name)
                rx = (c.bytes_recv - prev.bytes_recv) / dt if prev else 0.0
                tx = (c.bytes_sent - prev.bytes_sent) / dt if prev else 0.0
                rx, tx = max(rx, 0.0), max(tx, 0.0)
                s = stats.get(name)
                if name != "lo":
                    rx_total += rx
                    tx_total += tx
                is_up = bool(s and s.isup)
                if name in prev_if_up and prev_if_up[name] != is_up and name != "lo":
                    sev = "info" if is_up else "warning"
                    msg = "Interface {} is {}".format(name, "UP" if is_up else "DOWN")
                    core.add_event(now, "kernel", "Network", sev, msg)
                    core.add_net_event("interface", sev, msg, local=name)
                prev_if_up[name] = is_up
                ifaces.append({
                    "name": name, "up": is_up, "speed": s.speed if s else 0,
                    "rx_rate": rx, "tx_rate": tx, "rx_total": c.bytes_recv, "tx_total": c.bytes_sent,
                    "errors": c.errin + c.errout, "drops": c.dropin + c.dropout,
                    "addrs": [a.address for a in addrs.get(name, []) if a.family.name in ("AF_INET", "AF_INET6")],
                })
            last_net = net

            dio = psutil.disk_io_counters()
            dr = dw = 0.0
            if dio and last_disk:
                dr = max(0.0, (dio.read_bytes - last_disk.read_bytes) / dt)
                dw = max(0.0, (dio.write_bytes - last_disk.write_bytes) / dt)
            last_disk = dio

            # processes
            procs, status_count = [], {}
            for p in psutil.process_iter(PROC_ATTRS):
                try:
                    info = p.info
                    info["cpu_percent"] = p.cpu_percent()
                except psutil.Error:
                    continue
                stt = info.get("status") or "?"
                status_count[stt] = status_count.get(stt, 0) + 1
                procs.append(info)
            # full process list (sortable in the UI): disk I/O rates per process + network connections per process
            conns = getattr(core, "conn_by_pid", {}) or {}
            all_rows, new_io = [], {}
            for i in procs:
                mi, io = i.get("memory_info"), i.get("io_counters")
                rd = wr = 0.0
                if io:
                    key = (i["pid"], i.get("create_time"))
                    new_io[key] = (io.read_bytes, io.write_bytes)
                    prev = prev_io.get(key)
                    if prev:
                        rd, wr = max(0.0, (io.read_bytes - prev[0]) / dt), max(0.0, (io.write_bytes - prev[1]) / dt)
                c = conns.get(i["pid"], {})
                all_rows.append({
                    "pid": i["pid"], "name": i.get("name"), "user": i.get("username"),
                    "status": i.get("status"), "cpu": round(i.get("cpu_percent") or 0, 1),
                    "mem": round(i.get("memory_percent") or 0, 2), "rss": mi.rss if mi else 0,
                    "vms": mi.vms if mi else 0, "threads": i.get("num_threads"), "fds": i.get("num_fds"),
                    "started": i.get("create_time"), "io_read": rd, "io_write": wr,
                    "io_total": (io.read_bytes + io.write_bytes) if io else 0,
                    "conns": c.get("total", 0), "conns_est": c.get("est", 0), "listen": c.get("listen", 0),
                    "cmd": " ".join(i.get("cmdline") or [])[:400] or i.get("name"),
                })
            prev_io.clear()
            prev_io.update(new_io)
            core.procs_all = all_rows
            top = sorted(all_rows, key=lambda x: (x["cpu"], x["mem"]), reverse=True)[:40]

            root_disk = next((d for d in disks if d["mount"] == "/"), disks[0] if disks else None)
            try:
                users = host_users()
            except Exception:
                users = []

            core.live = dict(static, **{
                "ts": now, "uptime": now - static["boot_time"],
                "cpu": {"percent": cpu, "per_core": per_core, "load": load,
                        "iowait": getattr(ct, "iowait", 0), "steal": getattr(ct, "steal", 0),
                        "user": ct.user, "system": ct.system},
                "mem": {"total": vm.total, "used": vm.total - vm.available, "available": vm.available,
                        "percent": vm.percent, "cached": getattr(vm, "cached", 0), "buffers": getattr(vm, "buffers", 0),
                        "swap_total": sw.total, "swap_used": sw.used, "swap_percent": sw.percent},
                "disks": disks, "disk_io": {"read": dr, "write": dw},
                "temps": temps, "temp_max": temp_max,
                "net": {"rx_rate": rx_total, "tx_rate": tx_total, "interfaces": ifaces},
                "procs": {"total": len(procs), "status": status_count, "top": top},
                "users": users,
            })

            # threshold alerts (must be sustained)
            th = st["thresholds"]
            for key, val, limit in (("cpu", cpu, th["cpu"]), ("mem", vm.percent, th["mem"]),
                                    ("temp", temp_max or 0, th["temp"])):
                high[key] = high[key] + 1 if val >= limit else 0
                if high[key] == th["sustain_samples"]:
                    core.alert("warning", "metrics", "{} high: {}{} (limit {})".format(
                        key.upper(), val, "°C" if key == "temp" else "%", limit), key="metric:" + key)
            for d in disks:
                if d["percent"] >= th["disk"]:
                    core.alert("warning", "metrics", "Disk {} at {}%".format(d["mount"], d["percent"]),
                               key="metric:disk:" + d["mount"])
            zombies = status_count.get("zombie", 0)
            if zombies >= 20:
                core.alert("warning", "metrics", "{} zombie processes".format(zombies), key="metric:zombie")

            if now - last_hist >= st["metrics"]["history_interval"]:
                last_hist = now
                core.db.insert("metrics", {
                    "ts": now, "cpu": cpu, "mem": vm.percent, "swap": sw.percent,
                    "disk": root_disk["percent"] if root_disk else None, "load1": load[0],
                    "temp": temp_max, "net_rx": rx_total, "net_tx": tx_total,
                    "disk_r": dr, "disk_w": dw, "procs": len(procs),
                })
            self.ok()
