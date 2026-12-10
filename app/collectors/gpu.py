"""GPU monitoring.

NVIDIA: nvidia-smi (on the host; through nsenter when running in Docker) — utilization, memory, temperatures,
        power, clocks, fan, P-state, throttle reasons, PCIe link, ECC errors, encoder/decoder, and per-process
        GPU memory (mapped to Docker container names).
AMD:    /sys/class/drm/cardN/device (amdgpu): busy %, VRAM, temperature, power, clocks.
Intel:  /sys/class/drm/cardN (i915/xe): current/max frequency (no utilization without extra tools).
"""
from __future__ import annotations

import glob
import os
import re
import subprocess
import time

from ..core import Worker
from ..hostenv import cmd, has, hp

# (nvidia-smi field, our key, type)   type: f=float, i=int, s=str
NV_FIELDS = [
    ("index", "index", "i"), ("uuid", "uuid", "s"), ("name", "name", "s"), ("driver_version", "driver", "s"),
    ("pci.bus_id", "bus_id", "s"), ("vbios_version", "vbios", "s"),
    ("utilization.gpu", "util", "f"), ("utilization.memory", "mem_util", "f"),
    ("utilization.encoder", "enc_util", "f"), ("utilization.decoder", "dec_util", "f"),
    ("memory.total", "mem_total", "f"), ("memory.used", "mem_used", "f"), ("memory.free", "mem_free", "f"),
    ("temperature.gpu", "temp", "f"), ("temperature.memory", "temp_mem", "f"),
    ("temperature.gpu.tlimit", "temp_tlimit", "f"),
    ("power.draw", "power", "f"), ("power.limit", "power_limit", "f"), ("power.max_limit", "power_max", "f"),
    ("fan.speed", "fan", "f"),
    ("clocks.sm", "clk_sm", "f"), ("clocks.mem", "clk_mem", "f"), ("clocks.gr", "clk_gr", "f"),
    ("clocks.max.sm", "clk_sm_max", "f"), ("clocks.max.mem", "clk_mem_max", "f"),
    ("pstate", "pstate", "s"), ("clocks_event_reasons.active", "throttle", "s"),
    ("pcie.link.gen.current", "pcie_gen", "i"), ("pcie.link.gen.max", "pcie_gen_max", "i"),
    ("pcie.link.width.current", "pcie_width", "i"), ("pcie.link.width.max", "pcie_width_max", "i"),
    ("ecc.errors.uncorrected.volatile.total", "ecc_uncorrected", "i"), ("ecc.errors.corrected.volatile.total", "ecc_corrected", "i"),
    ("compute_mode", "compute_mode", "s"), ("persistence_mode", "persistence", "s"),
    ("display_active", "display", "s"), ("mig.mode.current", "mig", "s"),
]
ALT_FIELDS = {"clocks_event_reasons.active": "clocks_throttle_reasons.active"}   # older drivers
THROTTLE_BITS = {0x1: "idle", 0x2: "app clocks", 0x4: "SW power cap", 0x8: "HW slowdown", 0x10: "sync boost",
                 0x20: "SW thermal", 0x40: "HW thermal", 0x80: "HW power brake", 0x100: "display clocks"}


def _num(v, typ):
    v = (v or "").strip()
    if not v or v.startswith("[") or v in ("N/A", "Not Supported"):
        return None
    if typ == "s":
        return v
    try:
        return int(float(v)) if typ == "i" else float(v)
    except ValueError:
        return None


def _throttle(v):
    if not v:
        return []
    try:
        n = int(v, 16)
    except ValueError:
        return []
    return [name for bit, name in THROTTLE_BITS.items() if n & bit and bit != 0x1]


class GPUCollector(Worker):
    name = "gpu"

    def __init__(self, core):
        super().__init__(core)
        self.nv_fields = None          # supported nvidia-smi fields (probed once)
        core.gpu_live = {"available": False, "gpus": [], "processes": [], "vendor": None}

    # ---------- NVIDIA ----------
    def _smi(self, args, timeout=10):
        r = subprocess.run(cmd(["nvidia-smi"] + args), capture_output=True, text=True, timeout=timeout)
        if r.returncode != 0:
            raise RuntimeError((r.stderr or r.stdout).strip()[:300])
        return r.stdout

    def _probe_nv(self):
        """Some fields don't exist on older drivers; one bad field makes the whole query fail."""
        ok = []
        for f, key, typ in NV_FIELDS:
            for cand in (f, ALT_FIELDS.get(f)):
                if not cand:
                    continue
                try:
                    self._smi(["--query-gpu=" + cand, "--format=csv,noheader,nounits"], timeout=10)
                    ok.append((cand, key, typ))
                    break
                except Exception:
                    continue
        if not any(k == "index" for _, k, _ in ok):
            raise RuntimeError("nvidia-smi does not answer")
        self.nv_fields = ok

    def _nvidia(self):
        if self.nv_fields is None:
            self._probe_nv()
        out = self._smi(["--query-gpu=" + ",".join(f for f, _, _ in self.nv_fields), "--format=csv,noheader,nounits"])
        gpus = []
        for line in out.strip().splitlines():
            vals = [v.strip() for v in line.split(",")]
            if len(vals) != len(self.nv_fields):
                continue
            g = {"vendor": "nvidia"}
            for (f, key, typ), v in zip(self.nv_fields, vals):
                g[key] = _num(v, typ)
            g["throttle"] = _throttle(g.get("throttle"))
            if g.get("mem_total"):
                g["mem_percent"] = round(100.0 * (g.get("mem_used") or 0) / g["mem_total"], 1)
            gpus.append(g)
        procs = []
        try:
            out = self._smi(["--query-compute-apps=pid,process_name,used_memory,gpu_uuid", "--format=csv,noheader,nounits"])
            for line in out.strip().splitlines():
                p = [v.strip() for v in line.split(",")]
                if len(p) >= 4 and p[0].isdigit():
                    procs.append({"pid": int(p[0]), "name": os.path.basename(p[1]), "mem": _num(p[2], "f"),
                                  "gpu_uuid": p[3], "type": "compute"})
        except Exception:
            pass
        return gpus, procs

    # ---------- AMD / Intel via sysfs ----------
    def _sysfs(self):
        gpus = []
        for card in sorted(glob.glob(hp("/sys/class/drm/card[0-9]*"))):
            if "-" in os.path.basename(card):
                continue                                   # connectors (card0-HDMI-A-1)
            dev = os.path.join(card, "device")
            vendor = _read(os.path.join(dev, "vendor"))
            if vendor not in ("0x1002", "0x8086"):
                continue
            g = {"vendor": "amd" if vendor == "0x1002" else "intel", "index": len(gpus),
                 "name": _read(os.path.join(dev, "product_name")) or ("AMD GPU" if vendor == "0x1002" else "Intel GPU"),
                 "bus_id": os.path.basename(os.path.realpath(dev)), "throttle": []}
            if vendor == "0x1002":
                g["util"] = _int(_read(os.path.join(dev, "gpu_busy_percent")))
                g["mem_util"] = _int(_read(os.path.join(dev, "mem_busy_percent")))
                used, total = _int(_read(os.path.join(dev, "mem_info_vram_used"))), _int(_read(os.path.join(dev, "mem_info_vram_total")))
                if total:
                    g["mem_used"], g["mem_total"] = round(used / 1048576), round(total / 1048576)
                    g["mem_free"] = g["mem_total"] - g["mem_used"]
                    g["mem_percent"] = round(100.0 * used / total, 1)
                for hw in glob.glob(os.path.join(dev, "hwmon", "hwmon*")):
                    t = _int(_read(os.path.join(hw, "temp1_input")))
                    if t:
                        g["temp"] = t / 1000.0
                    t2 = _int(_read(os.path.join(hw, "temp3_input")))
                    if t2:
                        g["temp_mem"] = t2 / 1000.0
                    p = _int(_read(os.path.join(hw, "power1_average")) or _read(os.path.join(hw, "power1_input")))
                    if p:
                        g["power"] = round(p / 1e6, 1)
                    pc = _int(_read(os.path.join(hw, "power1_cap")))
                    if pc:
                        g["power_limit"] = round(pc / 1e6, 1)
                    fan = _int(_read(os.path.join(hw, "fan1_input")))
                    if fan:
                        g["fan_rpm"] = fan
                g["clk_sm"] = _dpm(os.path.join(dev, "pp_dpm_sclk"))
                g["clk_mem"] = _dpm(os.path.join(dev, "pp_dpm_mclk"))
                g["pstate"] = _read(os.path.join(dev, "power_dpm_force_performance_level"))
            else:
                g["clk_sm"] = _int(_read(os.path.join(card, "gt_cur_freq_mhz")))
                g["clk_sm_max"] = _int(_read(os.path.join(card, "gt_max_freq_mhz")))
                if g["clk_sm"] is None:                     # xe driver
                    f = glob.glob(os.path.join(card, "device", "tile0", "gt0", "freq0", "act_freq"))
                    g["clk_sm"] = _int(_read(f[0])) if f else None
            gpus.append(g)
        return gpus

    def _hint(self, nv):
        """Explain WHY no GPU is shown."""
        nvidia_pci = []
        for dev in glob.glob(hp("/sys/bus/pci/devices/*")):
            if _read(os.path.join(dev, "vendor")) == "0x10de" and (_read(os.path.join(dev, "class")) or "").startswith("0x03"):
                nvidia_pci.append(os.path.basename(dev))
        if nvidia_pci:
            if not has("nvidia-smi"):
                return ("NVIDIA GPU found on PCI ({}) but nvidia-smi is not installed on the host — install the NVIDIA driver "
                        "(Debian: apt install nvidia-driver nvidia-smi).".format(", ".join(nvidia_pci)))
            return "NVIDIA GPU found ({}) but nvidia-smi failed: {}".format(", ".join(nvidia_pci), getattr(self, "last_error", "") or "no answer")
        return "No GPU found (NVIDIA needs the driver + nvidia-smi on the host; AMD needs amdgpu)."

    # ---------- main loop ----------
    def loop(self):
        core = self.core
        nv = has("nvidia-smi")
        last_hist, high = 0.0, {}
        fails = 0
        while True:
            st = core.settings()
            interval = max(2, st["metrics"]["live_interval"])
            try:
                gpus, procs = (self._nvidia() if nv else ([], []))
                gpus += self._sysfs() if not gpus else []
                fails = 0
            except Exception as e:
                fails += 1
                self.last_error = str(e)[:300]
                self.status.update(state="error", error=self.last_error)
                if fails >= 3:
                    nv = False                              # driver broken: fall back to sysfs only
                time.sleep(interval * 5)
                continue
            if not gpus:
                core.gpu_live = {"available": False, "gpus": [], "processes": [], "vendor": None, "hint": self._hint(nv)}
                self.status.update(state="idle", error=None)
                time.sleep(60)
                nv = has("nvidia-smi")
                continue
            self._map_processes(procs, gpus)
            now = time.time()
            core.gpu_live = {"available": True, "ts": now, "gpus": gpus, "processes": procs,
                             "vendor": gpus[0]["vendor"], "count": len(gpus)}

            # alerts: temperature (sustained), ECC errors, thermal/power-brake throttling
            th = st["thresholds"]
            for g in gpus:
                k = "gpu{}".format(g.get("index"))
                t = g.get("temp") or 0
                high[k] = high.get(k, 0) + 1 if t >= th["gpu_temp"] else 0
                if high[k] == th["sustain_samples"]:
                    core.alert("warning", "gpu", "GPU {} ({}) temperature {}°C (limit {})".format(
                        g.get("index"), g.get("name"), t, th["gpu_temp"]), key="gpu:temp:" + k)
                if (g.get("ecc_uncorrected") or 0) > 0:
                    core.alert("critical", "gpu", "GPU {} has {} uncorrected ECC errors".format(g.get("index"), g["ecc_uncorrected"]),
                               key="gpu:ecc:" + k)
                bad = [r for r in g.get("throttle") or [] if r in ("HW thermal", "HW slowdown", "HW power brake")]
                if bad:
                    core.alert("warning", "gpu", "GPU {} throttling: {}".format(g.get("index"), ", ".join(bad)), key="gpu:thr:" + k)
                mp = g.get("mem_percent") or 0
                if mp >= th["gpu_mem"]:
                    core.alert("warning", "gpu", "GPU {} memory {}% used".format(g.get("index"), mp), key="gpu:mem:" + k)

            if now - last_hist >= st["metrics"]["history_interval"]:
                last_hist = now
                core.db.executemany(
                    "INSERT INTO gpu_metrics(ts,idx,util,mem_used,mem_total,temp,power,clk_sm,fan) VALUES(?,?,?,?,?,?,?,?,?)",
                    [(now, g.get("index"), g.get("util"), g.get("mem_used"), g.get("mem_total"), g.get("temp"),
                      g.get("power"), g.get("clk_sm"), g.get("fan")) for g in gpus])
            self.ok(gpus=len(gpus), vendor=gpus[0]["vendor"])
            time.sleep(interval)

    def _map_processes(self, procs, gpus):
        """pid -> user, command, docker container (via /proc/<pid>/cgroup)."""
        by_uuid = {g.get("uuid"): g.get("index") for g in gpus}
        containers = {c["id"]: c["name"] for c in (self.core.docker_live or {}).get("containers", [])}
        for p in procs:
            p["gpu"] = by_uuid.get(p.pop("gpu_uuid", None))
            try:
                with open("/proc/{}/cmdline".format(p["pid"]), "rb") as f:
                    p["cmd"] = f.read().replace(b"\0", b" ").decode("utf-8", "replace").strip()[:300]
                with open("/proc/{}/status".format(p["pid"])) as f:
                    uid = re.search(r"^Uid:\s+(\d+)", f.read(), re.M)
                import pwd
                p["user"] = pwd.getpwuid(int(uid.group(1))).pw_name if uid else None
            except Exception:
                p.setdefault("cmd", p["name"])
                p.setdefault("user", None)
            p["container"] = None
            try:
                with open("/proc/{}/cgroup".format(p["pid"])) as f:
                    m = re.search(r"(?:docker[-/]|/)([0-9a-f]{64})", f.read())
                if m:
                    p["container"] = containers.get(m.group(1)[:12], m.group(1)[:12])
            except OSError:
                pass


def _read(path):
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        return None


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _dpm(path):
    """amdgpu pp_dpm_*: the line marked with * is the current level, e.g. '2: 1800Mhz *'."""
    txt = _read(path) or ""
    for line in txt.splitlines():
        if line.strip().endswith("*"):
            m = re.search(r"(\d+)\s*Mhz", line, re.I)
            return int(m.group(1)) if m else None
    return None
