"""Backup Guardian.

inotifywait watches the source folders; after changes settle (debounce) an
rsync snapshot is made with --link-dest, so every version is a full browsable
tree but unchanged files are hard links (almost no extra space).

Layout:  <dest>/snapshots/2026-01-31_10-24-05/<original absolute path>
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import threading
import time

from ..core import Worker
from ..hostenv import cmd as hcmd, has, host_exists, hp, unhp

SNAP_RE = re.compile(r"^\d{4}-\d\d-\d\d_\d\d-\d\d-\d\d$")


def glob_to_ere(g: str) -> str:
    out = ""
    for ch in g:
        if ch == "*":
            out += "[^/]*"
        elif ch == "?":
            out += "[^/]"
        elif ch in ".^$+(){}[]|\\":
            out += "\\" + ch
        else:
            out += ch
    return "(^|/)" + out + "(/|$)"


class BackupGuardian(Worker):
    name = "backup"

    def __init__(self, core):
        super().__init__(core)
        self.lock = threading.Lock()
        self.changes = {}            # path -> last event
        self.first_change = 0.0
        self.last_change = 0.0
        self.manual = False
        self.running = False
        self.watch_proc = None
        self.watch_sig = None
        core.on_settings_change(lambda s: self._restart_watch())

    # ---------- paths ----------
    def snap_root_host(self):
        """Snapshot folder as a HOST path (used by rsync, which runs on the host)."""
        return os.path.join(os.path.abspath(self.core.settings()["backup"]["dest"]), "snapshots")

    def snap_root(self):
        return hp(self.snap_root_host())          # same folder, as seen by this process (Python file access)

    def list_snapshots(self):
        root = self.snap_root()
        try:
            return sorted([d for d in os.listdir(root) if SNAP_RE.match(d)], reverse=True)
        except OSError:
            return []

    def resolve(self, snap: str, path: str = "/"):
        """Safe path inside a snapshot (raises ValueError on traversal)."""
        if not SNAP_RE.match(snap or ""):
            raise ValueError("bad snapshot name")
        base = os.path.realpath(os.path.join(self.snap_root(), snap))
        full = os.path.realpath(os.path.join(base, (path or "/").lstrip("/")))
        if full != base and not full.startswith(base + os.sep):
            raise ValueError("path outside snapshot")
        return full

    # ---------- watcher ----------
    def _restart_watch(self):
        if self.watch_proc:
            try:
                self.watch_proc.kill()
            except Exception:
                pass
        self.watch_proc = None

    def _start_watch(self, cfg):
        if not has("inotifywait"):
            self.status["warning"] = "inotifywait not installed: only scheduled backups"
            return
        sources = [s for s in cfg["sources"] if host_exists(s)]          # host paths (inotifywait runs on the host)
        if not sources:
            return
        excl = [glob_to_ere(g) for g in cfg["exclude"] if g]
        excl.append("^" + re.escape(os.path.abspath(cfg["dest"])).replace("\\/", "/"))
        cmd = ["inotifywait", "-m", "-r", "-q", "--format", "%e|%w%f",
               "-e", "close_write,create,delete,moved_to,moved_from,attrib",
               "--exclude", "|".join(excl)] + sources
        self.watch_proc = subprocess.Popen(hcmd(cmd), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                           text=True, errors="replace", bufsize=1)
        threading.Thread(target=self._read_watch, args=(self.watch_proc,), daemon=True).start()

    def _read_watch(self, proc):
        for line in proc.stdout:
            ev, _, path = line.rstrip("\n").partition("|")
            path = unhp(path)
            now = time.time()
            with self.lock:
                if not self.changes:
                    self.first_change = now
                self.last_change = now
                if len(self.changes) < 5000:
                    self.changes[path] = ev
        err = proc.stderr.read() if proc.stderr else ""
        if err.strip() and "Watches established" not in err:
            self.status["warning"] = err.strip()[-300:]
            if "upper limit" in err or "max_user_watches" in err:
                self.core.alert("error", "backup", "inotify watch limit reached: raise fs.inotify.max_user_watches")

    # ---------- main loop ----------
    def loop(self):
        db = self.core.db
        last = db.scalar("SELECT MAX(ts) FROM backups WHERE status='ok'") or 0
        retry_at = 0.0
        while True:
            cfg = self.core.settings()["backup"]
            if not cfg["enabled"]:
                self._restart_watch()
                self.status.update(state="disabled")
                time.sleep(5)
                continue
            if self.watch_proc is None or self.watch_proc.poll() is not None:
                self._start_watch(cfg)
            now = time.time()
            reason = None
            with self.lock:
                if self.manual:
                    reason = "manual"
                elif now < retry_at:
                    reason = None                               # back off after a failure
                elif self.changes and (now - self.last_change >= cfg["debounce_seconds"]
                                       or now - self.first_change >= cfg["max_wait_seconds"]):
                    reason = "change"
                elif cfg["periodic_hours"] > 0 and now - last >= cfg["periodic_hours"] * 3600:
                    reason = "scheduled"
                changes = self.changes if reason else None
                if reason:
                    self.changes, self.manual = {}, False
            if reason:
                if self.snapshot(cfg, reason, changes or {}):
                    last = time.time()
                    retry_at = 0.0
                else:
                    retry_at = time.time() + 300
            self.ok(pending_changes=len(self.changes), snapshots=len(self.list_snapshots()))
            time.sleep(1)

    def trigger(self):
        with self.lock:
            self.manual = True

    def snapshot(self, cfg, reason, changes) -> bool:
        if self.running:
            return False
        self.running = True
        t0 = time.time()
        root = self.snap_root()                        # for Python (container view)
        root_h = self.snap_root_host()                 # for rsync (host view)
        name = time.strftime("%Y-%m-%d_%H-%M-%S")
        tmp = os.path.join(root, ".inprogress-" + name)
        final = os.path.join(root, name)
        row = {"ts": t0, "reason": reason, "snapshot": name,
               "changes": "\n".join("{} {}".format(e, p) for p, e in list(changes.items())[:1000])}
        try:
            os.makedirs(root, exist_ok=True)
            os.chmod(hp(cfg["dest"]), 0o700)
            if not has("rsync"):
                raise RuntimeError("rsync is not installed on the host (apt-get install rsync)")
            sources = [s.rstrip("/") or "/" for s in cfg["sources"] if host_exists(s)]
            if not sources:
                raise RuntimeError("no existing source folders: {}".format(cfg["sources"]))
            st = os.statvfs(hp(cfg["dest"]))
            if st.f_bavail * st.f_frsize < 200 * 1024 * 1024:
                raise RuntimeError("less than 200MB free on backup destination")
            prev = self.list_snapshots()
            cmd = ["rsync", "-aRH", "--delete", "--numeric-ids", "--stats"]
            for g in cfg["exclude"]:
                cmd.append("--exclude=" + g)
            cmd.append("--exclude=" + os.path.abspath(cfg["dest"]))
            if prev:
                cmd.append("--link-dest=" + os.path.join(root_h, prev[0]))
            cmd += sources + [os.path.join(root_h, ".inprogress-" + name) + "/"]
            r = subprocess.run(hcmd(cmd), capture_output=True, text=True, errors="replace")    # rsync runs on the host
            if r.returncode not in (0, 24):                    # 24 = files vanished during copy (ok)
                raise RuntimeError("rsync exit {}: {}".format(r.returncode, r.stderr.strip()[-800:]))
            files = re.search(r"Number of regular files transferred: ([\d,.]+)", r.stdout)
            size = re.search(r"Total transferred file size: ([\d,.]+)", r.stdout)
            os.rename(tmp, final)
            row.update(status="ok", files=int(re.sub(r"\D", "", files.group(1))) if files else None,
                       bytes=int(re.sub(r"\D", "", size.group(1))) if size else None,
                       duration=round(time.time() - t0, 2), message=None)
            self.core.db.insert("backups", row)
            self.rotate(cfg)
            return True
        except Exception as e:
            shutil.rmtree(tmp, ignore_errors=True)
            row.update(status="failed", duration=round(time.time() - t0, 2), message=str(e)[:2000])
            self.core.db.insert("backups", row)
            self.core.alert("critical", "backup", "Backup FAILED: {}".format(str(e)[:300]), key="backup:fail")
            with self.lock:                                    # retry these changes later
                for p, ev in changes.items():
                    self.changes.setdefault(p, ev)
                self.first_change = self.last_change = time.time()
            return False
        finally:
            self.running = False

    def rotate(self, cfg):
        snaps = self.list_snapshots()                           # newest first
        keep = set(snaps[:max(1, cfg["keep_versions"])])
        days = []
        for s in snaps:
            d = s[:10]
            if d not in days:
                days.append(d)
                if len(days) <= cfg["keep_daily"]:
                    keep.add(s)                                 # newest snapshot of each recent day
        for s in snaps:
            if s not in keep:
                shutil.rmtree(os.path.join(self.snap_root(), s), ignore_errors=True)
        for d in os.listdir(self.snap_root()):
            if d.startswith(".inprogress-") and not self.running:
                shutil.rmtree(os.path.join(self.snap_root(), d), ignore_errors=True)

    # ---------- restore helpers (used by API) ----------
    def browse(self, snap, path):
        full = self.resolve(snap, path)
        if not os.path.isdir(full):
            raise ValueError("not a directory")
        out = []
        for name in sorted(os.listdir(full)):
            p = os.path.join(full, name)
            try:
                st = os.lstat(p)
            except OSError:
                continue
            out.append({"name": name, "dir": os.path.isdir(p) and not os.path.islink(p),
                        "size": st.st_size, "mtime": st.st_mtime})
        return out

    def history(self, path):
        """All distinct versions of one file across snapshots (hard links = same version)."""
        versions, last_ino = [], None
        for snap in reversed(self.list_snapshots()):           # oldest -> newest
            try:
                st = os.stat(self.resolve(snap, path))
            except (OSError, ValueError):
                if last_ino is not None:
                    versions.append({"snapshot": snap, "deleted": True})
                last_ino = None
                continue
            if st.st_ino != last_ino:
                versions.append({"snapshot": snap, "size": st.st_size, "mtime": st.st_mtime, "deleted": False})
                last_ino = st.st_ino
        return list(reversed(versions))

    def restore(self, snap, path, target=None):
        src = self.resolve(snap, path)
        if not os.path.exists(src):
            raise ValueError("path not found in snapshot")
        dst_host = os.path.abspath(target or path)
        dst = hp(dst_host)
        bak = None
        if os.path.exists(dst):
            bak = "{}.didban-{}.bak".format(dst, time.strftime("%Y%m%d%H%M%S"))
            os.rename(dst, bak)
        os.makedirs(os.path.dirname(dst) or "/", exist_ok=True)
        slash = "/" if os.path.isdir(src) else ""
        r = subprocess.run(hcmd(["rsync", "-aH", "--numeric-ids", unhp(src) + slash, dst_host + slash]),   # on the host
                           capture_output=True, text=True)
        if r.returncode != 0:
            if bak:
                shutil.rmtree(dst, ignore_errors=True) if os.path.isdir(dst) else (os.path.exists(dst) and os.remove(dst))
                os.rename(bak, dst)
            raise RuntimeError("restore failed: " + r.stderr[-500:])
        self.core.add_event(time.time(), "didban", "Backup", "warning",
                            "Restored {} from snapshot {}".format(dst_host, snap),
                            "previous version saved as {}".format(unhp(bak)) if bak else "")
        return {"restored": dst_host, "previous_saved_as": unhp(bak) if bak else None}
