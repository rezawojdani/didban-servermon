"""Rotation-aware file tail with persisted position (like `tail -F`)."""
from __future__ import annotations

import os
import time


class FileTailer:
    def __init__(self, path: str, db=None, state_key: str = None, start_at_end: bool = True):
        self.path = path
        self.db = db
        self.state_key = state_key
        self.start_at_end = start_at_end

    def _save(self, inode, pos):
        if self.db and self.state_key:
            self.db.kv_set(self.state_key, {"inode": inode, "pos": pos})

    def lines(self, idle_callback=None):
        f = None
        inode = None
        buf = ""
        last_save = 0.0
        while True:
            if f is None:
                try:
                    f = open(self.path, "r", errors="replace")
                except OSError:
                    time.sleep(2)
                    if idle_callback:
                        idle_callback()
                    continue
                st = os.fstat(f.fileno())
                saved = self.db.kv_get(self.state_key) if (self.db and self.state_key) else None
                if inode is not None:
                    pos = 0                              # rotated: new file from start
                elif saved and saved.get("inode") == st.st_ino and saved.get("pos", 0) <= st.st_size:
                    pos = saved["pos"]                   # resume after restart
                else:
                    pos = st.st_size if self.start_at_end else 0
                inode = st.st_ino
                f.seek(pos)
            line = f.readline()
            if line:
                if not line.endswith("\n"):
                    buf += line
                    continue
                yield buf + line.rstrip("\n")
                buf = ""
                now = time.time()
                if now - last_save > 2:
                    self._save(inode, f.tell())
                    last_save = now
                continue
            self._save(inode, f.tell())
            if idle_callback:
                idle_callback()
            time.sleep(0.5)
            try:
                st = os.stat(self.path)
                if st.st_ino != inode or st.st_size < f.tell():
                    f.close()
                    f = None
            except OSError:
                pass
