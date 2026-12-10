"""Retention: delete records older than the configured number of days (per category)."""
from __future__ import annotations

import time

from ..core import Worker
from ..db import TIME_COLUMNS


class Maintenance(Worker):
    name = "retention"

    def loop(self):
        time.sleep(30)
        while True:
            self.purge()
            time.sleep(3600)

    def purge(self):
        db = self.core.db
        days = self.core.settings()["retention_days"]
        deleted = {}
        for table, col in TIME_COLUMNS.items():
            d = days.get(table)
            if not d:
                continue
            cutoff = time.time() - d * 86400
            cur = db.execute("DELETE FROM {} WHERE {} < ?".format(table, col), (cutoff,))
            deleted[table] = cur.rowcount
        db.execute("DELETE FROM auth_sessions WHERE expires_ts < ?", (time.time(),))
        db.execute("PRAGMA incremental_vacuum(2000)")
        db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        self.ok(last_purge=time.time(), deleted=deleted, db_size=db.size_bytes())
        return deleted
