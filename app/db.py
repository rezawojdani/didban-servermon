"""SQLite storage. One shared connection guarded by a lock (single-process app)."""
from __future__ import annotations

import json
import os
import sqlite3
import threading

SCHEMA = """
CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT);

CREATE TABLE IF NOT EXISTS metrics (
    ts REAL NOT NULL, cpu REAL, mem REAL, swap REAL, disk REAL, load1 REAL,
    temp REAL, net_rx REAL, net_tx REAL, disk_r REAL, disk_w REAL, procs INTEGER
);
CREATE INDEX IF NOT EXISTS ix_metrics_ts ON metrics(ts);

CREATE TABLE IF NOT EXISTS gpu_metrics (
    ts REAL NOT NULL, idx INTEGER, util REAL, mem_used REAL, mem_total REAL, temp REAL, power REAL, clk_sm REAL, fan REAL
);
CREATE INDEX IF NOT EXISTS ix_gpu_ts ON gpu_metrics(ts);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY, ts REAL NOT NULL, source TEXT, category TEXT,
    severity TEXT, title TEXT, message TEXT, unit TEXT, count INTEGER DEFAULT 1
);
CREATE INDEX IF NOT EXISTS ix_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS ix_events_cat ON events(category, ts);

CREATE TABLE IF NOT EXISTS net_events (
    id INTEGER PRIMARY KEY, ts REAL NOT NULL, type TEXT, severity TEXT,
    direction TEXT, local TEXT, remote TEXT, process TEXT, detail TEXT
);
CREATE INDEX IF NOT EXISTS ix_net_ts ON net_events(ts);

CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY, ses TEXT, user TEXT, remote_ip TEXT, method TEXT,
    tty TEXT, start_ts REAL, end_ts REAL
);
CREATE INDEX IF NOT EXISTS ix_sessions_ts ON sessions(start_ts);
CREATE INDEX IF NOT EXISTS ix_sessions_ses ON sessions(ses);

CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY, ts REAL NOT NULL, kind TEXT, ses TEXT, user TEXT,
    run_as TEXT, tty TEXT, remote_ip TEXT, cwd TEXT, cmd TEXT, exe TEXT,
    pid INTEGER, ppid INTEGER, success INTEGER
);
CREATE INDEX IF NOT EXISTS ix_audit_ts ON audit(ts);
CREATE INDEX IF NOT EXISTS ix_audit_user ON audit(user, ts);
CREATE INDEX IF NOT EXISTS ix_audit_ses ON audit(ses);

CREATE TABLE IF NOT EXISTS backups (
    id INTEGER PRIMARY KEY, ts REAL NOT NULL, status TEXT, reason TEXT,
    snapshot TEXT, files INTEGER, bytes INTEGER, duration REAL,
    changes TEXT, message TEXT
);
CREATE INDEX IF NOT EXISTS ix_backups_ts ON backups(ts);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY, ts REAL NOT NULL, severity TEXT, source TEXT,
    message TEXT, acked INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS ix_alerts_ts ON alerts(ts);

CREATE TABLE IF NOT EXISTS logins_known (
    user TEXT, ip TEXT, first_ts REAL, last_ts REAL, count INTEGER DEFAULT 1, PRIMARY KEY (user, ip)
);

CREATE TABLE IF NOT EXISTS user_prefs (user_id INTEGER, k TEXT, v TEXT, PRIMARY KEY (user_id, k));

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user', perms TEXT DEFAULT '[]', disabled INTEGER DEFAULT 0,
    totp_secret TEXT, totp_last INTEGER DEFAULT 0, created_ts REAL, last_login REAL,
    failed INTEGER DEFAULT 0, locked_until REAL DEFAULT 0, telegram_chat TEXT
);

CREATE TABLE IF NOT EXISTS auth_sessions (
    token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, created_ts REAL, last_seen REAL,
    expires_ts REAL, ip TEXT, ua TEXT
);

CREATE TABLE IF NOT EXISTS ui_audit (
    id INTEGER PRIMARY KEY, ts REAL NOT NULL, user TEXT, ip TEXT, action TEXT, detail TEXT
);
CREATE INDEX IF NOT EXISTS ix_ui_audit_ts ON ui_audit(ts);

CREATE TABLE IF NOT EXISTS issues (
    id INTEGER PRIMARY KEY, fingerprint TEXT UNIQUE, title TEXT, category TEXT, severity TEXT,
    source TEXT, first_seen REAL, last_seen REAL, count INTEGER DEFAULT 1, status TEXT DEFAULT 'open',
    sample TEXT, ai_summary TEXT, ai_run_id INTEGER, last_analyzed REAL
);
CREATE INDEX IF NOT EXISTS ix_issues_last ON issues(last_seen);

CREATE TABLE IF NOT EXISTS ai_runs (
    id INTEGER PRIMARY KEY, ts REAL NOT NULL, issue_id INTEGER, trigger TEXT, requested_by TEXT,
    question TEXT, status TEXT, summary TEXT, category TEXT, root_cause TEXT, solution TEXT,
    confidence TEXT, severity TEXT, transcript TEXT, model TEXT, tokens_in INTEGER, tokens_out INTEGER,
    error TEXT, finished_ts REAL
);
CREATE INDEX IF NOT EXISTS ix_ai_runs_ts ON ai_runs(ts);

CREATE TABLE IF NOT EXISTS ai_actions (
    id INTEGER PRIMARY KEY, ts REAL NOT NULL, run_id INTEGER, issue_id INTEGER, type TEXT,
    params TEXT, risk TEXT, reason TEXT, status TEXT, decided_by TEXT, decided_ts REAL,
    result TEXT, finished_ts REAL
);
CREATE INDEX IF NOT EXISTS ix_ai_actions_ts ON ai_actions(ts);
"""

# columns added after v1.0 (ALTER TABLE on existing databases)
MIGRATIONS = [("events", "fingerprint", "TEXT"), ("ai_runs", "fix_status", "TEXT"),
              # alerts became the Inbox (2.2): one row per notification, grouped, acknowledgeable, linkable
              ("alerts", "kind", "TEXT"), ("alerts", "title", "TEXT"), ("alerts", "akey", "TEXT"), ("alerts", "fp", "TEXT"),
              ("alerts", "count", "INTEGER DEFAULT 1"), ("alerts", "last_ts", "REAL"), ("alerts", "issue_id", "INTEGER"),
              ("alerts", "node_id", "INTEGER"), ("alerts", "ref", "TEXT"), ("alerts", "meta", "TEXT"),
              ("alerts", "acked_by", "TEXT"), ("alerts", "acked_ts", "REAL"), ("alerts", "snooze_until", "REAL"),
              # 2.3: AI verdict + verified evidence
              ("ai_runs", "verdict", "TEXT"), ("ai_runs", "evidence", "TEXT"), ("ai_runs", "evidence_ok", "INTEGER")]

# table -> timestamp column (used by retention)
TIME_COLUMNS = {
    "metrics": "ts",
    "gpu_metrics": "ts",
    "events": "ts",
    "net_events": "ts",
    "sessions": "start_ts",
    "audit": "ts",
    "backups": "ts",
    "alerts": "ts",
    "issues": "last_seen",
    "ai_runs": "ts",
    "ai_actions": "ts",
    "ui_audit": "ts",
}


class DB:
    def __init__(self, path: str):
        d = os.path.dirname(path)
        if d:
            os.makedirs(d, exist_ok=True)
        new = not os.path.exists(path)
        self.path = path
        self.lock = threading.RLock()
        self.conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None, timeout=30)
        if new:
            self.conn.execute("PRAGMA auto_vacuum=INCREMENTAL")
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.executescript(SCHEMA)
        for table, col, typ in MIGRATIONS:
            cols = [r[1] for r in self.conn.execute("PRAGMA table_info({})".format(table))]
            if col not in cols:
                self.conn.execute("ALTER TABLE {} ADD COLUMN {} {}".format(table, col, typ))
        self.conn.execute("CREATE INDEX IF NOT EXISTS ix_events_fp ON events(fingerprint, ts)")
        self.conn.execute("CREATE INDEX IF NOT EXISTS ix_alerts_akey ON alerts(akey, acked)")
        self.conn.execute("UPDATE alerts SET last_ts=ts WHERE last_ts IS NULL")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    def execute(self, sql: str, params=()):
        with self.lock:
            return self.conn.execute(sql, params)

    def executemany(self, sql: str, rows):
        with self.lock:
            self.conn.execute("BEGIN")
            try:
                self.conn.executemany(sql, rows)
                self.conn.execute("COMMIT")
            except Exception:
                self.conn.execute("ROLLBACK")
                raise

    def query(self, sql: str, params=()):
        with self.lock:
            cur = self.conn.execute(sql, params)
            cols = [c[0] for c in cur.description]
            return [dict(zip(cols, r)) for r in cur.fetchall()]

    def scalar(self, sql: str, params=()):
        with self.lock:
            r = self.conn.execute(sql, params).fetchone()
            return r[0] if r else None

    def insert(self, table: str, row: dict) -> int:
        cols = ",".join(row.keys())
        qs = ",".join("?" for _ in row)
        with self.lock:
            cur = self.conn.execute(
                "INSERT INTO {} ({}) VALUES ({})".format(table, cols, qs), tuple(row.values())
            )
            return cur.lastrowid

    def kv_get(self, key: str, default=None):
        v = self.scalar("SELECT v FROM kv WHERE k=?", (key,))
        if v is None:
            return default
        try:
            return json.loads(v)
        except ValueError:
            return default

    def kv_set(self, key: str, value):
        self.execute(
            "INSERT OR REPLACE INTO kv(k,v) VALUES(?,?)",
            (key, json.dumps(value)),
        )

    def size_bytes(self) -> int:
        total = 0
        for suffix in ("", "-wal", "-shm"):
            try:
                total += os.path.getsize(self.path + suffix)
            except OSError:
                pass
        return total
