"""Export records as JSON, Markdown or CSV (downloads from the dashboard)."""
from __future__ import annotations

import csv
import io
import json
import time

# kind -> (title, permission, [(column, header)], default order)
KINDS = {
    "activity": ("User activity — commands", "activity",
                 [("ts", "Time"), ("user", "User"), ("run_as", "Run as"), ("remote_ip", "From IP"), ("tty", "TTY"),
                  ("ses", "Session"), ("cwd", "Directory"), ("kind", "Kind"), ("cmd", "Command"), ("success", "OK")]),
    "sessions": ("User sessions (SSH / RDP / console)", "activity",
                 [("start_ts", "Login"), ("end_ts", "Logout"), ("user", "User"), ("method", "Method"),
                  ("remote_ip", "Remote IP"), ("tty", "TTY"), ("ses", "Session"), ("commands", "Commands")]),
    "events": ("Timeline", "timeline",
               [("ts", "Time"), ("severity", "Severity"), ("category", "Category"), ("source", "Source"),
                ("title", "Event"), ("count", "Count"), ("message", "Message")]),
    "issues": ("Issues", "issues",
               [("id", "ID"), ("severity", "Severity"), ("status", "Status"), ("category", "Category"), ("source", "Source"),
                ("title", "Title"), ("count", "Count"), ("first_seen", "First seen"), ("last_seen", "Last seen"),
                ("ai_summary", "AI summary")]),
    "network": ("Network security events", "network",
                [("ts", "Time"), ("severity", "Severity"), ("type", "Type"), ("direction", "Dir"), ("local", "Local"),
                 ("remote", "Remote"), ("process", "Process"), ("detail", "Detail")]),
    "alerts": ("Alerts", "alerts",
               [("ts", "Time"), ("severity", "Severity"), ("source", "Source"), ("message", "Message"), ("acked", "Acked")]),
    "audit-log": ("Dashboard audit log", "admin",
                  [("ts", "Time"), ("user", "User"), ("ip", "IP"), ("action", "Action"), ("detail", "Detail")]),
    "processes": ("Processes", "overview",
                  [("pid", "PID"), ("user", "User"), ("cpu", "CPU %"), ("mem", "MEM %"), ("rss", "RSS bytes"),
                   ("io_read", "Disk read B/s"), ("io_write", "Disk write B/s"), ("conns", "Connections"),
                   ("threads", "Threads"), ("status", "State"), ("cmd", "Command")]),
}
TIME_COLS = {"ts", "start_ts", "end_ts", "first_seen", "last_seen"}


def _fmt(col, v):
    if v is None:
        return ""
    if col in TIME_COLS and isinstance(v, (int, float)):
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(v))
    return v


def render(kind, rows, fmt, app_name, host, filters, extra=None):
    """Returns (bytes, media_type, filename)."""
    title, _, cols = KINDS[kind]
    stamp = time.strftime("%Y%m%d-%H%M%S")
    base = "{}-{}-{}".format(kind, host, stamp)
    meta = {"app": app_name, "host": host, "report": title, "generated": time.strftime("%Y-%m-%d %H:%M:%S %Z"),
            "filters": {k: v for k, v in filters.items() if v not in ("", None)}, "count": len(rows)}

    if fmt == "json":
        out = dict(meta, rows=[dict({c: _fmt(c, r.get(c)) for c, _ in cols}, **({"ts_unix": r["ts"]} if "ts" in r else {}))
                               for r in rows])
        if extra:
            out.update(extra)
        return json.dumps(out, ensure_ascii=False, indent=2, default=str).encode(), "application/json", base + ".json"

    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow([h for _, h in cols])
        for r in rows:
            w.writerow([_fmt(c, r.get(c)) for c, _ in cols])
        return ("﻿" + buf.getvalue()).encode(), "text/csv; charset=utf-8", base + ".csv"

    # markdown
    def cell(v):
        s = str(_fmt("", v) if not isinstance(v, str) else v).replace("\r", "").replace("\n", " ⏎ ").replace("|", "\\|")
        return s[:500]
    lines = ["# {} — {}".format(app_name, title), "",
             "| | |", "|---|---|",
             "| Server | `{}` |".format(host),
             "| Generated | {} |".format(meta["generated"]),
             "| Records | {} |".format(len(rows))]
    for k, v in meta["filters"].items():
        lines.append("| Filter `{}` | {} |".format(k, cell(_fmt(k, v) if k in ("since", "until") else v)))
    if extra and extra.get("summary_md"):
        lines += ["", extra["summary_md"]]
    lines += ["", "| " + " | ".join(h for _, h in cols) + " |", "|" + "---|" * len(cols)]
    for r in rows:
        lines.append("| " + " | ".join(cell(_fmt(c, r.get(c))) for c, _ in cols) + " |")
    if not rows:
        lines.append("| " + " | ".join("" for _ in cols) + " |")
    lines += ["", "_Exported from {}_".format(app_name), ""]
    return "\n".join(lines).encode(), "text/markdown; charset=utf-8", base + ".md"
