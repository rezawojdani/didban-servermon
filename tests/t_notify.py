"""Notification routing: Mattermost webhook, generic webhook, Telegram — per category; daily summary."""
import json, os, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, HTTPServer

APP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, APP)
if os.name == "nt":
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "stubs"))
d = tempfile.mkdtemp(prefix="didban-notify-")
os.environ["DIDBAN_CONFIG"] = os.path.join(d, "config.json")
open(os.environ["DIDBAN_CONFIG"], "w").write('{"db_path": "%s"}' % os.path.join(d, "db.sqlite").replace("\\", "/"))

R = []
def check(name, ok, extra=""):
    R.append(bool(ok)); print(("PASS " if ok else "FAIL ") + name + (" — " + str(extra) if extra else ""))

GOT = []
class Hook(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        GOT.append((self.path, json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))))
        self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
srv = HTTPServer(("127.0.0.1", 0), Hook); threading.Thread(target=srv.serve_forever, daemon=True).start()
base = "http://127.0.0.1:%d" % srv.server_port

from app import core as coremod, notify
from app.core import Core
class T:                                                   # notifications inline (no threads)
    def __init__(self, target, args=(), daemon=None): self.t, self.a = target, args
    def start(self): self.t(*self.a)
coremod.threading.Thread = T
c = Core()
TG = []
c.notifier = lambda *a, **k: TG.append((a, k))
c.update_settings({"mattermost": {"enabled": True, "webhook_url": base + "/mm", "channel": "ops"},
                   "alerts": {"webhook_url": base + "/wh"}})

c.alert("critical", "docker", "Container db died", key="a")
paths = [p for p, _ in GOT]
check("critical → Mattermost + webhook + Telegram", "/mm" in paths and "/wh" in paths and len(TG) == 1, (paths, len(TG)))
mm = next(b for p, b in GOT if p == "/mm")
check("Mattermost payload: text, channel, username", "Container db died" in mm["text"] and mm["channel"] == "ops" and mm["username"], mm)
check("Telegram gets the category", TG[0][1].get("category") == "critical")
GOT.clear(); TG.clear()
c.alert("warning", "metrics", "CPU high", key="b")
check("warning → nowhere by default (Inbox only)", not GOT and not TG, (GOT, TG))
c.update_settings({"routing": {"warning": {"telegram": True, "mattermost": False, "webhook": False}}})
c.alert("warning", "metrics", "RAM high", key="c")
check("routing table change is honoured", len(TG) == 1 and not GOT, (len(TG), GOT))
GOT.clear(); TG.clear()
c.update_settings({"mattermost": {"enabled": False}})
c.alert("critical", "docker", "Container web died", key="d")
check("Mattermost disabled → not sent", "/mm" not in [p for p, _ in GOT])
check("server down → category 'down'", notify.category("server", "critical") == "down" and notify.category("login", "warning") == "login_new")
txt = notify.summary_text(c)
check("daily summary text lists this server", c.hostname in txt and "Last 24h" in txt, txt[:80])

print("\n%d/%d passed" % (sum(R), len(R)))
sys.exit(0 if all(R) else 1)
