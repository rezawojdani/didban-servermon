"""Inbox + login notifications: grouping, acknowledge, mute, login rules (new IP / root / trusted / quiet hours)."""
import os, sys, tempfile, time

APP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, APP)
if os.name == "nt":
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "stubs"))
d = tempfile.mkdtemp(prefix="didban-inbox-")
os.environ["DIDBAN_CONFIG"] = os.path.join(d, "config.json")
open(os.environ["DIDBAN_CONFIG"], "w").write('{"db_path": "%s"}' % os.path.join(d, "db.sqlite").replace("\\", "/"))

from app import core as coremod
from app.core import Core, in_hours, ip_in

R = []
def check(name, ok, extra=""):
    R.append(bool(ok)); print(("PASS " if ok else "FAIL ") + name + (" — " + str(extra) if extra else ""))

c = Core()
sent = []
c._notify = lambda *a, **k: sent.append(a)                      # capture instead of Telegram/webhook
import threading
class T:                                                        # run notifications inline
    def __init__(self, target, args=(), daemon=None): self.t, self.a = target, args
    def start(self): self.t(*self.a)
coremod.threading.Thread = T

# grouping: same key while unread = one row with a counter, one notification
a1 = c.alert("error", "docker", "Container web died", key="dk:die:web")
a2 = c.alert("error", "docker", "Container web died", key="dk:die:web")
row = c.db.query("SELECT * FROM alerts WHERE id=?", (a1,))[0]
check("repeats are grouped into one entry", a1 == a2 and row["count"] == 2, row["count"])
check("grouped repeat is notified once", len(sent) == 1, len(sent))
check("kind derived from source", row["kind"] == "docker", row["kind"])
check("unread counter", c.unacked_count() == 1)
c.ack_alerts([a1], by="admin")
check("acknowledge", c.unacked_count() == 0 and c.db.scalar("SELECT acked_by FROM alerts WHERE id=?", (a1,)) == "admin")
a3 = c.alert("error", "docker", "Container web died", key="dk:die:web")
check("after acknowledge a new occurrence is a new entry", a3 != a1)

# mute similar
n = c.mute_alert(a3, 30, by="admin")
a4 = c.alert("error", "docker", "Container web died", key="dk:die:web2")
check("muted: similar entries are stored as read, not notified", c.db.scalar("SELECT acked FROM alerts WHERE id=?", (a4,)) == 1
      and c.db.scalar("SELECT acked_by FROM alerts WHERE id=?", (a4,)) == "muted")

# info alerts are not notified by default, warnings are
before = len(sent)
c.alert("info", "backup", "Backup done", key="bk")
check("info is not sent to Telegram", len(sent) == before)

# inbox entry -> issue (so AI can analyze anything)
iid = c.issue_for_alert(a3)
check("any entry can become an issue for the AI", iid and c.db.scalar("SELECT issue_id FROM alerts WHERE id=?", (a3,)) == iid)
check("…and the same entry maps to the same issue", c.issue_for_alert(a3) == iid)

# logins
now = time.time()
sent.clear()
c.login("deploy", "10.0.0.5", "ssh", now)                         # very first login after install: not "new"
r = c.db.query("SELECT * FROM alerts WHERE kind='login' ORDER BY id DESC LIMIT 1")[0]
check("first login after install is routine (info, not sent)", r["severity"] == "info" and not sent, (r["severity"], len(sent)))
c.login("deploy", "203.0.113.7", "ssh", now)
r = c.db.query("SELECT * FROM alerts WHERE kind='login' ORDER BY id DESC LIMIT 1")[0]
check("login from a new IP is a warning and sent", r["severity"] == "warning" and "new IP" in r["title"] and len(sent) == 1, r["title"])
c._login_last.clear()
c.login("deploy", "203.0.113.7", "ssh", now + 5)
check("same user+IP again: grouped, not sent again", len(sent) == 1 and
      c.db.scalar("SELECT count FROM alerts WHERE akey='login:deploy|203.0.113.7'") == 2)
c.update_settings({"logins": {"trusted_networks": ["198.51.100.0/24"]}})
c.login("root", "198.51.100.9", "ssh", now)
check("root from a trusted network: recorded quietly", len(sent) == 1)
c.login("root", "192.0.2.44", "ssh", now)
check("root from outside: sent", len(sent) == 2)
check("login entry carries user/ip for trust/block", '"ip": "192.0.2.44"' in c.db.scalar("SELECT meta FROM alerts ORDER BY id DESC LIMIT 1"))
c.update_settings({"logins": {"telegram": "off"}})
c.login("alice", "192.0.2.99", "ssh", now)
check("telegram off: nothing sent", len(sent) == 2)
c.update_settings({"logins": {"telegram": "new", "trusted_networks": []}})
c.trust_network("192.0.2.99")
check("trust an IP adds it to trusted networks", "192.0.2.99" in c.settings()["logins"]["trusted_networks"])
c.login("old", "10.0.0.5", "ssh", now - 3600)
check("old (backfilled) logins are ignored", not c.db.query("SELECT id FROM alerts WHERE title LIKE '%old from%'"))

# helpers
check("quiet hours across midnight", in_hours("23-7", 2) and in_hours("23-7", 23) and not in_hours("23-7", 12))
check("quiet hours same day", in_hours("9-17", 10) and not in_hours("9-17", 18) and not in_hours("", 3))
check("ip_in CIDR / single / bad", ip_in("10.1.2.3", ["10.0.0.0/8"]) and ip_in("1.2.3.4", ["1.2.3.4"]) and not ip_in("x", ["10.0.0.0/8"]))

print("\n%d/%d passed" % (sum(R), len(R)))
sys.exit(0 if all(R) else 1)
