"""AI runs never burn tokens forever: cancel (queued / running), time limit, one run per issue, own traffic not flagged."""
import json, os, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, HTTPServer

APP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, APP)
if os.name == "nt":
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "stubs"))
d = tempfile.mkdtemp(prefix="didban-limits-")
os.environ["DIDBAN_CONFIG"] = os.path.join(d, "config.json")
open(os.environ["DIDBAN_CONFIG"], "w").write('{"db_path": "%s"}' % os.path.join(d, "db.sqlite").replace("\\", "/"))

R = []
def check(name, ok, extra=""):
    R.append(bool(ok)); print(("PASS " if ok else "FAIL ") + name + (" — " + str(extra) if extra else ""))

CALLS = []
class Slow(BaseHTTPRequestHandler):
    """A model that never finishes: every answer is one more diagnostic command, after a short delay."""
    def log_message(self, *a): pass
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        CALLS.append(time.time()); time.sleep(0.4)
        body = {"choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [
            {"id": "c%d" % len(CALLS), "type": "function", "function": {"name": "run_diagnostic",
             "arguments": json.dumps({"command": "uptime", "reason": "check"})}}]}}],
            "usage": {"prompt_tokens": 100, "completion_tokens": 10}}
        out = json.dumps(body).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(out)))
        self.end_headers(); self.wfile.write(out)
srv = HTTPServer(("127.0.0.1", 0), Slow); threading.Thread(target=srv.serve_forever, daemon=True).start()

from app.core import Core
from app.ai.agent import AIAgent
from app.ai import diag
diag.run = lambda *a, **k: "up 1 day"                     # never run real commands
c = Core()
c.update_settings({"ai": {"enabled": True, "provider": "openai", "base_url": "http://127.0.0.1:%d/v1" % srv.server_port,
                          "model": "slow", "auto_analyze": False, "max_diagnostics": 50, "max_run_minutes": 1}})
ai = AIAgent(c); ai.start()
iid = c.issue_for_alert(c.alert("error", "docker", "Container web died", key="k1"))

r1 = ai.request_issue(iid, "manual", "admin")
r2 = ai.request_issue(iid, "auto", "system")
check("same issue is never queued twice (returns the active run)", r1 == r2, (r1, r2))

time.sleep(1.5)
check("run is running and calling the model", c.db.scalar("SELECT status FROM ai_runs WHERE id=?", (r1,)) == "running" and len(CALLS) >= 1)
n = len(CALLS)
print("  cancel →", ai.cancel(r1, "admin"))
for _ in range(20):
    if c.db.scalar("SELECT status FROM ai_runs WHERE id=?", (r1,)) == "failed":
        break
    time.sleep(0.25)
row = c.db.query("SELECT status, error FROM ai_runs WHERE id=?", (r1,))[0]
check("running run stops after cancel", row["status"] == "failed" and "cancelled by admin" in row["error"], row)
time.sleep(1.2)
check("no more model calls after cancel", len(CALLS) <= n + 1, (n, len(CALLS)))
check("issue back to open", c.db.scalar("SELECT status FROM issues WHERE id=?", (iid,)) == "open")

# queued run cancelled before it starts: never calls the model
iid2 = c.issue_for_alert(c.alert("error", "docker", "Container db died", key="k2"))
iid3 = c.issue_for_alert(c.alert("error", "docker", "Container cache died", key="k3"))
ra = ai.request_issue(iid2, "manual", "admin"); rb = ai.request_issue(iid3, "manual", "admin")
time.sleep(0.8)
ai.cancel(rb, "admin")
check("queued run is cancelled immediately", c.db.scalar("SELECT status FROM ai_runs WHERE id=?", (rb,)) == "failed")
ai.cancel(ra, "admin")
time.sleep(2)
check("cancelled queued run never ran", not ai.progress.get(rb) and c.db.scalar("SELECT status FROM ai_runs WHERE id=?", (rb,)) == "failed")

# time limit
import app.ai.agent as ag
c.update_settings({"ai": {"max_run_minutes": 1}})
iid4 = c.issue_for_alert(c.alert("error", "docker", "Container q died", key="k4"))
rc = ai.request_issue(iid4, "manual", "admin")
time.sleep(1.2)
ai.progress[rc]["started"] -= 61                         # pretend it has been running for over a minute
for _ in range(20):
    if c.db.scalar("SELECT status FROM ai_runs WHERE id=?", (rc,)) == "failed":
        break
    time.sleep(0.25)
err = c.db.scalar("SELECT error FROM ai_runs WHERE id=?", (rc,)) or ""
check("run stops at the time limit", "time limit" in err, err)

# the network monitor never flags our own traffic to the AI gateway
from app.collectors.network import own_endpoints
own = own_endpoints(c)
check("AI gateway is a known own endpoint", ("127.0.0.1", srv.server_port) in own, own)

print("\n%d/%d passed" % (sum(R), len(R)))
sys.exit(0 if all(R) else 1)
