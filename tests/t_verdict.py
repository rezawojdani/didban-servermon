"""AI verdict + verified evidence: harmless warnings close themselves, invented evidence is never acted on."""
import json, os, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, HTTPServer

APP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, APP)
if os.name == "nt":
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "stubs"))
d = tempfile.mkdtemp(prefix="didban-verdict-")
os.environ["DIDBAN_CONFIG"] = os.path.join(d, "config.json")
open(os.environ["DIDBAN_CONFIG"], "w").write('{"db_path": "%s"}' % os.path.join(d, "db.sqlite").replace("\\", "/"))

R = []
def check(name, ok, extra=""):
    R.append(bool(ok)); print(("PASS " if ok else "FAIL ") + name + (" — " + str(extra) if extra else ""))

ANSWER = {}
class Model(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        call = {"id": "c1", "type": "function", "function": {"name": "submit_analysis", "arguments": json.dumps(ANSWER)}}
        out = json.dumps({"choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [call]}}]}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(out)))
        self.end_headers(); self.wfile.write(out)
srv = HTTPServer(("127.0.0.1", 0), Model); threading.Thread(target=srv.serve_forever, daemon=True).start()

from app.core import Core
from app.ai.agent import AIAgent, evidence_found
from app.ai import diag
diag.run = lambda *a, **k: "ok"
c = Core()
c.update_settings({"ai": {"enabled": True, "provider": "openai", "base_url": "http://127.0.0.1:%d/v1" % srv.server_port, "model": "m"}})
check("auto-analyze is off by default", c.settings()["ai"]["auto_analyze"] is False)
ai = AIAgent(c); ai.start()

LINE = "llama_init_from_model: failed to initialize the context: X requires ctx_other to be set (this warning is normal during memory fitting)"
def issue(title, line):
    c.add_event(time.time(), "docker/ollama", "Docker", "error", title, line)
    return c.db.scalar("SELECT id FROM issues ORDER BY id DESC LIMIT 1")
def run(iid):
    rid = ai.request_issue(iid, "manual", "admin")
    for _ in range(40):
        if c.db.scalar("SELECT status FROM ai_runs WHERE id=?", (rid,)) in ("done", "failed"): break
        time.sleep(0.2)
    return c.db.query("SELECT * FROM ai_runs WHERE id=?", (rid,))[0]

# 1) harmless warning, evidence quoted correctly -> no action, issue closed, Inbox entry read
i1 = issue("ollama: failed to initialize the context", LINE)
ANSWER.clear(); ANSWER.update(verdict="no_action", evidence="X requires ctx_other to be set (this warning is normal during memory fitting)",
                              summary="Normal memory-fitting warning.", category="Docker", root_cause="-", solution="-", confidence="high", severity="info")
r = run(i1)
check("verdict stored", r["verdict"] == "no_action" and r["evidence_ok"] == 1, (r["verdict"], r["evidence_ok"], r["error"]))
check("harmless → issue closed as normal", c.db.scalar("SELECT status FROM issues WHERE id=?", (i1,)) == "ignored")
check("harmless → its Inbox entry is marked read", c.db.scalar("SELECT COUNT(*) FROM alerts WHERE issue_id=? AND acked=0", (i1,)) == 0)

# 2) invented evidence -> unverified, low confidence, no actions created
i2 = issue("nginx: failed to start", "nginx: [emerg] bind() to 0.0.0.0:80 failed (98: Address already in use)")
ANSWER.clear(); ANSWER.update(verdict="action_needed", evidence="Gemma4Assistant requires ctx_other", summary="x", category="Service",
                              root_cause="y", solution="z", confidence="high", severity="error",
                              actions=[{"type": "restart_service", "params": {"unit": "nginx"}, "reason": "r"}])
r = run(i2)
check("invented evidence is flagged", r["evidence_ok"] == 0 and r["confidence"] == "low", (r["evidence_ok"], r["confidence"]))
check("…and never acted on (no actions, verdict unclear)", r["verdict"] == "unclear" and
      not c.db.scalar("SELECT COUNT(*) FROM ai_actions WHERE run_id=?", (r["id"],)), r["verdict"])
check("issue stays open for a human", c.db.scalar("SELECT status FROM issues WHERE id=?", (i2,)) == "analyzed")

# 3) helper
check("evidence check ignores spacing / case", evidence_found("Address  already in USE", "bind failed (98: Address already in use)"))
check("evidence check rejects too-short / empty", not evidence_found("", "abc") and not evidence_found("ok", "ok ok"))

print("\n%d/%d passed" % (sum(R), len(R)))
sys.exit(0 if all(R) else 1)
