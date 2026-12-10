"""Fix with AI: scripted fake model (Anthropic + OpenAI formats). Checks apply → verify → finish, refusals, DB state."""
import json, os, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, HTTPServer

tmp = tempfile.mkdtemp()
json.dump({"db_path": os.path.join(tmp, "db.sqlite")}, open(os.path.join(tmp, "config.json"), "w"))
os.environ["DIDBAN_CONFIG"] = os.path.join(tmp, "config.json")
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "stubs"))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app.core import Core
from app.ai import agent as ag, actions as act, diag

executed = []
act.execute = lambda core, t, p: executed.append((t, p)) or "restarted {}".format(p)
_real_validate = act.validate
act.validate = lambda core, t, p: _real_validate(core, t, p) if t == 'run_command' else (p, act.CATALOG[t]['risk'])
diag.run = lambda c: "● nginx.service - active (running)" if "status" in c else "LISTEN 0.0.0.0:80 nginx"
results = []
def check(name, ok, extra=""):
    results.append(bool(ok)); print(("PASS " if ok else "FAIL ") + name + (" — " + str(extra) if extra else ""))

# script: diag -> high-risk (must be refused) -> restart nginx -> verify -> finish
SCRIPT = [("run_diagnostic", {"command": "systemctl status nginx", "reason": "confirm"}),
          ("apply_fix", {"action": "run_command", "params": {"command": "rm -rf /tmp/x"}, "reason": "test refusal"}),
          ("apply_fix", {"action": "restart_service", "params": {"unit": "nginx"}, "reason": "port now free"}),
          ("run_diagnostic", {"command": "systemctl status nginx", "reason": "verify"}),
          ("finish_fix", {"status": "fixed", "summary": "nginx دوباره بالا آمد.", "done": "restart nginx → active (running)", "manual_steps": ""})]
seen_results = []

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def reply(self, obj):
        b = json.dumps(obj).encode(); self.send_response(200); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path.endswith("/v1/messages"):
            msgs = body["messages"]
            n = sum(1 for m in msgs if m["role"] == "assistant")
            if msgs[-1]["role"] == "user" and isinstance(msgs[-1]["content"], list):
                seen_results.extend(str(c.get("content")) for c in msgs[-1]["content"] if c.get("type") == "tool_result")
            name, inp = SCRIPT[n]
            return self.reply({"id": "m%d" % n, "type": "message", "role": "assistant", "model": body["model"],
                               "content": [{"type": "tool_use", "id": "t%d" % n, "name": name, "input": inp}],
                               "stop_reason": "tool_use", "stop_sequence": None, "usage": {"input_tokens": 10, "output_tokens": 5}})
        msgs = body["messages"]
        n = sum(1 for m in msgs if m["role"] == "assistant")
        seen_results.extend(str(m["content"]) for m in msgs if m["role"] == "tool" and m["tool_call_id"] == "c%d" % (n - 1))
        name, inp = SCRIPT[n]
        self.reply({"choices": [{"message": {"role": "assistant", "content": None, "tool_calls": [
            {"id": "c%d" % n, "type": "function", "function": {"name": name, "arguments": json.dumps(inp)}}]}}], "usage": {}})

srv = HTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
url = "http://127.0.0.1:%d" % srv.server_port

for provider in ("anthropic", "openai"):
    core = Core()
    core.update_settings({"ai": {"enabled": True, "provider": provider, "api_key": "k", "model": "m",
                                 "base_url": url + ("/v1" if provider == "openai" else ""), "refusal_fallback": False}})
    a = ag.AIAgent(core)
    now = time.time()
    iid = core.db.insert("issues", {"fingerprint": "fp" + provider, "title": "nginx failed", "category": "Service Failed", "severity": "error",
                                    "source": "nginx", "first_seen": now, "last_seen": now, "count": 1, "status": "analyzed"})
    core.db.insert("ai_runs", {"ts": now, "issue_id": iid, "trigger": "manual", "status": "done", "summary": "port 80 conflict",
                               "root_cause": "apache2 held port 80", "solution": "stop apache2, restart nginx"})
    executed.clear(); seen_results.clear()
    rid = a.request_fix(iid, "admin")
    try:
        a.request_fix(iid, "admin"); dup = False
    except ValueError: dup = True
    check(provider + ": second Fix while one is queued is refused", dup)
    a.progress[rid] = {"started": time.time(), "phase": "", "steps": [], "turns": 0}
    a._run_fix(rid, iid, "admin")
    run = core.db.query("SELECT * FROM ai_runs WHERE id=?", (rid,))[0]
    acts = core.db.query("SELECT * FROM ai_actions WHERE run_id=?", (rid,))
    iss = core.db.query("SELECT * FROM issues WHERE id=?", (iid,))[0]
    check(provider + ": run done with fix_status=fixed", run["status"] == "done" and run["fix_status"] == "fixed", (run["status"], run["fix_status"], run["error"]))
    check(provider + ": only the catalog fix was executed", executed == [("restart_service", {"unit": "nginx"})], executed)
    check(provider + ": high-risk run_command refused and told to the model", any(s.startswith("REFUSED") for s in seen_results), seen_results[:3])
    check(provider + ": action recorded as executed by 'admin (Fix with AI)'", len(acts) == 1 and acts[0]["status"] == "executed" and "Fix with AI" in acts[0]["decided_by"])
    check(provider + ": issue marked fixed", iss["status"] == "fixed", iss["status"])
    check(provider + ": progress shows the steps", any("🛠" in s["text"] for s in a.progress[rid]["steps"]), a.progress[rid]["steps"])
    tr = json.loads(run["transcript"])
    check(provider + ": transcript has diagnostics and the fix", len(tr) == 3, [t["command"] for t in tr])
print("\n%d/%d passed" % (sum(results), len(results)))
sys.exit(0 if all(results) else 1)

