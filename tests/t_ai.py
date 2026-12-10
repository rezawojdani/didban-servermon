"""Fake relay: rejects `fallbacks` (Anthropic) and `temperature` (OpenAI-compatible) with HTTP 400."""
import json, os, sys, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app.ai.agent import AIAgent
from app.ai import agent as ag

seen = []
SUB = {"summary": "disk full", "category": "Disk/Storage", "root_cause": "logs", "solution": "clean",
       "confidence": "high", "severity": "error", "actions": []}

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        seen.append((self.path, sorted(k for k in body if k not in ("messages", "system", "tools"))))
        if self.path.endswith("/v1/messages"):
            if "fallbacks" in body or "thread" in body:
                return self.send(400, {"type": "error", "error": {"type": "invalid_request_error", "message": "fallbacks: Extra inputs are not permitted"}})
            names = [t["name"] for t in body.get("tools", [])]
            content = ([{"type": "tool_use", "id": "tu1", "name": "submit_analysis", "input": SUB}] if "submit_analysis" in names
                       else [{"type": "text", "text": "OK"}])
            return self.send(200, {"id": "m1", "type": "message", "role": "assistant", "model": body["model"],
                                   "content": content, "stop_reason": "tool_use" if "submit_analysis" in names else "end_turn",
                                   "stop_sequence": None, "usage": {"input_tokens": 10, "output_tokens": 5}})
        if self.path.endswith("/chat/completions"):
            if "temperature" in body:
                return self.send(400, {"error": {"message": "Unsupported value: 'temperature' does not support 0.2 with this model."}})
            return self.send(200, {"choices": [{"message": {"role": "assistant", "content": None, "tool_calls": [
                {"id": "c1", "type": "function", "function": {"name": "submit_analysis", "arguments": json.dumps(SUB)}}]}}],
                "usage": {"prompt_tokens": 7, "completion_tokens": 3}})

srv = HTTPServer(("127.0.0.1", 0), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
url = "http://127.0.0.1:%d" % srv.server_port

cfg = {"provider": "anthropic", "api_key": "k", "base_url": url, "model": "claude-opus-5-5", "effort": "medium",
       "refusal_fallback": True, "max_diagnostics": 3, "request_timeout": 10, "redact_secrets": True}
class Core:
    def settings(self): return {"ai": cfg}
a = object.__new__(AIAgent); a.core = Core(); a._client = None; a._client_sig = None

res = {}
def rec(**kw): res.update(kw)
def run_diagnostic(command: str, reason: str) -> str:
    """Run a diagnostic.

    Args:
        command: cmd
        reason: why
    """
    return "x"
def submit_analysis(summary: str, category: str, root_cause: str, solution: str, confidence: str, severity: str, actions: list = None) -> str:
    """Submit.

    Args:
        summary: s
        category: c
        root_cause: r
        solution: s
        confidence: c
        severity: s
        actions: a
    """
    return "ok"
tin, tout, err, text = a._run_anthropic(cfg, "sys", "ctx", [run_diagnostic, submit_analysis], "submit_analysis", rec, res)
print("anthropic run: err=", err, "summary=", res.get("summary"), "compat=", a._compat[1])
print("anthropic test():", a.test())
print("requests:", seen); seen.clear()

cfg.update(provider="openai", base_url=url + "/v1", model="gpt-x")
res.clear()
tin, tout, err, text = a._run_openai(cfg, "sys", "ctx", [ag.DIAG_SCHEMA, ag.ANALYSIS_SCHEMA], {"run_diagnostic": lambda x: "x"}, "submit_analysis", rec, res)
print("openai run: err=", err, "summary=", res.get("summary"))
print("requests:", seen)

