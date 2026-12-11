"""Didban web server: REST API + dashboard, cookie sessions, roles & permissions."""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import time
from contextlib import asynccontextmanager

import threading

import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles

from . import __version__
from . import nodes as nodemod
from . import sysadmin as sa
from .ai.actions import CATALOG, label
from .ai.agent import HAVE_SDK, AIAgent
from .auth import PERMISSIONS, SESSION_COOKIE, Auth
from .collectors.audit import AuditCollector
from .export import KINDS as EXPORT_KINDS, render as export_render
from .collectors.backup import BackupGuardian
from .collectors.docker import DockerMonitor
from .collectors.gpu import GPUCollector
from .collectors.logs import LogCollector
from .collectors.maintenance import Maintenance
from .collectors.metrics import MetricsCollector
from .collectors.network import NetworkMonitor
from .core import Core
from .telegram import TelegramBot

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("didban")

STATIC = os.path.join(os.path.dirname(__file__), "static")
core = Core()
auth = Auth(core)
backup = None
TLS = core.agent_mode or bool(core.cfg.get("tls_cert") and core.cfg.get("tls_key") and os.path.exists(core.cfg["tls_cert"]))
if not core.agent_mode:
    nodemod.Hub(core)                     # registry of other servers (multi-node); idle until one is added


@asynccontextmanager
async def lifespan(app):
    global backup
    if core.nodes:
        core.nodes.start()
    MetricsCollector(core).start()
    NetworkMonitor(core).start()
    AuditCollector(core).start()
    LogCollector(core).start()
    DockerMonitor(core).start()
    GPUCollector(core).start()
    backup = BackupGuardian(core)
    backup.start()
    Maintenance(core).start()
    sa.DiskWatch(core).start()
    if not core.agent_mode:               # agents have no bot: the hub relays their alerts and fixes
        TelegramBot(core).start()
    AIAgent(core).start()
    core.add_event(time.time(), "didban", "Service Started", "info",
                   "Didban {} started{}".format(__version__, " (agent)" if core.agent_mode else ""))
    yield


app = FastAPI(title="Didban", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)

PUBLIC = {"/login", "/api/auth/login", "/api/public/brand", "/static/login.js", "/static/style.css", "/static/favicon.svg",
          "/api/nodes/enroll",       # enroll + agent installer: authenticated by a one-time join token instead of a session
          "/api/public/agent/install.sh", "/api/public/agent/bundle.tar.gz", "/api/public/agent/image.tar",
          "/api/nodes/tunnel/poll", "/api/nodes/tunnel/reply"}        # tunnel: authenticated by the agent's own key
CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
       "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")


def client_ip(request: Request):
    return request.client.host if request.client else "?"


def ip_allowed(ip):
    nets = core.settings()["security"]["allowed_networks"]
    if not nets:
        return True
    try:
        a = ipaddress.ip_address(ip)
        return a.is_loopback or any(a in ipaddress.ip_network(n, strict=False) for n in nets)
    except ValueError:
        return False


@app.middleware("http")
async def security(request: Request, call_next):
    ip = client_ip(request)
    path = request.url.path
    if core.agent_mode:
        # agent: TLS already demanded the hub's client certificate; also check the per-agent secret
        if nodemod.agent_outbound() and ip not in ("127.0.0.1", "::1"):
            return JSONResponse({"detail": "forbidden"}, status_code=403)
        request.state.user = nodemod.agent_user(request.headers)
        request.state.elevated = bool(request.state.user and request.state.user.get("_elevated"))
        if request.state.user is None or not path.startswith("/api/"):
            return JSONResponse({"detail": "this is a Didban agent: only its hub may connect"}, status_code=403)
        return secure_headers(await call_next(request), path)
    if not ip_allowed(ip):
        return Response("Forbidden", status_code=403)
    request.state.user = auth.session_user(request.cookies.get(SESSION_COOKIE))
    request.state.elevated = bool(request.state.user) and auth.is_elevated(request.cookies.get(SESSION_COOKIE))
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        # CSRF: custom header can't be sent cross-site without CORS (which we never enable)
        if request.headers.get("x-requested-with") not in ("didban", "servermon"):   # servermon: hubs/agents before the rename
            return JSONResponse({"detail": "CSRF check failed"}, status_code=403)
        origin = request.headers.get("origin")
        if origin and origin.split("://", 1)[-1] != request.headers.get("host"):
            return JSONResponse({"detail": "bad origin"}, status_code=403)
    if request.state.user is None and path not in PUBLIC:
        if path.startswith("/api/"):
            return JSONResponse({"detail": "login required"}, status_code=401)
        return RedirectResponse("/login", status_code=303)
    node = request.headers.get("x-sm-node") or request.cookies.get(NODE_COOKIE, "")   # header: one request for another server
    if node not in ("", "0") and path.startswith("/api/") and not path.startswith(nodemod.HUB_ONLY):
        return secure_headers(await forward_to_node(request, node), path)
    return secure_headers(await call_next(request), path)


NODE_COOKIE = "sm_node"            # server chosen in the dashboard's server selector (0/empty = this server)


async def forward_to_node(request: Request, node_id: str):
    u = request.state.user
    if not auth.has(u, "nodes"):
        return JSONResponse({"detail": "permission denied: nodes (other servers)"}, status_code=403)
    try:
        node = core.nodes.get(int(node_id))
    except ValueError:
        node = None
    if not node:
        return JSONResponse({"detail": "server not found (removed?) — choose another server", "node_missing": True}, status_code=404)
    perms = sorted(PERMISSIONS) if u["role"] == "admin" else json.loads(u["perms"] or "[]")
    path = request.url.path + ("?" + request.url.query if request.url.query else "")
    data = await request.body()
    timeout = 600 if request.url.path.startswith(nodemod.SLOW_PATHS) else 60
    try:
        status, headers, out, _ = await run_in_threadpool(core.nodes.request, node, request.method, path, data,
                                                          core.nodes.user_header(u, perms, request.state.elevated), timeout)
    except nodemod.NodeError as e:
        return JSONResponse({"detail": "{}: {}".format(node["name"], e)}, status_code=502)
    if request.method not in ("GET", "HEAD"):
        audit(request, "node_request", "{} {} {} -> {}".format(node["name"], request.method, request.url.path, status))
    resp = Response(out, status_code=status, media_type=headers.get("content-type"))
    if headers.get("content-disposition"):
        resp.headers["Content-Disposition"] = headers["content-disposition"]
    return resp


def secure_headers(resp, path):
    h = resp.headers
    h["X-Frame-Options"] = "DENY"
    h["X-Content-Type-Options"] = "nosniff"
    h["Referrer-Policy"] = "no-referrer"
    h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    h["Content-Security-Policy"] = CSP
    h["Cross-Origin-Opener-Policy"] = "same-origin"
    if TLS:
        h["Strict-Transport-Security"] = "max-age=31536000"
    if path.startswith("/api/"):
        h["Cache-Control"] = "no-store"
    return resp


def need(perm):
    def dep(request: Request):
        u = request.state.user
        if not auth.has(u, perm):
            raise HTTPException(403, "permission denied: " + perm)
        return u
    return dep


def need_elevated(perm):
    """Permission + a recent password (+2FA) re-check. The UI shows a password prompt on 'REAUTH:'."""
    def dep(request: Request):
        u = request.state.user
        if not auth.has(u, perm):
            raise HTTPException(403, "permission denied: " + perm)
        if not request.state.elevated:
            raise HTTPException(403, "REAUTH: confirm your password for this action")
        return u
    return dep

def audit(req, action, detail=""):
    u = req.state.user
    core.audit_ui(u["username"] if u else "-", client_ip(req), action, detail)


# ---------------- helpers ----------------
def qint(v, default, lo=0, hi=10 ** 12):
    try:
        return max(lo, min(hi, int(float(v))))
    except (TypeError, ValueError):
        return default


def qfloat(v):
    try:
        return float(v) if v not in (None, "") else None
    except ValueError:
        return None


def time_filter(req: Request, col="ts"):
    where, params = [], []
    since, until = qfloat(req.query_params.get("since")), qfloat(req.query_params.get("until"))
    if since:
        where.append(col + " >= ?")
        params.append(since)
    if until:
        where.append(col + " <= ?")
        params.append(until)
    return where, params


def run_query(table, where, params, req, order="ts DESC", cols="*"):
    limit = getattr(req.state, "export_limit", None) or qint(req.query_params.get("limit"), 200, 1, 5000)
    offset = qint(req.query_params.get("offset"), 0)
    w = (" WHERE " + " AND ".join(where)) if where else ""
    rows = core.db.query("SELECT {} FROM {}{} ORDER BY {} LIMIT ? OFFSET ?".format(cols, table, w, order),
                         params + [limit, offset])
    total = core.db.scalar("SELECT COUNT(*) FROM {}{}".format(table, w), params)
    return {"rows": rows, "total": total, "limit": limit, "offset": offset}


async def body(req: Request):
    try:
        return await req.json()
    except Exception:
        raise HTTPException(400, "invalid JSON")


# ---------------- pages ----------------
_PAGES = {}


def _page(name):
    """HTML with ?v=<version> on our scripts/styles, so browsers load the new ones right after an upgrade."""
    if name not in _PAGES:
        with open(os.path.join(STATIC, name), encoding="utf-8") as f:
            html = f.read()
        for asset in ("style.css", "app.js", "login.js"):
            html = html.replace("/static/{}\"".format(asset), "/static/{}?v={}\"".format(asset, __version__))
        _PAGES[name] = html
    return Response(_PAGES[name], media_type="text/html; charset=utf-8", headers={"Cache-Control": "no-cache"})


@app.get("/login")
def login_page():
    return _page("login.html")


@app.get("/")
def index():
    return _page("index.html")


app.mount("/static", StaticFiles(directory=STATIC), name="static")


# ---------------- auth ----------------
@app.post("/api/auth/login")
async def api_login(req: Request):
    b = await body(req)
    ip = client_ip(req)
    try:
        token, user = auth.login(b.get("username"), b.get("password"), b.get("totp"), ip, req.headers.get("user-agent"))
    except LookupError:
        return JSONResponse({"totp_required": True}, status_code=401)
    except ValueError as e:
        core.add_event(time.time(), "didban", "Login Failed", "warning",
                       "Dashboard login failed for '{}' from {}".format(str(b.get("username"))[:40], ip))
        return JSONResponse({"detail": str(e)}, status_code=401)
    core.audit_ui(user["username"], ip, "login")
    resp = JSONResponse({"ok": True, "user": auth.public(user)})
    resp.set_cookie(SESSION_COOKIE, token, httponly=True, secure=TLS, samesite="strict",
                    max_age=core.settings()["security"]["session_hours"] * 3600, path="/")
    return resp


@app.post("/api/auth/logout")
def api_logout(req: Request):
    auth.logout(req.cookies.get(SESSION_COOKIE))
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(SESSION_COOKIE, path="/")
    return resp


@app.get("/api/auth/me")
def api_me(req: Request):
    u = req.state.user
    s = core.settings()["security"]
    return {"user": auth.public(u), "permissions": PERMISSIONS, "version": __version__, "hostname": core.hostname, "app_name": core.app_name,
            "must_setup_2fa": u["role"] == "admin" and s["require_2fa_admin"] and not u["totp_secret"]}


@app.post("/api/auth/password")
async def api_password(req: Request):
    b = await body(req)
    try:
        auth.change_password(req.state.user, b.get("old"), b.get("new"))
    except ValueError as e:
        raise HTTPException(400, str(e))
    audit(req, "change_password")
    return {"ok": True}


@app.post("/api/auth/2fa/begin")
def api_2fa_begin(req: Request):
    return auth.totp_begin(req.state.user)


@app.post("/api/auth/2fa/confirm")
async def api_2fa_confirm(req: Request):
    b = await body(req)
    try:
        auth.totp_confirm(req.state.user, b.get("code"))
    except ValueError as e:
        raise HTTPException(400, str(e))
    audit(req, "2fa_enabled")
    return {"ok": True}


@app.post("/api/auth/2fa/disable")
async def api_2fa_disable(req: Request):
    b = await body(req)
    try:
        auth.totp_disable(req.state.user, b.get("password"))
    except ValueError as e:
        raise HTTPException(400, str(e))
    audit(req, "2fa_disabled")
    return {"ok": True}


# ---------------- users (admin) ----------------
@app.get("/api/users")
def users_list(u=Depends(need("admin"))):
    return {"users": auth.list(), "permissions": PERMISSIONS}


@app.post("/api/users")
async def users_create(req: Request, u=Depends(need("admin"))):
    b = await body(req)
    try:
        r = auth.create(b.get("username", ""), b.get("password", ""), b.get("role", "user"), b.get("perms"))
    except ValueError as e:
        raise HTTPException(400, str(e))
    audit(req, "user_create", {"username": r["username"], "role": r["role"], "perms": r["perms"]})
    return r


@app.put("/api/users/{uid}")
async def users_update(uid: int, req: Request, u=Depends(need("admin"))):
    b = await body(req)
    try:
        r = auth.update(uid, b, u)
    except ValueError as e:
        raise HTTPException(400, str(e))
    audit(req, "user_update", {"id": uid, **{k: v for k, v in b.items() if k != "password"},
                               "password_changed": bool(b.get("password"))})
    return r


@app.delete("/api/users/{uid}")
def users_delete(uid: int, req: Request, u=Depends(need("admin"))):
    try:
        auth.delete(uid, u)
    except ValueError as e:
        raise HTTPException(400, str(e))
    audit(req, "user_delete", str(uid))
    return {"ok": True}


@app.get("/api/audit-log")
def audit_log(req: Request, u=Depends(need("admin"))):
    where, params = time_filter(req)
    if req.query_params.get("q"):
        where.append("(user LIKE ? OR action LIKE ? OR detail LIKE ?)")
        params += ["%" + req.query_params["q"] + "%"] * 3
    return run_query("ui_audit", where, params, req)


# ---------------- overview ----------------
@app.get("/api/live")
def live(req: Request):
    u = req.state.user
    out = {"unacked_alerts": 0, "open_issues": 0, "pending_actions": 0, "version": __version__}
    if auth.has(u, "overview"):
        out["metrics"] = core.live
        out["network"] = {k: v for k, v in core.net_live.items() if k != "connections"}
        dk = core.docker_live.get("containers", [])
        out["docker"] = {"available": core.docker_live.get("available"), "total": len(dk),
                         "running": sum(1 for c in dk if c["state"] == "running"),
                         "unhealthy": sum(1 for c in dk if c.get("health") == "unhealthy")}
        out["gpu"] = core.gpu_live
    if auth.has(u, "alerts"):
        out["unacked_alerts"] = core.unacked_count()
    if auth.has(u, "issues"):
        out["open_issues"] = core.db.scalar("SELECT COUNT(*) FROM issues WHERE status IN ('open','analyzing','analyzed')")
    if auth.has(u, "admin"):
        out["pending_actions"] = core.db.scalar("SELECT COUNT(*) FROM ai_actions WHERE status='pending'")
    return out


@app.get("/api/metrics/history")
def metrics_history(hours: float = 6, u=Depends(need("overview"))):
    since = time.time() - min(hours, 24 * 400) * 3600
    rows = core.db.query("SELECT * FROM metrics WHERE ts >= ? ORDER BY ts", (since,))
    step = max(1, len(rows) // 600)
    return rows[::step]


# ---------------- timeline ----------------
@app.get("/api/events")
def events(req: Request, u=Depends(need("timeline"))):
    where, params = time_filter(req)
    q = req.query_params
    if q.get("severity"):
        sev = [s for s in q["severity"].split(",") if s]
        where.append("severity IN ({})".format(",".join("?" * len(sev))))
        params += sev
    if q.get("category"):
        where.append("category = ?")
        params.append(q["category"])
    if q.get("source"):
        where.append("source LIKE ?")
        params.append(q["source"] + "%")
    if q.get("q"):
        where.append("(title LIKE ? OR message LIKE ? OR source LIKE ?)")
        params += ["%" + q["q"] + "%"] * 3
    return run_query("events", where, params, req)


@app.get("/api/events/summary")
def events_summary(hours: float = 24, u=Depends(need("timeline"))):
    since = time.time() - hours * 3600
    return {
        "by_category": core.db.query("SELECT category, COUNT(*) n FROM events WHERE ts>=? GROUP BY category ORDER BY n DESC", (since,)),
        "by_severity": core.db.query("SELECT severity, COUNT(*) n FROM events WHERE ts>=? GROUP BY severity", (since,)),
        "categories": [r["category"] for r in core.db.query("SELECT DISTINCT category FROM events ORDER BY category")],
        "hourly": core.db.query("SELECT CAST(ts/3600 AS INT)*3600 h, severity, COUNT(*) n FROM events WHERE ts>=? "
                                "AND severity IN ('warning','error','critical') GROUP BY h, severity ORDER BY h", (since,)),
    }


# ---------------- issues + AI ----------------
@app.get("/api/issues")
def issues(req: Request, u=Depends(need("issues"))):
    where, params = time_filter(req, "last_seen")
    q = req.query_params
    st = q.get("status", "active")
    if st == "active":
        where.append("status IN ('open','analyzing','analyzed')")
    elif st:
        where.append("status = ?")
        params.append(st)
    for key in ("category", "severity"):
        if q.get(key):
            where.append(key + " = ?")
            params.append(q[key])
    if q.get("q"):
        where.append("(title LIKE ? OR source LIKE ? OR sample LIKE ?)")
        params += ["%" + q["q"] + "%"] * 3
    res = run_query("issues", where, params, req, order="last_seen DESC")
    res["categories"] = [r["category"] for r in core.db.query("SELECT DISTINCT category FROM issues ORDER BY 1")]
    res["stats"] = core.db.query("SELECT status, severity, COUNT(*) n FROM issues GROUP BY status, severity")
    return res


def _actions_view(rows):
    for a in rows:
        a["params"] = json.loads(a["params"] or "{}")
        a["label"] = label(a["type"], a["params"])
        a["desc"] = CATALOG.get(a["type"], {}).get("desc", "")
    return rows


@app.get("/api/issues/{iid}")
def issue_detail(iid: int, u=Depends(need("issues"))):
    r = core.db.query("SELECT * FROM issues WHERE id=?", (iid,))
    if not r:
        raise HTTPException(404, "not found")
    iss = r[0]
    runs = core.db.query("SELECT * FROM ai_runs WHERE issue_id=? ORDER BY ts DESC LIMIT 10", (iid,))
    for run in runs:
        run["progress"] = core.ai.live_progress(run["id"]) if core.ai and run["status"] in ("queued", "running") else None
    return {
        "issue": iss,
        "events": core.db.query("SELECT * FROM events WHERE fingerprint=? ORDER BY ts DESC LIMIT 30", (iss["fingerprint"],)),
        "runs": runs,
        "actions": _actions_view(core.db.query("SELECT * FROM ai_actions WHERE issue_id=? ORDER BY ts DESC LIMIT 30", (iid,))),
    }


@app.post("/api/issues/{iid}/status")
async def issue_status(iid: int, req: Request, u=Depends(need("ai_run"))):
    b = await body(req)
    st = b.get("status")
    if st not in ("open", "fixed", "ignored"):
        raise HTTPException(400, "status must be open, fixed or ignored")
    core.db.execute("UPDATE issues SET status=? WHERE id=?", (st, iid))
    audit(req, "issue_status", {"id": iid, "status": st})
    return {"ok": True}


@app.post("/api/issues/{iid}/analyze")
def issue_analyze(iid: int, req: Request, u=Depends(need("ai_run"))):
    try:
        rid = core.ai.request_issue(iid, "manual", u["username"])
    except ValueError as e:
        raise HTTPException(400, str(e))
    audit(req, "ai_analyze", str(iid))
    return {"run_id": rid}


@app.post("/api/issues/{iid}/fix")
def issue_fix(iid: int, req: Request, u=Depends(need("admin"))):
    """Fix with AI: applies safe catalog fixes (low/medium risk) for this issue and verifies the result."""
    try:
        rid = core.ai.request_fix(iid, u["username"])
    except ValueError as e:
        raise HTTPException(400, str(e))
    audit(req, "ai_fix", str(iid))
    return {"run_id": rid}


@app.post("/api/ai/ask")
async def ai_ask(req: Request, u=Depends(need("admin"))):
    b = await body(req)
    qtext = str(b.get("question", "")).strip()
    if len(qtext) < 3:
        raise HTTPException(400, "question too short")
    try:
        rid = core.ai.request_question(qtext, u["username"])
    except ValueError as e:
        raise HTTPException(400, str(e))
    audit(req, "ai_ask", qtext[:200])
    return {"run_id": rid}


@app.get("/api/ai/runs")
def ai_runs(req: Request, u=Depends(need("issues"))):
    where, params = time_filter(req)
    if req.query_params.get("trigger"):
        where.append("trigger = ?")
        params.append(req.query_params["trigger"])
    return run_query("ai_runs", where, params, req)


@app.post("/api/ai/runs/{rid}/cancel")
def ai_run_cancel(rid: int, req: Request, u=Depends(need("ai_run"))):
    try:
        out = core.ai.cancel(rid, u["username"])
    except ValueError as e:
        raise HTTPException(400, str(e))
    audit(req, "ai_cancel", str(rid))
    return out


@app.get("/api/ai/runs/{rid}")
def ai_run(rid: int, u=Depends(need("issues"))):
    r = core.db.query("SELECT * FROM ai_runs WHERE id=?", (rid,))
    if not r:
        raise HTTPException(404, "not found")
    run = r[0]
    run["transcript"] = json.loads(run["transcript"] or "[]")
    run["progress"] = core.ai.live_progress(rid) if core.ai else None
    return {"run": run, "actions": _actions_view(core.db.query("SELECT * FROM ai_actions WHERE run_id=? ORDER BY id", (rid,)))}


@app.get("/api/ai/actions")
def ai_actions(req: Request, u=Depends(need("issues"))):
    where, params = time_filter(req)
    if req.query_params.get("status"):
        where.append("status = ?")
        params.append(req.query_params["status"])
    res = run_query("ai_actions", where, params, req)
    _actions_view(res["rows"])
    return res


@app.post("/api/ai/actions/{aid}/{decision}")
def ai_decide(aid: int, decision: str, req: Request, u=Depends(need("admin"))):
    if decision not in ("approve", "reject"):
        raise HTTPException(400, "approve or reject")
    try:
        r = core.ai.decide(aid, decision == "approve", u["username"])
    except ValueError as e:
        raise HTTPException(400, str(e))
    audit(req, "ai_action_" + decision, str(aid))
    return r


@app.get("/api/ai/status")
def ai_status(u=Depends(need("issues"))):
    c = core.settings()["ai"]
    day = time.time() - 86400
    return {"sdk": HAVE_SDK, "enabled": c["enabled"], "configured": core.ai.configured() if core.ai else False,
            "mode": c["mode"], "model": c["model"], "provider": c["provider"],
            "runs_24h": core.db.scalar("SELECT COUNT(*) FROM ai_runs WHERE ts>?", (day,)),
            "tokens_24h": core.db.query("SELECT COALESCE(SUM(tokens_in),0) tin, COALESCE(SUM(tokens_out),0) tout FROM ai_runs WHERE ts>?", (day,))[0],
            "catalog": CATALOG}


@app.post("/api/ai/test")
def ai_test(req: Request, u=Depends(need("admin"))):
    try:
        return core.ai.test()
    except Exception as e:
        raise HTTPException(400, str(e)[:500])


@app.get("/api/ai/models")
def ai_models(provider: str = "", base_url: str = None, api_key: str = None, u=Depends(need("admin"))):
    try:
        return {"models": core.ai.models(provider or None, base_url, api_key)}
    except Exception as e:
        raise HTTPException(400, str(e)[:500])


@app.get("/api/ai/ollama/detect")
def ai_detect_ollama(u=Depends(need("admin"))):
    return core.ai.detect_ollama()


# ---------------- processes (sortable) ----------------
PROC_SORT = {"cpu", "mem", "rss", "vms", "io_read", "io_write", "io_total", "conns", "conns_est", "threads", "fds",
             "pid", "name", "user", "started", "status"}


def _processes(req: Request):
    q = req.query_params
    key = q.get("sort", "cpu")
    key = key if key in PROC_SORT else "cpu"
    desc = q.get("dir", "desc") != "asc"
    rows = list(core.procs_all)
    if q.get("q"):
        f = q["q"].lower()
        rows = [r for r in rows if f in (r["cmd"] or "").lower() or f in (r["user"] or "").lower() or f == str(r["pid"])]
    if q.get("user"):
        rows = [r for r in rows if r["user"] == q["user"]]
    rows.sort(key=lambda r: (r.get(key) is None, r.get(key) if not isinstance(r.get(key), str) else r.get(key).lower()),
              reverse=desc)
    if desc:                                                    # keep empty values last either way
        rows = [r for r in rows if r.get(key) is not None] + [r for r in rows if r.get(key) is None]
    return rows


@app.get("/api/processes")
def processes(req: Request, u=Depends(need("overview"))):
    rows = _processes(req)
    limit = qint(req.query_params.get("limit"), 50, 1, 2000)
    return {"total": len(core.procs_all), "shown": min(limit, len(rows)), "rows": rows[:limit],
            "users": sorted({r["user"] for r in core.procs_all if r["user"]})}


# ---------------- export (JSON / Markdown / CSV) ----------------
@app.get("/api/export/{kind}")
def export(kind: str, req: Request, fmt: str = "json"):
    if kind not in EXPORT_KINDS:
        raise HTTPException(404, "unknown export")
    if fmt not in ("json", "md", "csv"):
        raise HTTPException(400, "fmt must be json, md or csv")
    u = req.state.user
    if not auth.has(u, EXPORT_KINDS[kind][1]):
        raise HTTPException(403, "permission denied")
    req.state.export_limit = 50000
    extra = None
    if kind == "processes":
        rows = _processes(req)
    else:
        fn = {"activity": audit_commands, "sessions": audit_sessions, "events": events, "issues": issues,
              "network": network_events, "alerts": alerts, "audit-log": audit_log}[kind]
        rows = fn(req, u)["rows"]
    if kind in ("activity", "sessions") and rows:
        per = {}
        for r in rows:
            per[r.get("user") or "?"] = per.get(r.get("user") or "?", 0) + 1
        extra = {"per_user": per,
                 "summary_md": "## Per user\n\n| User | {} |\n|---|---|\n".format("Commands" if kind == "activity" else "Sessions") +
                               "\n".join("| {} | {} |".format(k, v) for k, v in sorted(per.items(), key=lambda x: -x[1]))}
    filters = {k: v for k, v in req.query_params.items() if k not in ("fmt", "limit", "offset")}
    for k in ("since", "until"):
        if filters.get(k):
            try:
                filters[k] = time.strftime("%Y-%m-%d %H:%M", time.localtime(float(filters[k])))
            except ValueError:
                pass
    data, media, fname = export_render(kind, rows, fmt, core.app_name, core.hostname, filters, extra)
    audit(req, "export", "{}.{} ({} rows)".format(kind, fmt, len(rows)))
    return Response(data, media_type=media, headers={"Content-Disposition": 'attachment; filename="{}"'.format(fname)})


@app.get("/api/gpu")
def gpu(u=Depends(need("overview"))):
    return core.gpu_live


@app.get("/api/gpu/history")
def gpu_history(hours: float = 6, u=Depends(need("overview"))):
    since = time.time() - min(hours, 24 * 400) * 3600
    rows = core.db.query("SELECT * FROM gpu_metrics WHERE ts >= ? ORDER BY ts", (since,))
    out = {}
    for r in rows:
        out.setdefault(str(r["idx"]), []).append(r)
    for k, v in out.items():                                   # downsample to ~600 points per GPU
        step = max(1, len(v) // 600)
        out[k] = v[::step]
    return out


# ---------------- per-user preferences (dashboard layout) ----------------
@app.get("/api/me/prefs/{key}")
def prefs_get(key: str, req: Request):
    v = core.db.scalar("SELECT v FROM user_prefs WHERE user_id=? AND k=?", (req.state.user["id"], key[:40]))
    return {"value": json.loads(v) if v else None}


@app.put("/api/me/prefs/{key}")
async def prefs_put(key: str, req: Request):
    b = await body(req)
    raw = json.dumps(b.get("value"))
    if len(raw) > 20000:
        raise HTTPException(400, "too large")
    if b.get("value") is None:
        core.db.execute("DELETE FROM user_prefs WHERE user_id=? AND k=?", (req.state.user["id"], key[:40]))
    else:
        core.db.execute("INSERT OR REPLACE INTO user_prefs(user_id,k,v) VALUES(?,?,?)", (req.state.user["id"], key[:40], raw))
    return {"ok": True}


@app.get("/api/public/brand")
def brand():
    return {"app_name": core.app_name}


# ---------------- docker ----------------
@app.get("/api/docker")
def docker_list(u=Depends(need("docker"))):
    return core.docker_live


@app.get("/api/docker/{name}/logs")
def docker_logs(name: str, tail: int = 300, u=Depends(need("docker"))):
    if not core.docker or not core.docker.api.available():
        raise HTTPException(400, "docker not available")
    c = core.docker.api.find(name)
    if not c:
        raise HTTPException(404, "container not found")
    return {"logs": core.docker.api.logs_tail(c["Id"], max(10, min(tail, 5000)))[-400000:]}


@app.post("/api/docker/{name}/{action}")
def docker_control(name: str, action: str, req: Request, u=Depends(need("docker_control"))):
    try:
        r = core.docker.control(name, action)
    except (ValueError, RuntimeError) as e:
        raise HTTPException(400, str(e))
    audit(req, "docker_" + action, name)
    core.add_event(time.time(), "didban", "Docker", "info", "Container {} {} by {}".format(name, action, u["username"]))
    return r


# ---------------- network ----------------
@app.get("/api/network/live")
def network_live(u=Depends(need("network"))):
    return core.net_live


@app.get("/api/network/events")
def network_events(req: Request, u=Depends(need("network"))):
    where, params = time_filter(req)
    q = req.query_params
    if q.get("type"):
        where.append("type = ?")
        params.append(q["type"])
    if q.get("severity"):
        where.append("severity = ?")
        params.append(q["severity"])
    if q.get("q"):
        where.append("(detail LIKE ? OR remote LIKE ? OR process LIKE ?)")
        params += ["%" + q["q"] + "%"] * 3
    return run_query("net_events", where, params, req)


# ---------------- user activity ----------------
@app.get("/api/audit/sessions")
def audit_sessions(req: Request, u=Depends(need("activity"))):
    where, params = time_filter(req, "start_ts")
    q = req.query_params
    if q.get("user"):
        where.append("user = ?")
        params.append(q["user"])
    if q.get("ip"):
        where.append("remote_ip LIKE ?")
        params.append("%" + q["ip"] + "%")
    if q.get("open") == "1":
        where.append("end_ts IS NULL")
    res = run_query("sessions", where, params, req, order="start_ts DESC")
    for r in res["rows"]:
        r["commands"] = core.db.scalar("SELECT COUNT(*) FROM audit WHERE ses=? AND ts>=? AND ts<=?",
                                       (r["ses"], r["start_ts"], r["end_ts"] or time.time())) if r["ses"] else None
    return res


@app.get("/api/audit/commands")
def audit_commands(req: Request, u=Depends(need("activity"))):
    where, params = time_filter(req)
    q = req.query_params
    for key, col in (("user", "user"), ("ses", "ses"), ("kind", "kind")):
        if q.get(key):
            where.append(col + " = ?")
            params.append(q[key])
    if q.get("ip"):
        where.append("remote_ip LIKE ?")
        params.append("%" + q["ip"] + "%")
    if q.get("q"):
        where.append("(cmd LIKE ? OR cwd LIKE ? OR exe LIKE ?)")
        params += ["%" + q["q"] + "%"] * 3
    if q.get("interactive") == "1":
        where.append("tty IS NOT NULL AND tty NOT IN ('(none)', '?', '')")
    return run_query("audit", where, params, req)


@app.get("/api/audit/users")
def audit_users(u=Depends(need("activity"))):
    return [r["user"] for r in core.db.query("SELECT DISTINCT user FROM audit WHERE user IS NOT NULL "
                                             "UNION SELECT DISTINCT user FROM sessions WHERE user IS NOT NULL ORDER BY 1")]


# ---------------- alerts ----------------
@app.get("/api/alerts")
def alerts(req: Request, u=Depends(need("alerts"))):
    where, params = time_filter(req)
    q = req.query_params
    if q.get("unacked") == "1":
        where.append("acked = 0")
    if q.get("severity"):
        where.append("severity = ?")
        params.append(q["severity"])
    return run_query("alerts", where, params, req)


@app.post("/api/alerts/ack")
def alerts_ack(req: Request, u=Depends(need("alerts"))):
    n = core.ack_alerts(by=u["username"])
    audit(req, "alerts_ack", str(n))
    return {"ok": True, "acked": n}


# ---------------- Inbox (alerts, issues, logins, security, servers — one list; the hub shows all servers) ----------------
INBOX_KINDS = ("issue", "login", "security", "docker", "resource", "hardware", "server", "system", "ai")


def _inbox_where(q):
    where, params = [], []
    st = q.get("state", "unread")
    if st == "unread":
        where.append("acked=0 AND (snooze_until IS NULL OR snooze_until < ?)")
        params.append(time.time())
    elif st == "snoozed":
        where.append("acked=0 AND snooze_until >= ?")
        params.append(time.time())
    elif st == "done":
        where.append("acked=1")
    if q.get("kind") in INBOX_KINDS:
        where.append("COALESCE(kind,'system')=?")
        params.append(q["kind"])
    if q.get("severity"):
        sevs = [s for s in q["severity"].split(",") if s in ("info", "warning", "error", "critical")]
        if sevs:
            where.append("severity IN ({})".format(",".join("?" * len(sevs))))
            params += sevs
    if q.get("node") not in (None, ""):
        where.append("COALESCE(node_id,0)=?")
        params.append(qint(q["node"], 0))
    if q.get("q"):
        where.append("(title LIKE ? OR message LIKE ? OR source LIKE ?)")
        params += ["%" + q["q"] + "%"] * 3
    if q.get("since"):
        where.append("COALESCE(last_ts, ts) >= ?")
        params.append(float(q["since"]))
    return where, params


@app.get("/api/inbox")
def inbox(req: Request, u=Depends(need("alerts"))):
    q = req.query_params
    where, params = _inbox_where(q)
    res = run_query("alerts", where, params, req, order="COALESCE(last_ts, ts) DESC")
    names = {n["id"]: n["name"] for n in core.nodes.list()} if core.nodes else {}
    for r in res["rows"]:
        r["meta"] = json.loads(r["meta"]) if r.get("meta") else {}
        r["kind"] = r.get("kind") or "system"
        r["node_name"] = names.get(r.get("node_id")) if r.get("node_id") else None
    now = time.time()
    res["counts"] = {r["k"]: r["n"] for r in core.db.query(
        "SELECT COALESCE(kind,'system') k, COUNT(*) n FROM alerts WHERE acked=0 AND (snooze_until IS NULL OR snooze_until < ?) "
        "GROUP BY 1", (now,))}
    res["unread"] = core.unacked_count()
    return res


async def _inbox_ids(req):
    b = await body(req)
    ids = b.get("ids")
    if ids is not None and not isinstance(ids, list):
        raise HTTPException(400, "ids must be a list")
    return b, ids


def _relay_to_nodes(rows, path, payload, u):
    """Inbox entries relayed from other servers: repeat the action there too (best effort, background)."""
    by_node = {}
    for r in rows:
        if r.get("node_id") and r.get("ref"):
            by_node.setdefault(r["node_id"], []).append(int(r["ref"]))
    if not by_node or not core.nodes:
        return
    def go():
        for nid, refs in by_node.items():
            node = core.nodes.get(nid)
            if node:
                try:
                    core.nodes.json(node, "POST", path, dict(payload, ids=refs), nodemod.Hub.user_header(u, [], False))
                except Exception as e:
                    log.info("inbox relay to %s failed: %s", node["name"], e)
    threading.Thread(target=go, daemon=True).start()


@app.post("/api/inbox/ack")
async def inbox_ack(req: Request, u=Depends(need("alerts"))):
    b, ids = await _inbox_ids(req)
    if ids is None:                                        # "mark all as read" (optionally only the current filter)
        where, params = _inbox_where(dict(b, state="all"))
        rows = core.db.query("SELECT id, node_id, ref FROM alerts WHERE acked=0" + "".join(" AND " + w for w in where), params)
        ids = [r["id"] for r in rows]
    else:
        rows = core.db.query("SELECT id, node_id, ref FROM alerts WHERE id IN ({})".format(",".join("?" * len(ids[:1000]))),
                             [int(i) for i in ids[:1000]]) if ids else []
    n = core.ack_alerts(ids, by=u["username"])
    _relay_to_nodes(rows, "/api/inbox/ack", {}, u)
    audit(req, "inbox_ack", str(n))
    return {"acked": n, "unread": core.unacked_count()}


@app.post("/api/inbox/unack")
async def inbox_unack(req: Request, u=Depends(need("alerts"))):
    _, ids = await _inbox_ids(req)
    ids = [int(i) for i in (ids or [])][:1000]
    if ids:
        core.db.execute("UPDATE alerts SET acked=0, acked_by=NULL, acked_ts=NULL, snooze_until=NULL WHERE id IN ({})".format(
            ",".join("?" * len(ids))), ids)
    return {"unread": core.unacked_count()}


@app.post("/api/inbox/{aid}/snooze")
async def inbox_snooze(aid: int, req: Request, u=Depends(need("alerts"))):
    hours = max(0.25, min(float((await body(req)).get("hours") or 1), 24 * 30))
    core.db.execute("UPDATE alerts SET snooze_until=? WHERE id=?", (time.time() + hours * 3600, aid))
    audit(req, "inbox_snooze", "{} {}h".format(aid, hours))
    return {"unread": core.unacked_count()}


@app.post("/api/inbox/{aid}/mute")
async def inbox_mute(aid: int, req: Request, u=Depends(need("alerts"))):
    days = qint((await body(req)).get("days"), 30, 1, 3650)
    rows = core.db.query("SELECT id, node_id, ref FROM alerts WHERE id=?", (aid,))
    try:
        n = core.mute_alert(aid, days, by=u["username"])
    except ValueError as e:
        raise HTTPException(404, str(e))
    for r in rows:
        if r["node_id"] and r["ref"] and core.nodes and core.nodes.get(r["node_id"]):
            try:
                core.nodes.json(core.nodes.get(r["node_id"]), "POST", "/api/inbox/{}/mute".format(int(r["ref"])), {"days": days},
                                nodemod.Hub.user_header(u, [], False))
            except Exception as e:
                log.info("mute relay failed: %s", e)
    audit(req, "inbox_mute", "{} {}d".format(aid, days))
    return {"acked": n, "unread": core.unacked_count()}


def _inbox_row(aid):
    r = core.db.query("SELECT * FROM alerts WHERE id=?", (aid,))
    if not r:
        raise HTTPException(404, "not found")
    r = r[0]
    r["meta"] = json.loads(r["meta"]) if r.get("meta") else {}
    return r


def _on_node(r, method, path, payload, u, req):
    node = core.nodes.get(r["node_id"]) if core.nodes else None
    if not node:
        raise HTTPException(404, "that server was removed")
    if not auth.has(u, "nodes"):
        raise HTTPException(403, "permission denied: nodes (other servers)")
    perms = sorted(PERMISSIONS) if u["role"] == "admin" else json.loads(u["perms"] or "[]")
    try:
        return core.nodes.json(node, method, path.format(int(r["ref"])), payload,
                               nodemod.Hub.user_header(u, perms, req.state.elevated))[0]
    except nodemod.NodeError as e:
        raise HTTPException(502, "{}: {}".format(node["name"], e))


@app.post("/api/inbox/{aid}/analyze")
async def inbox_analyze(aid: int, req: Request, u=Depends(need("ai_run"))):
    """Ask the AI about any Inbox entry: it becomes an issue (if it is not one already) and is analyzed —
    afterwards "Fix with AI" works for it too. Entries from other servers are analyzed on that server."""
    r = _inbox_row(aid)
    fix = (await body(req)).get("fix") and auth.has(u, "admin")
    if r.get("node_id") and r.get("ref"):
        out = await run_in_threadpool(_on_node, r, "POST", "/api/inbox/{}/analyze", {"fix": bool(fix)}, u, req)
        return dict(out, node_id=r["node_id"])
    iid = core.issue_for_alert(aid)
    try:
        rid = core.ai.request_fix(iid, u["username"]) if fix else core.ai.request_issue(iid, "manual", u["username"])
    except ValueError as e:
        raise HTTPException(400, str(e))
    audit(req, "inbox_fix" if fix else "inbox_analyze", str(aid))
    return {"issue_id": iid, "run_id": rid, "node_id": None}


@app.post("/api/inbox/{aid}/trust")
def inbox_trust(aid: int, req: Request, u=Depends(need("admin"))):
    """A login from this IP was expected: add the IP to Settings → Logins → trusted networks."""
    r = _inbox_row(aid)
    if r.get("node_id") and r.get("ref"):
        out = _on_node(r, "POST", "/api/inbox/{}/trust", {}, u, req)
        core.ack_alerts([aid], by=u["username"])
        return out
    ip = r["meta"].get("ip")
    if not ip:
        raise HTTPException(400, "this entry has no IP address")
    core.trust_network(ip)
    n = core.ack_alerts(where=("kind='login' AND meta LIKE ?", ['%"ip": "{}"%'.format(ip)]), by=u["username"])
    audit(req, "login_trust_ip", ip)
    return {"ok": True, "ip": ip, "acked": n}


@app.post("/api/inbox/{aid}/block")
async def inbox_block(aid: int, req: Request, u=Depends(need_elevated("system_manage"))):
    """An unwanted login: drop all traffic from its IP (firewall). Refuses your own / trusted addresses."""
    r = _inbox_row(aid)
    if r.get("node_id") and r.get("ref"):                # on another server; never block the admin's own address there
        out = await run_in_threadpool(_on_node, r, "POST", "/api/inbox/{}/block", {"protect": client_ip(req)}, u, req)
        core.ack_alerts([aid], by=u["username"])
        return out
    ip = r["meta"].get("ip") or r["meta"].get("remote")
    if not ip:
        raise HTTPException(400, "this entry has no IP address")
    # protect: the admin's own address (and on an agent also the hub's, which is the caller here)
    protect = (client_ip(req), str((await body(req)).get("protect") or "")[:64])
    out = await run_in_threadpool(_sa, sa.block_ip, core, ip, protect=protect)
    core.ack_alerts([aid], by=u["username"])
    core.add_event(time.time(), "didban", "Security", "warning", "IP {} blocked by {}".format(ip, u["username"]))
    audit(req, "block_ip", ip)
    return dict(out, ip=ip)


@app.post("/api/alerts/test")
def alerts_test(req: Request, u=Depends(need("admin"))):
    core._alert_last.pop("test", None)
    core.alert("critical", "didban", "Test alert from Didban dashboard", key="test", group_seconds=0, notify=True)
    return {"ok": True}


# ---------------- backups ----------------
@app.get("/api/backups")
def backups(req: Request, u=Depends(need("backups"))):
    res = run_query("backups", [], [], req)
    res["snapshots"] = backup.list_snapshots()
    res["status"] = backup.status
    res["pending"] = sorted(backup.changes.keys())[:200]
    return res


@app.post("/api/backups/run")
def backups_run(req: Request, u=Depends(need("backups_restore"))):
    backup.trigger()
    audit(req, "backup_run")
    return {"ok": True}


def _bk(fn, *a):
    try:
        return fn(*a)
    except (ValueError, OSError, RuntimeError) as e:
        raise HTTPException(400, str(e))


@app.get("/api/backups/browse")
def backups_browse(snap: str, path: str = "/", u=Depends(need("backups"))):
    return _bk(backup.browse, snap, path)


@app.get("/api/backups/history")
def backups_history(path: str, u=Depends(need("backups"))):
    return _bk(backup.history, path)


@app.get("/api/backups/download")
def backups_download(snap: str, path: str, req: Request, u=Depends(need("backups_restore"))):
    full = _bk(backup.resolve, snap, path)
    if not os.path.isfile(full):
        raise HTTPException(400, "not a file")
    audit(req, "backup_download", "{}:{}".format(snap, path))
    return FileResponse(full, filename=os.path.basename(full))


@app.post("/api/backups/restore")
async def backups_restore(req: Request, u=Depends(need("backups_restore"))):
    b = await body(req)
    r = _bk(backup.restore, b.get("snap"), b.get("path"), b.get("target") or None)
    audit(req, "backup_restore", "{}:{}".format(b.get("snap"), b.get("path")))
    return r


# ---------------- settings / status (admin) ----------------
@app.get("/api/settings")
def get_settings(u=Depends(need("admin"))):
    return core.settings_public()


@app.put("/api/settings")
async def put_settings(req: Request, u=Depends(need("admin"))):
    b = await body(req)
    try:
        core.update_settings(b)
    except (ValueError, TypeError, KeyError) as e:
        raise HTTPException(400, "invalid settings: {}".format(e))
    audit(req, "settings_update", ",".join(sorted(b.keys())))
    return core.settings_public()


@app.post("/api/retention/run")
def retention_run(req: Request, u=Depends(need("admin"))):
    w = core.workers.get("retention")
    audit(req, "retention_run")
    return {"deleted": w.purge() if w else {}}


@app.get("/api/status")
def status(u=Depends(need("admin"))):
    tables = ("events", "issues", "audit", "sessions", "net_events", "metrics", "alerts", "backups", "ai_runs", "ui_audit")
    return {
        "version": __version__, "hostname": core.hostname, "audit_available": core.audit_available, "tls": TLS,
        "db_size": core.db.size_bytes(), "db_path": core.db.path,
        "counts": {t: core.db.scalar("SELECT COUNT(*) FROM " + t) for t in tables},
        "workers": {n: dict(w.status, alive=w.is_alive()) for n, w in core.workers.items()},
    }


@app.get("/api/activity-status")
def activity_status(u=Depends(need("activity"))):
    return {"audit_available": core.audit_available}


# ---------------- re-check password (+2FA) before sensitive actions ----------------
@app.post("/api/auth/reauth")
async def api_reauth(req: Request):
    b = await body(req)
    try:
        secs = auth.elevate(req.cookies.get(SESSION_COOKIE) or "", req.state.user, b.get("password"), b.get("totp"), client_ip(req))
    except LookupError as e:
        return JSONResponse({"detail": str(e), "totp_required": True}, status_code=400)
    except ValueError as e:
        raise HTTPException(400, str(e))
    audit(req, "reauth")
    return {"ok": True, "seconds": secs}



# ---------------- server management (Cockpit-like; all on the host) ----------------
jobs = sa.Jobs(core)


def _sa(fn, *a, **kw):
    try:
        return fn(*a, **kw)
    except sa.SysError as e:
        raise HTTPException(400, str(e))
    except OSError as e:
        raise HTTPException(400, "{}: {}".format(type(e).__name__, e))


def sys_event(req, what, sev="info"):
    u = req.state.user
    core.add_event(time.time(), "didban", "System", sev, "{} (by {})".format(what, u["username"] if u else "?"))


@app.get("/api/system/info")
def sys_info(u=Depends(need("system_view"))):
    return {"package_manager": sa.pkg_manager(), "reboot": sa.reboot_required(), "smartctl": sa.has("smartctl"),
            "protected_ports": sa.protected_ports(core), "jobs": jobs.recent()}


@app.get("/api/system/services")
def sys_services(type: str = "service", u=Depends(need("system_view"))):
    return _sa(sa.timers) if type == "timer" else {"services": _sa(sa.services)}


@app.get("/api/system/services/{unit}")
def sys_service(unit: str, u=Depends(need("system_view"))):
    return _sa(sa.service_detail, unit)


@app.post("/api/system/services/{unit}/{action}")
def sys_service_action(unit: str, action: str, req: Request, u=Depends(need("system_manage"))):
    r = _sa(sa.service_action, unit, action)
    audit(req, "service_" + action, unit)
    sys_event(req, "Service {}: {} → {}".format(action, unit, r["active"]), "warning" if action in ("stop", "disable") else "info")
    return r


@app.get("/api/system/updates")
def sys_updates(u=Depends(need("system_view"))):
    return _sa(sa.updates)


@app.post("/api/system/updates/refresh")
def sys_updates_refresh(req: Request, u=Depends(need("system_manage"))):
    pm, argv = _sa(sa.update_command, "refresh")
    j = _sa(jobs.start, "updates-refresh", argv, u["username"])
    audit(req, "updates_refresh")
    return j


@app.post("/api/system/updates/apply")
async def sys_updates_apply(req: Request, u=Depends(need_elevated("system_manage"))):
    b = await body(req)
    pm, argv = _sa(sa.update_command, b.get("mode", "all"), b.get("packages"))
    j = _sa(jobs.start, "updates-" + b.get("mode", "all"), argv, u["username"])
    audit(req, "updates_apply", {"mode": b.get("mode"), "packages": (b.get("packages") or [])[:50]})
    sys_event(req, "Updates started ({}): {}".format(b.get("mode", "all"), " ".join(argv)[:300]), "warning")
    return j


@app.get("/api/system/jobs/{jid}")
def sys_job(jid: str, u=Depends(need("system_view"))):
    return _sa(jobs.get, jid)


@app.post("/api/system/power")
async def sys_power(req: Request, u=Depends(need_elevated("admin"))):
    b = await body(req)
    r = _sa(sa.power, b.get("action"), b.get("minutes", 0))
    audit(req, "power_" + str(b.get("action")), "in {} min".format(b.get("minutes", 0)))
    sys_event(req, "{} requested{}".format(str(b.get("action")).capitalize(), " in {} min".format(b["minutes"]) if b.get("minutes") else " now"), "critical")
    return r


@app.post("/api/system/power/cancel")
def sys_power_cancel(req: Request, u=Depends(need("admin"))):
    r = _sa(sa.power_cancel)
    audit(req, "power_cancel")
    sys_event(req, "Scheduled reboot/shutdown cancelled")
    return r


@app.get("/api/system/users")
def sys_users(system: int = 0, u=Depends(need("system_view"))):
    return {"users": _sa(sa.users, core, bool(system))}


@app.post("/api/system/users/{name}/{action}")
def sys_user_action(name: str, action: str, req: Request, u=Depends(need_elevated("admin"))):
    if action not in ("lock", "unlock"):
        raise HTTPException(400, "lock or unlock")
    r = _sa(sa.user_lock, name, action == "lock")
    audit(req, "sys_user_" + action, name)
    sys_event(req, "Linux user {} {}ed".format(name, action), "warning")
    return r


@app.get("/api/system/users/{name}/keys")
def sys_keys(name: str, u=Depends(need("system_view"))):
    return _sa(sa.ssh_keys, name)


@app.post("/api/system/users/{name}/keys")
async def sys_key_add(name: str, req: Request, u=Depends(need_elevated("admin"))):
    b = await body(req)
    k = _sa(sa.ssh_key_add, name, b.get("key"))
    audit(req, "ssh_key_add", "{} {}".format(name, k["fingerprint"]))
    sys_event(req, "SSH key added for {}: {} {}".format(name, k["type"], k["fingerprint"]), "warning")
    return k


@app.delete("/api/system/users/{name}/keys")
def sys_key_del(name: str, fp: str, req: Request, u=Depends(need_elevated("admin"))):
    r = _sa(sa.ssh_key_remove, name, fp)
    audit(req, "ssh_key_remove", "{} {}".format(name, fp))
    sys_event(req, "SSH key removed for {}: {}".format(name, fp), "warning")
    return r


@app.get("/api/system/firewall")
def sys_firewall(u=Depends(need("system_view"))):
    return _sa(sa.firewall, core)


@app.post("/api/system/firewall/rules")
async def sys_fw_add(req: Request, u=Depends(need_elevated("admin"))):
    b = await body(req)
    r = _sa(sa.fw_add, core, b.get("action", "allow"), b.get("port", ""), b.get("proto", "tcp"), b.get("source", ""))
    audit(req, "firewall_add", b)
    sys_event(req, "Firewall rule added: {} {}/{}{}".format(b.get("action"), b.get("port"), b.get("proto"),
                                                            " from " + b["source"] if b.get("source") else ""), "warning")
    return r


@app.delete("/api/system/firewall/rules")
def sys_fw_del(rid: str, req: Request, u=Depends(need_elevated("admin"))):
    r = _sa(sa.fw_delete, core, rid)
    audit(req, "firewall_delete", rid)
    sys_event(req, "Firewall rule deleted: {}".format(rid), "warning")
    return r


@app.post("/api/system/firewall/{state}")
def sys_fw_state(state: str, req: Request, u=Depends(need_elevated("admin"))):
    if state not in ("enable", "disable"):
        raise HTTPException(404, "not found")
    r = _sa(sa.fw_set, core, state == "enable")
    audit(req, "firewall_" + state)
    sys_event(req, "Firewall {}d".format(state), "warning")
    return r


@app.get("/api/system/disks")
def sys_disks(refresh: int = 0, u=Depends(need("system_view"))):
    return _sa(sa.disks, bool(refresh))


@app.get("/api/system/cron")
def sys_cron(u=Depends(need("system_view"))):
    return _sa(sa.cron)


@app.post("/api/system/cron/toggle")
async def sys_cron_toggle(req: Request, u=Depends(need("system_manage"))):
    b = await body(req)
    r = _sa(sa.cron_toggle, str(b.get("file")), int(b.get("line", -1)), str(b.get("hash")), bool(b.get("enable")))
    audit(req, "cron_toggle", {"file": b.get("file"), "line": b.get("line"), "enable": b.get("enable")})
    if r.get("changed"):
        sys_event(req, "Cron job {} in {} (line {})".format("enabled" if b.get("enable") else "disabled", b.get("file"), b.get("line")))
    return r


# ---------------- multi-node (hub side) ----------------
def _nodes_or_400(fn, *a):
    try:
        return fn(*a)
    except nodemod.NodeError as e:
        raise HTTPException(400, str(e))


@app.get("/api/nodes")
def nodes_list(req: Request, u=Depends(need("nodes"))):
    local = {"id": 0, "name": core.hostname, "hostname": core.hostname, "version": __version__, "online": True, "local": True,
             "live": nodemod.summarize({"metrics": core.live, "gpu": core.gpu_live, "docker": live(req).get("docker"),
                                        "open_issues": core.db.scalar("SELECT COUNT(*) FROM issues WHERE status IN ('open','analyzing','analyzed')"),
                                        "unacked_alerts": core.unacked_count(),
                                        "pending_actions": core.db.scalar("SELECT COUNT(*) FROM ai_actions WHERE status='pending'")})}
    since = time.time() - 3600                              # this server's last hour, for the overview mini charts
    rows = core.db.query("SELECT ts, cpu, mem, disk FROM metrics WHERE ts >= ? ORDER BY ts", (since,))
    step = max(1, len(rows) // 30)
    local["hist"] = [[round(r["ts"]), r["cpu"], r["mem"], r["disk"], None] for r in rows[::step]][-32:]
    nodes = [local] + core.nodes.public_list(auth.has(u, "admin"))
    # problems per server = unread Inbox entries (warning and above) — the hub's Inbox holds every server's
    counts = {r["n"]: r["c"] for r in core.db.query(
        "SELECT COALESCE(node_id,0) n, COUNT(*) c FROM alerts WHERE acked=0 AND (snooze_until IS NULL OR snooze_until < ?) "
        "AND severity IN ('warning','error','critical') GROUP BY 1", (time.time(),))}
    worst = {r["n"]: r["s"] for r in core.db.query(
        "SELECT COALESCE(node_id,0) n, MAX(CASE severity WHEN 'critical' THEN 3 WHEN 'error' THEN 2 ELSE 1 END) s FROM alerts "
        "WHERE acked=0 AND severity IN ('warning','error','critical') GROUP BY 1")}
    for n in nodes:
        n["problems"] = counts.get(n["id"], 0)
        n["worst"] = worst.get(n["id"], 0)
    return {"nodes": nodes, "crypto": nodemod.HAVE_CRYPTO}


@app.post("/api/nodes/token")
async def nodes_token(req: Request, u=Depends(need("admin"))):
    b = await body(req)
    t = _nodes_or_400(core.nodes.create_token, b.get("name"), u["username"], "outbound" if b.get("mode") == "outbound" else "direct")
    audit(req, "node_token", str(b.get("name"))[:60])
    return t


AGENT_IMAGE = "didban:latest"


def _hub_image_available():
    try:
        core.docker.api.request("GET", "/images/{}/json".format(AGENT_IMAGE), timeout=5)
        return True
    except Exception:
        return False


async def _join_token(req):
    try:
        return await run_in_threadpool(core.nodes.check_token, req.query_params.get("t"), client_ip(req))
    except nodemod.NodeError as e:
        raise HTTPException(403, str(e))
    except AttributeError:
        raise HTTPException(404, "not a hub")


@app.get("/api/public/agent/install.sh")
async def agent_install_script(req: Request):
    """curl -fsSk --pinnedpubkey … 'https://HUB/api/public/agent/install.sh?t=TOKEN' | sudo bash"""
    tok = await _join_token(req)
    try:
        fp = core.nodes.web_fingerprint()
        pin = nodemod.spki_pin(core.cfg.get("tls_cert"))
    except nodemod.NodeError as e:
        raise HTTPException(400, str(e))
    hub = "https://" + req.headers.get("host", "")
    script = core.nodes.agent_script(req.query_params["t"], hub, fp, pin, await run_in_threadpool(_hub_image_available),
                                     outbound=(tok or {}).get("mode") == "outbound")
    core.add_event(time.time(), "didban", "Security", "info", "Join installer downloaded by {}".format(client_ip(req)))
    return Response(script, media_type="text/x-shellscript")


@app.get("/api/public/agent/bundle.tar.gz")
async def agent_bundle(req: Request):
    await _join_token(req)
    try:
        path, _ = await run_in_threadpool(core.nodes.bundle)
    except nodemod.NodeError as e:
        raise HTTPException(500, str(e))
    return FileResponse(path, media_type="application/gzip", filename="didban.tar.gz")


@app.get("/api/public/agent/image.tar")
async def agent_image(req: Request):
    """The hub's own container image (docker save), so agents need neither internet nor a build."""
    await _join_token(req)
    if not await run_in_threadpool(_hub_image_available):
        raise HTTPException(404, "no container image on this hub")
    from fastapi.responses import StreamingResponse
    from .collectors.docker import _UnixConn
    conn = _UnixConn(core.docker.api.path, 600)
    conn.request("GET", "/images/{}/get".format(AGENT_IMAGE))
    r = conn.getresponse()
    if r.status != 200:
        conn.close()
        raise HTTPException(502, "docker save failed ({})".format(r.status))

    def chunks():
        try:
            while True:
                b = r.read(1 << 20)
                if not b:
                    break
                yield b
        finally:
            conn.close()
    return StreamingResponse(chunks(), media_type="application/x-tar")


# ----- outbound agents (behind NAT / other networks): they connect here and pick up the hub's requests -----
async def _tunnel_node(req):
    try:
        return await run_in_threadpool(core.nodes.tunnel_auth, req.headers.get("x-sm-node"), req.headers.get("x-sm-agent-token"),
                                       client_ip(req))
    except nodemod.NodeError as e:
        raise HTTPException(403, str(e))
    except AttributeError:
        raise HTTPException(404, "not a hub")


@app.post("/api/nodes/tunnel/poll")
async def tunnel_poll(req: Request):
    node = await _tunnel_node(req)
    jobs = await run_in_threadpool(core.nodes.tunnel_poll, node)
    return {"jobs": jobs}


@app.post("/api/nodes/tunnel/reply")
async def tunnel_reply(req: Request):
    node = await _tunnel_node(req)
    b = await body(req)
    await run_in_threadpool(core.nodes.tunnel_reply, node, b.get("replies"))
    return {"ok": True}


@app.post("/api/nodes/enroll")
async def nodes_enroll(req: Request):
    b = await body(req)
    try:
        return await run_in_threadpool(core.nodes.enroll, b, client_ip(req))
    except nodemod.NodeError as e:
        raise HTTPException(403, str(e))


@app.put("/api/nodes/{nid}")
async def nodes_update(nid: int, req: Request, u=Depends(need("admin"))):
    b = await body(req)
    r = _nodes_or_400(core.nodes.update, nid, b)
    audit(req, "node_update", {"id": nid, **b})
    return {k: r[k] for k in ("id", "name", "address", "port")}


@app.delete("/api/nodes/{nid}")
async def nodes_delete(nid: int, req: Request, u=Depends(need("admin"))):
    r = await run_in_threadpool(_nodes_or_400, core.nodes.remove, nid)
    audit(req, "node_remove", r["removed"])
    return r


# ---------------- agent side ----------------
@app.post("/api/agent/unenroll")
def agent_unenroll(req: Request, u=Depends(need("admin"))):
    if not core.agent_mode:
        raise HTTPException(404, "not an agent")
    core.add_event(time.time(), "didban", "Security", "warning", "This server was removed from its hub; keys wiped")
    nodemod.agent_unenroll()
    threading.Timer(1.0, lambda: os._exit(0)).start()     # restart without keys: waits for a new join
    return {"ok": True}


@app.exception_handler(Exception)
async def on_error(request, exc):
    log.exception("API error")
    return JSONResponse({"detail": "internal error"}, status_code=500)


def main():
    cfg = core.cfg
    if core.agent_mode:
        log.info("agent mode: joining / connecting to the hub")
        kw = nodemod.agent_wait_enrolled(core)          # mutual TLS: only the hub's client certificate is accepted
        if nodemod.agent_outbound():
            # outbound: listen on this machine only; the tunnel brings the hub's requests in (no open port)
            nodemod.TunnelClient(cfg["port"]).start()
            uvicorn.run(app, host="127.0.0.1", port=int(cfg["port"]), log_level="warning", access_log=False,
                        server_header=False, proxy_headers=False)
            return
        uvicorn.run(app, host=cfg["host"], port=int(cfg["port"]), log_level="warning", access_log=False,
                    server_header=False, proxy_headers=False, **kw)
        return
    if not core.db.scalar("SELECT COUNT(*) FROM users"):
        raise SystemExit("no users: run install.sh or: python -m app.cli create-user admin --admin")
    kw = {}
    if TLS:
        kw = {"ssl_certfile": cfg["tls_cert"], "ssl_keyfile": cfg["tls_key"]}
    uvicorn.run(app, host=cfg["host"], port=int(cfg["port"]), log_level="warning", access_log=False,
                server_header=False, proxy_headers=False, **kw)


if __name__ == "__main__":
    main()
