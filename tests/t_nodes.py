"""End-to-end multi-node test: real hub + real agent processes on localhost."""
import base64, http.client, json, os, shutil, ssl, subprocess, sys, time, datetime as dt
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
import ipaddress

APP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import tempfile
BASE = os.path.join(tempfile.gettempdir(), "didban-test-mn")
STUBS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "stubs")    # pwd/grp stand-ins so it also runs on Windows
PY = sys.executable
shutil.rmtree(BASE, ignore_errors=True)
HUB, AG = os.path.join(BASE, "hub"), os.path.join(BASE, "agent")
os.makedirs(HUB); os.makedirs(AG)
HUBPORT, AGPORT = 18443, 18444
results = []
def check(name, ok, extra=""):
    results.append(bool(ok)); print(("PASS " if ok else "FAIL ") + name + (" — " + str(extra) if extra else ""))

# hub HTTPS certificate (self-signed, like install.sh)
key = ec.generate_private_key(ec.SECP256R1())
name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "hub")])
now = dt.datetime.now(dt.timezone.utc)
cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(1).not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
        .sign(key, hashes.SHA256()))
open(os.path.join(HUB, "tls.crt"), "wb").write(cert.public_bytes(serialization.Encoding.PEM))
open(os.path.join(HUB, "tls.key"), "wb").write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))

sys.path.insert(0, APP)
from app.security import hash_password
PW = "Secret-Pass-123"
json.dump({"host": "127.0.0.1", "port": HUBPORT, "db_path": os.path.join(HUB, "db.sqlite"), "username": "admin",
           "password_hash": hash_password(PW), "tls_cert": os.path.join(HUB, "tls.crt"), "tls_key": os.path.join(HUB, "tls.key")},
          open(os.path.join(HUB, "config.json"), "w"))

def start(cfgdir, logname):
    env = dict(os.environ, PYTHONPATH=STUBS, DIDBAN_CONFIG=os.path.join(cfgdir, "config.json"), PYTHONUNBUFFERED="1")
    return subprocess.Popen([PY, "-m", "app.main"], cwd=APP, env=env, stdout=open(os.path.join(BASE, logname), "w"), stderr=subprocess.STDOUT)

ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
cookies = {}
def req(method, path, body=None, port=HUBPORT, extra=None, context=ctx):
    c = http.client.HTTPSConnection("127.0.0.1", port, context=context, timeout=30)
    h = {"Content-Type": "application/json", "X-Requested-With": "didban"}
    if cookies: h["Cookie"] = "; ".join("{}={}".format(k, v) for k, v in cookies.items())
    h.update(extra or {})
    c.request(method, path, body=json.dumps(body) if body is not None else None, headers=h)
    r = c.getresponse(); data = r.read()
    for k, v in r.getheaders():
        if k.lower() == "set-cookie":
            n, val = v.split(";")[0].split("=", 1); cookies[n] = val
    try: data = json.loads(data)
    except ValueError: pass
    return r.status, data

hub = start(HUB, "hub.log")
agent = None
try:
    for _ in range(60):
        try:
            if req("GET", "/api/public/brand")[0] == 200: break
        except OSError: time.sleep(0.5)
    st, d = req("POST", "/api/auth/login", {"username": "admin", "password": PW}); check("hub login", st == 200, st)
    st, tok = req("POST", "/api/nodes/token", {"name": "agent-1"}); check("join token created", st == 200 and tok.get("token"), tok)
    check("join token has a curl key pin", str(tok.get("pin", "")).startswith("sha256//"), tok.get("pin"))

    # one-line join: the hub serves the installer itself (token-protected, token not used up)
    import io, tarfile
    def raw(path):
        c = http.client.HTTPSConnection("127.0.0.1", HUBPORT, context=ctx, timeout=60); c.request("GET", path); r = c.getresponse(); return r.status, r.read()
    st, scr = raw("/api/public/agent/install.sh?t=" + tok["token"])
    check("hub serves the join script", st == 200 and tok["token"].encode() in scr and tok["pin"].encode() in scr and b"--pinnedpubkey" in scr, st)
    st, _ = raw("/api/public/agent/install.sh?t=wrong")
    check("join script refused with a wrong token", st == 403, st)
    st, tgz = raw("/api/public/agent/bundle.tar.gz?t=" + tok["token"])
    names = tarfile.open(fileobj=io.BytesIO(tgz)).getnames() if st == 200 else []
    check("hub serves the installer bundle", "didban/install.sh" in names and "didban/app/main.py" in names, (st, len(names)))
    check("bundle contains no config / data / caches", not any(("config" in n.split("/")[1:2]) or n.endswith((".json", ".sqlite", ".pyc")) or "__pycache__" in n for n in names),
          [n for n in names if n.endswith((".json", ".sqlite"))][:5])

    json.dump({"mode": "agent", "host": "127.0.0.1", "port": AGPORT, "db_path": os.path.join(AG, "db.sqlite"),
               "join": {"hub": "https://127.0.0.1:%d" % HUBPORT, "token": "WRONG", "fp": tok["fp"]}}, open(os.path.join(AG, "config.json"), "w"))
    # wrong fingerprint must be refused BEFORE sending the token
    sys.path.insert(0, APP)
    from app import nodes as nm
    try:
        nm._pinned_https("https://127.0.0.1:%d" % HUBPORT, "00" * 32, "POST", "/api/nodes/enroll", {"token": tok["token"]}); ok = False
    except nm.NodeError as e: ok = "fingerprint mismatch" in str(e)
    check("agent refuses a hub with the wrong certificate fingerprint", ok)
    try:
        nm._pinned_https("https://127.0.0.1:%d" % HUBPORT, tok["fp"], "POST", "/api/nodes/enroll", {"token": "bad", "csr": "x"}); ok = False
    except nm.NodeError as e: ok = "invalid" in str(e)
    check("hub refuses an invalid token", ok)

    cfg = json.load(open(os.path.join(AG, "config.json"))); cfg["join"]["token"] = tok["token"]
    json.dump(cfg, open(os.path.join(AG, "config.json"), "w"))
    agent = start(AG, "agent.log")
    for _ in range(80):
        if os.path.exists(os.path.join(AG, "pki", "agent", "agent.crt")): break
        time.sleep(0.5)
    check("agent enrolled (cert written)", os.path.exists(os.path.join(AG, "pki", "agent", "agent.crt")))
    check("join token removed from agent config", "token" not in json.load(open(os.path.join(AG, "config.json")))["join"])

    online = False
    for _ in range(40):
        st, d = req("GET", "/api/nodes")
        n = [x for x in d.get("nodes", []) if not x.get("local")]
        if n and n[0].get("online"): online = True; break
        time.sleep(1)
    check("hub sees the agent online", online, n[0] if n else d)
    nid = n[0]["id"]

    # replaying the used token fails
    try:
        nm._pinned_https("https://127.0.0.1:%d" % HUBPORT, tok["fp"], "POST", "/api/nodes/enroll", {"token": tok["token"], "csr": "x"}); ok = False
    except nm.NodeError as e: ok = "invalid, used" in str(e)
    check("used token cannot be replayed", ok)

    # forwarding through the hub
    cookies["sm_node"] = str(nid)
    st, ev = req("GET", "/api/events?q=agent&limit=5")
    check("hub forwards API calls to the agent (agent's own events)", st == 200 and any("(agent)" in e["title"] for e in ev["rows"]), st)
    st, s = req("GET", "/api/settings")
    check("AI settings synced from hub to agent", st == 200 and s["ai"]["model"] == "claude-opus-5-5", st)
    st, _ = req("PUT", "/api/settings", {"retention_days": {"events": 90}})
    st2, s2 = req("GET", "/api/settings")
    check("remote setting changed via hub", st == 200 and s2["retention_days"]["events"] == 90)
    cookies["sm_node"] = "0"
    st, s3 = req("GET", "/api/settings")
    check("local hub settings untouched", s3["retention_days"]["events"] == 180)
    st, au = req("GET", "/api/audit-log?q=node_request")
    check("hub audit log records forwarded changes", au["total"] >= 1)

    # attacks on the agent port
    try:
        req("GET", "/api/live", port=AGPORT, context=ctx); ok = False
    except (ssl.SSLError, ConnectionError, OSError): ok = True
    check("agent rejects a client without the hub certificate", ok)
    hubpki = os.path.join(HUB, "pki", "hub")
    c2 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); c2.check_hostname = False; c2.verify_mode = ssl.CERT_NONE
    c2.load_cert_chain(os.path.join(hubpki, "hub.crt"), os.path.join(hubpki, "hub.key"))
    st, d = req("GET", "/api/live", port=AGPORT, context=c2, extra={"X-SM-Hub-Key": "guess", "Cookie": ""})
    check("agent rejects the hub cert with a wrong secret", st == 403, st)
    agpki = os.path.join(AG, "pki", "agent")
    c3 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); c3.check_hostname = False; c3.verify_mode = ssl.CERT_NONE
    c3.load_cert_chain(os.path.join(agpki, "agent.crt"), os.path.join(agpki, "agent.key"))
    try:
        st, d = req("GET", "/api/live", port=AGPORT, context=c3); ok = False
    except (ssl.SSLError, ConnectionError, OSError): ok = True
    check("an agent certificate cannot act as a client (serverAuth only)", ok)

    # user without "nodes" permission
    st, u = req("POST", "/api/users", {"username": "viewer", "password": "Viewer-Pass-123", "role": "user", "perms": ["overview"]})
    admin_cookie = dict(cookies); cookies.clear()
    req("POST", "/api/auth/login", {"username": "viewer", "password": "Viewer-Pass-123"})
    cookies["sm_node"] = str(nid)
    st, d = req("GET", "/api/live")
    check("user without 'nodes' permission cannot open other servers", st == 403, st)
    cookies.clear(); cookies.update(admin_cookie)

    # remove -> agent wipes keys and exits
    cookies["sm_node"] = "0"
    st, d = req("DELETE", "/api/nodes/%d" % nid)
    check("remove server", st == 200 and d.get("agent_wiped"), d)
    for _ in range(20):
        if agent.poll() is not None: break
        time.sleep(0.5)
    check("agent wiped its keys and stopped", agent.poll() is not None and not os.path.exists(os.path.join(agpki, "agent.crt")))
finally:
    for p in (hub, agent):
        if p and p.poll() is None: p.kill()
print("\n%d/%d passed" % (sum(results), len(results)))
sys.exit(0 if all(results) else 1)
