"""Outbound agent (behind NAT / other network): it connects to the hub; nothing listens on its network."""
import base64, http.client, json, os, shutil, ssl, subprocess, sys, time, datetime as dt
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
import ipaddress

APP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import tempfile
BASE = os.path.join(tempfile.gettempdir(), "didban-test-out")
STUBS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "stubs")    # pwd/grp stand-ins so it also runs on Windows
PY = sys.executable
shutil.rmtree(BASE, ignore_errors=True)
HUB, AG = os.path.join(BASE, "hub"), os.path.join(BASE, "agent")
os.makedirs(HUB); os.makedirs(AG)
HUBPORT, AGPORT = 18543, 18544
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
    st, tok = req("POST", "/api/nodes/token", {"name": "remote-1", "mode": "outbound"})
    check("outbound join token", st == 200 and tok.get("mode") == "outbound", tok)
    def raw(path):
        c = http.client.HTTPSConnection("127.0.0.1", HUBPORT, context=ctx, timeout=60); c.request("GET", path); r = c.getresponse(); return r.status, r.read()
    st, scr = raw("/api/public/agent/install.sh?t=" + tok["token"])
    check("join script passes --outbound", b"OUTBOUND='1'" in scr or b"OUTBOUND=1" in scr, scr[scr.find(b"OUTBOUND"):][:30])
    json.dump({"mode": "agent", "host": "0.0.0.0", "port": AGPORT, "db_path": os.path.join(AG, "db.sqlite"),
               "join": {"hub": "https://127.0.0.1:%d" % HUBPORT, "token": tok["token"], "fp": tok["fp"], "outbound": True}},
              open(os.path.join(AG, "config.json"), "w"))
    agent = start(AG, "agent.log")
    for _ in range(80):
        if os.path.exists(os.path.join(AG, "pki", "agent", "tunnel.key")): break
        time.sleep(0.5)
    check("outbound agent enrolled and got its tunnel key", os.path.exists(os.path.join(AG, "pki", "agent", "tunnel.key")))
    online, n = False, []
    for _ in range(40):
        st, d = req("GET", "/api/nodes")
        n = [x for x in d.get("nodes", []) if not x.get("local")]
        if n and n[0].get("online"): online = True; break
        time.sleep(1)
    check("hub sees the outbound agent online (through its connection)", online, n[0] if n else d)
    nid = n[0]["id"]
    check("server is listed as remote (outbound)", n[0].get("mode") == "outbound", n[0].get("mode"))
    cookies["sm_node"] = str(nid)
    st, ev = req("GET", "/api/events?q=agent&limit=5")
    check("hub forwards API calls through the tunnel", st == 200 and any("(agent)" in e["title"] for e in ev["rows"]), st)
    st, s = req("PUT", "/api/settings", {"retention_days": {"events": 77}})
    st2, s2 = req("GET", "/api/settings")
    check("writes work through the tunnel too", st == 200 and s2["retention_days"]["events"] == 77, (st, st2))
    cookies["sm_node"] = "0"
    # the agent itself: plain HTTP on 127.0.0.1 only, and only with the hub's key
    c = http.client.HTTPConnection("127.0.0.1", AGPORT, timeout=10); c.request("GET", "/api/live"); r = c.getresponse()
    check("agent API without the hub key is refused", r.status == 403, r.status)
    import socket as so
    def refuses(addr, port):
        try:
            so.create_connection((addr, port), 3).close(); return False
        except OSError: return True
    # an address that really refuses a closed port (some virtual adapters accept every connection)
    lan = [a for a in {i[4][0] for i in so.getaddrinfo(so.gethostname(), None, so.AF_INET)}
           if not a.startswith("127.") and refuses(a, 1)]
    if lan:
        try:
            so.create_connection((lan[0], AGPORT), 3).close(); ok = False
        except OSError: ok = True
        check("agent port is not reachable from the network (loopback only)", ok, lan[0])
    # a fake agent cannot poll the hub
    c = http.client.HTTPSConnection("127.0.0.1", HUBPORT, context=ctx, timeout=10)
    c.request("POST", "/api/nodes/tunnel/poll", body=b"{}", headers={"X-Requested-With": "didban", "Content-Type": "application/json",
                                                                     "X-SM-Node": str(nid), "X-SM-Agent-Token": "guess"})
    check("tunnel refuses a wrong agent key", c.getresponse().status == 403)
    st, d = req("DELETE", "/api/nodes/%d" % nid)
    check("remove outbound server", st == 200, d)
finally:
    for p in (hub, agent):
        if p and p.poll() is None: p.kill()
print("\n%d/%d passed" % (sum(results), len(results)))
sys.exit(0 if all(results) else 1)
