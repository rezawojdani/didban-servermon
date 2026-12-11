"""Multi-node: one Didban "hub" (the dashboard) and any number of "agents" (other servers in the LAN).

Model (like a Portainer agent): every agent runs the full Didban collectors with its own database, but has
no web UI and no user accounts. It listens on one port with mutual TLS and only answers the hub. The hub shows
a server selector; API calls for another server are forwarded to that agent together with the logged-in user's
role and permissions, so the agent applies exactly the same permission checks.

Security
- Private CA on the hub (EC P-256). The hub's client certificate has only the clientAuth usage; agent
  certificates have only serverAuth, so an agent certificate can never be used to talk to another agent.
- Agents require a client certificate from that CA (TLS handshake fails without one) AND a per-agent secret
  header, compared in constant time.
- The hub pins every agent's certificate fingerprint (stored at enrollment), not just the CA.
- Joining uses a one-time token (valid 1 hour, stored only as a hash) and the SHA-256 fingerprint of the hub's
  HTTPS certificate, which the agent checks before sending anything (no trust-on-first-use).
- Removing a server on the hub forgets its pinned certificate and secret; the agent is also told to wipe its keys.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import json
import logging
import os
import queue
import re
import secrets
import socket
import ssl
import tarfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

from . import __version__
from .core import CONFIG_PATH, Worker
from .hostenv import hp

log = logging.getLogger("didban.nodes")

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    HAVE_CRYPTO = True
except Exception:                                   # pragma: no cover
    HAVE_CRYPTO = False

PKI_DIR = os.path.join(os.path.dirname(CONFIG_PATH) or ".", "pki")
HUB_PKI = os.path.join(PKI_DIR, "hub")
AGENT_PKI = os.path.join(PKI_DIR, "agent")
TOKEN_TTL = 3600
DEFAULT_AGENT_PORT = 8444
HUB_ONLY = ("/api/auth/", "/api/users", "/api/me/", "/api/public/", "/api/nodes", "/api/inbox")   # inbox: the hub shows all servers
SLOW_PATHS = ("/api/backups/download", "/api/export/", "/api/backups/restore", "/api/ai/test")

SCHEMA = """
CREATE TABLE IF NOT EXISTS nodes (
    id INTEGER PRIMARY KEY, name TEXT NOT NULL, address TEXT NOT NULL, port INTEGER NOT NULL,
    cert_fp TEXT NOT NULL, secret TEXT NOT NULL, created_ts REAL, created_by TEXT, last_seen REAL,
    hostname TEXT, version TEXT, last_alert_id INTEGER DEFAULT -1, last_action_id INTEGER DEFAULT -1
);
CREATE TABLE IF NOT EXISTS node_tokens (
    token_hash TEXT PRIMARY KEY, name TEXT, created_ts REAL, expires_ts REAL, used_ts REAL,
    node_id INTEGER, created_by TEXT
);
"""


class NodeError(Exception):
    pass


# ---------------------------------------------------------------- helpers
def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def norm_fp(fp: str) -> str:
    return re.sub(r"[^0-9a-f]", "", (fp or "").lower())


def pem_cert_fp(path: str) -> str:
    """SHA-256 of the first certificate in a PEM file (the leaf of a fullchain)."""
    with open(path) as f:
        pem = f.read()
    m = re.search(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", pem, re.S)
    if not m:
        raise ValueError("no certificate in " + path)
    return sha256_hex(ssl.PEM_cert_to_DER_cert(m.group(0)))


def _write(path, data: bytes, mode=0o600):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def _need_crypto():
    if not HAVE_CRYPTO:
        raise NodeError("the 'cryptography' Python package is missing — rebuild/reinstall Didban (install.sh)")


def _new_key():
    return ec.generate_private_key(ec.SECP256R1())


def _key_pem(key) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def _cert(subject_cn, pub, issuer_name, issuer_key, *, ca=False, eku=None, days=3650):
    now = time.time()
    import datetime as dt
    b = (x509.CertificateBuilder()
         .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn),
                                  x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Didban")]))
         .issuer_name(issuer_name or x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn),
                                                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Didban")]))
         .public_key(pub)
         .serial_number(x509.random_serial_number())
         .not_valid_before(dt.datetime.fromtimestamp(now - 300, dt.timezone.utc))
         .not_valid_after(dt.datetime.fromtimestamp(now + days * 86400, dt.timezone.utc))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=0 if ca else None), critical=True))
    if ca:
        b = b.add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True, content_commitment=False,
                                          key_encipherment=False, data_encipherment=False, key_agreement=False,
                                          encipher_only=False, decipher_only=False), critical=True)
    else:
        b = b.add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=False, crl_sign=False, content_commitment=False,
                                          key_encipherment=False, data_encipherment=False, key_agreement=True,
                                          encipher_only=False, decipher_only=False), critical=True)
        b = b.add_extension(x509.ExtendedKeyUsage(eku), critical=True)
    return b.sign(issuer_key, hashes.SHA256())


# ---------------------------------------------------------------- hub side
class Hub(Worker):
    """Hub: certificate authority, enrollment, request forwarding, health polling, alert relay, AI settings sync."""
    name = "nodes"

    def __init__(self, core):
        super().__init__(core)
        core.nodes = self
        core.db.conn.executescript(SCHEMA)
        self.state = {}                      # node id -> {online, error, live, checked}
        self._fail_ip = {}
        self._lock = threading.Lock()
        self._bundle_lock = threading.Lock()
        cols = [r[1] for r in core.db.conn.execute("PRAGMA table_info(nodes)").fetchall()]
        for col, typ in (("mode", "TEXT DEFAULT 'direct'"), ("agent_token", "TEXT")):
            if col not in cols:
                core.db.execute("ALTER TABLE nodes ADD COLUMN {} {}".format(col, typ))
        for col in (("mode", "TEXT"),):
            tcols = [r[1] for r in core.db.conn.execute("PRAGMA table_info(node_tokens)").fetchall()]
            if col[0] not in tcols:
                core.db.execute("ALTER TABLE node_tokens ADD COLUMN {} {}".format(*col))
        self.tunnels = {}                    # node id -> {"q": Queue of jobs, "wait": {job id: [Event, reply]}, "seen": ts}

    # ----- PKI -----
    def ensure_ca(self):
        _need_crypto()
        with self._lock:
            ca_key_p, ca_crt_p = os.path.join(HUB_PKI, "ca.key"), os.path.join(HUB_PKI, "ca.crt")
            hub_key_p, hub_crt_p = os.path.join(HUB_PKI, "hub.key"), os.path.join(HUB_PKI, "hub.crt")
            if not os.path.exists(ca_crt_p):
                key = _new_key()
                cert = _cert("Didban CA " + self.core.hostname, key.public_key(), None, key, ca=True, days=20 * 365)
                _write(ca_key_p, _key_pem(key))
                _write(ca_crt_p, cert.public_bytes(serialization.Encoding.PEM), 0o644)
                for p in (hub_key_p, hub_crt_p):
                    if os.path.exists(p):
                        os.remove(p)
            if not os.path.exists(hub_crt_p):
                ca_key = serialization.load_pem_private_key(open(ca_key_p, "rb").read(), None)
                ca = x509.load_pem_x509_certificate(open(ca_crt_p, "rb").read())
                key = _new_key()
                cert = _cert("didban-hub", key.public_key(), ca.subject, ca_key, eku=[ExtendedKeyUsageOID.CLIENT_AUTH])
                _write(hub_key_p, _key_pem(key))
                _write(hub_crt_p, cert.public_bytes(serialization.Encoding.PEM), 0o644)
        return ca_crt_p, hub_crt_p, hub_key_p

    def sign_agent(self, csr_pem: str, node_id: int):
        ca_crt_p, _, _ = self.ensure_ca()
        csr = x509.load_pem_x509_csr(csr_pem.encode())
        if not csr.is_signature_valid:
            raise NodeError("bad certificate request")
        if not isinstance(csr.public_key(), ec.EllipticCurvePublicKey):
            raise NodeError("unsupported key type")
        ca_key = serialization.load_pem_private_key(open(os.path.join(HUB_PKI, "ca.key"), "rb").read(), None)
        ca = x509.load_pem_x509_certificate(open(ca_crt_p, "rb").read())
        cert = _cert("didban-node-{}".format(node_id), csr.public_key(), ca.subject, ca_key,
                     eku=[ExtendedKeyUsageOID.SERVER_AUTH])
        der = cert.public_bytes(serialization.Encoding.DER)
        return cert.public_bytes(serialization.Encoding.PEM).decode(), open(ca_crt_p).read(), sha256_hex(der)

    def web_fingerprint(self):
        crt = self.core.cfg.get("tls_cert")
        if not crt or not os.path.exists(crt):
            raise NodeError("the dashboard has no HTTPS certificate — run install.sh (HTTPS is required to add servers)")
        return pem_cert_fp(crt)

    # ----- tokens / enrollment -----
    def create_token(self, name, by, mode="direct"):
        self.ensure_ca()
        fp = self.web_fingerprint()
        name = re.sub(r"[^\w .@-]", "", (name or "").strip())[:60]
        token = secrets.token_urlsafe(24)
        now = time.time()
        self.core.db.execute("DELETE FROM node_tokens WHERE expires_ts < ?", (now - 86400,))
        self.core.db.insert("node_tokens", {"token_hash": sha256_hex(token.encode()), "name": name, "created_ts": now,
                                            "expires_ts": now + TOKEN_TTL, "created_by": by,
                                            "mode": "outbound" if mode == "outbound" else "direct"})
        return {"token": token, "fp": fp, "pin": spki_pin(self.core.cfg.get("tls_cert")), "expires_ts": now + TOKEN_TTL,
                "mode": "outbound" if mode == "outbound" else "direct"}

    def check_token(self, token, ip):
        """A join token is valid (not used, not expired) — for the installer downloads; does not use it up."""
        f = self._fail_ip.get(ip)
        if f and f[0] >= 10 and time.time() - f[1] < 900:
            raise NodeError("too many failed attempts, try again in 15 minutes")
        rows = self.core.db.query("SELECT * FROM node_tokens WHERE token_hash=?", (sha256_hex(str(token or "").encode()),))
        t = rows[0] if rows else None
        if not t or t["used_ts"] or t["expires_ts"] < time.time():
            self._fail_ip[ip] = ((f[0] + 1) if f else 1, time.time())
            raise NodeError("invalid, used or expired join token — create a new one in Servers → Add server")
        return t

    # ----- installer for new servers, served by the hub itself (no folder copy, no internet needed) -----
    def bundle(self):
        """didban/ installer tree (+ the offline bundle if the hub was installed from one) as a cached .tar.gz path."""
        root = source_root()
        out_dir = os.path.dirname(os.path.abspath(self.core.cfg["db_path"]))
        has_off = os.path.isfile(os.path.join(root, "offline", "MANIFEST"))
        path = os.path.join(out_dir, "agent-bundle.tar.gz")
        stamp = "{}|{}|{}".format(__version__, root, has_off)
        with self._bundle_lock:
            try:
                if open(path + ".stamp").read() == stamp and os.path.getsize(path) > 0:
                    return path, has_off
            except OSError:
                pass
            tmp = path + ".tmp"
            skip = lambda ti: None if ("__pycache__" in ti.name or ti.name.endswith((".pyc", ".log"))) else ti
            with tarfile.open(tmp, "w:gz", compresslevel=1 if has_off else 6) as tar:
                for name in BUNDLE_FILES + (["offline"] if has_off else []):
                    p = os.path.join(root, name)
                    if os.path.exists(p):
                        tar.add(p, arcname="didban/" + name, filter=skip)
            os.replace(tmp, path)
            with open(path + ".stamp", "w") as fh:
                fh.write(stamp)
        return path, has_off

    def agent_script(self, token, hub_url, fp, pin, image, outbound=False):
        """The script behind the one-line join command. Every download is pinned to this hub's HTTPS key."""
        q = lambda v: "'" + str(v).replace("'", "") + "'"
        return AGENT_SCRIPT.replace("@HUB@", q(hub_url)).replace("@TOKEN@", q(token)).replace("@FP@", q(fp)) \
            .replace("@PIN@", q(pin)).replace("@IMAGE@", "1" if image else "0").replace("@VERSION@", __version__) \
            .replace("@OUTBOUND@", "1" if outbound else "0")

    def enroll(self, data, ip):
        f = self._fail_ip.get(ip)
        if f and f[0] >= 10 and time.time() - f[1] < 900:
            raise NodeError("too many failed attempts, try again in 15 minutes")
        token = str(data.get("token") or "")
        rows = self.core.db.query("SELECT * FROM node_tokens WHERE token_hash=?", (sha256_hex(token.encode()),))
        t = rows[0] if rows else None
        if not t or t["used_ts"] or t["expires_ts"] < time.time():
            self._fail_ip[ip] = ((f[0] + 1) if f else 1, time.time())
            self.core.add_event(time.time(), "didban", "Security", "warning",
                                "Rejected server join attempt from {} (invalid or expired token)".format(ip))
            raise NodeError("invalid, used or expired join token — create a new one in Servers → Add server")
        try:
            port = int(data.get("port") or DEFAULT_AGENT_PORT)
            assert 1 <= port <= 65535
        except Exception:
            raise NodeError("bad port")
        hostname = re.sub(r"[^\w.-]", "", str(data.get("hostname") or ""))[:80] or ip
        # claim the token first (atomic), so it can never be used twice
        cur = self.core.db.execute("UPDATE node_tokens SET used_ts=? WHERE token_hash=? AND used_ts IS NULL",
                                   (time.time(), t["token_hash"]))
        if cur.rowcount != 1:
            raise NodeError("token already used")
        secret = secrets.token_urlsafe(32)
        outbound = bool(data.get("outbound")) or t.get("mode") == "outbound"
        agent_token = secrets.token_urlsafe(32) if outbound else None
        nid = self.core.db.insert("nodes", {"name": t["name"] or hostname, "address": ip, "port": port, "cert_fp": "-",
                                            "secret": secret, "created_ts": time.time(), "created_by": t["created_by"],
                                            "hostname": hostname, "version": str(data.get("version") or "")[:20],
                                            "mode": "outbound" if outbound else "direct",
                                            "agent_token": sha256_hex(agent_token.encode()) if outbound else None})
        try:
            cert, ca, fp = self.sign_agent(str(data.get("csr") or ""), nid)
        except Exception as e:
            self.core.db.execute("DELETE FROM nodes WHERE id=?", (nid,))
            raise NodeError("certificate request rejected: {}".format(e))
        self.core.db.execute("UPDATE nodes SET cert_fp=? WHERE id=?", (fp, nid))
        self.core.db.execute("UPDATE node_tokens SET node_id=? WHERE token_hash=?", (nid, t["token_hash"]))
        self.core.add_event(time.time(), "didban", "Security", "info",
                            "Server '{}' ({}:{}) joined this hub".format(t["name"] or hostname, ip, port))
        self.core.audit_ui(t["created_by"] or "-", ip, "node_join", "{} {}:{}".format(hostname, ip, port))
        return {"node_id": nid, "cert": cert, "ca": ca, "hub_secret": secret, "hub": self.core.hostname,
                "mode": "outbound" if outbound else "direct", "agent_token": agent_token}

    # ----- outbound agents: they connect to us and pick up requests (servers behind NAT / in another network) -----
    def _tunnel(self, nid):
        with self._lock:
            return self.tunnels.setdefault(int(nid), {"q": queue.Queue(), "wait": {}, "seen": 0})

    def tunnel_auth(self, nid, token, ip):
        try:
            node = self.get(int(nid))
        except (TypeError, ValueError):
            node = None
        if not node or node.get("mode") != "outbound" or not node.get("agent_token") or \
                not hmac.compare_digest(sha256_hex(str(token or "").encode()), node["agent_token"]):
            f = self._fail_ip.get(ip)
            self._fail_ip[ip] = ((f[0] + 1) if f else 1, time.time())
            raise NodeError("unknown server or wrong key")
        return node

    def tunnel_poll(self, node, wait=25):
        """Called by an outbound agent (long poll): returns the requests waiting for it."""
        t = self._tunnel(node["id"])
        t["seen"] = time.time()
        jobs = []
        try:
            jobs.append(t["q"].get(timeout=wait))
            while len(jobs) < 16:
                jobs.append(t["q"].get_nowait())
        except queue.Empty:
            pass
        t["seen"] = time.time()
        return jobs

    def tunnel_reply(self, node, replies):
        t = self._tunnel(node["id"])
        t["seen"] = time.time()
        for r in replies or []:
            w = t["wait"].get(str(r.get("id")))
            if w:
                w[1] = r
                w[0].set()

    def _tunnel_request(self, node, method, path, body, headers, timeout):
        t = self._tunnel(node["id"])
        if time.time() - t["seen"] > 45:
            raise NodeError("the server has not connected to this hub for {}".format(
                "a while" if not t["seen"] else "{}s".format(int(time.time() - t["seen"]))))
        jid = secrets.token_hex(8)
        ev = threading.Event()
        t["wait"][jid] = [ev, None]
        t["q"].put({"id": jid, "method": method, "path": path, "headers": headers,
                    "body": base64.b64encode(body or b"").decode()})
        try:
            if not ev.wait(timeout):
                raise NodeError("no answer from the server through its connection (timeout)")
            r = t["wait"][jid][1]
        finally:
            t["wait"].pop(jid, None)
        return int(r.get("status") or 502), {k.lower(): v for k, v in (r.get("headers") or {}).items()}, \
            base64.b64decode(r.get("body") or ""), None

    # ----- registry -----
    def list(self):
        return self.core.db.query("SELECT * FROM nodes ORDER BY name COLLATE NOCASE")

    def get(self, nid):
        r = self.core.db.query("SELECT * FROM nodes WHERE id=?", (nid,))
        return r[0] if r else None

    def update(self, nid, data):
        n = self.get(nid)
        if not n:
            raise NodeError("server not found")
        sets = {}
        if data.get("name"):
            sets["name"] = re.sub(r"[^\w .@-]", "", str(data["name"]))[:60] or n["name"]
        if data.get("address"):
            a = str(data["address"]).strip()
            if not re.fullmatch(r"[A-Za-z0-9.:-]{1,253}", a):
                raise NodeError("bad address")
            sets["address"] = a
        if data.get("port"):
            p = int(data["port"])
            if not 1 <= p <= 65535:
                raise NodeError("bad port")
            sets["port"] = p
        if sets:
            self.core.db.execute("UPDATE nodes SET {} WHERE id=?".format(",".join(k + "=?" for k in sets)), tuple(sets.values()) + (nid,))
            self.state.pop(nid, None)
        return self.get(nid)

    def remove(self, nid):
        n = self.get(nid)
        if not n:
            raise NodeError("server not found")
        wiped = False
        try:
            self.request(n, "POST", "/api/agent/unenroll", b"{}", {"username": "hub", "role": "admin", "perms": []}, timeout=8)
            wiped = True
        except Exception as e:
            log.warning("could not tell node %s to unenroll: %s", n["name"], e)
        self.core.db.execute("DELETE FROM nodes WHERE id=?", (nid,))
        self.state.pop(nid, None)
        return {"removed": n["name"], "agent_wiped": wiped}

    # ----- transport (mTLS + pinning) -----
    def _ctx(self):
        ca, crt, key = self.ensure_ca()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.check_hostname = False                     # identity = pinned certificate fingerprint (below)
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(ca)
        ctx.load_cert_chain(crt, key)
        return ctx

    def request(self, node, method, path, body=None, user=None, timeout=30, extra_headers=None):
        """Forward one HTTP request to an agent. Returns (status, headers dict, body bytes, hub_local_ip)."""
        if node.get("mode") == "outbound":
            headers = {"X-SM-Hub-Key": node["secret"], "X-Requested-With": "didban",
                       "X-SM-User": base64.b64encode(json.dumps(user or {}).encode()).decode(),
                       "Content-Type": "application/json", "User-Agent": "didban-hub/" + __version__}
            headers.update(extra_headers or {})
            if isinstance(body, str):
                body = body.encode()
            return self._tunnel_request(node, method, path, body, headers, timeout)
        conn = http.client.HTTPSConnection(node["address"], int(node["port"]), context=self._ctx(), timeout=timeout)
        try:
            try:
                conn.connect()
            except ssl.SSLError as e:
                raise NodeError("TLS handshake failed ({}) — certificate mismatch? remove and re-add the server".format(e.reason or e))
            except OSError as e:
                raise NodeError("cannot connect to {}:{} ({})".format(node["address"], node["port"], e.strerror or e))
            peer = conn.sock.getpeercert(binary_form=True)
            if not peer or not hmac.compare_digest(sha256_hex(peer), node["cert_fp"]):
                raise NodeError("agent certificate does not match the pinned one — possible impersonation; connection refused")
            local_ip = conn.sock.getsockname()[0]
            headers = {"X-SM-Hub-Key": node["secret"], "X-Requested-With": "didban",
                       "X-SM-User": base64.b64encode(json.dumps(user or {}).encode()).decode(),
                       "Content-Type": "application/json", "User-Agent": "didban-hub/" + __version__}
            headers.update(extra_headers or {})
            conn.request(method, path, body=body or None, headers=headers)
            r = conn.getresponse()
            data = r.read(256 * 1024 * 1024)
            return r.status, {k.lower(): v for k, v in r.getheaders()}, data, local_ip
        except (socket.timeout, TimeoutError):
            raise NodeError("no answer from {}:{} (timeout)".format(node["address"], node["port"]))
        except http.client.HTTPException as e:
            raise NodeError("bad answer from agent: {}".format(e))
        finally:
            conn.close()

    def json(self, node, method, path, payload=None, user=None, timeout=10):
        st, _, data, ip = self.request(node, method, path, json.dumps(payload).encode() if payload is not None else None,
                                       user or SYSTEM_USER, timeout=timeout)
        try:
            d = json.loads(data or b"null")
        except ValueError:
            d = None
        if st >= 400:
            raise NodeError("HTTP {}: {}".format(st, (d or {}).get("detail") if isinstance(d, dict) else data[:200]))
        return d, ip

    @staticmethod
    def user_header(u, perms, elevated=False):
        return {"username": u["username"], "role": u["role"], "perms": perms, "elevated": bool(elevated)}

    # ----- background: health, alert relay, AI settings sync -----
    def loop(self):
        pool = ThreadPoolExecutor(max_workers=8, thread_name_prefix="node-poll")
        while True:
            nodes = self.list()
            list(pool.map(self._poll, nodes))
            self.ok(nodes=len(nodes), online=sum(1 for n in nodes if self.state.get(n["id"], {}).get("online")))
            time.sleep(10)

    def _poll(self, n):
        st = self.state.setdefault(n["id"], {"online": None, "error": None, "live": None, "checked": 0, "down_since": None})
        try:
            live, local_ip = self.json(n, "GET", "/api/live", timeout=8)
        except Exception as e:
            st.update(online=False, error=str(e)[:300], checked=time.time())
            st["down_since"] = st["down_since"] or time.time()
            if time.time() - st["down_since"] > 60 and not st.get("down_alerted"):
                st["down_alerted"] = True
                self.core.alert("critical", "nodes", "Server '{}' ({}:{}) is unreachable: {}".format(n["name"], n["address"], n["port"], e),
                                key="node-down:{}".format(n["id"]))
            return
        was_down = st.get("down_alerted")
        st.update(online=True, error=None, checked=time.time(), down_since=None, down_alerted=False, live=summarize(live))
        hist = st.setdefault("hist", [])                    # ~1 hour of samples for the overview mini charts
        if not hist or time.time() - hist[-1][0] >= 110:
            sv = st["live"]
            hist.append([round(time.time()), sv.get("cpu"), sv.get("mem"), sv.get("disk"), sv.get("gpu")])
            del hist[:-32]
        if was_down:
            self.core.alert("info", "nodes", "Server '{}' is reachable again".format(n["name"]), key="node-up:{}".format(n["id"]))
        m = (live or {}).get("metrics") or {}
        self.core.db.execute("UPDATE nodes SET last_seen=?, hostname=COALESCE(?, hostname), version=COALESCE(?, version) WHERE id=?",
                             (time.time(), m.get("hostname"), (live or {}).get("version"), n["id"]))
        for fn in (self._relay_alerts, self._relay_actions, self._sync_ai):
            try:
                fn(n, local_ip)
            except Exception as e:
                log.warning("node %s: %s failed: %s", n["name"], fn.__name__, e)

    def _relay_alerts(self, n, _ip):
        rows = (self.json(n, "GET", "/api/alerts?limit=50")[0] or {}).get("rows") or []
        top = max([r["id"] for r in rows] or [0])
        if n["last_alert_id"] < 0:                     # first contact: don't replay history
            self.core.db.execute("UPDATE nodes SET last_alert_id=? WHERE id=?", (top, n["id"]))
            return
        for r in sorted(rows, key=lambda r: r["id"]):
            if r["id"] > n["last_alert_id"] and r.get("acked_by") != "muted":
                meta = r.get("meta") or {}
                if isinstance(meta, str):
                    try:
                        meta = json.loads(meta)
                    except ValueError:
                        meta = {}
                notify = meta.pop("_notify", None)       # agents decide (login rules, severity); older agents: by severity
                buttons = meta.pop("_buttons", None)
                if r.get("issue_id"):
                    meta["remote_issue_id"] = r["issue_id"]
                self.core.alert(r["severity"], "{}/{}".format(n["name"], r["source"]), r["message"],
                                key="node{}:{}".format(n["id"], r.get("akey") or "alert{}".format(r["id"])),
                                kind=r.get("kind"), title=r.get("title") and "{} · {}".format(n["name"], r["title"]),
                                node_id=n["id"], ref=str(r["id"]), meta=meta, notify=notify, buttons=buttons)
        if top > n["last_alert_id"]:
            self.core.db.execute("UPDATE nodes SET last_alert_id=? WHERE id=?", (top, n["id"]))

    def _relay_actions(self, n, _ip):
        """AI fixes waiting for approval on an agent -> Telegram buttons on the hub's bot."""
        rows = (self.json(n, "GET", "/api/ai/actions?status=pending&limit=20")[0] or {}).get("rows") or []
        top = max([r["id"] for r in rows] + [n["last_action_id"], 0])
        from . import notify
        if n["last_action_id"] >= 0 and self.core.telegram and notify.wants(self.core.settings(), "ai", "telegram"):
            for a in sorted(rows, key=lambda r: r["id"]):
                if a["id"] > n["last_action_id"]:
                    self.core.telegram.node_action(n, a)
        if top != n["last_action_id"]:
            self.core.db.execute("UPDATE nodes SET last_action_id=? WHERE id=?", (top, n["id"]))

    def ai_payload(self, local_ip):
        ai = dict(self.core.settings()["ai"])
        # a local Ollama/LLM on the hub ("127.0.0.1") must be reached over the LAN from the agent
        u = urlsplit(ai.get("base_url") or ("http://127.0.0.1:11434" if ai.get("provider") == "ollama" else ""))
        if u.hostname in ("127.0.0.1", "localhost", "::1") and local_ip:
            host = "[{}]".format(local_ip) if ":" in local_ip else local_ip
            ai["base_url"] = u._replace(netloc="{}{}".format(host, ":{}".format(u.port) if u.port else "")).geturl()
        return ai

    def _sync_ai(self, n, local_ip):
        payload = self.ai_payload(local_ip)
        h = sha256_hex(json.dumps(payload, sort_keys=True).encode())
        st = self.state[n["id"]]
        if st.get("ai_hash") == h:
            return
        self.json(n, "PUT", "/api/settings", {"ai": payload})
        st["ai_hash"] = h

    def public_list(self, admin):
        out = []
        for n in self.list():
            st = self.state.get(n["id"], {})
            row = {"id": n["id"], "name": n["name"], "hostname": n["hostname"], "version": n["version"],
                   "online": st.get("online"), "error": st.get("error"), "last_seen": n["last_seen"], "live": st.get("live"),
                   "hist": st.get("hist") or [], "down_since": st.get("down_since"), "mode": n.get("mode") or "direct"}
            if admin:
                row.update(address=n["address"], port=n["port"], created_ts=n["created_ts"], created_by=n["created_by"],
                           fingerprint=n["cert_fp"])
            out.append(row)
        return out


SYSTEM_USER = {"username": "hub", "role": "admin", "perms": []}


def summarize(live):
    m = (live or {}).get("metrics") or {}
    if not m:
        return {"open_issues": (live or {}).get("open_issues"), "unacked_alerts": (live or {}).get("unacked_alerts")}
    disks = m.get("disks") or []
    root = next((d for d in disks if d.get("mount") == "/"), disks[0] if disks else {})
    g = (live or {}).get("gpu") or {}
    dk = (live or {}).get("docker") or {}
    return {"hostname": m.get("hostname"), "os": m.get("os"), "cpu": (m.get("cpu") or {}).get("percent"),
            "load": (m.get("cpu") or {}).get("load"), "mem": (m.get("mem") or {}).get("percent"), "disk": root.get("percent"),
            "temp": m.get("temp_max"), "uptime": m.get("uptime"), "cores": m.get("cores"),
            "gpus": len(g.get("gpus") or []), "gpu": max([x.get("util") or 0 for x in g.get("gpus") or []] or [None]) if g.get("gpus") else None,
            "docker": dk, "open_issues": live.get("open_issues"),
            "unacked_alerts": live.get("unacked_alerts"), "pending_actions": live.get("pending_actions")}


# ---------------------------------------------------------------- agent side
def agent_files():
    return {k: os.path.join(AGENT_PKI, v) for k, v in
            {"key": "agent.key", "crt": "agent.crt", "ca": "ca.crt", "secret": "hub_key.sha256", "info": "node.json",
             "tunnel": "tunnel.key"}.items()}


def agent_enrolled():
    f = agent_files()
    return all(os.path.exists(f[k]) for k in ("key", "crt", "ca", "secret"))


BUNDLE_FILES = ["app", "deploy", "install.sh", "uninstall.sh", "requirements.txt", "Dockerfile", ".dockerignore", "LICENSE", "README.md"]

AGENT_SCRIPT = r"""#!/usr/bin/env bash
# Didban ServerMon @VERSION@ — joins this server to a Didban hub as an agent.
# Generated by the hub for one server; the token works once and expires after 1 hour.
# Every download below is pinned to the hub's HTTPS key (curl --pinnedpubkey): nothing can be swapped in between.
set -euo pipefail
HUB=@HUB@; TOKEN=@TOKEN@; FP=@FP@; PIN=@PIN@; IMAGE=@IMAGE@; OUTBOUND=@OUTBOUND@
[ "$(id -u)" -eq 0 ] || { echo "Run as root:  curl ... | sudo bash"; exit 1; }
command -v curl >/dev/null || { echo "curl is required (apt-get install curl / dnf install curl)"; exit 1; }
command -v tar >/dev/null || { echo "tar is required"; exit 1; }
W=$(mktemp -d /tmp/didban-join.XXXXXX); trap 'rm -rf "$W"' EXIT
get() { curl -fsS -k --pinnedpubkey "$PIN" --retry 2 --connect-timeout 10 -o "$2" "$HUB$1?t=$TOKEN"; }
echo -e "\033[1;36m==> Downloading Didban from the hub $HUB\033[0m"
get /api/public/agent/bundle.tar.gz "$W/bundle.tgz" || { echo "Download failed: is the hub reachable from here? (firewall, address)"; exit 1; }
tar xzf "$W/bundle.tgz" -C "$W"
if [ "${SM_MODE:-docker}" = docker ] && [ "$IMAGE" = 1 ] && command -v docker >/dev/null && docker info >/dev/null 2>&1; then
  echo -e "\033[1;36m==> Downloading the container image from the hub (no internet needed)\033[0m"
  if get /api/public/agent/image.tar "$W/image.tar"; then export SM_IMAGE_TAR="$W/image.tar"; fi
fi
cd "$W/didban"
CONFF=$(grep -oP '^DIDBAN_CONF=\K.*' /etc/default/didban 2>/dev/null || true)
PKI="$(dirname "${CONFF:-/x/x}")/pki/agent"
# update only an agent that is joined to THIS hub; anything else (new server, old/removed hub, wiped keys) joins
if [ -n "$CONFF" ] && grep -qs '"mode": *"agent"' "$CONFF" && [ -f "$PKI/agent.crt" ] && grep -qsF "\"hub\": \"$HUB\"" "$PKI/node.json"; then
  echo -e "\033[1;36m==> This server is already an agent of this hub: updating it (it stays connected)\033[0m"
  SM_YES=1 bash install.sh
else
  EXTRA=(); [ "$OUTBOUND" = 1 ] && EXTRA=(--outbound)
  SM_YES=1 bash install.sh --join "$HUB" --token "$TOKEN" --fp "$FP" "${EXTRA[@]}"
fi
"""


def spki_pin(crt_path):
    """curl --pinnedpubkey value: sha256// + base64(SHA-256 of the certificate's public key)."""
    if not (HAVE_CRYPTO and crt_path and os.path.exists(crt_path)):
        raise NodeError("the dashboard has no HTTPS certificate — run install.sh (HTTPS is required to add servers)")
    cert = x509.load_pem_x509_certificate(open(crt_path, "rb").read())
    der = cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return "sha256//" + base64.b64encode(hashlib.sha256(der).digest()).decode()


def source_root():
    """Folder with install.sh + app/ on the hub (install.sh 2.2+ keeps them in the install folder)."""
    cands = []
    try:
        with open(hp("/etc/default/didban")) as f:
            for line in f:
                if line.startswith("DIDBAN_HOME="):
                    cands.append(hp(line.split("=", 1)[1].strip()))
    except OSError:
        pass
    cands.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    for c in cands:
        if os.path.isfile(os.path.join(c, "install.sh")) and os.path.isdir(os.path.join(c, "app")):
            return c
    raise NodeError("the installer files are not on this hub — update the hub first (run install.sh 2.2+ on it)")


def _pinned_https(url, fp, method, path, payload, timeout=20, headers=None):
    """HTTPS request that only proceeds if the server certificate's SHA-256 equals `fp` (hub pinning)."""
    u = urlsplit(url if "://" in url else "https://" + url)
    if u.scheme != "https":
        raise NodeError("the hub URL must start with https://")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE                    # verified below by exact fingerprint (stronger than CA trust)
    conn = http.client.HTTPSConnection(u.hostname, u.port or 443, context=ctx, timeout=timeout)
    try:
        conn.connect()
        got = sha256_hex(conn.sock.getpeercert(binary_form=True) or b"")
        if not hmac.compare_digest(got, norm_fp(fp)):
            raise NodeError("hub certificate fingerprint mismatch (expected {}…, got {}…) — wrong URL, a new hub certificate, "
                            "or someone in between. Copy a fresh join command from the hub.".format(norm_fp(fp)[:16], got[:16]))
        h = {"Content-Type": "application/json", "X-Requested-With": "didban", "User-Agent": "didban-agent/" + __version__}
        h.update(headers or {})
        conn.request(method, path, body=json.dumps(payload).encode(), headers=h)
        r = conn.getresponse()
        data = json.loads(r.read() or b"{}")
        if r.status >= 400:
            raise NodeError("hub refused: {}".format(data.get("detail") if isinstance(data, dict) else r.status))
        return data
    finally:
        conn.close()


def agent_enroll(core):
    _need_crypto()
    j = core.cfg.get("join") or {}
    if not (j.get("hub") and j.get("token") and j.get("fp")):
        raise NodeError("not joined to a hub (new server, or it was removed / the hub was reinstalled). On the hub: "
                        "Add server → copy the command and run it here, or: sudo bash install.sh --join <hub-url> --token <token> --fp <fingerprint>")
    f = agent_files()
    key = _new_key()
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, core.hostname[:60] or "agent")]))
           .sign(key, hashes.SHA256()))
    res = _pinned_https(j["hub"], j["fp"], "POST", "/api/nodes/enroll", {
        "token": j["token"], "csr": csr.public_bytes(serialization.Encoding.PEM).decode(), "outbound": bool(j.get("outbound")),
        "hostname": core.hostname, "port": int(core.cfg.get("port") or DEFAULT_AGENT_PORT), "version": __version__})
    _write(f["key"], _key_pem(key))
    _write(f["crt"], res["cert"].encode(), 0o644)
    _write(f["ca"], res["ca"].encode(), 0o644)
    _write(f["secret"], sha256_hex(res["hub_secret"].encode()).encode())
    _write(f["info"], json.dumps({"node_id": res["node_id"], "hub": j["hub"], "hub_name": res.get("hub"), "fp": j["fp"],
                                  "mode": res.get("mode") or "direct", "enrolled_ts": time.time()}).encode())
    if res.get("agent_token"):
        _write(f["tunnel"], res["agent_token"].encode())
    _forget_join_token()
    log.info("enrolled with hub %s as node #%s", j["hub"], res["node_id"])
    return res


def _forget_join_token():
    """The one-time token is useless after joining; don't leave it in config.json."""
    try:
        with open(CONFIG_PATH) as fh:
            d = json.load(fh)
        if isinstance(d.get("join"), dict) and d["join"].pop("token", None) is not None:
            tmp = CONFIG_PATH + ".tmp"
            with open(tmp, "w") as fh:
                json.dump(d, fh, indent=2)
            os.chmod(tmp, 0o600)
            os.replace(tmp, CONFIG_PATH)
    except (OSError, ValueError) as e:
        log.warning("could not remove join token from config: %s", e)


def agent_info():
    try:
        with open(agent_files()["info"]) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def agent_outbound():
    return agent_info().get("mode") == "outbound" and os.path.exists(agent_files()["tunnel"])


class TunnelClient(threading.Thread):
    """Outbound agent: keeps polling the hub (pinned HTTPS + per-agent key) and runs the hub's requests against
    this agent's own API on 127.0.0.1. Nothing listens on the network, no port is opened on this server."""

    def __init__(self, local_port):
        super().__init__(daemon=True, name="tunnel")
        self.local_port = int(local_port)
        info = agent_info()
        self.hub, self.fp, self.nid = info.get("hub"), info.get("fp"), info.get("node_id")
        self.token = open(agent_files()["tunnel"]).read().strip()
        self.pool = ThreadPoolExecutor(max_workers=6, thread_name_prefix="tunnel-job")
        self.status = {"connected": False, "error": None, "since": None}

    def _hub(self, path, payload, timeout):
        return _pinned_https(self.hub, self.fp, "POST", path, payload, timeout=timeout,
                             headers={"X-SM-Node": str(self.nid), "X-SM-Agent-Token": self.token})

    def _local(self, job):
        conn = http.client.HTTPConnection("127.0.0.1", self.local_port, timeout=600)
        try:
            conn.request(job["method"], job["path"], body=base64.b64decode(job.get("body") or "") or None, headers=job.get("headers") or {})
            r = conn.getresponse()
            data = r.read(64 * 1024 * 1024)
            return {"id": job["id"], "status": r.status, "headers": {k: v for k, v in r.getheaders()
                                                                     if k.lower() in ("content-type", "content-disposition")},
                    "body": base64.b64encode(data).decode()}
        except Exception as e:
            out = json.dumps({"detail": "agent: {}".format(e)}).encode()
            return {"id": job["id"], "status": 502, "headers": {"content-type": "application/json"}, "body": base64.b64encode(out).decode()}
        finally:
            conn.close()

    def _run(self, job):
        try:
            self._hub("/api/nodes/tunnel/reply", {"replies": [self._local(job)]}, timeout=120)
        except Exception as e:
            log.warning("tunnel reply failed: %s", e)

    def run(self):
        delay = 2
        while True:
            try:
                res = self._hub("/api/nodes/tunnel/poll", {}, timeout=40)
                if not self.status["connected"]:
                    log.info("connected to hub %s (outbound)", self.hub)
                self.status.update(connected=True, error=None, since=self.status["since"] or time.time())
                delay = 2
                for job in res.get("jobs") or []:
                    self.pool.submit(self._run, job)
            except Exception as e:
                if self.status["connected"] or self.status["error"] != str(e):
                    log.warning("hub connection: %s (retrying)", e)
                self.status.update(connected=False, error=str(e)[:300], since=None)
                time.sleep(delay)
                delay = min(delay * 2, 60)


def agent_wait_enrolled(core):
    """Block until this agent is enrolled (retrying the join), then return the TLS settings for uvicorn."""
    delay = 10
    while not agent_enrolled():
        try:
            agent_enroll(core)
        except Exception as e:
            log.error("joining the hub failed: %s (retry in %ss)", e, delay)
            time.sleep(delay)
            delay = min(delay * 2, 300)
    f = agent_files()
    return {"ssl_certfile": f["crt"], "ssl_keyfile": f["key"], "ssl_ca_certs": f["ca"], "ssl_cert_reqs": ssl.CERT_REQUIRED}


_secret_cache = {}


def agent_user(headers):
    """Authenticate a request forwarded by the hub (the TLS layer already required the hub's client certificate)."""
    f = agent_files()
    if "h" not in _secret_cache:
        try:
            _secret_cache["h"] = open(f["secret"]).read().strip()
        except OSError:
            return None
    key = headers.get("x-sm-hub-key") or ""
    if not key or not hmac.compare_digest(sha256_hex(key.encode()), _secret_cache["h"]):
        return None
    try:
        u = json.loads(base64.b64decode(headers.get("x-sm-user") or "e30="))
    except Exception:
        u = {}
    role = u.get("role") if u.get("role") in ("admin", "user") else "user"
    perms = [p for p in (u.get("perms") or []) if isinstance(p, str)]
    name = re.sub(r"[^\w.@:-]", "", str(u.get("username") or "hub"))[:60]
    return {"id": -1, "username": "hub:" + name, "role": role, "perms": json.dumps(perms), "totp_secret": None,
            "disabled": 0, "created_ts": None, "last_login": None, "telegram_chat": None,
            "_elevated": u.get("elevated") is True}       # the hub re-checked the password (+2FA) recently


def agent_unenroll():
    for p in agent_files().values():
        try:
            os.remove(p)
        except OSError:
            pass
    _secret_cache.clear()
