"""Users, roles, permissions, login sessions and TOTP two-factor auth."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import struct
import time

from .security import hash_password, verify_password

# permissions an admin can grant to a "user" account (admins have all of them + admin-only areas)
PERMISSIONS = {
    "overview": "System overview (CPU, RAM, disk, processes)",
    "issues": "Issues & AI analyses (read)",
    "ai_run": "Ask the AI to analyze an issue",
    "timeline": "Log timeline",
    "docker": "Docker containers & logs (read)",
    "docker_control": "Start / stop / restart containers",
    "activity": "User activity (SSH sessions & commands)",
    "network": "Network monitor",
    "backups": "Backups (list & browse)",
    "backups_restore": "Download & restore from backups",
    "alerts": "Alerts",
    "nodes": "Other servers (multi-node): open them with these same permissions",
    "system_view": "System: services, updates, users, firewall, disks, cron (view only)",
    "system_manage": "System: start/stop services, install updates, cron on/off",
}
ELEVATE_SECONDS = 600       # password (+2FA) re-check for sensitive actions is valid this long
DEFAULT_USER_PERMS = ["overview", "issues", "timeline", "docker", "network", "alerts"]
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
SESSION_COOKIE = "sm_session"


def check_password_policy(pw: str):
    if len(pw or "") < 10:
        raise ValueError("password must be at least 10 characters")
    if pw.lower() == pw or pw.upper() == pw or not re.search(r"\d", pw):
        raise ValueError("password needs upper and lower case letters and a digit")


# ---------------- TOTP (RFC 6238) ----------------
def totp_new_secret() -> str:
    return base64.b32encode(os.urandom(20)).decode().rstrip("=")


def totp_code(secret: str, counter: int) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    h = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    return "{:06d}".format((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)


def totp_verify(secret: str, code: str, last_counter: int = 0):
    """Returns the matched counter (to block reuse) or None."""
    code = re.sub(r"\s", "", code or "")
    if not re.fullmatch(r"\d{6}", code):
        return None
    now = int(time.time() // 30)
    for c in (now - 1, now, now + 1):
        if c > last_counter and hmac.compare_digest(totp_code(secret, c), code):
            return c
    return None


def totp_uri(secret: str, username: str, issuer: str) -> str:
    from urllib.parse import quote
    return "otpauth://totp/{}:{}?secret={}&issuer={}".format(quote(issuer), quote(username), secret, quote(issuer))


# ---------------- user store ----------------
class Auth:
    def __init__(self, core):
        self.core = core
        self.db = core.db
        self._ip_fails = {}
        self._elevated = {}              # session token hash -> expiry of the password re-check
        if not self.db.scalar("SELECT COUNT(*) FROM users"):
            cfg = core.cfg
            if cfg.get("password_hash"):
                self.db.insert("users", {"username": cfg.get("username") or "admin", "password_hash": cfg["password_hash"],
                                         "role": "admin", "perms": "[]", "created_ts": time.time()})

    # ----- helpers -----
    @staticmethod
    def public(u: dict) -> dict:
        return {"id": u["id"], "username": u["username"], "role": u["role"],
                "perms": sorted(PERMISSIONS) if u["role"] == "admin" else json.loads(u["perms"] or "[]"),
                "disabled": bool(u["disabled"]), "totp": bool(u["totp_secret"]),
                "created_ts": u["created_ts"], "last_login": u["last_login"], "telegram_chat": u.get("telegram_chat")}

    def get(self, uid=None, username=None):
        if uid is not None:
            r = self.db.query("SELECT * FROM users WHERE id=?", (uid,))
        else:
            r = self.db.query("SELECT * FROM users WHERE username=?", (username,))
        return r[0] if r else None

    def list(self):
        return [self.public(u) for u in self.db.query("SELECT * FROM users ORDER BY role, username")]

    def has(self, user: dict, perm: str) -> bool:
        if not user:
            return False
        if user["role"] == "admin":
            return True
        if perm == "admin":
            return False
        return perm in json.loads(user["perms"] or "[]")

    # ----- login -----
    def ip_blocked(self, ip):
        f = self._ip_fails.get(ip)
        return bool(f and f[0] >= 10 and time.time() - f[1] < 900)

    def _fail(self, ip, user=None):
        f = self._ip_fails.get(ip)
        cnt = (f[0] + 1) if f and time.time() - f[1] < 900 else 1
        self._ip_fails[ip] = (cnt, time.time())
        if user:
            failed = (user["failed"] or 0) + 1
            locked = time.time() + 900 if failed >= 8 else 0
            self.db.execute("UPDATE users SET failed=?, locked_until=? WHERE id=?",
                            (0 if locked else failed, locked, user["id"]))

    def login(self, username, password, totp, ip, ua):
        """Returns (session_token, user) or raises ValueError with a safe message."""
        if self.ip_blocked(ip):
            raise ValueError("Too many failed attempts from your IP. Try again in 15 minutes.")
        user = self.get(username=username or "")
        if not user or user["disabled"] or not verify_password(password or "", user["password_hash"]):
            self._fail(ip, user if user and not user["disabled"] else None)
            raise ValueError("Invalid username or password")
        if (user["locked_until"] or 0) > time.time():
            raise ValueError("Account temporarily locked. Try again later.")
        if user["totp_secret"]:
            if not totp:
                raise LookupError("totp_required")
            c = totp_verify(user["totp_secret"], totp, user["totp_last"] or 0)
            if c is None:
                self._fail(ip, user)
                raise ValueError("Invalid 2FA code")
            self.db.execute("UPDATE users SET totp_last=? WHERE id=?", (c, user["id"]))
        self._ip_fails.pop(ip, None)
        token = secrets.token_urlsafe(32)
        hours = self.core.settings()["security"]["session_hours"]
        now = time.time()
        self.db.insert("auth_sessions", {"token_hash": hashlib.sha256(token.encode()).hexdigest(), "user_id": user["id"],
                                         "created_ts": now, "last_seen": now, "expires_ts": now + hours * 3600,
                                         "ip": ip, "ua": (ua or "")[:200]})
        self.db.execute("UPDATE users SET last_login=?, failed=0, locked_until=0 WHERE id=?", (now, user["id"]))
        return token, user

    def session_user(self, token):
        if not token:
            return None
        th = hashlib.sha256(token.encode()).hexdigest()
        r = self.db.query("SELECT * FROM auth_sessions WHERE token_hash=?", (th,))
        if not r:
            return None
        s, now = r[0], time.time()
        idle = self.core.settings()["security"]["idle_minutes"] * 60
        if s["expires_ts"] < now or now - s["last_seen"] > idle:
            self.db.execute("DELETE FROM auth_sessions WHERE token_hash=?", (th,))
            return None
        user = self.get(uid=s["user_id"])
        if not user or user["disabled"]:
            return None
        if now - s["last_seen"] > 60:
            self.db.execute("UPDATE auth_sessions SET last_seen=? WHERE token_hash=?", (now, th))
        return user

    # ----- re-check before sensitive actions (reboot, updates, users, firewall) -----
    def elevate(self, token, user, password, totp, ip):
        if self.ip_blocked(ip):
            raise ValueError("Too many failed attempts. Try again in 15 minutes.")
        if not verify_password(password or "", user["password_hash"]):
            self._fail(ip, user)
            raise ValueError("wrong password")
        if user["totp_secret"]:
            c = totp_verify(user["totp_secret"], totp, user["totp_last"] or 0)
            if c is None:
                self._fail(ip, user)
                raise LookupError("2FA code required" if not totp else "invalid 2FA code")
            self.db.execute("UPDATE users SET totp_last=? WHERE id=?", (c, user["id"]))
        self._elevated[hashlib.sha256(token.encode()).hexdigest()] = time.time() + ELEVATE_SECONDS
        return ELEVATE_SECONDS

    def is_elevated(self, token):
        if not token:
            return False
        return self._elevated.get(hashlib.sha256(token.encode()).hexdigest(), 0) > time.time()

    def logout(self, token):
        if token:
            self.db.execute("DELETE FROM auth_sessions WHERE token_hash=?", (hashlib.sha256(token.encode()).hexdigest(),))

    def kill_sessions(self, uid):
        self.db.execute("DELETE FROM auth_sessions WHERE user_id=?", (uid,))

    def purge_sessions(self):
        self.db.execute("DELETE FROM auth_sessions WHERE expires_ts < ?", (time.time(),))

    # ----- management (admin) -----
    def create(self, username, password, role="user", perms=None):
        if not USERNAME_RE.match(username or ""):
            raise ValueError("username: 3-32 chars, letters/digits/._-")
        if self.get(username=username):
            raise ValueError("username already exists")
        if role not in ("admin", "user"):
            raise ValueError("role must be admin or user")
        check_password_policy(password)
        perms = [p for p in (perms if perms is not None else DEFAULT_USER_PERMS) if p in PERMISSIONS]
        uid = self.db.insert("users", {"username": username, "password_hash": hash_password(password), "role": role,
                                       "perms": json.dumps(perms), "created_ts": time.time()})
        return self.public(self.get(uid=uid))

    def update(self, uid, data: dict, acting_user: dict):
        user = self.get(uid=uid)
        if not user:
            raise ValueError("user not found")
        sets = {}
        if "role" in data:
            if data["role"] not in ("admin", "user"):
                raise ValueError("bad role")
            if user["role"] == "admin" and data["role"] != "admin":
                self._ensure_other_admin(uid)
            sets["role"] = data["role"]
        if "perms" in data:
            sets["perms"] = json.dumps([p for p in data["perms"] if p in PERMISSIONS])
        if "disabled" in data:
            if data["disabled"] and uid == acting_user["id"]:
                raise ValueError("you cannot disable yourself")
            if data["disabled"] and user["role"] == "admin":
                self._ensure_other_admin(uid)
            sets["disabled"] = 1 if data["disabled"] else 0
        if data.get("password"):
            check_password_policy(data["password"])
            sets["password_hash"] = hash_password(data["password"])
        if data.get("reset_2fa"):
            sets["totp_secret"] = None
        if "telegram_chat" in data:
            sets["telegram_chat"] = re.sub(r"[^0-9-]", "", str(data["telegram_chat"] or "")) or None
        if sets:
            self.db.execute("UPDATE users SET {} WHERE id=?".format(",".join(k + "=?" for k in sets)),
                            tuple(sets.values()) + (uid,))
        if "password" in sets or sets.get("disabled") or "role" in sets or "perms" in sets:
            self.kill_sessions(uid)
        return self.public(self.get(uid=uid))

    def delete(self, uid, acting_user):
        user = self.get(uid=uid)
        if not user:
            raise ValueError("user not found")
        if uid == acting_user["id"]:
            raise ValueError("you cannot delete yourself")
        if user["role"] == "admin":
            self._ensure_other_admin(uid)
        self.kill_sessions(uid)
        self.db.execute("DELETE FROM users WHERE id=?", (uid,))

    def _ensure_other_admin(self, uid):
        n = self.db.scalar("SELECT COUNT(*) FROM users WHERE role='admin' AND disabled=0 AND id<>?", (uid,))
        if not n:
            raise ValueError("at least one active admin must remain")

    # ----- own account -----
    def change_password(self, user, old, new):
        if not verify_password(old or "", user["password_hash"]):
            raise ValueError("current password is wrong")
        check_password_policy(new)
        self.db.execute("UPDATE users SET password_hash=? WHERE id=?", (hash_password(new), user["id"]))

    def totp_begin(self, user):
        secret = totp_new_secret()
        self.core.db.kv_set("totp_pending_{}".format(user["id"]), {"secret": secret, "ts": time.time()})
        return {"secret": secret, "uri": totp_uri(secret, user["username"], "{} {}".format(self.core.app_name, self.core.hostname))}

    def totp_confirm(self, user, code):
        p = self.core.db.kv_get("totp_pending_{}".format(user["id"]))
        if not p or time.time() - p["ts"] > 900:
            raise ValueError("2FA setup expired, start again")
        c = totp_verify(p["secret"], code)
        if c is None:
            raise ValueError("wrong code — check the phone clock and try again")
        self.db.execute("UPDATE users SET totp_secret=?, totp_last=? WHERE id=?", (p["secret"], c, user["id"]))
        self.core.db.execute("DELETE FROM kv WHERE k=?", ("totp_pending_{}".format(user["id"]),))

    def totp_disable(self, user, password):
        if not verify_password(password or "", user["password_hash"]):
            raise ValueError("password is wrong")
        if user["role"] == "admin" and self.core.settings()["security"]["require_2fa_admin"]:
            raise ValueError("2FA is required for admins (Settings → Security)")
        self.db.execute("UPDATE users SET totp_secret=NULL WHERE id=?", (user["id"],))
