"""Telegram bot menu, buttons, charts and per-chat preferences — Telegram's API is replaced by a recorder."""
import json, os, sys, tempfile, time

APP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, APP)
if os.name == "nt":
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "stubs"))
d = tempfile.mkdtemp(prefix="didban-tg-")
os.environ["DIDBAN_CONFIG"] = os.path.join(d, "config.json")
open(os.environ["DIDBAN_CONFIG"], "w").write('{"db_path": "%s"}' % os.path.join(d, "db.sqlite").replace("\\", "/"))

R = []
def check(name, ok, extra=""):
    R.append(bool(ok)); print(("PASS " if ok else "FAIL ") + name + (" — " + str(extra) if extra else ""))

from app import core as coremod
from app.core import Core
from app.telegram import TelegramBot
class T:
    def __init__(self, target, args=(), daemon=None): self.t, self.a = target, args
    def start(self): self.t(*self.a)
coremod.threading.Thread = T
c = Core()
c.update_settings({"alerts": {"telegram_token": "123:fake", "telegram_chat_id": "42"}})
bot = TelegramBot(c)
CALLS, PHOTOS = [], []
def fake_call(method, _timeout=20, **p):
    CALLS.append((method, p)); return {"message_id": 7}
bot.call = fake_call
bot.send_photo = lambda chat, png, caption="", buttons=None: PHOTOS.append((chat, png, caption))
now = time.time()
for i in range(30):
    c.db.insert("metrics", {"ts": now - 3000 + i * 100, "cpu": 20 + i, "mem": 50, "disk": 60, "net_rx": 1e6, "net_tx": 2e5})
c.live = {"cpu": {"percent": 33}, "mem": {"percent": 50}, "disks": [{"mount": "/", "percent": 60}], "uptime": 86400 * 3}

def kb(p):  # flat list of (text, data)
    return [(b["text"], b["callback_data"]) for row in (p.get("reply_markup") or {}).get("inline_keyboard", []) for b in row]
def press(data, mid=7):
    CALLS.clear(); bot.handle_callback("42", mid, "admin", data)
    return CALLS[-1] if CALLS else (None, {})

bot._handle({"message": {"chat": {"id": 42}, "text": "/start"}})
m, p = CALLS[-1]
check("/start shows the main menu", m == "sendMessage" and any("Status" in t for t, _ in kb(p)) and any("Charts" in t for t, _ in kb(p)), [t for t, _ in kb(p)])
m, p = press("m:status")
check("menu buttons edit the same message", m == "editMessageText" and p["message_id"] == 7)
check("status lists this server with numbers", c.hostname in p["text"] and "CPU 33%" in p["text"], p["text"][:120])
m, p = press("m:srv:0")
check("server screen: details + containers/chart/silence buttons", "Up 3d" in p["text"] and any("Silence" in t for t, _ in kb(p)), p["text"])
press("sil:0:60")
check("silence 1h stored", c.db.kv_get("silenced", {}).get("0", 0) > now)
CALLS.clear(); c.alert("critical", "docker", "Container x died", key="z")
check("silenced server: nothing sent to Telegram (Inbox only)", not [x for x in CALLS if x[0] == "sendMessage"])
press("sil:0:0")
m, p = press("m:charts:0:cpu:1")
check("charts screen has metric / range / send buttons", any(dt.startswith("chart:0:cpu:1") for _, dt in kb(p)))
press("chart:0:cpu:1")
check("chart is sent as a PNG photo", PHOTOS and PHOTOS[-1][1][:8] == b"\x89PNG\r\n\x1a\n", len(PHOTOS))
press("chart:0:net:1")
check("network chart too", len(PHOTOS) == 2)
m, p = press("pf:warning")
check("per-chat prefs: toggle a kind", "warning" in bot.prefs("42")["off"] and m == "editMessageText")
CALLS.clear(); bot.alert("warning", "metrics", "CPU high", alert_id=None, category="warning")
check("…and that kind is no longer sent to this chat", not CALLS)
CALLS.clear(); bot.alert("critical", "docker", "db died", alert_id=None, category="critical")
check("other kinds still come", CALLS and CALLS[-1][0] == "sendMessage")
press("pf:mute")
CALLS.clear(); bot.alert("error", "docker", "x", category="error")
check("mute 1h: errors held back", not CALLS)
CALLS.clear(); bot.alert("critical", "docker", "y", category="critical")
check("mute 1h: critical still comes", CALLS)
aid = c.alert("error", "docker", "Container web died", key="w", notify=False)
m, p = press("m:probs")
check("problems list shows open entries", "web died" in p["text"], p["text"][:200])
press("ack:{}".format(aid))
check("Acknowledge button marks it read", c.db.scalar("SELECT acked FROM alerts WHERE id=?", (aid,)) == 1)
m, p = press("m:ai")
press("aiauto")
check("AI auto-analyze toggled from Telegram", c.settings()["ai"]["auto_analyze"] is True)
CALLS.clear(); bot._handle({"callback_query": {"id": "1", "data": "m:home", "from": {"username": "x"}, "message": {"chat": {"id": 99}, "message_id": 1}}})
check("other chats are refused", CALLS and CALLS[-1][0] == "answerCallbackQuery" and "Not authorized" in CALLS[-1][1]["text"])
check("all callback data fits Telegram's 64-byte limit", all(len(dt.encode()) <= 64 for _, dt in kb(press("m:dk:0")[1]) + kb(press("m:charts:0:cpu:24")[1])))

print("\n%d/%d passed" % (sum(R), len(R)))
sys.exit(0 if all(R) else 1)
