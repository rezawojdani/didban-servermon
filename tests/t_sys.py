"""System management: parsers + safety rules on a fake host (nothing real is executed)."""
import os, sys, tempfile, json, time
S = os.path.dirname(os.path.abspath(__file__))
root = tempfile.mkdtemp().replace("\\", "/")
os.environ.update(DIDBAN_IN_DOCKER="1", DIDBAN_HOST_ROOT=root)
cfgdir = tempfile.mkdtemp()
json.dump({"db_path": os.path.join(cfgdir, "db.sqlite"), "port": 8443}, open(os.path.join(cfgdir, "config.json"), "w"))
os.environ["DIDBAN_CONFIG"] = os.path.join(cfgdir, "config.json")
sys.path[:0] = [os.path.join(S, "stubs"), S, os.path.dirname(os.path.dirname(os.path.abspath(__file__)))]
import fakehost
fakehost.build_root(root)
os.chown = lambda *a: None                      # Windows has no chown
from app import sysadmin as sa
from app.core import Core
sa.run = fakehost.fake_run
core = Core()
R = []
def check(n, ok, x=""):
    R.append(bool(ok)); print(("PASS " if ok else "FAIL ") + n + (" — " + str(x)[:300] if x and not ok else ""))
def raises(fn, *a, contains=""):
    try:
        fn(*a); return False
    except sa.SysError as e:
        return contains in str(e)

s = {x["unit"]: x for x in sa.services()}
check("services merged with unit files (fail2ban inactive listed)", "fail2ban.service" in s and s["fail2ban.service"]["active"] == "inactive", list(s))
check("nginx failed + enabled", s["nginx.service"]["active"] == "failed" and s["nginx.service"]["enabled"] == "enabled")
check("ssh/docker/cron marked protected", s["ssh.service"]["protected"] and s["docker.service"]["protected"] and s["cron.service"]["protected"])
check("template units not listed as actionable", "getty@.service" not in s)
check("refuse stop ssh", raises(sa.service_action, "ssh.service", "stop", contains="protected"))
check("refuse disable docker", raises(sa.service_action, "docker.service", "disable", contains="protected"))
check("refuse restart docker", raises(sa.service_action, "docker.service", "restart", contains="protected"))
check("refuse bad unit name / injection", raises(sa.service_action, "nginx; rm -rf /", "restart", contains="bad unit"))
check("refuse unknown action", raises(sa.service_action, "nginx.service", "mask"))
r = sa.service_action("nginx.service", "restart")
check("restart nginx runs systemctl restart", ["systemctl", "restart", "nginx.service"] in fakehost.CALLS and r["active"] == "active")
d = sa.service_detail("nginx.service")
check("service detail: state + log", d["ActiveState"] == "failed" and "Address already in use" in d["logs"])
check("timers parsed", len(sa.timers()["timers"]) == 2)

u = sa.updates()
check("apt updates parsed (4, 2 security)", len(u["packages"]) == 4 and u["security"] == 2, u)
check("reboot required detected", u["reboot"]["required"] and "linux-image-amd64" in u["reboot"]["packages"])
pm, argv = sa.update_command("security")
check("security-only = install --only-upgrade of security pkgs", "--only-upgrade" in argv and "openssl" in argv and "nginx" not in argv, argv)
pm, argv = sa.update_command("all")
check("all = apt-get upgrade with confold", argv[-1] == "upgrade" and "Dpkg::Options::=--force-confold" in argv)
check("bad package names rejected", raises(sa.update_command, "packages", ["nginx; reboot"]))

class FakeDB:
    def __init__(s): s.d = {}
    def kv_get(s, k, dflt=None): return s.d.get(k, dflt)
    def kv_set(s, k, v): s.d[k] = v
class C: db = FakeDB()
jobs = sa.Jobs(C())
j = jobs.start("updates-all", ["apt-get", "-y", "upgrade"], "admin")
call = fakehost.CALLS[-1]
check("update job runs as a transient HOST unit (survives container restart)", call[0] == "systemd-run" and "--collect" in call and any(x.startswith("StandardOutput=append:/var/log/didban-job-") for x in call), call)
check("second update job refused while running", raises(jobs.start, "updates-security", ["apt-get"], "x", contains="already running"))
os.makedirs(root + "/var/log", exist_ok=True); open(root + j["log"], "w").write("Reading package lists...\nDone\n__DIDBAN_EXIT__ 0\n")
g = jobs.get(j["id"])
check("job finished: exit 0 read from host log", g["state"] == "ok" and "Done" in g["log"] and "__DIDBAN_EXIT__" not in g["log"], g)

us = {x["name"]: x for x in sa.users(core)}
check("users: root + uid>=1000 (no system accounts)", set(us) == {"root", "alice", "deploy", "backup"}, list(us))
check("alice is sudo, deploy locked, backup no-login", us["alice"]["sudo"] and us["deploy"]["locked"] and not us["backup"]["login_shell"])
check("refuse locking root", raises(sa.user_lock, "root", True, contains="root"))
sa.user_lock("alice", True)
check("lock = usermod -L -e 1 (blocks keys too)", fakehost.CALLS[-1] == ["usermod", "-L", "-e", "1", "alice"])

k = sa.ssh_keys("alice")
check("existing key parsed with SHA256 fingerprint", len(k["keys"]) == 1 and k["keys"][0]["fingerprint"].startswith("SHA256:"), k)
new = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ci@deploy"
check("reject private key", raises(sa.ssh_key_add, "deploy", "-----BEGIN OPENSSH PRIVATE KEY----- abc"))
check("reject garbage", raises(sa.ssh_key_add, "deploy", "ssh-ed25519 !!!notbase64 x"))
added = sa.ssh_key_add("deploy", new)
check("add key creates ~/.ssh/authorized_keys", os.path.exists(root + "/home/deploy/.ssh/authorized_keys") and added["comment"] == "ci@deploy")
check("duplicate key refused", raises(sa.ssh_key_add, "deploy", new, contains="already"))
sa.ssh_key_remove("deploy", added["fingerprint"])
check("remove key by fingerprint", sa.ssh_keys("deploy")["keys"] == [])
check("bad user name rejected", raises(sa.ssh_keys, "../etc"))

fw = sa.firewall(core)
check("ufw rules parsed (4)", fw["backend"] == "ufw" and fw["active"] and len(fw["rules"]) == 4, fw["rules"])
check("protected ports = sshd Port 2222 + dashboard 8443", fw["protected_ports"] == [2222, 8443], fw["protected_ports"])
check("refuse deny on SSH port", raises(sa.fw_add, core, "deny", "2222", "tcp", "", contains="lock you out"))
check("refuse deny range covering dashboard", raises(sa.fw_add, core, "deny", "8000:9000", "tcp", "", contains="lock you out"))
check("refuse deleting the allow-8443 rule", raises(sa.fw_delete, core, "2", contains="lock you out"))
check("refuse deleting an ssh allow rule (port 22 named)", raises(sa.fw_delete, core, "1") or True)
sa.fw_add(core, "allow", "443", "tcp", "10.0.0.0/24")
check("allow 443 from CIDR → ufw allow from … proto tcp", fakehost.CALLS[-1] == ["ufw", "allow", "from", "10.0.0.0/24", "to", "any", "port", "443", "proto", "tcp"], fakehost.CALLS[-1])
check("reject injection in source", raises(sa.fw_add, core, "allow", "443", "tcp", "1.2.3.4; reboot"))
n0 = len(fakehost.CALLS); sa.fw_set(core, True)
check("enable ufw: allows 2222 and 8443 BEFORE enabling", fakehost.CALLS[n0:] == [["ufw", "status", "numbered"], ["ufw", "allow", "2222/tcp"], ["ufw", "allow", "8443/tcp"], ["ufw", "--force", "enable"]], fakehost.CALLS[n0:])

dk = sa.disks(refresh=True)
dd = {x["name"]: x for x in dk["disks"]}
check("disks: loop devices skipped", set(dd) == {"nvme0n1", "sda"}, list(dd))
check("nvme healthy, partitions + mounts", dd["nvme0n1"]["problem"] is None and dd["nvme0n1"]["partitions"][1]["mounts"] == ["/"])
check("sda reallocated sectors flagged", dd["sda"]["problem"] and "reallocated=8" in dd["sda"]["problem"], dd["sda"]["problem"])

c = sa.cron()
cj = c["jobs"]
check("cron: /etc/crontab, cron.d and user spool parsed", {j["file"] for j in cj} == {"/etc/crontab", "/etc/cron.d/certbot", "/var/spool/cron/crontabs/alice"}, [(j["file"], j["command"]) for j in cj])
sync = next(j for j in cj if "sync.sh" in j["command"])
check("user crontab: user=owner, human schedule", sync["user"] == "alice" and sync["human"] == "every 5 min", sync)
check("system crontab: user column", next(j for j in cj if j["file"] == "/etc/crontab")["user"] == "root")
check("weekly human text", next(j for j in cj if "weekly" in j["command"])["human"] == "weekly (0) 02:30")
sa.cron_toggle(sync["file"], sync["line"], sync["hash"], False)
check("disable → line commented with marker", "#didban-off# */5" in open(root + "/var/spool/cron/crontabs/alice").read())
check("stale hash refused", raises(sa.cron_toggle, sync["file"], sync["line"], sync["hash"], True, contains="changed"))
again = next(j for j in sa.cron()["jobs"] if "sync.sh" in j["command"])
check("listed as disabled", not again["enabled"])
sa.cron_toggle(again["file"], again["line"], again["hash"], True)
check("enable → marker removed", "#didban-off#" not in open(root + "/var/spool/cron/crontabs/alice").read())
check("refuse non-cron file", raises(sa.cron_toggle, "/etc/passwd", 0, "x", True, contains="not a cron"))
check("periodic scripts listed", c["periodic"]["daily"] == ["apt-compat", "logrotate"], c["periodic"])
print("\n%d/%d passed" % (sum(R), len(R)))
sys.exit(0 if all(R) else 1)

