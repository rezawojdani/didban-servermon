"""Fake Linux host for tests/demo: a file tree + canned command outputs. NEVER executes anything real."""
import json, os

CALLS = []
UNITS = [{"unit": "nginx.service", "load": "loaded", "active": "failed", "sub": "failed", "description": "A high performance web server"},
         {"unit": "ssh.service", "load": "loaded", "active": "active", "sub": "running", "description": "OpenBSD Secure Shell server"},
         {"unit": "docker.service", "load": "loaded", "active": "active", "sub": "running", "description": "Docker Application Container Engine"},
         {"unit": "cron.service", "load": "loaded", "active": "active", "sub": "running", "description": "Regular background program processing daemon"},
         {"unit": "postgresql.service", "load": "loaded", "active": "active", "sub": "exited", "description": "PostgreSQL RDBMS"},
         {"unit": "redis-server.service", "load": "loaded", "active": "inactive", "sub": "dead", "description": "Advanced key-value store"}]
FILES = [{"unit_file": "nginx.service", "state": "enabled"}, {"unit_file": "ssh.service", "state": "enabled"},
         {"unit_file": "docker.service", "state": "enabled"}, {"unit_file": "cron.service", "state": "enabled"},
         {"unit_file": "postgresql.service", "state": "enabled"}, {"unit_file": "redis-server.service", "state": "disabled"},
         {"unit_file": "fail2ban.service", "state": "disabled"}, {"unit_file": "getty@.service", "state": "enabled"}]
UFW = """Status: active

     To                         Action      From
     --                         ------      ----
[ 1] 22/tcp                     ALLOW IN    Anywhere
[ 2] 8443/tcp                   ALLOW IN    Anywhere
[ 3] 3306/tcp                   DENY IN     10.0.0.0/8
[ 4] 22/tcp (v6)                ALLOW IN    Anywhere (v6)
"""
APT = """Listing...
openssl/stable-security 3.5.1-1+deb13u1 amd64 [upgradable from: 3.5.1-1]
libssl3t64/stable-security 3.5.1-1+deb13u1 amd64 [upgradable from: 3.5.1-1]
nginx/stable 1.26.3-3+deb13u2 amd64 [upgradable from: 1.26.3-3]
docker-ce/trixie 5:28.5.1-1~debian.13~trixie amd64 [upgradable from: 5:28.4.0-1~debian.13~trixie]
"""
LSBLK = {"blockdevices": [
    {"name": "nvme0n1", "path": "/dev/nvme0n1", "size": 512110190592, "type": "disk", "model": "Samsung SSD 980 PRO 512GB", "serial": "S5GXNX0T", "rota": False, "tran": "nvme", "fstype": None, "mountpoints": [None],
     "children": [{"name": "nvme0n1p1", "path": "/dev/nvme0n1p1", "size": 536870912, "type": "part", "fstype": "vfat", "mountpoints": ["/boot/efi"]},
                  {"name": "nvme0n1p2", "path": "/dev/nvme0n1p2", "size": 511571771392, "type": "part", "fstype": "ext4", "mountpoints": ["/"]}]},
    {"name": "sda", "path": "/dev/sda", "size": 2000398934016, "type": "disk", "model": "WDC WD20EFRX-68E", "serial": "WD-WCC4M", "rota": True, "tran": "sata", "fstype": None, "mountpoints": [None],
     "children": [{"name": "sda1", "path": "/dev/sda1", "size": 2000397868544, "type": "part", "fstype": "ext4", "mountpoints": ["/mnt/data"]}]},
    {"name": "loop0", "path": "/dev/loop0", "size": 1000, "type": "loop", "mountpoints": ["/snap"]}]}
SMART = {"/dev/nvme0n1": {"smart_status": {"passed": True}, "temperature": {"current": 41}, "power_on_time": {"hours": 8760}, "model_name": "Samsung SSD 980 PRO 512GB",
                          "nvme_smart_health_information_log": {"percentage_used": 3, "media_errors": 0, "critical_warning": 0}, "firmware_version": "5B2QGXA7"},
         "/dev/sda": {"smart_status": {"passed": True}, "temperature": {"current": 36}, "power_on_time": {"hours": 31000}, "model_name": "WDC WD20EFRX",
                      "ata_smart_attributes": {"table": [{"id": 5, "raw": {"value": 8}}, {"id": 197, "raw": {"value": 0}}, {"id": 198, "raw": {"value": 0}}]}}}


def build_root(root):
    w = lambda p, t: (os.makedirs(os.path.dirname(root + p), exist_ok=True), open(root + p, "w", newline="\n").write(t))
    for b in ("systemctl", "journalctl", "apt-get", "apt", "ufw", "smartctl", "lsblk", "usermod", "shutdown", "systemd-run"):
        w("/usr/bin/" + b, "")
    w("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
                     "alice:x:1000:1000:Alice,,,:/home/alice:/bin/bash\ndeploy:x:1001:1001:CI deploy:/home/deploy:/bin/bash\n"
                     "backup:x:1002:1002::/home/backup:/usr/sbin/nologin\n")
    w("/etc/shadow", "root:$y$j9T$abc:19000:0:99999:7:::\nalice:$y$j9T$def:19000:0:99999:7:::\ndeploy:!$y$j9T$ghi:19000:0:99999:7::1:\nbackup:*:19000:0:99999:7:::\n")
    w("/etc/group", "root:x:0:\nsudo:x:27:alice\ndocker:x:999:alice,deploy\n")
    w("/home/alice/.ssh/authorized_keys", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHk5bQ1Bz3YJ2Jk2Q6oX9oQdV4Yp0bm0n1rFZ3k4l2x9 alice@laptop\n")
    w("/etc/ssh/sshd_config", "# test\nPort 2222\nPermitRootLogin no\n")
    w("/etc/crontab", "SHELL=/bin/sh\n17 * * * * root cd / && run-parts --report /etc/cron.hourly\n")
    w("/etc/cron.d/certbot", "0 */12 * * * root test -x /usr/bin/certbot && certbot -q renew\n")
    w("/var/spool/cron/crontabs/alice", "# m h dom mon dow command\n*/5 * * * * /home/alice/bin/sync.sh\n30 2 * * 0 /home/alice/bin/weekly-report.sh\n")
    w("/etc/cron.daily/logrotate", "")
    w("/etc/cron.daily/apt-compat", "")
    w("/var/run/reboot-required", "")
    w("/var/run/reboot-required.pkgs", "linux-image-amd64\n")


def fake_run(argv, timeout=60, input=None, env=None):
    CALLS.append(list(argv))
    a = list(argv)
    j = json.dumps
    if a[:2] == ["systemctl", "list-units"]:
        return 0, j(UNITS), ""
    if a[:2] == ["systemctl", "list-unit-files"]:
        return 0, j(FILES), ""
    if a[:2] == ["systemctl", "list-timers"]:
        return 0, j([{"unit": "apt-daily.timer", "activates": "apt-daily.service", "next": 1796900000000000, "last": 1796850000000000},
                     {"unit": "certbot.timer", "activates": "certbot.service", "next": 1796890000000000, "last": None}]), ""
    if a[:2] == ["systemctl", "show"]:
        u = a[2]
        return 0, "Id={0}\nDescription=demo unit {0}\nLoadState=loaded\nActiveState={1}\nSubState={2}\nUnitFileState=enabled\nMainPID=1234\n" \
                  "ActiveEnterTimestamp=Wed 2026-12-09 10:00:00 UTC\nMemoryCurrent=52428800\nCPUUsageNSec=4200000000\nNRestarts=3\nResult={3}\n" \
                  "Restart=on-failure\nFragmentPath=/lib/systemd/system/{0}\n".format(
                      u, "failed" if "nginx" in u else "active", "failed" if "nginx" in u else "running", "exit-code" if "nginx" in u else "success"), ""
    if a[:1] == ["journalctl"]:
        return 0, "2026-12-09T10:00:01+0000 web nginx[812]: nginx: [emerg] bind() to 0.0.0.0:80 failed (98: Address already in use)\n" \
                  "2026-12-09T10:00:01+0000 web systemd[1]: nginx.service: Failed with result 'exit-code'.\n", ""
    if a[:2] == ["systemctl", "is-active"]:
        return 0, "active\n", ""
    if a[:1] == ["systemctl"]:
        return 0, "", ""
    if a[:2] == ["apt", "list"]:
        return 0, APT, ""
    if a[:2] == ["ufw", "status"]:
        return 0, UFW, ""
    if a[:1] == ["ufw"]:
        return 0, "Rule added\n", ""
    if a[:1] == ["lsblk"]:
        return 0, j(LSBLK), ""
    if a[:1] == ["smartctl"]:
        return (0, j(SMART[a[-1]]), "") if a[-1] in SMART else (2, "", "no such device")
    if a[:1] in (["usermod"], ["systemd-run"], ["shutdown"]):
        return 0, "", ""
    return 127, "", a[0] + ": not available in the fake host"
