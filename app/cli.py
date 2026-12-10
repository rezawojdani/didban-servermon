"""Recovery / admin CLI (run as root on the server):

  Docker mode:   docker exec -it didban python -m app.cli <command>   (then: docker restart didban)
  systemd mode:

  cd /opt/didban && sudo ./venv/bin/python -m app.cli list-users
  sudo ./venv/bin/python -m app.cli create-user NAME [--admin]
  sudo ./venv/bin/python -m app.cli reset-password NAME
  sudo ./venv/bin/python -m app.cli reset-2fa NAME
  sudo ./venv/bin/python -m app.cli unlock NAME
  sudo ./venv/bin/python -m app.cli clear-allowlist      (if you locked yourself out with Allowed networks)
Then: systemctl restart didban
"""
import getpass
import sys

from .auth import Auth, check_password_policy
from .core import Core
from .security import hash_password


def ask_pw():
    while True:
        p = getpass.getpass("New password: ")
        try:
            check_password_policy(p)
        except ValueError as e:
            print(e)
            continue
        if getpass.getpass("Repeat: ") == p:
            return p
        print("passwords differ")


def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return
    core = Core()
    auth = Auth(core)
    cmd, args = argv[0], argv[1:]
    if cmd == "list-users":
        for u in auth.list():
            print("{:<20} {:<6} disabled={} 2fa={} perms={}".format(u["username"], u["role"], u["disabled"], u["totp"], ",".join(u["perms"])))
    elif cmd == "create-user":
        print(auth.create(args[0], ask_pw(), "admin" if "--admin" in args else "user"))
    elif cmd in ("reset-password", "reset-2fa", "unlock"):
        u = auth.get(username=args[0])
        if not u:
            sys.exit("no such user")
        if cmd == "reset-password":
            core.db.execute("UPDATE users SET password_hash=?, failed=0, locked_until=0 WHERE id=?", (hash_password(ask_pw()), u["id"]))
        elif cmd == "reset-2fa":
            core.db.execute("UPDATE users SET totp_secret=NULL WHERE id=?", (u["id"],))
        else:
            core.db.execute("UPDATE users SET failed=0, locked_until=0, disabled=0 WHERE id=?", (u["id"],))
        auth.kill_sessions(u["id"])
        print("done")
    elif cmd == "clear-allowlist":
        core.update_settings({"security": {"allowed_networks": []}})
        print("allowed_networks cleared")
    else:
        print(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
