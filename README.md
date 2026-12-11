# Didban ServerMon

**Self-hosted monitoring, security auditing and AI-assisted operations for Linux servers — one dashboard for all your servers, fully usable offline.**

[![CI](https://github.com/rezawojdani/didban-servermon/actions/workflows/ci.yml/badge.svg)](https://github.com/rezawojdani/didban-servermon/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Platform](https://img.shields.io/badge/platform-Linux%20amd64-informational)
![Python](https://img.shields.io/badge/python-3.10%2B-informational)

**English** · [فارسی (راهنمای کامل)](docs/GUIDE-FA.md)

*Didban* (دیدبان) is Persian for "watchman".

![All servers at a glance](docs/screenshot-fleet.png)

<details><summary>More: the Problems list (details open right under the entry)</summary>

![Problems](docs/screenshot-problems.png)
</details>

## Features

| | |
|---|---|
| **All servers at a glance** | One tab per server on top. **All servers** shows a card per server (status, CPU / RAM / disk / GPU with a 1-hour mini chart, problems, containers), worst first, plus a short *Needs attention* list |
| **Overview** | Per server: CPU, memory, disks, temperatures, network, processes, GPUs. Live and historical, with a customizable layout |
| **Problems and bell** | One list for everything that needs attention, from every server: problems, alerts, SSH logins, security findings, Docker, hardware and server health. Repeated lines are grouped; harmless warnings are filtered out. Acknowledge, snooze or mute; details open right under the entry |
| **AI that shows its evidence** | *Analyze* gives a verdict first (**no action needed / action needed / unclear**) and must quote the log lines it relies on; quotes that are not in the logs are flagged and never acted on. *Fix with AI* applies safe catalog fixes, then verifies the result. Cancel button and a time limit per run. Claude, any OpenAI-compatible API, or a local Ollama |
| **Telegram bot** | One bot for all servers, with an interactive menu: status, problems, per-server details, restart containers, PNG charts (1h / 24h / 7d), silence a server for maintenance, per-person notification choices, daily summary |
| **Notification channels** | Telegram, **Mattermost** (incoming webhook) and a generic webhook, with a table that decides which kinds go where |
| **Login notifications** | Logins from a new IP or as root, and logins from outside trusted networks, reach Telegram. Routine logins stay quiet. Telegram buttons: **It was me** (trust the IP) and **Not me** (block the IP) |
| **Security audit** | Every command of every logged-in user (auditd), SSH/RDP sessions, brute-force detection, new listening ports, unusual traffic |
| **Docker** | Container health, restarts, OOM kills, crash loops and log errors; start / stop / restart |
| **System management** | Services, package updates, Linux users and SSH keys, firewall (ufw / firewalld), SMART disk health, cron and power, with re-authentication for risky actions and anti-lockout rules. There is deliberately no web terminal |
| **Multi-server** | One hub dashboard and any number of agents, joined with mutual TLS. Adding a server takes **one command**: the agent is downloaded from the hub itself. In the LAN the hub connects to the agent; for servers **behind NAT or in another network** the agent connects *out* to the hub and opens no port |
| **Backups** | inotify plus rsync versioned backups of chosen folders, file history and one-click restore |
| **Offline** | A single bundle contains the Docker engine, the container image, Python wheels and OS packages. Installation **downloads nothing** |
| **Access control** | Users and roles with fine-grained permissions, TOTP 2FA, a dashboard audit log, and export to JSON / Markdown / CSV |

## Install

Supported: Ubuntu 20.04+, Debian 11+ and RHEL-family (Rocky, Alma, Fedora) on **x86_64**. You need root access.

### Online (one command)

```bash
curl -fsSL https://raw.githubusercontent.com/rezawojdani/didban-servermon/main/get.sh | sudo bash
```

The installer:
1. Checks the system.
2. Asks a few questions: run mode (Docker, recommended; or systemd), folder, domain, port and admin account.
3. Installs Docker if it is missing.
4. Sets up HTTPS: Let's Encrypt if you give a domain, otherwise a self-signed certificate.
5. Opens the firewall port.
6. Finishes with a reachability check.

Then open `https://SERVER_IP:8443`.

To install from git instead:

```bash
git clone https://github.com/rezawojdani/didban-servermon.git && cd didban-servermon && sudo bash install.sh
```

### Offline (no internet on the server)

1. Download `didban-offline-<version>-x86_64.tar.gz` from [Releases](https://github.com/rezawojdani/didban-servermon/releases). Or build it yourself on any Linux machine with Docker and internet:

   ```bash
   sudo DEB_TARGETS="debian:12 debian:13 ubuntu:22.04 ubuntu:24.04" bash deploy/make-bundle.sh /root
   ```

2. Copy the bundle to the server, then run:

   ```bash
   tar xzf didban-offline-*.tar.gz && cd didban && sudo bash install.sh
   ```

The offline installer blocks every outgoing download on purpose, so nothing is fetched by accident. A hub installed from the bundle keeps it, and serves it to every server you add later.

### Upgrading

Run the same install command again. Settings, users and data are kept. Installations from the old name **ServerMon** are detected and migrated automatically.

## Add more servers (multi-node)

1. On the dashboard, go to **Servers → Add server**, enter a name and the dashboard's LAN address, then click **Create join command**.
2. Run the command on the new server:

   ```bash
   curl -fsSk --pinnedpubkey 'sha256//…' 'https://HUB:8443/api/public/agent/install.sh?t=…' | sudo bash
   ```

Choose the mode in the dialog:
- **Same network (LAN):** the hub connects to the agent on port 8444, opened only for the hub's IP.
- **Anywhere (Internet / NAT):** the agent connects *out* to the hub and keeps one encrypted connection; nothing listens on the agent's network. The hub needs an address the server can reach (public IP, domain or VPN). The same agent can also be installed from GitHub: `get.sh … --join URL --token T --fp F --outbound`.

How it works:
- The agent software, and the hub's container image if Docker is present, are downloaded **from the hub**. `--pinnedpubkey` makes curl accept only the hub's exact key.
- The token works once and expires after 1 hour.
- The agent then accepts connections only from the hub: mutual TLS with certificates from the hub's private CA, plus a per-agent secret.
- Pick a server in the tabs on top to see its pages; **All servers** shows the whole fleet. Problems and the bell cover all servers.
- **Updating agents:** the Servers list marks agents on an older version, and **Update** gives a one-line command that updates the agent and keeps it joined.

## First steps after installing

1. **Account → Enable 2FA**, then turn on **Settings → Security → Require 2FA for admins**.
2. **Settings → AI assistant**: pick a provider (Anthropic, OpenAI-compatible or Ollama) and a model.
   - *approve* mode (the default): every fix waits for your OK.
   - *auto* mode: only the low-risk actions you tick run automatically.
3. **Settings → Notifications**:
   - Telegram: create a bot with @BotFather, paste its token, send `/id` to the bot and paste the chat id. Send `/start` for the menu.
   - Mattermost (optional): Integrations → Incoming Webhooks → paste the URL.
   - The table **Channels per kind** decides what goes where (the Problems list always gets everything); the daily summary hour is set here too.
   - Login notifications: add your office or VPN networks as trusted, and optionally set quiet hours (for example `23-7`).

## Security model

- The dashboard is HTTPS-only. It uses HttpOnly, Secure, SameSite=Strict session cookies, CSRF checks, CSP and HSTS, login lockout, optional TOTP 2FA and an optional IP allow-list.
- The AI never gets a shell:
  - For diagnosis it may only run read-only commands from an allow-list.
  - Fixes come from a fixed catalog, and the program (not the model) assigns each fix its risk level.
  - High-risk fixes are never applied automatically.
  - Secrets are redacted before anything is sent to the AI.
- Risky system actions (updates, users, firewall, reboot) ask for your password again.
- Protected services (ssh, docker, didban, networking) can't be stopped.
- The firewall never closes the SSH or dashboard port.
- Locked out? On the server, run `sudo docker exec -it didban python -m app.cli --help`, or in systemd mode `cd /opt/didban && sudo ./venv/bin/python -m app.cli --help`.

## Commands

```bash
sudo bash /opt/didban/check.sh          # health + port + reachability check
sudo bash /opt/didban/port.sh 9443      # change the dashboard port
sudo bash /opt/didban/ssl.sh example.com   # switch to a Let's Encrypt certificate
docker logs -f didban                   # logs (systemd mode: journalctl -u didban -f)
sudo bash /opt/didban/uninstall.sh [--purge]
```

## Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt "anthropic>=1.1"
for t in tests/t_*.py; do python "$t" || break; done
```

Tests run on Linux and Windows. No real host command is executed: the System tests use a fake host. The multi-node test starts a real hub and a real agent on localhost. See [tests/README.md](tests/README.md).

Stack: Python 3.10+, FastAPI / uvicorn, SQLite (WAL), psutil and cryptography. The frontend is vanilla JS with no build step and no CDN.

## About this project

Didban started as a tool I built for my own servers, and I share it in case it is useful to you too. It is tested
(automated tests run on every change), but it is a personal project without commercial support: if you run it in
production, please evaluate it for your environment first. Issues and suggestions are welcome.

## License

[MIT](LICENSE)
