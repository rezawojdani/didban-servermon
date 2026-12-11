#!/usr/bin/env bash
# Didban installer — Debian/Ubuntu and RHEL/Rocky/Alma/CentOS/Fedora
# Usage:  sudo bash install.sh
# Optional env (skip the questions):
#   SM_MODE=docker|systemd   SM_DIR=/path   SM_PORT=8443   SM_USER=admin SM_PASS=...
#   SM_DOMAIN=mon.example.com  SM_EMAIL=you@example.com   -> free Let's Encrypt HTTPS certificate (auto-renew)
#   SM_TTY_AUDIT=1  PIP_INDEX_URL=<pypi mirror>  SM_PY_IMAGE=<python base image, e.g. a registry mirror>
#   SM_YES=1 (no "continue?" question)   SM_FORCE=1 (install even if the system check fails)
# Steps: system check → questions (run mode, folder, domain, port, admin) → Docker → host packages
#        → app → HTTPS → auditd → start → port check
#
# Add this server to another Didban dashboard (multi-node "agent", no own dashboard):
#   sudo bash install.sh --join https://HUB:PORT --token TOKEN --fp FINGERPRINT [--outbound]
#   --outbound: this server connects OUT to the hub (behind NAT / another network); no port is opened here
#   (copy the exact command from the hub: Servers → Add server)
set -euo pipefail

JOIN_URL=""; JOIN_TOKEN=""; JOIN_FP=""; OUTBOUND=0
while [ $# -gt 0 ]; do
  case "$1" in
    --join) JOIN_URL=${2:-}; shift 2;;
    --token) JOIN_TOKEN=${2:-}; shift 2;;
    --fp) JOIN_FP=${2:-}; shift 2;;
    --outbound) OUTBOUND=1; shift;;
    -h|--help) sed -n '2,16p' "$0"; exit 0;;
    *) echo "unknown option: $1"; exit 1;;
  esac
done
AGENT=0
if [ -n "$JOIN_URL" ]; then
  [ -n "$JOIN_TOKEN" ] && [ -n "$JOIN_FP" ] || { echo "--join needs --token and --fp too (copy the command from the hub)"; exit 1; }
  case "$JOIN_URL" in https://*) ;; *) echo "--join must be the hub's https:// address"; exit 1;; esac
  AGENT=1
fi

SRC="$(cd "$(dirname "$0")" && pwd)"
USER_PWD="${DIDBAN_CALLER_PWD:-$PWD}"       # the folder the user ran the command in (get.sh runs us from a temp folder)
LOC=/etc/default/didban          # remembers mode + folders (read by all helper scripts)
TTY_AUDIT="${SM_TTY_AUDIT:-1}"
DOMAIN="${SM_DOMAIN:-}"
EMAIL="${SM_EMAIL:-}"
c() { echo -e "\n\033[1;36m==> $*\033[0m"; }
[ "$(id -u)" -eq 0 ] || { echo "Run as root: sudo bash install.sh"; exit 1; }
ARCH=$(uname -m)

# ---------- offline bundle? (made with deploy/make-bundle.sh — no internet needed) ----------
OFFLINE=0
[ -d "$SRC/offline" ] && OFFLINE=1
case "${SM_OFFLINE:-}" in 0) OFFLINE=0;; 1) OFFLINE=1;; esac
if [ "$OFFLINE" = 1 ]; then
  BARCH=$(grep -oP "^arch=\K.*" "$SRC/offline/MANIFEST" 2>/dev/null || true)
  echo -e "\033[1;36m==> OFFLINE install from bundle $(grep -oP "^didban_version=\K.*" "$SRC/offline/MANIFEST" 2>/dev/null) ($BARCH)\033[0m"
  if [ -n "$BARCH" ] && [ "$BARCH" != "$ARCH" ]; then echo "This bundle is for $BARCH, but this server is $ARCH."; exit 1; fi
fi
export DIDBAN_OFFLINE=$OFFLINE
if [ "$OFFLINE" = 1 ]; then
  # guarantee: not a single byte from the internet. Any accidental HTTP(S) download (apt, pip, curl …) goes to a
  # dead local proxy and fails at once; local addresses still work (the final self-check talks to this server).
  export http_proxy=http://127.0.0.1:9 https_proxy=http://127.0.0.1:9 HTTP_PROXY=http://127.0.0.1:9 HTTPS_PROXY=http://127.0.0.1:9
  NOPX="127.0.0.1,localhost,::1,$(hostname -I 2>/dev/null | tr ' ' ',')$(hostname 2>/dev/null)"
  export no_proxy="$NOPX" NO_PROXY="$NOPX" PIP_NO_INDEX=1 PIP_DISABLE_PIP_VERSION_CHECK=1
fi

# ---------- 0. pre-install system check ----------
find "$SRC" -type f -name '*.sh' -exec sed -i 's/\r$//' {} + 2>/dev/null || true
if ! bash "$SRC/deploy/preflight.sh"; then
  [ "${SM_FORCE:-0}" = 1 ] || { echo "Aborted. (SM_FORCE=1 to install anyway)"; exit 1; }
fi
if [ -t 0 ] && [ "${SM_YES:-0}" != 1 ]; then
  read -rp "Continue with installation? [Y/n] " A
  case "${A:-y}" in [Yy]*) ;; *) echo "Cancelled."; exit 0;; esac
fi

# ---------- previous install ----------
PREV_CONF=""; PREV_DATA=""; PREV_HOME=""; PREV_MODE=""
if [ -f "$LOC" ]; then
  . "$LOC"
  PREV_HOME=${DIDBAN_HOME:-}; PREV_CONF=$(dirname "${DIDBAN_CONF:-/etc/didban/config.json}")
  PREV_DATA=${DIDBAN_DATA:-}; PREV_MODE=${DIDBAN_MODE:-systemd}
elif [ -f /etc/didban/config.json ]; then          # install from before these options existed
  PREV_HOME=/opt/didban; PREV_CONF=/etc/didban; PREV_DATA=/var/lib/didban; PREV_MODE=systemd
fi

# ---------- upgrade from "ServerMon" (the name before Didban): keep config + data, remove the old service ----------
LEGACY=0
if [ ! -f "$LOC" ] && { [ -f /etc/default/servermon ] || [ -f /etc/servermon/config.json ]; }; then
  LEGACY=1
  if [ -f /etc/default/servermon ]; then
    PREV_HOME=$(grep -oP '^SERVERMON_HOME=\K.*' /etc/default/servermon || echo /opt/servermon)
    PREV_CONF=$(dirname "$(grep -oP '^SERVERMON_CONF=\K.*' /etc/default/servermon || echo /etc/servermon/config.json)")
    PREV_DATA=$(grep -oP '^SERVERMON_DATA=\K.*' /etc/default/servermon || echo /var/lib/servermon)
    PREV_MODE=$(grep -oP '^SERVERMON_MODE=\K.*' /etc/default/servermon || echo systemd)
  else
    PREV_HOME=/opt/servermon; PREV_CONF=/etc/servermon; PREV_DATA=/var/lib/servermon; PREV_MODE=systemd
  fi
  [ "$PREV_HOME" = /opt/servermon ] && PREV_HOME=/opt/didban      # standard layout moves to the new standard paths
  echo -e "\033[1;36m==> Found ServerMon (old name) — upgrading it to Didban. Config, users and data are kept.\033[0m"
fi
legacy_cleanup() {   # called after the new config exists
  [ "$LEGACY" = 1 ] || return 0
  systemctl disable --now servermon >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/servermon.service; systemctl daemon-reload || true
  if command -v docker >/dev/null 2>&1; then
    docker rm -f servermon >/dev/null 2>&1 || true
    docker rmi servermon:latest >/dev/null 2>&1 || true
  fi
  rm -f /etc/audit/rules.d/servermon.rules /etc/profile.d/servermon-history.sh /etc/sysctl.d/90-servermon.conf \
        /etc/letsencrypt/renewal-hooks/deploy/servermon.sh "$PREV_HOME/docker-compose.yml" /etc/default/servermon
  sed -i '/^# servermon-tty-audit$/,+1d' /etc/pam.d/sshd 2>/dev/null || true
  echo "old ServerMon service removed"
}

# ---------- run mode ----------
MODE=${SM_MODE:-}
if [ -z "$MODE" ] && [ -t 0 ]; then
  echo
  echo "How should Didban run?"
  echo "  1) Docker container   (recommended — Docker is installed automatically if missing)"
  echo "  2) systemd service    (directly on the host, Python virtualenv)"
  DEFM=1; [ "$PREV_MODE" = systemd ] && DEFM=2
  read -rp "Choose [$DEFM]: " A
  case "${A:-$DEFM}" in 2) MODE=systemd;; *) MODE=docker;; esac
fi
MODE=${MODE:-${PREV_MODE:-docker}}
case "$MODE" in docker|systemd) ;; *) echo "SM_MODE must be docker or systemd"; exit 1;; esac
echo "Run mode: $MODE"

# ---------- install location ----------
DEF_HOME=${PREV_HOME:-/opt/didban}
if [ -n "${SM_DIR:-}" ]; then
  CHOICE=$SM_DIR
elif [ -t 0 ]; then
  echo
  echo "Where should Didban be installed?"
  if [ -n "$PREV_HOME" ]; then echo "  1) $DEF_HOME   (current install — keeps everything where it is)"
  else echo "  1) $DEF_HOME   (recommended)"; fi
  echo "  2) another folder"
  read -rp "Choose [1]: " A
  case "${A:-1}" in
    2) read -rp "Folder path [$USER_PWD]: " CHOICE; CHOICE=${CHOICE:-$USER_PWD};;
    *) CHOICE=$DEF_HOME;;
  esac
else
  CHOICE=$DEF_HOME
fi
CHOICE=$(realpath -m "$CHOICE")
case "$CHOICE" in *" "*) echo "The install path must not contain spaces: $CHOICE"; exit 1;; esac
case "$CHOICE" in /|/etc|/usr|/bin|/var|/home|/root|/tmp|/mnt|/opt|/srv) echo "Refusing to install directly into $CHOICE — choose a sub-folder"; exit 1;; esac
if [ "$CHOICE" = /opt/didban ]; then
  APP=/opt/didban; CONF=/etc/didban; DATA=/var/lib/didban        # standard Linux layout
else
  APP=$CHOICE; CONF=$CHOICE/config; DATA=$CHOICE/data                     # everything inside one folder
fi
INPLACE=0; [ "$APP" = "$SRC" ] && INPLACE=1
mkdir -p "$APP"
if [ "$MODE" = systemd ] && findmnt -no OPTIONS --target "$APP" 2>/dev/null | grep -qw noexec; then
  echo "The disk of $APP is mounted with 'noexec' (programs can't run from it). Choose another folder or use Docker mode."
  exit 1
fi
echo "Install folder: $APP   (config: $CONF, data: $DATA)"

# moving an existing install to a new folder: bring config + database along
if [ -n "$PREV_CONF" ] && [ -f "$PREV_CONF/config.json" ] && [ "$PREV_CONF" != "$CONF" ]; then
  echo "Moving existing config and data: $PREV_CONF → $CONF, $PREV_DATA → $DATA"
  for u in didban servermon; do systemctl stop $u 2>/dev/null || true; command -v docker >/dev/null && docker stop $u >/dev/null 2>&1 || true; done
  mkdir -p "$CONF" "$DATA"
  cp -a "$PREV_CONF/." "$CONF/"
  [ -d "$PREV_DATA" ] && cp -a "$PREV_DATA/." "$DATA/"
  sed -i "s#$PREV_CONF/#$CONF/#g; s#$PREV_DATA/#$DATA/#g" "$CONF/config.json"
  echo "(old copies kept in $PREV_CONF and $PREV_DATA — delete them when everything works)"
fi

# ---------- agent (multi-node) or dashboard? ----------
if [ "$AGENT" = 0 ] && [ -f "$CONF/config.json" ] && grep -q '"mode": *"agent"' "$CONF/config.json"; then
  AGENT=1; echo "This server is a Didban agent (managed by a hub) — updating it."
fi
if [ -n "$JOIN_URL" ] && [ -f "$CONF/config.json" ] && grep -q '"password_hash": *"[^"]' "$CONF/config.json" && ! grep -q '"mode": *"agent"' "$CONF/config.json"; then
  echo "WARNING: this server has its own Didban dashboard. Joining a hub turns it into an agent (no own dashboard; its data stays)."
  if [ -t 0 ]; then read -rp "Convert this dashboard into an agent? [y/N] " A; case "${A:-n}" in [Yy]*) ;; *) echo "Cancelled."; exit 0;; esac
  else [ "${SM_FORCE:-0}" = 1 ] || { echo "Set SM_FORCE=1 to convert without asking."; exit 1; }; fi
fi
if [ "$AGENT" = 1 ]; then DOMAIN=""; ASKED_DOMAIN=1; PORT_LABEL="Agent port (only the hub connects to it)"; fi

# ---------- domain (HTTPS) ----------
if [ "$AGENT" = 0 ] && [ -z "$DOMAIN" ] && [ ! -f "$CONF/config.json" ] && [ -t 0 ] && [ "$OFFLINE" = 0 ]; then
  echo
  echo "HTTPS: enter a domain that points to this server's IP for a free Let's Encrypt certificate"
  read -rp "Domain (empty = self-signed certificate): " DOMAIN
  [ -z "$DOMAIN" ] || read -rp "Email for Let's Encrypt expiry notices (optional): " EMAIL
  ASKED_DOMAIN=1
fi

# ---------- dashboard port: ask, and make sure nothing else (service or docker container) uses it ----------
# shellcheck source=deploy/portlib.sh
. "$SRC/deploy/portlib.sh"
OLD_PORT=""
[ -f "$CONF/config.json" ] && OLD_PORT=$(grep -oP '"port":\s*\K[0-9]+' "$CONF/config.json" || true)
echo
DEF_PORT=8443; [ "$AGENT" = 1 ] && DEF_PORT=8444
choose_port "${SM_PORT:-${OLD_PORT:-$DEF_PORT}}"
PORT=$CHOSEN_PORT
echo "${PORT_LABEL:-Dashboard port}: $PORT"

# ---------- 1. Docker ----------
if [ "$MODE" = docker ]; then
  c "1/9 Docker"
  if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1 && \
     { docker compose version >/dev/null 2>&1 || command -v docker-compose >/dev/null 2>&1; }; then
    echo "Docker already installed: $(docker --version)"
  elif [ "$OFFLINE" = 1 ]; then
    if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1 && [ -f "$SRC/offline/docker/docker-compose" ]; then
      mkdir -p /usr/local/lib/docker/cli-plugins
      install -m 755 "$SRC/offline/docker/docker-compose" /usr/local/lib/docker/cli-plugins/docker-compose
    else
      bash "$SRC/deploy/docker-static-install.sh" "$SRC/offline/docker" || {
        echo "Docker could not be installed offline. Install Docker on this server, or use: SM_MODE=systemd sudo -E bash install.sh"; exit 1; }
    fi
  else
    bash "$SRC/deploy/docker-install.sh" || { echo "Docker is required for Docker mode (or run with SM_MODE=systemd)"; exit 1; }
  fi
  if docker compose version >/dev/null 2>&1; then COMPOSE=(docker compose); else COMPOSE=(docker-compose); fi
else
  c "1/9 Docker: not needed (systemd mode)"
fi

# ---------- 2. host packages ----------
c "2/9 Host packages"
if [ "$OFFLINE" = 1 ]; then
  . /etc/os-release
  DEBDIR="$SRC/offline/debs/${ID}-${VERSION_CODENAME:-}"
  if command -v dpkg >/dev/null && ls "$DEBDIR"/*.deb >/dev/null 2>&1; then
    NEED=()
    for f in "$DEBDIR"/*.deb; do
      pk=$(dpkg-deb -f "$f" Package 2>/dev/null) || continue
      dpkg -s "$pk" >/dev/null 2>&1 || NEED+=("$f")
    done
    if [ ${#NEED[@]} -gt 0 ]; then
      echo "installing ${#NEED[@]} package(s) from the offline bundle (${ID} ${VERSION_CODENAME:-})"
      export DEBIAN_FRONTEND=noninteractive
      apt-get install -y --no-download "${NEED[@]}" 2>/dev/null || { dpkg -i "${NEED[@]}" || true; apt-get install -f -y --no-download || true; }
    else
      echo "all bundled host packages are already installed"
    fi
  else
    echo "no offline packages for ${ID} ${VERSION_CODENAME:-} in this bundle — using what is already installed"
  fi
  for t in auditctl:"user command logging (falls back to shell history)" rsync:"backups" inotifywait:"instant backups (scheduled backups still work)" \
           sensors:"extra temperature sensors" smartctl:"disk health (SMART)" openssl:"self-signed certificate (the Docker image is used instead)"; do
    command -v "${t%%:*}" >/dev/null || echo "  ! ${t%%:*} not installed → affects: ${t#*:}"
  done
elif command -v apt-get >/dev/null; then
  export DEBIAN_FRONTEND=noninteractive
  PM=apt-get
  apt-get update -y
  PKGS="python3 auditd inotify-tools rsync lm-sensors smartmontools iproute2 openssl tar curl certbot"
  [ "$MODE" = systemd ] && PKGS="$PKGS python3-venv python3-pip"
  apt-get install -y $PKGS
elif command -v dnf >/dev/null || command -v yum >/dev/null; then
  PM=$(command -v dnf || command -v yum)
  $PM install -y epel-release 2>/dev/null || true
  $PM install -y python3 python3-pip audit inotify-tools rsync lm_sensors smartmontools iproute openssl tar curl
  $PM install -y certbot 2>/dev/null || true
else
  echo "Unsupported distro: install python3, auditd, inotify-tools, rsync, lm-sensors manually"; exit 1
fi

# ---------- 3. application files ----------
c "3/9 Application in $APP"
mkdir -p "$APP" "$CONF" "$DATA"
if [ "$INPLACE" = 1 ]; then
  echo "installing in place (this folder is used directly)"
else
  rm -rf "$APP/app" "$APP/deploy"
  # the whole installer is kept: a hub serves it to new servers (Servers → Add server), and updates run from here
  for f in app deploy install.sh uninstall.sh requirements.txt Dockerfile .dockerignore LICENSE README.md; do
    [ -e "$SRC/$f" ] && cp -a "$SRC/$f" "$APP/"
  done
  if [ "$OFFLINE" = 1 ] && [ -d "$SRC/offline" ] && [ "$AGENT" = 0 ]; then
    echo "keeping the offline bundle in $APP/offline (new servers can be added from this dashboard without internet)"
    rm -rf "$APP/offline"; cp -a "$SRC/offline" "$APP/"
  fi
  find "$APP/app" -name '__pycache__' -prune -exec rm -rf {} + 2>/dev/null || true
fi
find "$APP/app" -type f -name '*.py' -exec sed -i 's/\r$//' {} +
for f in portlib.sh port.sh check.sh ssl.sh; do install -m 755 "$SRC/deploy/$f" "$APP/$f"; sed -i 's/\r$//' "$APP/$f"; done
cat > "$LOC" <<EOF
# written by Didban install.sh
DIDBAN_MODE=$MODE
DIDBAN_HOME=$APP
DIDBAN_CONF=$CONF/config.json
DIDBAN_DATA=$DATA
DIDBAN_INPLACE=$INPLACE
DIDBAN_OFFLINE=$OFFLINE
EOF
chmod 700 "$DATA" "$CONF"

if [ "$MODE" = systemd ]; then
  command -v python3 >/dev/null || { echo "python3 is required for systemd mode (or use Docker mode)"; exit 1; }
  python3 -m venv "$APP/venv" || { echo "python3-venv is missing (apt-get install python3-venv) — or use Docker mode"; exit 1; }
  PIPOPT=(-q)
  [ "$OFFLINE" = 1 ] && PIPOPT=(-q --no-index --find-links "$SRC/offline/wheels")
  [ "$OFFLINE" = 1 ] || "$APP/venv/bin/pip" install --upgrade pip -q || true
  "$APP/venv/bin/pip" install "${PIPOPT[@]}" -r "$APP/requirements.txt" || {
    echo "Python packages could not be installed${OFFLINE:+ from the bundle (Python $(python3 -V 2>&1) not covered?)} — use Docker mode"; exit 1; }
  if "$APP/venv/bin/python" -c 'import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)'; then
    "$APP/venv/bin/pip" install "${PIPOPT[@]}" "anthropic>=1.1" || echo "WARNING: could not install anthropic SDK (Claude disabled; OpenAI-compatible / Ollama still work)"
  else
    echo "WARNING: Python < 3.10 — Claude SDK disabled (OpenAI-compatible / Ollama still work)"
  fi
  PYCMD=("$APP/venv/bin/python")
else
  # Docker image: load it from the offline bundle, or build it
  IMG="$SRC/offline/images/didban-image-$ARCH.tar.gz"
  if [ -n "${SM_IMAGE_TAR:-}" ] && [ -f "$SM_IMAGE_TAR" ]; then
    echo "loading the Docker image received from the hub…"
    docker load -i "$SM_IMAGE_TAR" || { echo "docker load failed"; exit 1; }
  elif [ "$OFFLINE" = 1 ] && [ -f "$IMG" ]; then
    echo "loading Docker image from the bundle…"
    gunzip -c "$IMG" | docker load || { echo "docker load failed"; exit 1; }
  elif [ "$OFFLINE" = 1 ]; then
    echo "This offline bundle has no Docker image for $ARCH — it would have to be built from the internet. Use SM_MODE=systemd, or a complete bundle."
    exit 1
  else
    if [ -z "${PIP_INDEX_URL:-}" ]; then
      for f in /etc/pip.conf /root/.config/pip/pip.conf /root/.pip/pip.conf; do
        [ -f "$f" ] && PIP_INDEX_URL=$(grep -oP '^\s*index-url\s*=\s*\K\S+' "$f" | head -1) && [ -n "$PIP_INDEX_URL" ] && { echo "using pip mirror from $f: $PIP_INDEX_URL"; break; }
      done
    fi
    BUILD_ARGS=(--network host --build-arg "PIP_INDEX_URL=${PIP_INDEX_URL:-}")     # host network: same DNS/proxy/mirrors as the host
    [ -n "${SM_PY_IMAGE:-}" ] && BUILD_ARGS+=(--build-arg "PY_IMAGE=$SM_PY_IMAGE")
    if ! docker build "${BUILD_ARGS[@]}" -t didban:latest "$APP"; then
      echo
      echo "Docker build failed. If Docker Hub (python image) or pypi.org is blocked, use mirrors, e.g.:"
      echo "  SM_PY_IMAGE=<registry-mirror>/python:3.12-slim PIP_INDEX_URL=https://<pypi-mirror>/simple sudo -E bash install.sh"
      echo "  or an offline bundle (deploy/make-bundle.sh), or install without Docker: SM_MODE=systemd sudo -E bash install.sh"
      exit 1
    fi
  fi
  # small config helpers need Python: the host's python3 if present, otherwise the image
  if command -v python3 >/dev/null; then PYCMD=(python3)
  else PYCMD=(docker run --rm -i --network none -v "$CONF:$CONF" -w /srv/didban didban:latest python); fi
fi
# ---------- 4. config + admin account ----------
c "4/9 Configuration"
setcfg() {  # setcfg key value  (edit config.json safely)
  "${PYCMD[@]}" - "$CONF/config.json" "$1" "$2" <<'PY'
import json, sys
p, k, v = sys.argv[1:4]
d = json.load(open(p))
d[k] = int(v) if v.isdigit() else v
json.dump(d, open(p, "w"), indent=2)
PY
}
if [ "$AGENT" = 1 ] && [ -n "$JOIN_URL" ]; then
  # agent: no admin account; the app joins the hub on first start (token + pinned hub certificate)
  "${PYCMD[@]}" - "$CONF/config.json" "$PORT" "$DATA/didban.db" "$JOIN_URL" "$JOIN_TOKEN" "$JOIN_FP" "$OUTBOUND" <<'PY'
import json, os, sys
p, port, db, hub, tok, fp, outbound = sys.argv[1:8]
d = json.load(open(p)) if os.path.exists(p) else {}
d.update(mode="agent", host="0.0.0.0", port=int(port), db_path=d.get("db_path") or db,
         join={"hub": hub.rstrip("/"), "token": tok, "fp": fp, "outbound": outbound == "1"})
json.dump(d, open(p, "w"), indent=2)
PY
  chmod 600 "$CONF/config.json"
  rm -rf "$CONF/pki/agent"                  # (re)join with fresh keys
  echo "agent config written: joins $JOIN_URL on first start"
elif [ "$AGENT" = 1 ]; then
  echo "keeping existing agent config"
  setcfg port "$PORT"
elif [ ! -f "$CONF/config.json" ]; then
  USERNAME="${SM_USER:-}"
  [ -n "$USERNAME" ] || read -rp "Admin username [admin]: " USERNAME
  USERNAME="${USERNAME:-admin}"
  PASS="${SM_PASS:-}"
  while true; do
    [ -n "$PASS" ] || { read -rsp "Admin password (min 10 chars, upper+lower+digit): " PASS; echo; }
    if ERR=$(cd "$APP" && printf '%s' "$PASS" | "${PYCMD[@]}" -c 'import sys; from app.auth import check_password_policy as c; c(sys.stdin.read())' 2>&1); then break; fi
    echo "${ERR##*: }"; PASS=""
  done
  HASH=$(cd "$APP" && printf '%s\n' "$PASS" | "${PYCMD[@]}" -m app.security)
  cat > "$CONF/config.json" <<EOF
{
  "host": "0.0.0.0",
  "port": $PORT,
  "db_path": "$DATA/didban.db",
  "username": "$USERNAME",
  "password_hash": "$HASH",
  "tls_cert": "",
  "tls_key": ""
}
EOF
  chmod 600 "$CONF/config.json"
else
  echo "keeping existing $CONF/config.json"
  setcfg port "$PORT"
fi

# ---------- 5. HTTPS: domain -> Let's Encrypt (auto-renew), no domain / failure -> self-signed ----------
c "5/9 HTTPS certificate"
CUR_DOMAIN=$(grep -oP '"domain":\s*"\K[^"]*' "$CONF/config.json" || true)
if [ "$AGENT" = 1 ]; then
  echo "agent: uses a certificate issued by the hub's private CA (mutual TLS) — nothing to do here"
elif [ -z "$DOMAIN" ] && [ -z "$CUR_DOMAIN" ] && [ -z "${SM_DOMAIN+x}" ] && [ -t 0 ] && [ "${ASKED_DOMAIN:-0}" = 0 ] && [ "$OFFLINE" = 0 ]; then
  echo "HTTPS: enter a domain that points to this server's IP for a free Let's Encrypt certificate"
  read -rp "Domain (empty = self-signed certificate): " DOMAIN
  [ -z "$DOMAIN" ] || read -rp "Email for Let's Encrypt expiry notices (optional): " EMAIL
fi
if [ "$OFFLINE" = 1 ] && [ -n "${DOMAIN:-$CUR_DOMAIN}" ] && [ "$AGENT" = 0 ]; then
  echo "offline install: Let's Encrypt needs the internet — keeping the current certificate (or a self-signed one)"
  bash "$APP/ssl.sh" || true                       # no domain: keeps a valid configured certificate, else self-signed
else
  [ "$AGENT" = 1 ] || bash "$APP/ssl.sh" "${DOMAIN:-$CUR_DOMAIN}" "$EMAIL" || true
fi

# ---------- 6. auditd: log every command of logged-in users (runs on the host in both modes) ----------
c "6/9 auditd rules (user command logging)"
ARCH=$(uname -m)
mkdir -p /etc/audit/rules.d
{
  echo "## Didban: every program executed by a logged-in user (auid set by pam_loginuid on ssh/console/rdp login)"
  echo "-a always,exit -F arch=b64 -S execve -F auid!=4294967295 -k didban_exec"
  if [ "$ARCH" = "x86_64" ]; then
    echo "-a always,exit -F arch=b32 -S execve -F auid!=4294967295 -k didban_exec"
  fi
} > /etc/audit/rules.d/didban.rules
AUDCONF=/etc/audit/auditd.conf
if [ -f "$AUDCONF" ]; then
  sed -i -E 's/^\s*log_format\s*=.*/log_format = ENRICHED/; s/^\s*max_log_file\s*=.*/max_log_file = 50/; s/^\s*num_logs\s*=.*/num_logs = 10/; s/^\s*max_log_file_action\s*=.*/max_log_file_action = ROTATE/' "$AUDCONF"
fi
systemctl enable auditd >/dev/null 2>&1 || true
service auditd restart 2>/dev/null || systemctl restart auditd 2>/dev/null || true
augenrules --load >/dev/null 2>&1 || auditctl -R /etc/audit/rules.d/didban.rules >/dev/null 2>&1 || true
if auditctl -l 2>/dev/null | grep -q didban_exec; then
  echo "auditd OK: rules loaded"
  rm -f /etc/profile.d/didban-history.sh
else
  echo "WARNING: auditd not usable (container VPS?). Installing shell-history fallback."
  install -m 644 "$SRC/deploy/didban-history.sh" /etc/profile.d/didban-history.sh
  sed -i 's/\r$//' /etc/profile.d/didban-history.sh
fi
# keystroke logging (pam_tty_audit) for SSH sessions — "optional" so it can never block logins
if [ "$TTY_AUDIT" = "1" ] && [ -f /etc/pam.d/sshd ]; then
  if ls /lib*/security/pam_tty_audit.so /usr/lib*/security/pam_tty_audit.so /lib/*/security/pam_tty_audit.so /usr/lib/*/security/pam_tty_audit.so >/dev/null 2>&1; then
    grep -q pam_tty_audit /etc/pam.d/sshd || printf '# didban-tty-audit\nsession optional pam_tty_audit.so enable=*\n' >> /etc/pam.d/sshd
    echo "pam_tty_audit enabled for sshd (keystrokes; passwords are NOT logged)"
  fi
fi

# ---------- 7. journald persistent + kernel limits + sensors + backup folder ----------
c "7/9 journald, inotify limits, sensors, backup folder"
mkdir -p /var/log/journal
systemd-tmpfiles --create --prefix /var/log/journal >/dev/null 2>&1 || true
systemctl restart systemd-journald || true
echo "fs.inotify.max_user_watches=524288" > /etc/sysctl.d/90-didban.conf
sysctl -p /etc/sysctl.d/90-didban.conf >/dev/null || true
command -v sensors-detect >/dev/null && (sensors-detect --auto >/dev/null 2>&1 || true)
mkdir -p /var/backups/didban && chmod 700 /var/backups/didban

legacy_cleanup
# ---------- 8. start ----------
if [ "$AGENT" = 1 ]; then
  HUB_HOST=$(grep -oP '"hub":\s*"https://\K[^/:"]+' "$CONF/config.json" || true)
  HUB_IP=$(getent ahostsv4 "$HUB_HOST" 2>/dev/null | awk 'NR==1{print $1}' || true)
  [ -n "$OLD_PORT" ] && [ "$OLD_PORT" != "$PORT" ] && close_firewall "$OLD_PORT"
  if grep -q '"outbound": *true' "$CONF/config.json"; then
    echo "outbound agent: connects to the hub itself — no port opened on this server"
  else
    open_firewall_from "$PORT" "${HUB_IP:-}"     # agent port: only the hub's IP (if a firewall is active)
  fi
else
  open_firewall "$PORT"
  [ -n "$OLD_PORT" ] && [ "$OLD_PORT" != "$PORT" ] && close_firewall "$OLD_PORT"
fi
if [ "$MODE" = docker ]; then
  c "8/9 Starting the Docker container"
  # switching from systemd mode: stop the old service
  if systemctl list-unit-files didban.service >/dev/null 2>&1 && [ -f /etc/systemd/system/didban.service ]; then
    systemctl disable --now didban >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/didban.service; systemctl daemon-reload
  fi
  mkdir -p /etc/letsencrypt
  TZNAME=$(timedatectl show -p Timezone --value 2>/dev/null || cat /etc/timezone 2>/dev/null || echo UTC)
  sed -e "s#@CONF@#$CONF#g" -e "s#@DATA@#$DATA#g" -e "s#@TZ@#$TZNAME#g" -e "s#@PIP_INDEX_URL@#${PIP_INDEX_URL:-}#g" \
    "$SRC/deploy/docker-compose.template.yml" > "$APP/docker-compose.yml"
  UPARGS=(up -d --force-recreate); [ "$OFFLINE" = 1 ] || [ -n "${SM_IMAGE_TAR:-}" ] && UPARGS+=(--no-build)   # never build/pull offline
  (cd "$APP" && "${COMPOSE[@]}" "${UPARGS[@]}")
else
  c "8/9 systemd service"
  if command -v docker >/dev/null && docker ps -a --format '{{.Names}}' | grep -qx didban; then
    docker rm -f didban >/dev/null 2>&1 || true            # switching from Docker mode
  fi
  # RequiresMountsFor: wait for the disk (e.g. /mnt/…) to be mounted at boot before starting
  sed -e 's/\r$//' -e "s#/etc/didban/config.json#$CONF/config.json#g" -e "s#/opt/didban#$APP#g" \
    -e "/^\[Unit\]/a RequiresMountsFor=$APP $CONF $DATA" \
    "$SRC/deploy/didban.service" > /etc/systemd/system/didban.service
  chmod 644 /etc/systemd/system/didban.service
  systemctl daemon-reload
  systemctl enable didban >/dev/null
  systemctl restart didban
fi

# ---------- 9. verify: running, port listening, HTTPS answers, reachable from outside ----------
if [ "$AGENT" = 1 ]; then
  c "9/9 Joining the hub"
  if [ "$MODE" = docker ]; then LOGCMD=(docker logs didban); else LOGCMD=(journalctl -u didban --no-pager -n 200); fi
  OK=0
  for _ in $(seq 1 45); do
    if [ -f "$CONF/pki/agent/agent.crt" ] && ss -ltnH "sport = :$PORT" | grep -q .; then OK=1; break; fi
    sleep 2
  done
  if [ "$OK" = 1 ]; then
    echo -e "\033[1;32m✔ Joined the hub. This server now appears in the hub's server list (Servers).\033[0m"
    echo "  Agent port $PORT accepts only the hub's certificate (mutual TLS)."
  else
    echo -e "\033[1;31m✘ Not joined yet. Last log lines:\033[0m"
    "${LOGCMD[@]}" 2>&1 | grep -iE "join|enroll|hub|error" | tail -n 8 || true
    echo "  Typical causes: hub not reachable from here (firewall), token expired (valid 1 hour), wrong --fp."
    echo "  Fix it and run the join command again (create a new one on the hub)."
  fi
  echo " Mode: $MODE (agent)   Installed in: $APP   config: $CONF   data: $DATA"
  exit 0
fi
c "9/9 Checking the dashboard port"
bash "$APP/check.sh" || true

if [ "$MODE" = docker ]; then
  RECOVER="docker exec -it didban python -m app.cli --help"
  LOGS="docker logs -f didban"
else
  RECOVER="cd $APP && sudo ./venv/bin/python -m app.cli --help"
  LOGS="journalctl -u didban -f"
fi
echo " Next: Settings → AI (API key), Alerts → Telegram, Account → enable 2FA"
echo " Re-check any time: sudo bash $APP/check.sh   ·   change port: sudo bash $APP/port.sh <port>"
echo " Mode: $MODE   Installed in: $APP   config: $CONF   data: $DATA"
echo " Logs: $LOGS    Recovery: $RECOVER"
