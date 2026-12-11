#!/usr/bin/env bash
# Didban pre-install check: OS, Python, RAM, disk, systemd, auditd support, internet, used ports, Docker.
#   bash deploy/preflight.sh            (install.sh runs it automatically)
# Exit code: 0 = ok / warnings only, 1 = blocking problem
set -uo pipefail

ERR=0; WARNS=0
ok()   { echo -e "  \033[1;32m✔\033[0m $*"; }
warn() { echo -e "  \033[1;33m!\033[0m $*"; WARNS=$((WARNS + 1)); }
bad()  { echo -e "  \033[1;31m✘\033[0m $*"; ERR=$((ERR + 1)); }
info() { echo -e "    $*"; }

echo -e "\n\033[1;36m==> System check\033[0m"

# --- root ---
[ "$(id -u)" -eq 0 ] && ok "running as root" || bad "must run as root (sudo bash install.sh)"

# --- OS ---
OS_ID=""; OS_VER=""; OS_NAME="unknown"
if [ -f /etc/os-release ]; then . /etc/os-release; OS_ID=${ID:-}; OS_VER=${VERSION_ID:-}; OS_NAME=${PRETTY_NAME:-$OS_ID}; fi
case "$OS_ID ${ID_LIKE:-}" in
  *debian*|*ubuntu*|*rhel*|*fedora*|*centos*|*rocky*|*almalinux*) ok "OS: $OS_NAME ($(uname -m))";;
  *) bad "unsupported OS: $OS_NAME — needs Debian/Ubuntu or RHEL-family";;
esac

# --- systemd ---
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null; then ok "systemd present"
else bad "systemd is not running (required for the service)"; fi

# --- virtualization (auditd does not work inside containers) ---
VIRT=$(systemd-detect-virt 2>/dev/null); VIRT=${VIRT:-unknown}     # prints "none" (exit 1) on bare metal
if systemd-detect-virt -c >/dev/null 2>&1; then
  warn "running inside a container ($VIRT): auditd command logging is not possible → shell-history fallback will be used"
else ok "virtualization: $VIRT (auditd supported)"; fi

# --- Python ---
if command -v python3 >/dev/null; then
  PYV=$(python3 -c 'import sys;print("%d.%d"%sys.version_info[:2])')
  if python3 -c 'import sys;sys.exit(0 if sys.version_info>=(3,10) else 1)'; then ok "Python $PYV (AI assistant supported)"
  elif python3 -c 'import sys;sys.exit(0 if sys.version_info>=(3,8) else 1)'; then warn "Python $PYV: works, but the AI assistant needs Python 3.10+ (it will be disabled)"
  else bad "Python $PYV is too old (needs 3.8+)"; fi
else ok "Python not installed yet (will be installed)"; fi

# --- RAM ---
MEM_T=$(awk '/MemTotal/{print int($2/1024)}' /proc/meminfo)
MEM_A=$(awk '/MemAvailable/{print int($2/1024)}' /proc/meminfo)
if [ "$MEM_A" -lt 200 ]; then bad "only ${MEM_A} MB RAM available (need ~200 MB)"
elif [ "$MEM_A" -lt 500 ]; then warn "RAM: ${MEM_A} MB available of ${MEM_T} MB (low, but Didban needs ~150 MB)"
else ok "RAM: ${MEM_A} MB available of ${MEM_T} MB"; fi

# --- disk ---
for d in / /var; do
  FREE=$(df -Pm "$d" | awk 'NR==2{print $4}')
  if [ "$FREE" -lt 1024 ]; then bad "disk $d: only ${FREE} MB free (need 1 GB+)"
  elif [ "$FREE" -lt 5120 ]; then warn "disk $d: ${FREE} MB free (backups need more space)"
  else ok "disk $d: $((FREE / 1024)) GB free"; fi
done

# --- package manager / internet ---
if command -v apt-get >/dev/null || command -v dnf >/dev/null || command -v yum >/dev/null; then ok "package manager found"
elif [ "${DIDBAN_OFFLINE:-0}" = 1 ]; then warn "no apt/dnf/yum (offline bundle: only already-installed tools are used)"
else bad "no apt/dnf/yum"; fi
net() {  # net URL  -> 0 if reachable
  if command -v curl >/dev/null; then curl -s -o /dev/null --max-time 8 "$1"
  else python3 -c "import urllib.request,sys;urllib.request.urlopen(sys.argv[1],timeout=8)" "$1" >/dev/null 2>&1; fi
}
if [ "${DIDBAN_OFFLINE:-0}" = 1 ]; then
  ok "offline bundle: no internet needed (Let's Encrypt, Claude/OpenAI and Telegram need internet later; local Ollama works offline)"
else
  if net https://pypi.org/simple/fastapi/ || [ -n "${PIP_INDEX_URL:-}" ]; then ok "Python packages reachable (pypi.org${PIP_INDEX_URL:+ / $PIP_INDEX_URL})"
  else bad "pypi.org is not reachable → set a mirror (PIP_INDEX_URL=https://<mirror>/simple sudo -E bash install.sh) or use an offline bundle"; fi
  if net https://api.anthropic.com/; then ok "Anthropic API reachable (AI assistant)"
  else warn "api.anthropic.com not reachable → AI needs a relay (Settings → AI → Base URL) or a local Ollama"; fi
  if net https://api.telegram.org/; then ok "Telegram API reachable"
  else warn "api.telegram.org not reachable → set Telegram HTTP proxy in Settings"; fi
fi

# --- ports in use ---
if command -v ss >/dev/null; then
  PORTS=$(ss -ltnH 2>/dev/null | awk '{n=split($4,a,":"); print a[n]}' | sort -n | uniq | tr '\n' ' ')
  ok "TCP ports already in use: ${PORTS:-none}"
  for p in 80 443 8443; do
    o=$(ss -ltnpH "sport = :$p" 2>/dev/null | grep -oP 'users:\(\("\K[^"]+' | head -1)
    [ -n "$o" ] && info "port $p is used by '$o'"
  done
fi

# --- Docker ---
if command -v docker >/dev/null && docker info >/dev/null 2>&1; then
  N=$(docker ps -q | wc -l)
  ok "Docker: $N running container(s) — will be monitored"
  docker ps --format '{{.Names}}|{{.Ports}}' 2>/dev/null | while IFS='|' read -r n p; do
    hp=$(echo "$p" | grep -oP '(?<=:)\d+(?=->)' | sort -un | tr '\n' ' ')
    info "$n → host ports: ${hp:-none}"
  done
elif command -v docker >/dev/null; then warn "docker installed but the daemon is not reachable"
else ok "Docker not installed (Docker monitoring will stay idle)"; fi

# --- existing install ---
if [ -f /etc/didban/config.json ]; then
  ok "existing Didban found → UPGRADE (settings, users and data are kept)"
fi

echo
if [ "$ERR" -gt 0 ]; then
  echo -e "\033[1;31m==> $ERR blocking problem(s): fix the ✘ items and run again.\033[0m"
  exit 1
fi
[ "$WARNS" -gt 0 ] && echo -e "\033[1;33m==> $WARNS warning(s) — installation can continue.\033[0m" || echo -e "\033[1;32m==> System OK\033[0m"
exit 0
