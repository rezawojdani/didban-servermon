# Didban port helpers (sourced by install.sh and port.sh)

valid_port() { [[ "${1:-}" =~ ^[0-9]+$ ]] && [ "$1" -ge 1 ] && [ "$1" -le 65535 ]; }

# who listens on TCP port $1 (process name), empty if nobody
port_owner() {
  ss -ltnpH "sport = :$1" 2>/dev/null | grep -oP 'users:\(\("\K[^"]+' | head -1
}

# docker container that publishes host port $1 (also catches docker without userland-proxy)
port_docker() {
  command -v docker >/dev/null 2>&1 || return 0
  docker ps --format '{{.Names}} {{.Ports}}' 2>/dev/null | grep -E "(:|^| )$1->" | awk '{print $1}' | head -1
}

# returns 0 if port is used by something other than Didban itself
# PID of the running Didban (systemd service or Docker container), empty if not running
didban_pid() {
  local p=""
  if command -v docker >/dev/null 2>&1; then p=$(docker inspect -f '{{if .State.Running}}{{.State.Pid}}{{end}}' didban 2>/dev/null); fi
  [ -n "$p" ] && [ "$p" != 0 ] && { echo "$p"; return; }
  p=$(systemctl show -p MainPID --value didban 2>/dev/null)
  [ -n "$p" ] && [ "$p" != 0 ] && echo "$p"
}

port_busy() {
  local own pid; own=$(port_owner "$1")
  if [ -n "$own" ]; then
    pid=$(didban_pid)
    [ -n "$pid" ] && ss -ltnpH "sport = :$1" | grep -q "pid=$pid," && return 1     # it's Didban itself
    return 0
  fi
  [ -n "$(port_docker "$1")" ] && return 0
  return 1
}

port_who() {
  local o d; o=$(port_owner "$1"); d=$(port_docker "$1")
  if [ -n "$d" ]; then echo "docker container '$d'"; elif [ -n "$o" ]; then echo "'$o'"; else echo "unknown"; fi
}

next_free_port() {
  local p=$1
  while [ "$p" -le 65535 ]; do port_busy "$p" || { echo "$p"; return; }; p=$((p + 1)); done
  echo ""
}

# choose_port DEFAULT  -> sets CHOSEN_PORT (asks when interactive, auto-picks a free port otherwise)
choose_port() {
  local def=$1 p sug
  if port_busy "$def"; then
    sug=$(next_free_port $((def + 1)))
    echo "Port $def is already used by $(port_who "$def") — suggested free port: $sug"
    def=$sug
  fi
  while true; do
    if [ -t 0 ]; then read -rp "${PORT_LABEL:-Dashboard port on this server} [$def]: " p; p=${p:-$def}; else p=$def; fi
    if ! valid_port "$p"; then echo "Invalid port (1-65535)"; [ -t 0 ] || def=8443; continue; fi
    if port_busy "$p"; then
      sug=$(next_free_port $((p + 1)))
      echo "Port $p is used by $(port_who "$p"). Free port suggestion: $sug"
      if [ -t 0 ]; then def=$sug; continue; fi
      p=$sug
    fi
    case "$p" in 80|443) echo "Note: $p is the standard web port; if you later run a website/nginx here it will conflict.";; esac
    CHOSEN_PORT=$p
    return 0
  done
}

# open_firewall PORT
open_firewall() {
  if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
    ufw allow "$1/tcp" >/dev/null && echo "ufw: opened $1/tcp"
  fi
  if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --permanent --add-port="$1/tcp" >/dev/null && firewall-cmd --reload >/dev/null && echo "firewalld: opened $1/tcp"
  fi
}

# open_firewall_from PORT IP  — allow PORT only from one address (multi-node agent: only the hub). No IP: open to all.
open_firewall_from() {
  [ -n "${2:-}" ] || { open_firewall "$1"; return; }
  if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
    ufw allow from "$2" to any port "$1" proto tcp >/dev/null && echo "ufw: opened $1/tcp for $2 only"
  fi
  if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --permanent --add-rich-rule="rule family=ipv4 source address=$2 port port=$1 protocol=tcp accept" >/dev/null \
      && firewall-cmd --reload >/dev/null && echo "firewalld: opened $1/tcp for $2 only"
  fi
  return 0
}

# close_firewall PORT (when moving to a new port)
close_firewall() {
  if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then ufw delete allow "$1/tcp" >/dev/null 2>&1 || true; fi
  if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --permanent --remove-port="$1/tcp" >/dev/null 2>&1 && firewall-cmd --reload >/dev/null
  fi
  return 0
}
