#!/usr/bin/env bash
# Didban: check that the dashboard is running and its port is open.
#   sudo bash /opt/didban/check.sh
set -uo pipefail
[ -f /etc/default/didban ] && . /etc/default/didban
HOME_DIR=${DIDBAN_HOME:-/opt/didban}
CONF=${DIDBAN_CONF:-/etc/didban/config.json}
[ -f "$CONF" ] || { echo "$CONF not found"; exit 1; }

PORT=$(grep -oP '"port":\s*\K[0-9]+' "$CONF")
DOMAIN=$(grep -oP '"domain":\s*"\K[^"]*' "$CONF" || true)
TLS=0; grep -q '"tls_cert": "/' "$CONF" && TLS=1
SCHEME=http; [ "$TLS" = 1 ] && SCHEME=https
OK=0; FAIL=0; WARN=0
ok()   { echo -e "  \033[1;32m✔\033[0m $*"; OK=$((OK + 1)); }
bad()  { echo -e "  \033[1;31m✘\033[0m $*"; FAIL=$((FAIL + 1)); }
warn() { echo -e "  \033[1;33m!\033[0m $*"; WARN=$((WARN + 1)); }

echo "Didban port check — port $PORT ($SCHEME)"

MODE=${DIDBAN_MODE:-systemd}
# 1. service / container
if [ "$MODE" = docker ]; then
  ST=$(docker inspect -f '{{.State.Status}}' didban 2>/dev/null || echo missing)
  if [ "$ST" = running ]; then ok "container didban is running"
  else bad "container didban is '$ST' → docker logs --tail 50 didban"; fi
else
  if systemctl is-active --quiet didban; then ok "service didban is running"
  else bad "service didban is NOT running → journalctl -u didban -n 50 --no-pager"; fi
fi

# 2. listening (wait up to 30 s for startup)
LISTEN=""; PID=""
for _ in $(seq 1 30); do
  LISTEN=$(ss -ltnpH "sport = :$PORT" 2>/dev/null)
  [ -n "$LISTEN" ] && break
  sleep 1
done
if [ "$MODE" = docker ]; then PID=$(docker inspect -f '{{.State.Pid}}' didban 2>/dev/null)
else PID=$(systemctl show -p MainPID --value didban 2>/dev/null); fi
if [ -z "$LISTEN" ]; then
  bad "nothing is listening on port $PORT"
elif [ -n "$PID" ] && [ "$PID" != 0 ] && echo "$LISTEN" | grep -q "pid=$PID,"; then
  ADDR=$(echo "$LISTEN" | awk '{print $4}' | head -1)
  ok "Didban listens on $ADDR"
  case "$ADDR" in 127.*|"[::1]"*) warn "it only listens on localhost (config host) — not reachable from outside";; esac
else
  bad "port $PORT is used by another program: $(echo "$LISTEN" | grep -oP 'users:\(\("\K[^"]+' | head -1) → choose another port: sudo bash $HOME_DIR/port.sh <port>"
fi
if command -v docker >/dev/null 2>&1; then
  DK=$(docker ps --format '{{.Names}} {{.Ports}}' 2>/dev/null | grep -E "(:| )$PORT->" | awk '{print $1}' | head -1)
  [ -n "$DK" ] && bad "docker container '$DK' also publishes port $PORT (conflict)"
fi

# HTTP status of a URL: curl, or python3, or python inside the Didban container (minimal/offline servers)
http_code() {
  if command -v curl >/dev/null; then curl -sk -o /dev/null -w '%{http_code}' --max-time 8 "$1" 2>/dev/null || echo 000; return; fi
  local PYC=(python3); command -v python3 >/dev/null || PYC=(docker exec didban python)
  "${PYC[@]}" -c "import ssl,sys,urllib.request as u
try: print(u.urlopen(sys.argv[1],context=ssl._create_unverified_context(),timeout=8).status)
except Exception as e: print(getattr(e,'code',0) or '000')" "$1" 2>/dev/null || echo 000
}

# 3. local HTTP(S) answer
CODE=$(http_code "$SCHEME://127.0.0.1:$PORT/login")
if [ "$CODE" = 200 ]; then ok "dashboard answers locally ($SCHEME://127.0.0.1:$PORT → HTTP 200)"
else bad "dashboard does not answer locally (HTTP $CODE)"; fi

# 4. firewall on this server
FW="none"
if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
  FW=ufw
  if ufw status | grep -qE "^$PORT(/tcp)?\s+ALLOW"; then ok "ufw allows $PORT/tcp"
  else bad "ufw is active but $PORT/tcp is not allowed → sudo ufw allow $PORT/tcp"; fi
fi
if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
  FW=firewalld
  if firewall-cmd --list-ports | grep -qw "$PORT/tcp"; then ok "firewalld allows $PORT/tcp"
  else bad "firewalld is active but $PORT/tcp is not open → firewall-cmd --permanent --add-port=$PORT/tcp && firewall-cmd --reload"; fi
fi
if [ "$FW" = none ]; then
  POL=$(iptables -S INPUT 2>/dev/null | head -1)
  if [ "$POL" = "-P INPUT DROP" ] && ! iptables -S INPUT 2>/dev/null | grep -q -- "--dport $PORT "; then
    bad "iptables INPUT policy is DROP and port $PORT has no ACCEPT rule"
  else ok "no host firewall blocks port $PORT"; fi
fi

# 5. reachable from the outside (via public IP / domain)
PUBLIC_IP=""
[ "${DIDBAN_OFFLINE:-0}" = 1 ] || PUBLIC_IP=$(curl -4 -s --max-time 6 https://api.ipify.org 2>/dev/null || true)
TARGETS=()
[ -n "$DOMAIN" ] && TARGETS+=("$DOMAIN")
[ -n "$PUBLIC_IP" ] && TARGETS+=("$PUBLIC_IP")
EXT=0
for t in "${TARGETS[@]}"; do
  C=$(http_code "$SCHEME://$t:$PORT/login")
  if [ "$C" = 200 ]; then ok "reachable at $SCHEME://$t:$PORT"; EXT=1; break; fi
done
if [ "$EXT" = 0 ]; then
  warn "could not confirm access from outside (cloud firewall / security group, or the network doesn't allow this test)."
  warn "Open TCP $PORT in your provider's panel (Hetzner/AWS/Arvan… firewall) if needed, then test from your PC:"
  echo "      Test-NetConnection ${DOMAIN:-${PUBLIC_IP:-SERVER_IP}} -Port $PORT        (PowerShell)"
fi

echo
URL="$SCHEME://${DOMAIN:-${PUBLIC_IP:-$(hostname -I | awk '{print $1}')}}:$PORT"
if [ "$FAIL" = 0 ]; then
  echo -e "\033[1;32m==> Dashboard OK: $URL\033[0m"
  [ "$TLS" = 1 ] && ! grep -q letsencrypt "$CONF" && echo "    (self-signed certificate: accept the browser warning once)"
  exit 0
fi
echo -e "\033[1;31m==> $FAIL problem(s) found — see ✘ lines above\033[0m"
exit 1
