#!/usr/bin/env bash
# Didban HTTPS certificate
#   sudo bash ssl.sh mon.example.com [email]   -> Let's Encrypt (auto-renew); if it fails -> self-signed
#   sudo bash ssl.sh --self-signed             -> self-signed certificate
#   sudo bash ssl.sh                           -> keep a valid configured cert, otherwise self-signed
# Installed copy: /opt/didban/ssl.sh  (use it later to add or change the domain)
set -uo pipefail

[ -f /etc/default/didban ] && . /etc/default/didban
HOME_DIR=${DIDBAN_HOME:-/opt/didban}
CONF=${DIDBAN_CONF:-/etc/didban/config.json}
CONF_DIR=$(dirname "$CONF")
MODE=${DIDBAN_MODE:-systemd}
if [ -x "$HOME_DIR/venv/bin/python" ]; then PYCMD=("$HOME_DIR/venv/bin/python")
elif command -v python3 >/dev/null; then PYCMD=(python3)
else PYCMD=(docker run --rm -i --network none -v "$CONF_DIR:$CONF_DIR" didban:latest python); fi
# openssl from the host, or from the Didban image when the host has none (offline minimal servers)
if command -v openssl >/dev/null; then OPENSSL=(openssl)
else OPENSSL=(docker run --rm --network none -v "$CONF_DIR:$CONF_DIR" didban:latest openssl); fi
DOMAIN="${1:-}"
EMAIL="${2:-}"

[ "$(id -u)" -eq 0 ] || { echo "Run as root"; exit 1; }
[ -f "$CONF" ] || { echo "$CONF not found — run install.sh first"; exit 1; }

say()  { echo -e "\033[1;36m[ssl]\033[0m $*"; }
warn() { echo -e "\033[1;33m[ssl] $*\033[0m"; }

setcfg() {
  "${PYCMD[@]}" - "$CONF" "$1" "$2" <<'PY'
import json, sys
p, k, v = sys.argv[1:4]
d = json.load(open(p))
d[k] = int(v) if v.isdigit() else v
json.dump(d, open(p, "w"), indent=2)
PY
}
getcfg() { grep -oP "\"$1\":\s*\"\K[^\"]*" "$CONF" || true; }

restart_app() {
  if [ "$MODE" = docker ]; then docker ps --format "{{.Names}}" 2>/dev/null | grep -qx didban && docker restart didban >/dev/null && say "didban container restarted"
  else systemctl is-active --quiet didban && systemctl restart didban && say "didban restarted"; fi
  return 0
}
RESTART_CMD="systemctl restart didban"; [ "$MODE" = docker ] && RESTART_CMD="docker restart didban"

self_signed() {
  local cn ips san
  cn=$(hostname -f 2>/dev/null || hostname)
  san="DNS:$cn,DNS:localhost,IP:127.0.0.1"
  for ip in $(hostname -I 2>/dev/null); do san="$san,IP:$ip"; done
  if ! "${OPENSSL[@]}" req -x509 -nodes -newkey rsa:2048 -days 3650 -subj "/CN=$cn" -addext "subjectAltName=$san" \
        -keyout "$CONF_DIR/key.pem" -out "$CONF_DIR/cert.pem" >/dev/null 2>&1; then
    "${OPENSSL[@]}" req -x509 -nodes -newkey rsa:2048 -days 3650 -subj "/CN=$cn" \
        -keyout "$CONF_DIR/key.pem" -out "$CONF_DIR/cert.pem" >/dev/null 2>&1 || { warn "openssl failed"; return 1; }
  fi
  chmod 600 "$CONF_DIR/key.pem"
  setcfg tls_cert "$CONF_DIR/cert.pem"
  setcfg tls_key "$CONF_DIR/key.pem"
  setcfg domain ""
  say "self-signed certificate ready (valid 10 years). The browser will warn once — accept it."
}

cert_valid() {  # cert file exists and is valid for at least 1 more day
  [ -n "$1" ] && [ -f "$1" ] && "${OPENSSL[@]}" x509 -checkend 86400 -noout -in "$1" >/dev/null 2>&1
}

# ---------- no domain ----------
if [ "$DOMAIN" = "--self-signed" ]; then
  self_signed; restart_app; exit 0
fi
if [ -z "$DOMAIN" ]; then
  if cert_valid "$(getcfg tls_cert)"; then
    say "keeping the configured certificate: $(getcfg tls_cert)"
  else
    self_signed
  fi
  exit 0
fi

# ---------- Let's Encrypt ----------
DOMAIN=$(echo "$DOMAIN" | tr 'A-Z' 'a-z' | sed -E 's#^https?://##; s#/.*$##; s#:.*$##')
if ! [[ "$DOMAIN" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$ ]]; then
  warn "'$DOMAIN' is not a valid domain name (an IP address cannot get a Let's Encrypt certificate here)."
  self_signed; restart_app; exit 0
fi

fail() {
  warn "Let's Encrypt failed: $*"
  if cert_valid "$(getcfg tls_cert)"; then
    warn "keeping the currently configured certificate: $(getcfg tls_cert)"
  else
    warn "falling back to a self-signed certificate. Fix the problem and run:  sudo bash $HOME_DIR/ssl.sh $DOMAIN"
    self_signed
  fi
  restart_app
  exit 0
}

# 1) DNS must point to this server
RESOLVED=$(getent ahostsv4 "$DOMAIN" 2>/dev/null | awk '{print $1}' | sort -u | tr '\n' ' ')
[ -n "$RESOLVED" ] || fail "DNS: $DOMAIN does not resolve. Create an A record pointing to this server's public IP."
LOCAL_IPS=" $(hostname -I 2>/dev/null) "
PUBLIC_IP=$(curl -4 -s --max-time 6 https://api.ipify.org 2>/dev/null || true)
MATCH=0
for ip in $RESOLVED; do
  case "$LOCAL_IPS" in *" $ip "*) MATCH=1;; esac
  [ "$ip" = "$PUBLIC_IP" ] && MATCH=1
done
if [ "$MATCH" = 0 ]; then
  if [ -n "$PUBLIC_IP" ]; then
    fail "DNS: $DOMAIN points to $RESOLVED but this server's public IP is $PUBLIC_IP (fix the A record; behind Cloudflare use 'DNS only' / grey cloud)."
  fi
  warn "could not confirm that $DOMAIN ($RESOLVED) points to this server — trying anyway"
fi
say "DNS OK: $DOMAIN -> $RESOLVED"

# 2) certbot
if ! command -v certbot >/dev/null; then
  say "installing certbot…"
  if command -v apt-get >/dev/null; then apt-get install -y certbot >/dev/null
  elif command -v dnf >/dev/null; then dnf install -y certbot >/dev/null
  elif command -v yum >/dev/null; then yum install -y certbot >/dev/null; fi
fi
command -v certbot >/dev/null || fail "certbot could not be installed"

# 3) port 80 must be free during issue/renewal: temporarily stop a web server that uses it
HOOKS=()
HOLDER=$(ss -ltnpH 'sport = :80' 2>/dev/null | grep -oP 'users:\(\("\K[^"]+' | head -1)
if [ -n "$HOLDER" ]; then
  SVC=""
  case "$HOLDER" in
    nginx) SVC=nginx;; apache2) SVC=apache2;; httpd) SVC=httpd;; caddy) SVC=caddy;; lighttpd) SVC=lighttpd;; haproxy) SVC=haproxy;;
  esac
  if [ -n "$SVC" ] && systemctl is-active --quiet "$SVC"; then
    say "port 80 is used by $SVC: it will be stopped for a few seconds during issue/renewal"
    HOOKS=(--pre-hook "systemctl stop $SVC" --post-hook "systemctl start $SVC")
  else
    fail "port 80 is used by '$HOLDER' (docker container or other program). Free port 80 or put the domain behind your existing reverse proxy."
  fi
fi

# 4) firewall: port 80 needed for the HTTP-01 challenge
if command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then ufw allow 80/tcp >/dev/null; fi
if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
  firewall-cmd --permanent --add-service=http >/dev/null && firewall-cmd --reload >/dev/null
fi

# 5) request
MAILARG=(--register-unsafely-without-email); [ -n "$EMAIL" ] && MAILARG=(-m "$EMAIL")
say "requesting certificate for $DOMAIN …"
if ! certbot certonly --standalone --non-interactive --agree-tos "${MAILARG[@]}" -d "$DOMAIN" \
       --keep-until-expiring "${HOOKS[@]}"; then
  fail "certbot could not validate $DOMAIN (port 80 must be reachable from the internet; check cloud/provider firewall)."
fi
LIVE=/etc/letsencrypt/live/$DOMAIN
cert_valid "$LIVE/fullchain.pem" || fail "certificate files not found in $LIVE"

setcfg tls_cert "$LIVE/fullchain.pem"
setcfg tls_key "$LIVE/privkey.pem"
setcfg domain "$DOMAIN"

# 6) auto-renew: restart didban after each renewal
mkdir -p /etc/letsencrypt/renewal-hooks/deploy
printf '#!/bin/sh\n%s\n' "$RESTART_CMD" > /etc/letsencrypt/renewal-hooks/deploy/didban.sh
chmod +x /etc/letsencrypt/renewal-hooks/deploy/didban.sh
systemctl enable --now certbot.timer >/dev/null 2>&1 || \
  { grep -q "certbot renew" /etc/crontab || echo "17 3 * * * root certbot renew -q" >> /etc/crontab; }

say "Let's Encrypt certificate installed for $DOMAIN (expires $(openssl x509 -enddate -noout -in "$LIVE/fullchain.pem" | cut -d= -f2)), auto-renew ON"
restart_app
exit 0
