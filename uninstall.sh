#!/usr/bin/env bash
# Usage: sudo bash uninstall.sh [--purge]   (--purge also deletes database, config and backups)
set -u
[ "$(id -u)" -eq 0 ] || { echo "Run as root"; exit 1; }
[ -f /etc/default/didban ] && . /etc/default/didban
HOME_DIR=${DIDBAN_HOME:-/opt/didban}
CONF=${DIDBAN_CONF:-/etc/didban/config.json}
CONF_DIR=$(dirname "$CONF")
DATA=${DIDBAN_DATA:-/var/lib/didban}
INPLACE=${DIDBAN_INPLACE:-0}

PORT=$(grep -oP '"port":\s*\K[0-9]+' "$CONF" 2>/dev/null)
if [ -n "$PORT" ] && [ -f "$HOME_DIR/portlib.sh" ]; then . "$HOME_DIR/portlib.sh"; close_firewall "$PORT"; fi
systemctl disable --now didban 2>/dev/null
rm -f /etc/systemd/system/didban.service && systemctl daemon-reload
if command -v docker >/dev/null 2>&1; then
  docker rm -f didban >/dev/null 2>&1 && echo "container didban removed"
  docker rmi didban:latest >/dev/null 2>&1 && echo "image didban:latest removed"
fi
rm -f "$HOME_DIR/docker-compose.yml"
rm -f /etc/audit/rules.d/didban.rules && (augenrules --load >/dev/null 2>&1 || true)
sed -i '/^# didban-tty-audit$/,+1d' /etc/pam.d/sshd 2>/dev/null
rm -f /etc/profile.d/didban-history.sh /etc/sysctl.d/90-didban.conf
rm -f /etc/letsencrypt/renewal-hooks/deploy/didban.sh

if [ "$INPLACE" = 1 ]; then
  # installed inside the project folder: remove only what the installer created, keep the source code
  rm -rf "$HOME_DIR/venv"
  for f in ssl.sh check.sh port.sh portlib.sh; do rm -f "$HOME_DIR/$f"; done
else
  rm -rf "$HOME_DIR/venv" "$HOME_DIR/app" "$HOME_DIR/deploy" "$HOME_DIR/offline" "$HOME_DIR/requirements.txt" "$HOME_DIR/Dockerfile" "$HOME_DIR/.dockerignore" \
         "$HOME_DIR/install.sh" "$HOME_DIR/uninstall.sh" "$HOME_DIR/LICENSE" "$HOME_DIR/README.md"
  for f in ssl.sh check.sh port.sh portlib.sh; do rm -f "$HOME_DIR/$f"; done
  rmdir "$HOME_DIR" 2>/dev/null
fi

if [ "${1:-}" = "--purge" ]; then
  rm -rf "$CONF_DIR" "$DATA" /var/backups/didban
  [ "$INPLACE" = 1 ] || rmdir "$HOME_DIR" 2>/dev/null
  rm -f /etc/default/didban
  echo "Purged data, config and backups."
else
  echo "Kept: $CONF_DIR (config), $DATA (database), /var/backups/didban (backups) — a new install.sh will reuse them"
fi
echo "Didban removed."
