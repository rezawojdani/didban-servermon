#!/usr/bin/env bash
# Change the Didban dashboard port:  sudo bash <install-folder>/port.sh [new-port]
set -uo pipefail
[ -f /etc/default/didban ] && . /etc/default/didban
CONF=${DIDBAN_CONF:-/etc/didban/config.json}
DIR="$(cd "$(dirname "$0")" && pwd)"
[ "$(id -u)" -eq 0 ] || { echo "Run as root"; exit 1; }
# shellcheck source=portlib.sh
. "$DIR/portlib.sh"

OLD=$(grep -oP '"port":\s*\K[0-9]+' "$CONF")
echo "Current port: $OLD"
if [ -n "${1:-}" ]; then
  valid_port "$1" || { echo "Invalid port: $1"; exit 1; }
  if [ "$1" != "$OLD" ] && port_busy "$1"; then
    echo "Port $1 is used by $(port_who "$1"). Free port suggestion: $(next_free_port $(( $1 + 1 )))"
    exit 1
  fi
  NEW=$1
else
  choose_port "$OLD"
  NEW=$CHOSEN_PORT
fi
[ "$NEW" = "$OLD" ] && { echo "Port unchanged."; exec bash "$DIR/check.sh"; }

sed -i -E "s/\"port\":\s*[0-9]+/\"port\": $NEW/" "$CONF"
open_firewall "$NEW"
close_firewall "$OLD"
if [ "${DIDBAN_MODE:-systemd}" = docker ]; then docker restart didban >/dev/null; else systemctl restart didban; fi
echo "Port changed: $OLD → $NEW"
bash "$DIR/check.sh"
