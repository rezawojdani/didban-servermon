#!/usr/bin/env bash
# Didban ServerMon — online installer.
#
#   curl -fsSL https://raw.githubusercontent.com/rezawojdani/didban-servermon/main/get.sh | sudo bash
#
# Downloads the latest release (or a branch/tag: DIDBAN_REF=v2.2.0 / DIDBAN_REF=main) from GitHub into a temporary
# folder and runs its install.sh. Extra arguments are passed on:  ... | sudo bash -s -- --help
# No internet on the server? Use the offline bundle from the Releases page instead (see README).
set -euo pipefail
REPO="${DIDBAN_REPO:-rezawojdani/didban-servermon}"
[ "$(id -u)" -eq 0 ] || { echo "Run as root:  curl -fsSL https://raw.githubusercontent.com/$REPO/main/get.sh | sudo bash"; exit 1; }
command -v curl >/dev/null || { echo "curl is required"; exit 1; }
command -v tar >/dev/null || { echo "tar is required"; exit 1; }

REF="${DIDBAN_REF:-}"
if [ -z "$REF" ]; then
  REF=$(curl -fsSL --max-time 15 "https://api.github.com/repos/$REPO/releases/latest" 2>/dev/null \
        | grep -oP '"tag_name":\s*"\K[^"]+' | head -1 || true)
  REF=${REF:-main}
fi
case "$REF" in main|master|dev*) URL="https://github.com/$REPO/archive/refs/heads/$REF.tar.gz";;
                  *) URL="https://github.com/$REPO/archive/refs/tags/$REF.tar.gz";; esac

export DIDBAN_CALLER_PWD="$PWD"            # the installer offers this folder, not our temp folder
W=$(mktemp -d /tmp/didban-get.XXXXXX); trap 'rm -rf "$W"' EXIT
echo -e "\033[1;36m==> Downloading Didban ServerMon ($REF)\033[0m"
curl -fsSL --retry 2 -o "$W/src.tgz" "$URL" || { echo "Download failed: $URL"; exit 1; }
tar xzf "$W/src.tgz" -C "$W"
cd "$W"/*/
# piped through curl | bash, stdin is not the keyboard: give the installer's questions the terminal back
if [ -t 0 ] || ! [ -r /dev/tty ]; then bash install.sh "$@"; else bash install.sh "$@" < /dev/tty; fi
