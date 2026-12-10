#!/usr/bin/env bash
# Make sure Docker Engine + the compose plugin are installed and running.
# Debian / Ubuntu / Raspbian / RHEL / CentOS / Rocky / Alma / Fedora.
# Tries Docker's official repository first, then the distribution's own packages.
set -uo pipefail
say()  { echo -e "\033[1;36m[docker]\033[0m $*"; }
warn() { echo -e "\033[1;33m[docker] $*\033[0m"; }

compose_ok() { docker compose version >/dev/null 2>&1 || command -v docker-compose >/dev/null 2>&1; }

if command -v docker >/dev/null 2>&1; then
  systemctl is-active --quiet docker || systemctl enable --now docker >/dev/null 2>&1 || true
  if docker info >/dev/null 2>&1; then
    say "Docker already installed: $(docker --version)"
    if compose_ok; then say "compose: $(docker compose version 2>/dev/null || docker-compose --version)"; exit 0; fi
    warn "compose plugin missing — installing it"
  else
    warn "docker is installed but the daemon does not answer"
  fi
fi

. /etc/os-release
ID_ALL="$ID ${ID_LIKE:-}"
ARCH=$(uname -m)

install_debian_family() {
  local dist=$ID
  case "$ID" in debian|ubuntu|raspbian) ;; *) case "$ID_ALL" in *ubuntu*) dist=ubuntu;; *) dist=debian;; esac;; esac
  local codename=${VERSION_CODENAME:-${UBUNTU_CODENAME:-}}
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -y >/dev/null
  apt-get install -y ca-certificates curl gnupg >/dev/null
  install -m 0755 -d /etc/apt/keyrings
  if curl -fsSL "https://download.docker.com/linux/$dist/gpg" -o /etc/apt/keyrings/docker.asc; then
    chmod a+r /etc/apt/keyrings/docker.asc
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/$dist $codename stable" \
      > /etc/apt/sources.list.d/docker.list
    if apt-get update -y >/dev/null 2>&1 && \
       apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin; then
      return 0
    fi
    warn "official Docker repository failed — using the distribution packages"
    rm -f /etc/apt/sources.list.d/docker.list
    apt-get update -y >/dev/null
  else
    warn "download.docker.com not reachable — using the distribution packages"
  fi
  apt-get install -y docker.io || return 1
  apt-get install -y docker-compose-plugin 2>/dev/null || apt-get install -y docker-compose-v2 2>/dev/null || \
    apt-get install -y docker-compose 2>/dev/null || true
}

install_rhel_family() {
  local PM; PM=$(command -v dnf || command -v yum)
  local repo=centos
  case "$ID" in fedora) repo=fedora;; rhel) repo=rhel;; esac
  $PM install -y dnf-plugins-core yum-utils >/dev/null 2>&1 || true
  if { $PM config-manager --add-repo "https://download.docker.com/linux/$repo/docker-ce.repo" >/dev/null 2>&1 || \
       yum-config-manager --add-repo "https://download.docker.com/linux/$repo/docker-ce.repo" >/dev/null 2>&1; } && \
     $PM install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin; then
    return 0
  fi
  warn "official Docker repository failed — trying distribution packages"
  $PM install -y moby-engine docker-compose 2>/dev/null || $PM install -y docker docker-compose 2>/dev/null || return 1
}

say "installing Docker for $PRETTY_NAME ($ARCH)…"
case "$ID_ALL" in
  *debian*|*ubuntu*|*raspbian*) install_debian_family ;;
  *rhel*|*centos*|*fedora*|*rocky*|*almalinux*) install_rhel_family ;;
  *) warn "unsupported OS for automatic Docker install: $PRETTY_NAME"; exit 1 ;;
esac || { warn "Docker installation failed"; exit 1; }

systemctl enable --now docker >/dev/null 2>&1 || true
for _ in 1 2 3 4 5 6 7 8 9 10; do docker info >/dev/null 2>&1 && break; sleep 2; done
if ! docker info >/dev/null 2>&1; then warn "Docker installed but the daemon is not running: journalctl -u docker -n 50"; exit 1; fi
say "installed: $(docker --version)"
if compose_ok; then say "compose: $(docker compose version 2>/dev/null || docker-compose --version)"
else warn "compose is not available"; exit 1; fi
exit 0
