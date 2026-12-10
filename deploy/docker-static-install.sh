#!/usr/bin/env bash
# Install Docker Engine OFFLINE from the static binaries in offline/docker/ (any systemd Linux, same CPU arch).
#   bash docker-static-install.sh <offline/docker folder>
set -uo pipefail
DIR="${1:?usage: docker-static-install.sh <offline/docker>}"
say()  { echo -e "\033[1;36m[docker]\033[0m $*"; }
warn() { echo -e "\033[1;33m[docker] $*\033[0m"; }

[ -f "$DIR/docker.tgz" ] || { warn "no offline Docker binaries in $DIR"; exit 1; }
say "installing Docker $(cat "$DIR/VERSION" 2>/dev/null) from offline binaries…"
TMP=$(mktemp -d)
tar -xzf "$DIR/docker.tgz" -C "$TMP" || { warn "bad archive"; exit 1; }
install -m 755 "$TMP"/docker/* /usr/local/bin/
rm -rf "$TMP"

if [ -f "$DIR/docker-compose" ]; then
  mkdir -p /usr/local/lib/docker/cli-plugins
  install -m 755 "$DIR/docker-compose" /usr/local/lib/docker/cli-plugins/docker-compose
fi

getent group docker >/dev/null || groupadd --system docker

cat > /etc/systemd/system/containerd.service <<'EOF'
[Unit]
Description=containerd container runtime (static, installed by Didban)
After=network.target local-fs.target
[Service]
ExecStartPre=-/sbin/modprobe overlay
ExecStart=/usr/local/bin/containerd
Type=notify
Delegate=yes
KillMode=process
Restart=always
RestartSec=5
LimitNPROC=infinity
LimitCORE=infinity
TasksMax=infinity
OOMScoreAdjust=-999
[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/docker.socket <<'EOF'
[Unit]
Description=Docker Socket for the API
[Socket]
ListenStream=/run/docker.sock
SocketMode=0660
SocketUser=root
SocketGroup=docker
[Install]
WantedBy=sockets.target
EOF

cat > /etc/systemd/system/docker.service <<'EOF'
[Unit]
Description=Docker Application Container Engine (static, installed by Didban)
After=network-online.target docker.socket containerd.service
Wants=network-online.target containerd.service
Requires=docker.socket
[Service]
Type=notify
ExecStart=/usr/local/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock
ExecReload=/bin/kill -s HUP $MAINPID
TimeoutStartSec=0
RestartSec=2
Restart=always
LimitNPROC=infinity
LimitCORE=infinity
TasksMax=infinity
Delegate=yes
KillMode=process
OOMScoreAdjust=-500
[Install]
WantedBy=multi-user.target
EOF

# iptables is needed by dockerd for container networking (we only use host network, so warn only)
command -v iptables >/dev/null || warn "iptables not found: dockerd may fail to start bridge networking (Didban itself uses host network)"

systemctl daemon-reload
systemctl enable --now containerd >/dev/null 2>&1
systemctl enable --now docker.socket docker >/dev/null 2>&1
for _ in $(seq 1 15); do docker info >/dev/null 2>&1 && break; sleep 2; done
if ! docker info >/dev/null 2>&1; then
  warn "dockerd did not start — check: journalctl -u docker -n 50 --no-pager"
  warn "if the error mentions iptables/bridge, run:  echo '{\"iptables\": false, \"bridge\": \"none\"}' > /etc/docker/daemon.json && systemctl restart docker"
  exit 1
fi
say "installed: $(docker --version)"
docker compose version >/dev/null 2>&1 && say "compose: $(docker compose version)" || warn "compose plugin missing"
exit 0
