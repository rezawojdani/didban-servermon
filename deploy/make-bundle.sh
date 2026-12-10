#!/usr/bin/env bash
# Build an OFFLINE installation bundle (run once on a Linux machine WITH internet and Docker).
#
#   sudo bash deploy/make-bundle.sh [output-folder]
#
# Result: didban-offline-<version>-<arch>.tar.gz  — copy it to any server (same CPU arch) and:
#   tar xzf didban-offline-*.tar.gz && cd didban && sudo bash install.sh
#
# Contents of offline/:
#   images/   prebuilt Docker image (docker save)                 -> Docker mode, no internet needed
#   docker/   Docker Engine + compose static binaries             -> installs Docker where it is missing
#   wheels/   Python wheels for Python 3.9–3.13                   -> systemd mode without internet
#   debs/<os>-<codename>/  host packages (auditd, rsync, …) for the OS this bundle was built on
# Optional env: PIP_INDEX_URL=<pypi mirror>  SM_PY_IMAGE=<python base image>  SKIP_DEBS=1  SKIP_DOCKER_BIN=1
#   DEB_TARGETS="debian:12 debian:13 ubuntu:22.04 ubuntu:24.04"  host packages for several distros (collected in containers;
#                                                                 default: only the OS of the build machine)
set -uo pipefail

SRC="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:-$SRC/dist}"
say()  { echo -e "\033[1;36m[bundle]\033[0m $*"; }
warn() { echo -e "\033[1;33m[bundle] $*\033[0m"; }
die()  { echo -e "\033[1;31m[bundle] $*\033[0m"; exit 1; }
[ "$(id -u)" -eq 0 ] || die "run as root (sudo)"
command -v docker >/dev/null && docker info >/dev/null 2>&1 || die "Docker is required on the build machine"

ARCH=$(uname -m)
case "$ARCH" in
  x86_64)  DARCH=x86_64;  PLAT=manylinux2014_x86_64 ;;
  aarch64) DARCH=aarch64; PLAT=manylinux2014_aarch64 ;;
  *) die "unsupported architecture: $ARCH" ;;
esac
VER=$(grep -oP '__version__ = "\K[^"]+' "$SRC/app/__init__.py")
WORK=$(mktemp -d)
B="$WORK/didban"
mkdir -p "$B/offline/images" "$B/offline/wheels" "$B/offline/docker" "$B/offline/debs" "$OUT"
trap 'rm -rf "$WORK"' EXIT

# pip mirror from this host if not given
if [ -z "${PIP_INDEX_URL:-}" ]; then
  for f in /etc/pip.conf /root/.config/pip/pip.conf /root/.pip/pip.conf; do
    [ -f "$f" ] && PIP_INDEX_URL=$(grep -oP '^\s*index-url\s*=\s*\K\S+' "$f" | head -1) && [ -n "$PIP_INDEX_URL" ] && break
  done
fi

say "1/5 source files"
tar -C "$SRC" --exclude=./venv --exclude=./config --exclude=./data --exclude=./dist --exclude=./.git --exclude=./.github \
    --exclude=./offline --exclude='./Offline Package' --exclude=./tests --exclude='*.tar.gz' --exclude='*.txt.local' \
    --exclude='__pycache__' --exclude=./docker-compose.yml -cf - . | tar -C "$B" -xf -
find "$B" -type f \( -name '*.sh' -o -name '*.py' -o -name '*.yml' -o -name Dockerfile -o -name '*.service' \) -exec sed -i 's/\r$//' {} +
rm -f "$B"/ssl.sh "$B"/check.sh "$B"/port.sh "$B"/portlib.sh

say "2/5 Docker image ($ARCH)"
BUILD=(--network host --build-arg "PIP_INDEX_URL=${PIP_INDEX_URL:-}")
[ -n "${SM_PY_IMAGE:-}" ] && BUILD+=(--build-arg "PY_IMAGE=$SM_PY_IMAGE")
docker build "${BUILD[@]}" -t didban:latest "$B" || die "docker build failed"
docker save didban:latest | gzip -1 > "$B/offline/images/didban-image-$ARCH.tar.gz" || die "docker save failed"

say "3/5 Python wheels (for systemd mode, Python 3.9–3.13)"
PIPIDX=(); [ -n "${PIP_INDEX_URL:-}" ] && PIPIDX=(--index-url "$PIP_INDEX_URL")
for v in 3.9 3.10 3.11 3.12 3.13; do
  EXTRA=""; [ "$v" != 3.9 ] && EXTRA="anthropic>=1.1"
  docker run --rm --network host -v "$B/offline/wheels:/w" -v "$B/requirements.txt:/r.txt:ro" didban:latest \
    pip download -q -d /w -r /r.txt $EXTRA pip setuptools wheel --only-binary=:all: \
    --platform "$PLAT" --python-version "$v" --implementation cp "${PIPIDX[@]}" \
    || warn "wheels for Python $v incomplete (systemd mode on that version will need internet)"
done

say "4/5 Docker Engine static binaries"
if [ "${SKIP_DOCKER_BIN:-0}" != 1 ]; then
  DV=$(curl -fsSL --max-time 20 "https://download.docker.com/linux/static/stable/$DARCH/" | grep -oP 'docker-\K[0-9]+\.[0-9]+\.[0-9]+(?=\.tgz)' | sort -V | tail -1)
  if [ -n "$DV" ] && curl -fL --max-time 600 -o "$B/offline/docker/docker.tgz" "https://download.docker.com/linux/static/stable/$DARCH/docker-$DV.tgz"; then
    echo "$DV" > "$B/offline/docker/VERSION"
  else
    warn "could not download Docker static binaries (download.docker.com) — target servers must already have Docker, or use systemd mode"
    rm -f "$B/offline/docker/docker.tgz"
  fi
  if ! curl -fL --max-time 600 -o "$B/offline/docker/docker-compose" "https://github.com/docker/compose/releases/latest/download/docker-compose-linux-$DARCH"; then
    warn "could not download docker compose plugin (github.com)"
    rm -f "$B/offline/docker/docker-compose"
  fi
  [ -f "$B/offline/docker/docker-compose" ] && chmod +x "$B/offline/docker/docker-compose"
fi

say "5/5 host packages (auditd, rsync, smartmontools …)"
PKGS="auditd rsync inotify-tools lm-sensors smartmontools python3 python3-venv openssl ca-certificates curl iproute2"
DEBSCRIPT='. /etc/os-release; D=/out/${ID}-${VERSION_CODENAME}; mkdir -p "$D"; chmod 777 "$D"; cd "$D"
  LIST=$(apt-cache depends --recurse --no-recommends --no-suggests --no-conflicts --no-breaks --no-replaces --no-enhances '"$PKGS"' 2>/dev/null \
         | grep -E "^[a-zA-Z0-9]" | sort -u)
  for p in $LIST; do apt-get download "$p" >/dev/null 2>&1 || true; done
  echo "  $(ls | wc -l) packages for ${ID} ${VERSION_CODENAME}"'
if [ "${SKIP_DEBS:-0}" = 1 ]; then
  warn "skipped (SKIP_DEBS=1)"
elif [ -n "${DEB_TARGETS:-}" ]; then
  for img in $DEB_TARGETS; do
    say "  collecting for $img"
    docker run --rm --network host -v "$B/offline/debs:/out" "$img" bash -c "apt-get update -qq >/dev/null && $DEBSCRIPT" \
      || warn "could not collect packages for $img"
  done
elif command -v apt-get >/dev/null; then
    bash -c "${DEBSCRIPT//\/out/$B/offline/debs}"
else
  warn "skipped (not a Debian/Ubuntu machine; set DEB_TARGETS to collect packages in containers)"
fi

cat > "$B/offline/MANIFEST" <<EOF
didban_version=$VER
arch=$ARCH
built=$(date -u +%Y-%m-%dT%H:%M:%SZ)
docker_static=$(cat "$B/offline/docker/VERSION" 2>/dev/null || echo none)
compose=$([ -f "$B/offline/docker/docker-compose" ] && echo yes || echo no)
debs=$(ls "$B/offline/debs" 2>/dev/null | tr '\n' ' ')
wheels=$(ls "$B/offline/wheels" | wc -l)
EOF

FILE="$OUT/didban-offline-$VER-$ARCH.tar.gz"
say "packing $FILE …"
tar -C "$WORK" -czf "$FILE" didban
say "done: $FILE ($(du -h "$FILE" | cut -f1))"
cat "$B/offline/MANIFEST"
echo
echo "On the offline server:  tar xzf $(basename "$FILE") && cd didban && sudo bash install.sh"
