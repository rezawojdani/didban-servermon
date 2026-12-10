# Didban container image
# Runs with pid=host, network=host, privileged and the host root at /host (see deploy/docker-compose.template.yml),
# so it can monitor the whole server; host commands (systemctl, journalctl, auditctl…) run via nsenter.
ARG PY_IMAGE=python:3.12-slim
FROM ${PY_IMAGE}

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PIP_NO_CACHE_DIR=1 \
    DIDBAN_IN_DOCKER=1 DIDBAN_HOST_ROOT=/host

# No apt-get here on purpose: Debian mirrors are often unreachable from build containers.
# nsenter (util-linux) is already in the base image; rsync, inotifywait, journalctl, systemctl…
# are the HOST's programs, run through nsenter (install.sh installs them on the host).

WORKDIR /srv/didban
COPY requirements.txt .
ARG PIP_INDEX_URL=
RUN pip install -r requirements.txt "anthropic>=1.1" ${PIP_INDEX_URL:+--index-url $PIP_INDEX_URL}

COPY app ./app

# healthy = the service accepts connections on its port. (An agent only talks mutual TLS with its hub and has no
# login page, so an HTTP request from here would always fail even though it works.)
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import json,os,socket;c=json.load(open(os.environ['DIDBAN_CONFIG']));h=c.get('host') or '127.0.0.1';h='127.0.0.1' if h in ('0.0.0.0','::','') else h;socket.create_connection((h,int(c['port'])),4).close()"
CMD ["python", "-m", "app.main"]
