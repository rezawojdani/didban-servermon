"""Host access when Didban runs inside a Docker container.

The container runs with pid=host, network=host, privileged, and the host root mounted at /host.
- host files:     hp("/etc/os-release")      -> "/host/etc/os-release"
- host commands:  cmd(["systemctl", ...])    -> nsenter into the host's namespaces (uses host binaries)
Without Docker both are no-ops.
"""
from __future__ import annotations

import os
import posixpath
import shutil

IN_DOCKER = "1" in (os.environ.get("DIDBAN_IN_DOCKER"), os.environ.get("SERVERMON_IN_DOCKER"))
HOST_ROOT = (os.environ.get("DIDBAN_HOST_ROOT") or "/host").rstrip("/") if IN_DOCKER else ""
# no -p: the container already shares the host PID namespace (and nsenter then execs without forking)
NSENTER = ["nsenter", "-t", "1", "-m", "-u", "-i", "-n", "--"]


def hp(path: str) -> str:
    """Host path -> path readable from this process."""
    if IN_DOCKER and path and path.startswith("/") and not path.startswith(HOST_ROOT + "/"):
        return HOST_ROOT + path
    return path


def unhp(path: str) -> str:
    """Path readable from this process -> host path."""
    if IN_DOCKER and path.startswith(HOST_ROOT + "/"):
        return path[len(HOST_ROOT):]
    if IN_DOCKER and path == HOST_ROOT:
        return "/"
    return path


def cmd(argv):
    """Run a command on the host (nsenter when containerized)."""
    return NSENTER + list(argv) if IN_DOCKER else list(argv)


HOST_BIN_DIRS = ("/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin")


def has(name: str) -> bool:
    """Is a program installed on the host?

    In Docker we look at the host's files under /host. Many host programs are symlinks with ABSOLUTE
    targets (Debian: /usr/bin/nvidia-smi -> /etc/alternatives/... -> /usr/lib/nvidia/current/nvidia-smi),
    which would resolve inside the container, so the link chain is followed manually within /host."""
    if not IN_DOCKER:
        return shutil.which(name) is not None
    return any(host_exists(d + "/" + name) for d in HOST_BIN_DIRS)


def host_exists(path: str, _depth: int = 0) -> bool:
    """os.path.exists for a HOST path, following absolute symlinks inside the host root."""
    p = hp(path)
    if not os.path.lexists(p):
        return False
    if not os.path.islink(p) or _depth > 10:
        return True
    target = os.readlink(p)
    if not target.startswith("/"):
        target = posixpath.normpath(posixpath.join(posixpath.dirname(path), target))
    return host_exists(target, _depth + 1)
