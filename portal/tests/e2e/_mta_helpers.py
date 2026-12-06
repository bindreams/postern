"""Helpers bound to the ``postern-e2e-mta`` compose project.

Thin wrappers around ``_helpers.compose`` / ``_helpers.compose_exec`` that bind
the project name and compose-file list. Plus a few MTA-specific utilities for
reading the DKIM volume, inspecting docker state, and waiting for healthy
containers.

Tests should import from here; ``_helpers`` stays single-project (the existing
``e2e.compose.yaml`` stack).
"""

from __future__ import annotations

import ipaddress
import json
import logging
import re
import subprocess
import time
from collections.abc import Callable
from pathlib import Path

# Re-exported for e2e callers; see _compose.py's production_mta_submit_subnet docstring.
from .._compose import production_mta_submit_subnet  # noqa: F401
from . import _helpers
from ._helpers import TESTS_E2E_DIR, run

logger = logging.getLogger(__name__)

PROJECT_MTA = "postern-e2e-mta"
COMPOSE_FILES_MTA: tuple[Path, ...] = (
    TESTS_E2E_DIR / "e2e.compose.yaml",
    TESTS_E2E_DIR / "e2e-mta.compose.yaml",
)

# Refuse to silently use the wrong project. If a future refactor makes these match
# the base e2e project, fixtures targeting different stacks would collide.
assert PROJECT_MTA != _helpers.PROJECT, ("PROJECT_MTA must differ from _helpers.PROJECT to keep stacks isolated")


# Compose primitives ===================================================================================================
def compose_mta(*args: str) -> list[str]:
    return _helpers.compose(*args, project=PROJECT_MTA, files=COMPOSE_FILES_MTA)


def compose_mta_exec(
    *cmd: str,
    service: str = "portal",
    stdin: str | None = None,
) -> subprocess.CompletedProcess:
    return _helpers.compose_exec(*cmd, service=service, project=PROJECT_MTA, files=COMPOSE_FILES_MTA, stdin=stdin)


def mta_exec(*cmd: str, stdin: str | None = None) -> subprocess.CompletedProcess:
    return compose_mta_exec(*cmd, service="mta", stdin=stdin)


def portal_mta_exec(*cmd: str, stdin: str | None = None) -> subprocess.CompletedProcess:
    return compose_mta_exec(*cmd, service="portal", stdin=stdin)


# TLS probes (run inside the mta container) ============================================================================
# "Negotiated TLS1.3 group: X25519MLKEM768", "Peer Temp Key: X25519, 253 bits", "Peer Temp Key: ECDH, prime256v1, ..."
_NEGOTIATED_GROUP_RE = re.compile(
    r"^(?:Negotiated TLS1\.3 group: (\S+)|Peer Temp Key: (?:(?:EC)?DH, )?([^,\s]+))", re.MULTILINE
)


def s_client_starttls(port: int, *args: str) -> subprocess.CompletedProcess:
    """Run ``openssl s_client -starttls smtp -brief`` against ``127.0.0.1:<port>`` inside the mta container.

    Returns with stdout and stderr merged and the exit status unchecked: a refused handshake is an outcome to assert
    on. ``CONNECTION ESTABLISHED`` in the output marks a completed handshake.
    """
    return subprocess.run(
        compose_mta(
            "exec", "-T", "mta", "openssl", "s_client", "-starttls", "smtp", "-connect", f"127.0.0.1:{port}", "-brief",
            "-no_ign_eof", *args
        ),
        input="",
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=False,
    )


def negotiated_group(s_client_output: str) -> str | None:
    """The key-exchange group ``s_client -brief`` reports, or None if it reports none."""
    m = _NEGOTIATED_GROUP_RE.search(s_client_output)
    return (m.group(1) or m.group(2)) if m else None


def follow_logs_until(container: str,
                      done: Callable[[list[str]], bool],
                      what: str,
                      *,
                      since: str | None = None) -> list[str]:
    """``container``'s log lines (stdout and stderr), followed until ``done(lines)``; fails, naming ``what``, if the
    container stops first. ``since`` is passed to ``docker logs --since``."""
    cmd = ["docker", "logs", "--follow", *(["--since", since] if since is not None else []), container]
    follow = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    assert follow.stdout is not None
    lines: list[str] = []
    try:
        for line in follow.stdout:
            lines.append(line)
            if done(lines):
                return lines
    finally:
        follow.kill()
        follow.wait()
    raise AssertionError(f"{container} stopped before {what}:\n" + "".join(lines))


# DKIM volume access (read via the mta container) ======================================================================
def read_dkim_volume_file(path: str) -> str:
    """Read a file under ``/var/lib/opendkim/`` via the mta container.

    We read from mta (not portal) because:
    - state.json is written by the provisioner via tempfile.mkstemp -> mode 0600,
      owned by opendkim (110:110). The portal runs as the unprivileged
      ``nonroot`` user (UID 65532) and cannot read 0600 files even through the
      :ro mount.
    - The mta container's runtime is alpine-base-dev (busybox + cat). Running
      as the image default user (root in -dev), it can read any file regardless
      of mode.
    """
    if not path.startswith("/var/lib/opendkim/") and not path.startswith("var/lib/opendkim/"):
        # Accept relative names like "state.json" or "<selector>.txt".
        path = f"/var/lib/opendkim/{path.lstrip('/')}"
    return mta_exec("cat", path).stdout


def get_provisioner_state() -> dict:
    """Return the parsed contents of state.json from the DKIM volume."""
    return json.loads(read_dkim_volume_file("state.json"))


# Docker introspection (host-side) =====================================================================================
def get_container_id(service: str) -> str:
    return _helpers.get_container_id(service, project=PROJECT_MTA, files=COMPOSE_FILES_MTA)


docker_inspect = _helpers.docker_inspect


def network_inspect(name: str) -> dict:
    out = run(["docker", "network", "inspect", name]).stdout
    parsed = json.loads(out)
    if not parsed:
        raise AssertionError(f"docker network {name!r} not found")
    return parsed[0]


# Shared live assertions ===============================================================================================
def assert_mta_submit_network_is_internal_and_disjoint(*, network_name: str, container_id: str) -> None:
    """`mta-submit` is internal: true with a pinned /29 subnet (architectural
    invariant in CLAUDE.md). A "simplification" that drops `internal: true`
    would let any service relay through mta unauthenticated.

    The expected subnet is read back off the running container's own
    MTA_SUBMIT_CIDR rather than hardcoded: the live network and the value
    Postfix renders `mynetworks` from must be the same string, and comparing
    them directly is what that pins. The subnet must also differ from
    production's, or this stack could not have started on a host that
    already runs one.

    """
    env = docker_inspect(container_id, "{{range .Config.Env}}{{println .}}{{end}}").splitlines()
    values = [line.split("=", 1)[1] for line in env if line.startswith("MTA_SUBMIT_CIDR=")]
    assert len(values) == 1, f"expected exactly one MTA_SUBMIT_CIDR in the mta container env, got {values!r}"
    expected = values[0]

    info = network_inspect(network_name)
    assert info.get("Internal") is True, f"network not internal: Internal={info.get('Internal')!r}"
    cfgs = (info.get("IPAM", {}) or {}).get("Config", []) or []
    subnets = [c.get("Subnet") for c in cfgs]
    assert subnets == [expected], (
        f"{network_name} subnets {subnets!r} != the mta container's MTA_SUBMIT_CIDR {expected!r}; "
        "mynetworks is rendered from the latter, so a mismatch rejects submission with 554 5.7.1"
    )
    # Compared as networks, not strings: a range that merely *contains*
    # production's /29 (e.g. a typo'd /28) is just as fatal as an exact
    # duplicate -- Docker refuses the overlap either way, and a `!=` string
    # compare would miss it (see the same reasoning in
    # test_pinned_subnets_are_pairwise_disjoint, test_compose_colocation.py).
    production_subnet = production_mta_submit_subnet()
    assert not ipaddress.ip_network(expected).overlaps(ipaddress.ip_network(production_subnet)), (
        f"the {network_name} network ({expected}) overlaps production's subnet "
        f"({production_subnet}); Docker refuses overlapping subnets, so this stack cannot "
        "start on a host that already runs production"
    )


def wait_for_healthy(container_id: str, *, timeout: float = 60.0) -> None:
    """Poll docker until a container's health status is ``healthy`` (or fail)."""
    deadline = time.monotonic() + timeout
    last = "<unknown>"
    while time.monotonic() < deadline:
        try:
            last = docker_inspect(container_id, "{{.State.Health.Status}}")
        except subprocess.CalledProcessError:
            last = "<inspect-failed>"
        if last == "healthy":
            return
        time.sleep(0.5)
    raise AssertionError(f"container {container_id} not healthy after {timeout}s (last status: {last!r})")
