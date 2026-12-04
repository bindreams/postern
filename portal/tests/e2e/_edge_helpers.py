"""Helpers bound to the ``postern-e2e-edge`` compose project.

Thin wrappers around ``_helpers.compose`` / ``_helpers.compose_exec`` that bind
the project name and compose-file list, plus utilities for seeding the
postern-edge volume and restarting nginx.

Tests import from here; ``_helpers`` stays single-project (the base e2e stack).
"""

from __future__ import annotations

import subprocess
import tempfile
import time
from pathlib import Path

import httpx

from . import _helpers
from ._helpers import E2E_NGINX_IMAGE, TESTS_E2E_DIR, run

PROJECT_EDGE = "postern-e2e-edge"
COMPOSE_FILES_EDGE: tuple[Path, ...] = (TESTS_E2E_DIR / "e2e-edge.compose.yaml", )

EDGE_BASE_URL = "https://postern.test:8453"
# container_name pinned in e2e-edge.compose.yaml; used for docker restart.
EDGE_NGINX_CONTAINER = "postern-e2e-edge-nginx"
# Named volume that nginx reads RO; helper containers write RW to seed it.
EDGE_VOLUME_NAME = "postern-e2e-edge-edge"

# Where nginx.conf.tmpl's `pid` and pidfile.sh's PIDFILE put the pidfile; only for `docker cp` from a stopped container,
# where pidfile.sh cannot run. Live reads go through pidfile.sh itself.
NGINX_PIDFILE = "/run/nginx/nginx.pid"

# Sanity-check: a naming collision would make two e2e projects fight over the
# same Docker resources (networks, volumes).
assert PROJECT_EDGE != _helpers.PROJECT, "PROJECT_EDGE must differ from _helpers.PROJECT"


# Compose primitives ===================================================================================================
def compose_edge(*args: str) -> list[str]:
    return _helpers.compose(*args, project=PROJECT_EDGE, files=COMPOSE_FILES_EDGE)


# Edge-volume helpers ==================================================================================================
def _wait_nginx_healthy(*, timeout: float = 30.0) -> None:
    """Poll Docker's healthcheck status for the edge nginx container until healthy.

    Gates readiness on Docker's own healthcheck primitive -- the container is
    not considered ready until its healthcheck reports ``healthy``.  ``timeout``
    is the failure bound surfaced to the operator ("nginx did not become healthy
    after {timeout}s").
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = subprocess.run(
            ["docker", "inspect", "--format", "{{.State.Health.Status}}", EDGE_NGINX_CONTAINER],
            capture_output=True,
            text=True,
        )
        if result.stdout.strip() == "healthy":
            return
        time.sleep(0.5)
    raise AssertionError(f"edge nginx did not become healthy after {timeout}s")


def seed_edge_ranges(*, ranges_conf: str = "set_real_ip_from 0.0.0.0/0;\n") -> None:
    """Write a Cloudflare-ranges conf into the postern-edge volume and restart nginx.

    Uses an ephemeral one-off container (E2E_NGINX_IMAGE, UID 0 so it can write to
    the root-owned volume) with an atomic rename (mv) so the inotifyd watcher
    inside nginx also sees IN_MOVED_TO.  After writing, RESTART the nginx
    container -- not just ``nginx -s reload`` -- so the old worker (old
    config) is gone for good and render.sh re-runs against the on-disk ranges.
    Docker resets health to ``starting`` on restart; the healthcheck probes
    the portal (a certless self-probe is blocked by ``ssl_verify_client on``),
    so "healthy" proves the container is up, not that :443 is bound.  If nginx
    is not serving yet, the test fails loudly with a connection error -- it
    can never silently read the stale config.

    ``ranges_conf`` defaults to ``set_real_ip_from 0.0.0.0/0;`` (trust all
    sources) so CF-Connecting-IP is recovered from any test client IP.  Pass a
    narrower CIDR when you need to test trust boundaries.
    """
    # Write via stdin to avoid shell-quoting the ranges_conf content.
    run(
        [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "-i",
            "--user",
            "0",  # UID 0 can write to the root-owned volume mount
            "--entrypoint",
            "sh",
            "--volume",
            f"{EDGE_VOLUME_NAME}:/edge",
            E2E_NGINX_IMAGE,
            "-c",
            "cat > /edge/.cloudflare-ranges.conf.tmp && "
            "mv /edge/.cloudflare-ranges.conf.tmp /edge/cloudflare-ranges.conf",
        ],
        input=ranges_conf,
    )
    # Restart (not just reload): the old worker dies with the container, so a
    # stale-config read is impossible; worst case is a loud connection error.
    run(["docker", "restart", EDGE_NGINX_CONTAINER])
    _wait_nginx_healthy()


# Ungraceful-restart helpers ===========================================================================================
def _container_state(container: str) -> tuple[str, int]:
    """(status, last exit code) for ``container``."""
    result = run(["docker", "inspect", "--format", "{{.State.Status}} {{.State.ExitCode}}", container])
    status, _, exit_code = result.stdout.strip().partition(" ")
    return status, int(exit_code)


def _read_stale_pidfile() -> str:
    """Read the pidfile out of the STOPPED container's writable layer.

    ``docker cp`` rather than ``docker exec``: the container is not running, and
    the point is to observe the file the dead process left behind.  Returns ""
    when no pidfile is present.
    """
    with tempfile.TemporaryDirectory() as tmpdir:
        dest = Path(tmpdir) / "nginx.pid"
        result = subprocess.run(
            ["docker", "cp", f"{EDGE_NGINX_CONTAINER}:{NGINX_PIDFILE}",
             str(dest)],
            capture_output=True,
            text=True,
        )
        if result.returncode != 0 or not dest.exists():
            return ""
        return dest.read_text().strip()


def hard_restart_nginx() -> tuple[str, str]:
    """SIGKILL the edge nginx, start it again, and wait for its master; return (stale_pid, master_pid).

    This is the host-reboot path, and it is NOT what ``seed_edge_ranges`` does.
    ``docker restart`` is graceful: nginx catches SIGTERM and unlinks its own
    pidfile, so the container comes back with clean ``/run/nginx/`` state.  That is why
    every restart this suite already performs stays green regardless of issue
    #245 -- and why the bug survived in production for twelve weeks.  Only an
    ungraceful death (host reboot, SIGKILL, the daemon going down under the
    container) leaves the pidfile behind, because it lives in the
    container's writable layer rather than on a tmpfs.

    ``stale_pid`` is the precondition check: a container that left no pidfile would
    pass vacuously. It need not equal the new entrypoint's pid. ``master_pid`` is
    the restarted container's nginx master, read from its process tree. Raises
    with the exit code if the container stops -- 128+1=129 is the signature of the
    entrypoint being SIGHUPed by its stale pidfile.
    """
    run(["docker", "kill", "--signal=KILL", EDGE_NGINX_CONTAINER])
    # `docker wait` blocks until the container is no longer running and prints its exit code.
    killed_exit = run(["docker", "wait", EDGE_NGINX_CONTAINER]).stdout.strip()
    assert killed_exit == "137", f"expected exit 137 (128+SIGKILL) after SIGKILL; got {killed_exit!r}"

    stale_pid = _read_stale_pidfile()
    run(["docker", "start", EDGE_NGINX_CONTAINER])
    return stale_pid, wait_nginx_master()


def wait_nginx_master(container: str = EDGE_NGINX_CONTAINER) -> str:
    """Block until ``container`` runs an nginx master; return its pid, read from the process tree.

    Not from the pidfile: a pidfile at a path nginx does not write would make this wait forever instead of letting
    the caller assert the mismatch. nginx writes its pidfile before it renames itself ``master process``, so the
    pidfile is final once this returns. Raises with the exit code and the run's logs if the container stops; re-checks
    with no cap.
    """
    while True:
        _raise_if_stopped(container)
        try:
            master = process_tree_master_pid(container)
        except AssertionError:
            _raise_if_stopped(container)  # it stopped between the two reads
            raise
        if master:
            return master
        time.sleep(0.2)


def _raise_if_stopped(container: str) -> None:
    status, exit_code = _container_state(container)
    if status == "running":
        return
    signal_note = " (128+1: killed by SIGHUP -- see issue #245)" if exit_code == 129 else ""
    raise AssertionError(
        f"nginx in {container} stopped before its master came up: status={status!r} "
        f"exit={exit_code}{signal_note}. Logs:\n{logs_since_last_start(container)}"
    )


def wait_for_portal_through_nginx(client: httpx.Client) -> None:
    """Block until nginx proxies ``/healthz`` to the portal with a 200.

    nginx resolves the portal upstream in the background after a start (``resolve``
    in nginx.conf.tmpl), so proxied requests 502 until that lookup lands: a live
    master is not yet a usable proxy. ``/healthz`` rather than ``/login``, which
    is rate limited and would spend its burst on the polling. Re-requests with no cap.
    """
    while True:
        response = client.get("/healthz")
        if response.status_code == 200:
            return
        assert response.status_code == 502, f"unexpected status {response.status_code} from /healthz after restart"
        time.sleep(0.2)


def stop_nginx_and_read_run_logs() -> str:
    """Stop the edge nginx gracefully, return that run's complete logs, and start it again.

    The container has exited when ``docker stop`` returns, so Docker has flushed all
    of the run's output and one read is complete: a line's absence is proof it was
    never logged. The container is started again and waited to a live master, because
    later tests in the project use it.
    """
    run(["docker", "stop", EDGE_NGINX_CONTAINER])
    try:
        return logs_since_last_start()
    finally:
        run(["docker", "start", EDGE_NGINX_CONTAINER])
        wait_nginx_master()


def _exec_in_nginx_result(*argv: str, container: str = EDGE_NGINX_CONTAINER) -> subprocess.CompletedProcess:
    """Run ``argv`` in ``container``; return the result, or raise per ``_exec_in_nginx``'s contract."""
    result = subprocess.run(["docker", "exec", container, *argv], capture_output=True, text=True)
    if result.returncode == 0 or (result.returncode == 1 and not result.stderr.strip()):
        return result
    raise AssertionError(f"probe {argv!r} failed in {container}: exit {result.returncode}: {result.stderr.strip()!r}")


def _exec_in_nginx(*argv: str, container: str = EDGE_NGINX_CONTAINER) -> str:
    """Run ``argv`` in ``container``; return its stripped stdout, or "" for "nothing there".

    Exit 1 with empty stderr is how every probe used here (missing file, no live master) says "nothing there" -- the
    regression symptom, so it is returned. Any other failure (including docker's own errors) means the probe itself is
    broken and raises with stderr rather than spinning.
    """
    return _exec_in_nginx_result(*argv, container=container).stdout.strip()


def live_master_pid(container: str = EDGE_NGINX_CONTAINER) -> str:
    """The pid the entrypoint's pidfile names IF it is a live nginx master, else "".

    Runs the entrypoint's own probe (``nginx_master_pid`` in pidfile.sh), so the test and the guard agree on what "a
    live master" means and on which file is the pidfile.  Because the entrypoint ends in ``exec nginx``, the master's
    pid is the one the entrypoint SHELL held; the runtime picks it, so compare readings of one boot with each other,
    never with a killed container's pid.
    """
    return _exec_in_nginx("sh", "-c", ". /usr/local/bin/pidfile.sh; nginx_master_pid", container=container)


# Exits 2 (with cat's stderr) on an unreadable children list, so the caller raises rather than waiting on it. An empty
# list is "no master yet": tini may not have forked the entrypoint. A child that exits mid-loop is a miss, not a failure.
_PROCESS_TREE_MASTER_PROBE = """children="$(cat /proc/1/task/1/children)" || exit 2
for pid in $children; do
    if grep -qs "master process" "/proc/$pid/cmdline"; then
        echo "$pid"
    fi
done
exit 0
"""


def process_tree_master_pid(container: str = EDGE_NGINX_CONTAINER) -> str:
    """The pid of the nginx master that tini (PID 1) supervises, else "" while there is none yet.

    Read from the process tree, independent of the pidfile, so a test can check the pidfile against what is actually
    running rather than against itself. Raises if tini's children cannot be read.
    """
    return _exec_in_nginx("sh", "-c", _PROCESS_TREE_MASTER_PROBE, container=container)


def logs_since_last_start(container: str = EDGE_NGINX_CONTAINER) -> str:
    """Container logs from the current run only, so a restart's output is isolated."""
    started = run(["docker", "inspect", "--format", "{{.State.StartedAt}}", container])
    result = subprocess.run(
        ["docker", "logs", "--since", started.stdout.strip(), container],
        capture_output=True,
        text=True,
    )
    return result.stdout + result.stderr


def remove_edge_ranges() -> None:
    """Remove the seeded ranges file and restart nginx (fixture teardown)."""
    run([
        "docker",
        "run",
        "--rm",
        "--network",
        "none",
        "--user",
        "0",
        "--entrypoint",
        "sh",
        "--volume",
        f"{EDGE_VOLUME_NAME}:/edge",
        E2E_NGINX_IMAGE,
        "-c",
        "rm -f /edge/cloudflare-ranges.conf",
    ])
    run(["docker", "restart", EDGE_NGINX_CONTAINER])
    _wait_nginx_healthy()
