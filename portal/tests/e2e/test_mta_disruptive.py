"""Disruptive MTA tests: inbound TLS with an RSA certificate; opendkim down -> milter tempfail.

Isolated in its own file so the module-scoped restore fixtures can `compose
restart mta` without affecting other tests. The shared session-scoped
``mta_e2e_stack`` survives the restart (the fixture targets one service).

Marker (`e2e_mta`) is added by ``conftest.pytest_collection_modifyitems``;
this file does not declare ``pytestmark``.
"""

from __future__ import annotations

import subprocess
import time
from collections.abc import Iterator

import pytest

from ._helpers import run
from ._mta_helpers import (
    compose_mta,
    get_container_id,
    mta_exec,
    portal_mta_exec,  # noqa: F401  (kept available for any future test in this module)
    s_client_starttls,
    wait_for_healthy,
)


def _restart_mta() -> None:
    """Restart the mta, which re-renders its configuration, and wait for it to be healthy again."""
    subprocess.run(compose_mta("restart", "mta"), check=False)
    try:
        wait_for_healthy(get_container_id("mta"), timeout=90)
    except AssertionError:
        # If the restart fails to come back, surface a loud signal but
        # don't mask the original test failure.
        print("WARNING: mta did not return to healthy state after restart")  # noqa: T201


# Inbound TLS with an RSA certificate ==================================================================================
RSA_PROBE_DIR = "/tmp/rsa-probe"
RSA_PROBE_CN = "rsa-probe.postern.test"
# Inbound port -> (master.cf service, loopback port of its RSA-certificate copy).
RSA_PROBE_SERVICES = {25: ("smtp", 10025), 587: ("submission", 10587)}

_WAIT_FOR_LISTENER = """
import socket, sys, time
while True:
    try:
        socket.create_connection(("127.0.0.1", int(sys.argv[1]))).close()
        break
    except ConnectionRefusedError:
        time.sleep(0.05)
"""


@pytest.fixture(scope="module")
def rsa_probe_ports(mta_e2e_stack) -> Iterator[dict[int, int]]:
    """Copies of the port 25 and 587 services on loopback ports, serving an RSA-2048 certificate.

    Plain-RSA key exchange needs an RSA certificate, which production has and the e2e stack does not. The copies are
    new master.cf services rather than a reload of 25/587: after a reload, smtpd processes of the old configuration keep
    accepting on the shared socket until they notice the master's restart, while a new service listens only once the
    master has loaded it. Yields inbound port -> copy port.
    """
    try:
        mta_exec(
            "sh", "-c", f"mkdir -p {RSA_PROBE_DIR} && openssl req -x509 -newkey rsa:2048 -nodes -days 1"
            f" -keyout {RSA_PROBE_DIR}/key.pem -out {RSA_PROBE_DIR}/cert.pem -subj /CN={RSA_PROBE_CN}"
        )
        for service, copy_port in RSA_PROBE_SERVICES.values():
            entry = mta_exec("postconf", "-M", f"{service}/inet").stdout.split(maxsplit=1)[1].strip()
            name = f"127.0.0.1:{copy_port}"
            mta_exec(
                "postconf", "-M", f"{name}/inet={name} {entry}"
                f" -o smtpd_tls_cert_file={RSA_PROBE_DIR}/cert.pem -o smtpd_tls_key_file={RSA_PROBE_DIR}/key.pem"
            )
        mta_exec("postfix", "reload")
        for _, copy_port in RSA_PROBE_SERVICES.values():
            mta_exec("python3", "-c", _WAIT_FOR_LISTENER, str(copy_port))
        yield {port: copy_port for port, (_, copy_port) in RSA_PROBE_SERVICES.items()}
    finally:
        copies = " ".join(f"127.0.0.1:{copy_port}/inet" for _, copy_port in RSA_PROBE_SERVICES.values())
        mta_exec("sh", "-c", f"set -e; postconf -MX {copies}; rm -rf {RSA_PROBE_DIR}; postfix reload")


@pytest.mark.parametrize("port", RSA_PROBE_SERVICES)
def test_inbound_refuses_plain_rsa_key_exchange(rsa_probe_ports, port):
    """A TLS 1.2 client that offers only plain-RSA key exchange (no forward secrecy) gets no session."""
    result = s_client_starttls(rsa_probe_ports[port], "-tls1_2", "-cipher", "kRSA")
    assert "CONNECTION ESTABLISHED" not in result.stdout, result.stdout
    assert result.returncode != 0, result.stdout


@pytest.mark.parametrize("port", RSA_PROBE_SERVICES)
def test_inbound_accepts_ecdhe_rsa_tls12(rsa_probe_ports, port):
    result = s_client_starttls(rsa_probe_ports[port], "-tls1_2", "-cipher", "ECDHE-RSA-AES128-GCM-SHA256")
    assert "CONNECTION ESTABLISHED" in result.stdout, result.stdout
    assert f"Peer certificate: CN={RSA_PROBE_CN}" in result.stdout, result.stdout
    assert "Ciphersuite: ECDHE-RSA-AES128-GCM-SHA256" in result.stdout, result.stdout


@pytest.mark.parametrize("port", RSA_PROBE_SERVICES)
def test_inbound_accepts_default_tls13_with_rsa_certificate(rsa_probe_ports, port):
    result = s_client_starttls(rsa_probe_ports[port])
    assert "CONNECTION ESTABLISHED" in result.stdout, result.stdout
    assert f"Peer certificate: CN={RSA_PROBE_CN}" in result.stdout, result.stdout
    assert "Protocol version: TLSv1.3" in result.stdout, result.stdout


# Milter ===============================================================================================================
@pytest.fixture(scope="module")
def _disrupted_opendkim(mta_e2e_stack):
    """Kill opendkim before the test runs; restart the mta container after.

    The mta entrypoint Popens opendkim once and never respawns it. With
    ``milter_default_action = tempfail`` (an architectural invariant in
    CLAUDE.md), every SMTP transaction is rejected with 451 while opendkim is
    down -- exactly what the test verifies.

    The teardown does ``compose restart mta`` which re-runs the entrypoint
    (and re-spawns opendkim). state.json + key files survive on the volume,
    so the new entrypoint reuses them.
    """
    # Kill the opendkim process. The container default user (root) can't kill
    # it -- the compose `cap_drop: [ALL]` strips CAP_KILL, so root cannot
    # signal processes owned by other users. opendkim runs as the `opendkim`
    # user (UID 110), so we exec the kill as that user; a process can always
    # signal its own.
    # We read /proc/*/comm (not pkill -f) so the shell's argv -- which
    # contains "opendkim" via -c -- doesn't trigger signal-suicide.
    kill_script = (
        "for p in /proc/[0-9]*; do "
        "  pid=${p##*/}; "
        "  comm=$(cat $p/comm 2>/dev/null); "
        "  if [ \"$comm\" = opendkim ]; then "
        "    echo killing pid=$pid comm=$comm; "
        "    kill -9 $pid; "
        "  fi; "
        "done"
    )
    subprocess.run(
        compose_mta("exec", "-T", "--user", "opendkim", "mta", "sh", "-c", kill_script),
        capture_output=True,
        text=True,
        check=False,
    )
    # Verify opendkim is actually dead. Without this, an environment where
    # something respawns opendkim would silently invalidate the test.
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        result = subprocess.run(
            compose_mta("exec", "-T", "mta", "pgrep", "-x", "opendkim"),
            capture_output=True,
            text=True,
            check=False,
        )
        # pgrep returns 1 when no match; we want no match.
        if result.returncode == 1 and not result.stdout.strip():
            break
        time.sleep(0.2)
    else:
        ps_dump = subprocess.run(
            compose_mta("exec", "-T", "mta", "ps", "-ef"),
            capture_output=True,
            text=True,
            check=False,
        ).stdout
        raise AssertionError(
            "opendkim is still running after pkill -9 -f -- the test cannot verify "
            "milter tempfail behaviour. Last pgrep output: " + result.stdout.strip() + "\nFull `ps -ef`:\n" + ps_dump
        )
    # Confirm port 8891 (milter) actually closed. With opendkim PID gone the
    # listening socket is closed by the kernel; allow a brief race window.
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        probe = subprocess.run(
            compose_mta("exec", "-T", "mta", "sh", "-c", "nc -z -w 1 127.0.0.1 8891 && echo OPEN || echo CLOSED"),
            capture_output=True,
            text=True,
            check=False,
        )
        if "CLOSED" in probe.stdout:
            break
        time.sleep(0.2)
    else:
        ps_dump = subprocess.run(
            compose_mta("exec", "-T", "mta", "ps", "-ef"),
            capture_output=True,
            text=True,
            check=False,
        ).stdout
        raise AssertionError(
            "127.0.0.1:8891 is still accepting connections after killing opendkim "
            "-- milter is reachable, the test cannot prove tempfail behaviour.\n"
            f"Full `ps -ef`:\n{ps_dump}"
        )
    try:
        yield
    finally:
        # Best-effort: even if the test failed, get opendkim back up so the
        # session can tear down cleanly.
        _restart_mta()


def test_milter_tempfails_when_opendkim_down(
    portal_mta_client,
    mailpit_mta_client,
    fresh_mta_user,
    _disrupted_opendkim,
):
    """With opendkim down, the smtpd milter is unreachable. Per
    `milter_default_action = tempfail` (loaded from main.cf.tmpl), Postfix
    rejects the SMTP transaction with a 4xx status; nothing reaches mailpit.

    Pinning this behavior catches a regression where someone "fixes
    resilience" by switching the default to ``accept`` (which would defeat
    DMARC p=reject by letting unsigned mail escape).
    """
    email = "tempfail@postern.test"
    fresh_mta_user("Tempfail Test", email)

    # The portal's POST /login swallows email-send errors and still returns 303
    # (it doesn't tell the user "we couldn't send"). What we verify is the mta-
    # side outcome: no message reaches the recipient.
    r = portal_mta_client.post("/login", data={"email": email})
    assert r.status_code == 303

    mailpit_mta_client.assert_no_message_to(email, wait=15.0)

    # Confirm the queue holds the message (or that the smtpd transaction was
    # rejected outright). Either is correct; both rule out "leaked unsigned".
    queue = mta_exec("postqueue", "-p").stdout
    log_excerpt = run(["docker", "logs", "--tail", "100", get_container_id("mta")]).stdout
    queue_or_rejected = (
        "postern.test" in queue or "Mail queue is empty" not in queue or "451" in log_excerpt
        or "tempfail" in log_excerpt.lower()
    )
    assert queue_or_rejected, (
        f"expected queue evidence or 451/tempfail in mta logs while opendkim is down; "
        f"postqueue:\n{queue!r}\nlast 100 mta log lines:\n{log_excerpt!r}"
    )
