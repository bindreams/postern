"""End-to-end tests for the Postern portal.

These tests boot the real compose stack and prove that:
  1. A full OTP login flow works against HTTPS.
  2. A byte actually round-trips through a reconciler-spawned ss-* container.
  3. The reconciler responds correctly to image upgrades, orphan containers,
     and portal shutdown.

Each test is auto-marked `e2e` by conftest. Run with:
    cd portal && uv run pytest -m e2e -v
"""

from __future__ import annotations

import ipaddress
import json
import subprocess
import time

import httpx
import pytest

from ._helpers import (
    E2E_SHADOWSOCKS_IMAGE,
    PROJECT,
    compose,
    compose_exec,
    container_exists,
    container_running,
    docker_inspect,
    get_container_id,
    query_db,
    run,
    run_sleeper,
    trigger_reconcile,
    postern_cli,
)


# Helpers ==============================================================================================================
def _login_complete(client: httpx.Client, mailpit, email: str) -> httpx.Response:
    """Drive the OTP flow to a logged-in state. Returns the final 303 response
    that set the session cookie. The client picks up cookies as we go."""
    r = client.post("/login", data={"email": email})
    assert r.status_code == 303
    assert r.headers["location"] == "/login/verify"
    assert "otp_email" in r.cookies

    code = mailpit.extract_otp(email)

    r = client.post("/login/verify", data={"code": code})
    assert r.status_code == 303, r.text
    assert r.headers["location"] == "/"
    assert "session" in r.cookies
    return r


def _launch_sslocal(ssclient_config_path: str) -> None:
    """Start sslocal in ssclient as a daemonized background process, then wait
    for the SOCKS port (1080) to accept connections before returning.

    First, kill any prior sslocal and wait for :1080 to drain. Without this,
    a parametrized test re-running `_launch_sslocal` would see the previous
    parametrization's sslocal still bound on 1080, `nc -z` would report READY
    immediately, and the new test's curl would tunnel through the WRONG
    sslocal (still configured for the prior connection). That is precisely
    the failure mode that lets the galoshes UDP test "pass" for an unrelated
    reason."""
    # Stop and reap any existing sslocal.
    subprocess.run(
        compose(
            "exec", "-T", "ssclient", "sh", "-c",
            "pkill -TERM -x sslocal 2>/dev/null; sleep 0.3; pkill -KILL -x sslocal 2>/dev/null; true"
        ),
        capture_output=True,
        text=True,
    )
    # Wait for :1080 to be FREE before launching the new sslocal.
    for _ in range(20):
        probe = subprocess.run(
            compose(
                "exec", "-T", "ssclient", "sh", "-c", "nc -z localhost 1080 2>/dev/null && echo BOUND || echo FREE"
            ),
            capture_output=True,
            text=True,
        )
        if "FREE" in probe.stdout:
            break
        time.sleep(0.25)
    else:
        raise AssertionError("port 1080 never freed after pkill -- prior sslocal not cleaned up")

    # `-d` detaches; using docker exec directly (no `sh -c`) so the pid
    # inherits the container's init and survives past our call returning.
    subprocess.run(
        compose("exec", "-d", "ssclient", "sslocal", "-c", ssclient_config_path),
        check=True,
    )
    # Poll for the SOCKS port until it accepts a TCP connect.
    for _ in range(20):
        probe = subprocess.run(
            compose(
                "exec", "-T", "ssclient", "sh", "-c", "nc -z localhost 1080 2>/dev/null && echo READY || echo NOTREADY"
            ),
            capture_output=True,
            text=True,
        )
        if "READY" in probe.stdout:
            return
        time.sleep(0.5)
    # Dump sslocal stderr on failure to aid debugging
    logs = subprocess.run(
        compose("exec", "-T", "ssclient", "sh", "-c", "pgrep -a sslocal || echo 'no sslocal process'"),
        capture_output=True,
        text=True,
    )
    raise AssertionError(f"sslocal SOCKS port never opened. pgrep: {logs.stdout!r}")


def _curl_through_tunnel() -> subprocess.CompletedProcess:
    """Fetch go-httpbin from ssclient through the running sslocal."""
    return subprocess.run(
        compose(
            "exec",
            "-T",
            "ssclient",
            "curl",
            "--silent",
            "--show-error",
            "--socks5-hostname",
            "localhost:1080",
            "--max-time",
            "10",
            "http://go-httpbin:8080/get",
        ),
        capture_output=True,
        text=True,
    )


def _wait_for_tunnel(name: str) -> None:
    """Retry until go-httpbin answers through the tunnel. Fails once the server container or sslocal has died.

    Uncapped: a tunnel that stays wedged with both alive ends at the test's timeout, whose report carries each failed
    curl's stderr, printed here."""
    while (result := _curl_through_tunnel()).returncode != 0:
        print(f"tunnel curl failed: {result.stderr!r}")
        state = docker_inspect(name, "{{.State.Status}} exit={{.State.ExitCode}} restarts={{.RestartCount}}")
        assert state == "running exit=0 restarts=0", f"{name} died: {state}; curl: {result.stderr!r}"
        sslocal = subprocess.run(
            compose("exec", "-T", "ssclient", "pgrep", "-x", "sslocal"), capture_output=True, text=True
        )
        # pgrep exits 1 silently when nothing matches; a failing `compose exec` says why on stderr.
        assert sslocal.returncode != 1 or sslocal.stderr, f"sslocal is gone; curl: {result.stderr!r}"
        assert sslocal.returncode == 0, f"pgrep in ssclient exited {sslocal.returncode}: {sslocal.stderr!r}"
    assert "go-httpbin" in json.loads(result.stdout)["url"], f"not go-httpbin's answer: {result.stdout!r}"


# Tunnel happy path ====================================================================================================
@pytest.mark.parametrize("plugin", ["v2ray-plugin", "galoshes"])
def test_happy_path_tunnel_routes_traffic(portal_client, mailpit_client, fresh_user, fresh_connection, plugin):
    """The single most important test: prove a byte tunnels end-to-end.
    Parametrized over both plugins -- galoshes wraps v2ray-plugin via yamux,
    so the same TCP-through-the-tunnel byte-roundtrip works for both."""
    email = f"happy-{plugin}@postern.test"
    fresh_user(f"Happy User {plugin}", email)
    conn_id, path_token = fresh_connection(email, f"happy-path-{plugin}", plugin=plugin)

    _login_complete(portal_client, mailpit_client, email)

    # Dashboard renders the connection
    r = portal_client.get("/")
    assert r.status_code == 200
    assert f"happy-path-{plugin}" in r.text

    # Download client config
    r = portal_client.get(f"/connection/{conn_id}/config")
    assert r.status_code == 200
    config = r.json()
    server = config["servers"][0]
    assert server["address"] == "postern.test"
    assert server["port"] == 443
    assert server["plugin"] == plugin
    assert server["plugin_opts"].startswith("tls;path=")
    assert f"path=/t/{path_token}" in server["plugin_opts"]
    assert server["plugin_opts"].endswith(f"host=postern.test")

    # Patch the config so it matches what the ssclient container can reach:
    #   - postern.test:443 -> ssclient is on the e2e-tunnel-entry network where
    #     nginx is aliased as postern.test, but nginx listens on 443 there too.
    #     So address+port are already correct.
    config_path_in_container = "/tmp/client.json"
    config_blob = json.dumps(config)
    subprocess.run(
        compose("exec", "-T", "ssclient", "sh", "-c", f"cat > {config_path_in_container}"),
        input=config_blob,
        text=True,
        check=True,
    )

    _launch_sslocal(config_path_in_container)

    # The actual byte-round-trip assertion: ssclient curls go-httpbin THROUGH the
    # ss-* container that nginx routes to. ssclient cannot reach go-httpbin
    # directly (different docker networks); the only path is the tunnel.
    result = _curl_through_tunnel()
    assert result.returncode == 0, f"tunnel curl failed: stderr={result.stderr!r}"
    body = json.loads(result.stdout)
    assert "url" in body and "go-httpbin" in body["url"]

    # Control: prove the success above wasn't because ssclient could reach
    # go-httpbin directly. A direct curl (no SOCKS) MUST fail at DNS resolution
    # (go-httpbin isn't on e2e-tunnel-entry). Asserting rc=6 specifically so a
    # future accidental network bridge that yields a TCP RST (rc=7) doesn't
    # silently satisfy this check.
    direct = subprocess.run(
        compose(
            "exec",
            "-T",
            "ssclient",
            "curl",
            "--silent",
            "--show-error",
            "--max-time",
            "3",
            "http://go-httpbin:8080/get",
        ),
        capture_output=True,
        text=True,
    )
    # curl rc 6 = couldn't resolve host; rc 28 = operation timed out (DNS too slow).
    # Both prove ssclient has no network route to go-httpbin. rc 7 (connection
    # refused) would mean a route exists -- that's the regression we're guarding.
    assert direct.returncode in (6, 28), (
        f"ssclient reached go-httpbin without the tunnel (curl rc={direct.returncode}, "
        f"stderr={direct.stderr!r}). Expected rc=6 (DNS resolution failure). "
        "The tunnel test above proves nothing if direct access succeeds."
    )


# Tunnel after a restart ===============================================================================================
# A case that also starts the stack took up to 23 s, near the default 30; each curl that times out adds 10 s.
@pytest.mark.timeout(180)
@pytest.mark.parametrize("plugin", ["v2ray-plugin", "galoshes"])
def test_tunnel_routes_traffic_after_its_container_restarts(
    portal_client, mailpit_client, fresh_user, fresh_connection, plugin
):
    """A connection keeps working after Docker stops and starts the same container, as a host reboot does."""
    email = f"restart-{plugin}@postern.test"
    fresh_user(f"Restart User {plugin}", email)
    conn_id, path_token = fresh_connection(email, f"restart-{plugin}", plugin=plugin)
    name = f"ss-{path_token}"

    _login_complete(portal_client, mailpit_client, email)
    config = portal_client.get(f"/connection/{conn_id}/config")
    assert config.status_code == 200
    config_path_in_container = "/tmp/client-restart.json"
    subprocess.run(
        compose("exec", "-T", "ssclient", "sh", "-c", f"cat > {config_path_in_container}"),
        input=config.text,
        text=True,
        check=True,
    )
    _launch_sslocal(config_path_in_container)
    _wait_for_tunnel(name)

    subprocess.run(["docker", "restart", name], check=True, capture_output=True)
    _wait_for_tunnel(name)


# UDP through galoshes =================================================================================================
def test_galoshes_tunnel_routes_udp(portal_client, mailpit_client, fresh_user, fresh_connection):
    """Galoshes adds UDP transport on top of v2ray-plugin via yamux. Send a
    UDP datagram through SOCKS5 UDP-ASSOCIATE; the echo MUST come back.

    Plain v2ray-plugin has no UDP path, so this test specifically discriminates
    between the two plugins. The negative control: temporarily swap
    plugin='galoshes' for plugin='v2ray-plugin' below and this test must
    time out -- if it passes for both, the test isn't exercising UDP."""
    import socket
    import struct

    email = "udp-galoshes@postern.test"
    fresh_user("UDP Galoshes", email)
    conn_id, _ = fresh_connection(email, "udp-galoshes", plugin="galoshes")

    _login_complete(portal_client, mailpit_client, email)
    r = portal_client.get(f"/connection/{conn_id}/config")
    config = r.json()
    # ss_config.client_config now sets mode=tcp_and_udp for galoshes -- pin the contract.
    assert config["servers"][0]["mode"] == "tcp_and_udp"

    config_path_in_container = "/tmp/client-udp.json"
    subprocess.run(
        compose("exec", "-T", "ssclient", "sh", "-c", f"cat > {config_path_in_container}"),
        input=json.dumps(config),
        text=True,
        check=True,
    )
    _launch_sslocal(config_path_in_container)

    # Pure-Python SOCKS5 UDP-ASSOCIATE probe. Runs inside ssclient.
    probe_py = r"""
import socket, struct, sys
PAYLOAD = b'postern-udp-probe'
TARGET_HOST, TARGET_PORT = b'udp-echo', 9999

ctrl = socket.create_connection(('127.0.0.1', 1080), timeout=10)
ctrl.sendall(b'\x05\x01\x00')                              # SOCKS5, 1 method, NOAUTH
greeting = ctrl.recv(2)
assert greeting == b'\x05\x00', repr(greeting)
# UDP-ASSOCIATE with DST.ADDR=0.0.0.0:0 (server picks the bind).
ctrl.sendall(b'\x05\x03\x00\x01' + b'\x00\x00\x00\x00' + b'\x00\x00')
hdr = ctrl.recv(10)
assert hdr[:3] == b'\x05\x00\x00' and hdr[3] == 1, hdr.hex()
bnd_port = struct.unpack('!H', hdr[8:10])[0]

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(10)
# SOCKS5 UDP header: RSV(2) + FRAG(1) + ATYP=3 + LEN + domain + PORT(2) + payload
req = b'\x00\x00\x00\x03' + bytes([len(TARGET_HOST)]) + TARGET_HOST + struct.pack('!H', TARGET_PORT) + PAYLOAD
udp.sendto(req, ('127.0.0.1', bnd_port))
data, _ = udp.recvfrom(4096)
atyp = data[3]
if atyp == 1:    off = 4 + 4 + 2
elif atyp == 3:  off = 4 + 1 + data[4] + 2
elif atyp == 4:  off = 4 + 16 + 2
else:            raise SystemExit(f'bad ATYP {atyp}')
sys.stdout.write(data[off:].decode())
"""
    result = subprocess.run(
        compose("exec", "-T", "ssclient", "python3", "-c", probe_py),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, (
        f"UDP-through-galoshes probe failed: stdout={result.stdout!r} stderr={result.stderr!r}"
    )
    assert result.stdout == "postern-udp-probe", (f"UDP echo did not round-trip cleanly: got {result.stdout!r}")


# /t/ response uniformity ==============================================================================================
# These assert BODY-uniformity (status + headers + body) of a /t/ miss vs a generic
# miss. Timing is not equalized: a dead-token WS upgrade still incurs one extra
# resolver round-trip -- an accepted residual.
def _body_fingerprint(r):
    # Comparable response fields, minus the per-response Date.
    return (r.status_code, r.headers.get("content-type"), r.headers.get("content-length"), r.text)


def test_tunnel_dead_token_ws_upgrade_is_indistinguishable_from_generic_miss(portal_client):
    dead = "a" * 24  # valid /t/ shape, no live container
    ws_headers = {"Upgrade": "websocket", "Connection": "Upgrade"}

    ws_miss = portal_client.get(f"/t/{dead}", headers=ws_headers)
    # Control: prove the Upgrade header reached nginx, so this exercises the
    # proxy_pass -> 502 -> @miss branch, not the non-WS 418 branch.
    assert ws_miss.request.headers.get("upgrade") == "websocket"

    generic_miss = portal_client.get("/this-path-does-not-exist")
    assert ws_miss.status_code == 404
    assert _body_fingerprint(ws_miss) == _body_fingerprint(generic_miss)


def test_tunnel_non_ws_request_is_indistinguishable_from_generic_miss(portal_client):
    dead = "b" * 24
    non_ws = portal_client.get(f"/t/{dead}")
    generic_miss = portal_client.get("/this-path-does-not-exist")

    assert non_ws.status_code == 404
    assert _body_fingerprint(non_ws) == _body_fingerprint(generic_miss)


# Auth-flow assertions =================================================================================================
def test_invalid_otp_rejected(portal_client, mailpit_client, fresh_user):
    email = "wrongotp@postern.test"
    fresh_user("Wrong OTP", email)

    r = portal_client.post("/login", data={"email": email})
    assert r.status_code == 303
    # Trigger an OTP into mailpit so the email is registered AND there's an active OTP row
    mailpit_client.extract_otp(email)

    r = portal_client.post("/login/verify", data={"code": "000000"})
    assert r.status_code == 400
    assert "session" not in r.cookies


def test_unknown_email_does_not_leak(portal_client):
    """Unknown emails get the same response shape as known ones and produce a
    __dummy__ row in otp_codes. Asserts the email-enumeration defence."""
    unknown = "ghost-e2e@postern.test"
    r = portal_client.post("/login", data={"email": unknown})
    assert r.status_code == 303
    assert r.headers["location"] == "/login/verify"
    assert "otp_email" in r.cookies

    # The dummy OTP row must exist with the prefixed email.
    found_email = query_db("SELECT email FROM otp_codes WHERE email = ?", f"__dummy__{unknown}")
    assert found_email == f"__dummy__{unknown}"


def test_otp_cookie_lifetime_matches_expiry_invariant(portal_client):
    """CLAUDE.md invariant: OTP_EXPIRY_SECONDS (default 600) and the otp_email
    cookie max_age (hardcoded 900) drift independently and must stay in sync.
    This test pins both values."""
    r = portal_client.post("/login", data={"email": "anyone@postern.test"})
    set_cookie = r.headers.get("set-cookie", "")
    # max_age is in seconds -- match `Max-Age=900` ignoring case
    assert "max-age=900" in set_cookie.lower(), set_cookie

    otp_expiry = compose_exec(
        "python", "-c", "from postern.settings import Settings; print(Settings().otp_expiry_seconds)"
    ).stdout.strip()
    assert otp_expiry == "600", (
        f"Settings().otp_expiry_seconds={otp_expiry!r} drifted from cookie max-age=900; "
        "see CLAUDE.md auth-flow invariant"
    )


def test_login_rate_limit_has_suite_burst_headroom(portal_client):
    """Fire `burst + 1` = 21 sequential POSTs to /login and assert no 503.

    The e2e nginx auth zone is sized at rate=600r/m, burst=20 (one rate slot
    plus a 20-deep burst -> nginx admits 21 instantaneous requests before
    rejecting). At the production rate (10r/m, burst=5) this test fails on
    request 7; at the current e2e config all 21 pass. Pinning the boundary
    here ensures a future "align e2e to prod" change re-introduces GitHub
    issue #7 in this test before it re-introduces the suite-level flake.

    Distinct emails per request so Settings.otp_max_requests_per_window
    (3/email/15min) does not interfere -- only nginx limit_req is exercised.

    Ordering: the e2e suite does not use pytest-randomly, so this test runs
    at its file position. The bucket refills at 10/s, so by the next auth-
    using test the bucket is full again."""
    for i in range(21):
        r = portal_client.post("/login", data={"email": f"rate-headroom-{i}@postern.test"})
        assert r.status_code == 303, (
            f"request {i + 1}/21 to /login was rejected with {r.status_code}; "
            "the e2e nginx auth-zone burst dropped below the suite's required "
            "headroom -- see GitHub issue #7"
        )


# Authorization on config download =====================================================================================
def test_disabled_connection_config_returns_404(portal_client, mailpit_client, fresh_user, fresh_connection):
    email = "disabled@postern.test"
    fresh_user("Disabled", email)
    conn_id, _ = fresh_connection(email, "to-disable")

    postern_cli("connection", "disable", conn_id)

    _login_complete(portal_client, mailpit_client, email)

    r = portal_client.get(f"/connection/{conn_id}/config")
    assert r.status_code == 404


# Image-shape invariants ===============================================================================================
def test_portal_image_is_distroless(e2e_stack):
    """Pin the distroless invariant in code: the production image must not ship a
    POSIX shell. If this starts passing the wrong way, someone re-introduced an
    `apk` install or moved off the non-dev DHI base; revisit the do-not-list in
    CLAUDE.md before "fixing" the test."""
    result = subprocess.run(
        compose("exec", "-T", "portal", "/bin/sh", "-c", "true"),
        capture_output=True,
    )
    assert result.returncode != 0, (
        "Portal image unexpectedly has /bin/sh; the runtime stage of "
        "portal/Dockerfile drifted away from the distroless DHI base."
    )


# Reconciler invariants ================================================================================================
def test_created_container_carries_correct_instance_label(fresh_user, fresh_connection):
    email = "instancelabel@postern.test"
    fresh_user("Instance Label", email)
    _, token = fresh_connection(email, "label-check")
    name = f"ss-{token}"

    result = subprocess.run(
        ["docker", "inspect", "--format", "{{index .Config.Labels \"postern.instance\"}}", name],
        capture_output=True,
        text=True,
        check=True,
    )
    assert result.stdout.strip() == PROJECT


def _ipv6_default_gateways(name: str) -> set[str]:
    """Next hops of the container's IPv6 default routes, read from its own network namespace.

    /proc/net/ipv6_route columns: dest, dest prefix length, src, src prefix length, next hop, metric, refcount, use,
    flags, device (addresses as 32 hex digits). The kernel's catch-all `unreachable ::/0 dev lo` row is not a route out.
    """
    table = run(["docker", "exec", name, "cat", "/proc/net/ipv6_route"]).stdout
    gateways = set()
    for row in table.splitlines():
        dest, dest_len, _, _, next_hop, *_, device = row.split()
        if int(dest, 16) == 0 and int(dest_len, 16) == 0 and device != "lo":
            gateways.add(str(ipaddress.IPv6Address(int(next_hop, 16))))
    return gateways


def test_created_container_has_an_ipv6_address_and_default_route(fresh_user, fresh_connection):
    """A tunnel container needs an IPv6 address and an IPv6 default route, or every IPv6 destination a client
    sends through it fails."""
    email = "ipv6route@postern.test"
    fresh_user("IPv6 Route", email)
    _, token = fresh_connection(email, "ipv6-check")
    name = f"ss-{token}"

    endpoints = json.loads(docker_inspect(name, "{{json .NetworkSettings.Networks}}"))
    assert len(endpoints) == 1, f"{name} is on {sorted(endpoints)}, expected only the shadowsocks network"
    (network, endpoint), = endpoints.items()
    assert endpoint["GlobalIPv6Address"], f"{name} has no IPv6 address on {network}"
    gateway = endpoint["IPv6Gateway"]
    assert gateway, f"{network} has no IPv6 gateway"
    routes = _ipv6_default_gateways(name)
    assert routes == {gateway}, f"{name}'s IPv6 default routes go via {routes}, not {network}'s gateway {gateway}"


def test_reconciler_removes_orphan(e2e_stack):
    """A container with the postern.managed=true label AND this instance's
    own postern.instance label, but no DB row, must be removed on the next
    reconcile pass. A managed container carrying a DIFFERENT instance label
    (simulating another Postern deployment sharing this Docker daemon) AND
    one predating the instance label entirely (the exact shape of every
    pre-upgrade container) must both survive the same pass untouched and
    still RUNNING."""

    def _run_labelled(name: str, labels: list[str]) -> None:
        run_sleeper(name, "e2e-shadowsocks", labels=labels)

    orphan = "ss-orphan0000000000000000"
    foreign = "ss-foreign000000000000000"
    legacy = "ss-legacyunlabelled000000"

    try:
        _run_labelled(orphan, ["postern.managed=true", f"postern.instance={PROJECT}"])
        _run_labelled(foreign, ["postern.managed=true", "postern.instance=some-other-postern-deployment"])
        _run_labelled(legacy, ["postern.managed=true"])  # no instance label: pre-upgrade shape

        # trigger_reconcile() returns only after the whole pass completes; the sentinel proves foreign/legacy
        # containers were left alone.
        trigger_reconcile()
        assert not container_exists(orphan), "reconciler did not remove the orphan container"

        assert container_running(foreign)
        assert container_running(legacy)
    finally:
        for name in (orphan, foreign, legacy):
            subprocess.run(["docker", "rm", "-f", name], check=False, capture_output=True)


def test_image_upgrade_recreates_container(fresh_user, fresh_connection):
    """When the shadowsocks image ID changes, the reconciler must
    recreate every managed container so the new bits propagate."""
    email = "imgupgrade@postern.test"
    fresh_user("Image Upgrade", email)
    _, token = fresh_connection(email, "to-upgrade")

    name = f"ss-{token}"
    inspect_before = subprocess.run(
        # One snapshot, two facts: a second `docker inspect` could straddle a
        # reconcile and mix an ID from one container generation with a name
        # from the next.
        ["docker", "inspect", "--format", "{{.Image}} {{.Config.Image}}", name],
        capture_output=True,
        text=True,
        check=True,
    )
    image_before, spawned_from = inspect_before.stdout.split()

    # Prove the reconciler actually spawned from the e2e tag. In CI a dropped
    # SHADOWSOCKS_IMAGE fails loudly (the production image does not exist on
    # the runner), but on a dev box or the staging host both images exist and
    # the suite would go green while silently driving the production tag.
    assert spawned_from == E2E_SHADOWSOCKS_IMAGE, (
        f"reconciler spawned {name} from {spawned_from!r}, expected {E2E_SHADOWSOCKS_IMAGE!r}; "
        "the portal service's SHADOWSOCKS_IMAGE env is missing or wrong"
    )

    # Bump the image with a no-op label change so the digest changes. This
    # build is a live tag overwrite on whatever host runs the suite, and it
    # is never restored.
    bump_dockerfile = (f"FROM {E2E_SHADOWSOCKS_IMAGE}\n"
                       "LABEL postern.test.bump=1\n")
    subprocess.run(
        ["docker", "build", "-t", E2E_SHADOWSOCKS_IMAGE, "-"],
        input=bump_dockerfile,
        text=True,
        check=True,
        capture_output=True,
    )

    trigger_reconcile()

    # `trigger_reconcile()` blocks (`postern reconcile --wait`) until the pass that
    # recreates this container -- drop, then create with the same name -- has fully
    # completed, so the new image ID is already in place; no poll needed.
    inspect = subprocess.run(
        ["docker", "inspect", "--format", "{{.Image}}", name],
        capture_output=True,
        text=True,
        check=True,
    )
    assert inspect.stdout.strip() != image_before, f"{name} was not recreated after the image changed"


def test_portal_shutdown_cleans_ss_containers(fresh_user, fresh_connection):
    """The portal's lifespan calls cleanup_all_containers on shutdown,
    scoped to this instance. After a graceful stop, no ss-* containers
    belonging to THIS instance remain -- but a foreign-instance container
    and a legacy (pre-upgrade, unlabelled) one must both survive untouched
    and still running.

    `docker compose stop` blocks until the portal process has fully exited,
    and the ASGI lifespan's shutdown sequence (request_reconcile_shutdown()
    -> cancel the reconciler task -> await wait_for_inflight_reconcile() ->
    cleanup_all_containers()) genuinely finishes before that exit --
    wait_for_inflight_reconcile() specifically exists so a background pass
    that's mid-flight when shutdown starts can't race the sweep (see
    reconciler.py)."""
    email = "shutdown@postern.test"
    fresh_user("Shutdown", email)
    _, token = fresh_connection(email, "shutdown-test")
    name = f"ss-{token}"
    assert container_exists(name)

    foreign = "ss-foreignshutdown00000000"
    legacy = "ss-legacyshutdown000000000"
    try:
        for fixture_name, labels in (
            (foreign, ["postern.managed=true", "postern.instance=some-other-postern-deployment"]),
            (legacy, ["postern.managed=true"]),
        ):
            run_sleeper(fixture_name, "e2e-shadowsocks", labels=labels)

        subprocess.run(compose("stop", "--timeout", "30", "portal"), check=True, capture_output=True)
        try:
            # No poll needed: `docker compose stop` returns only after the portal
            # process has fully exited, and the lifespan's cleanup_all_containers()
            # runs before that exit -- so the removal has already happened by the
            # time `stop` returns.
            assert not container_exists(name), "portal shutdown left an ss-* container behind"

            # Belt and suspenders: confirm no THIS-instance managed containers remain anywhere.
            result = subprocess.run(
                [
                    "docker",
                    "ps",
                    "-a",
                    "--filter",
                    "label=postern.managed=true",
                    "--filter",
                    f"label=postern.instance={PROJECT}",
                    "--format",
                    "{{.Names}}",
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            assert result.stdout.strip() == ""

            assert container_running(foreign)
            assert container_running(legacy)
        finally:
            # Restart portal so the rest of the suite can use the stack. `up --wait`
            # blocks on the service's own healthcheck and fails non-zero if it never
            # goes healthy, instead of a hand-rolled sleep-and-poll with a silent
            # fall-through.
            subprocess.run(compose("up", "-d", "--wait", "portal"), check=True, capture_output=True)
    finally:
        subprocess.run(["docker", "rm", "-f", foreign], check=False, capture_output=True)
        subprocess.run(["docker", "rm", "-f", legacy], check=False, capture_output=True)


# Upstream re-resolution ===============================================================================================
def _wait_for_healthz(client: httpx.Client) -> None:
    """Block until /healthz answers 200 through nginx. A hung connect to the downed portal can trip the client's 5s timeout first; that means 'not recovered yet'. Uncapped: the per-test timeout is the failure bound."""
    while True:
        try:
            if client.get("/healthz").status_code == 200:
                return
        except httpx.TransportError:
            pass
        time.sleep(0.25)


@pytest.mark.timeout(180)
def test_nginx_follows_portal_to_a_new_ip_without_restart(portal_client):
    """Recreating the portal gives it a new IP; nginx must follow without a restart (a startup-resolved `proxy_pass` would 502 until nginx restarted).
    A throwaway container holds the old IP so the change is guaranteed.
    """
    network = "postern-e2e-default"
    holder = "postern-e2e-ip-holder"
    ip_format = f'{{{{(index .NetworkSettings.Networks "{network}").IPAddress}}}}'

    def portal_ip() -> str:
        # Non-empty and running-only, else `!= old_ip` below passes vacuously.
        ip = docker_inspect(get_container_id("portal", running_only=True), ip_format)
        assert ip, "portal has no address on the e2e default network"
        return ip

    def nginx_started_at() -> str:
        return docker_inspect(get_container_id("nginx"), "{{.State.StartedAt}}")

    # /healthz, not /login: /login is rate-limited and the suite shares one source IP.
    assert portal_client.get("/healthz").status_code == 200  # nginx has used the old address
    old_ip = portal_ip()
    nginx_started = nginx_started_at()

    subprocess.run(compose("stop", "--timeout", "30", "portal"), check=True, capture_output=True)
    try:
        run_sleeper(holder, network, ip=old_ip)
        subprocess.run(
            compose("up", "-d", "--force-recreate", "--wait", "--no-deps", "portal"), check=True, capture_output=True
        )
        assert portal_ip() != old_ip, "portal kept its old IP; the test no longer exercises re-resolution"

        # nginx caches a resolved name for `valid=5s`, so requests just after the move
        # may still see the old answer.
        _wait_for_healthz(portal_client)

        assert nginx_started_at() == nginx_started, "nginx was restarted mid-test"
    finally:
        subprocess.run(["docker", "rm", "-f", holder], check=False, capture_output=True)
        subprocess.run(compose("up", "-d", "--wait", "portal"), check=True, capture_output=True)
