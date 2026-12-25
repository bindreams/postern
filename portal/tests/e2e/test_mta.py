"""End-to-end tests for the built-in MTA stack.

These tests boot the full ``postern-e2e-mta`` compose project (e2e.compose.yaml +
e2e-mta.compose.yaml) and exercise the production mta + provisioner images
against a mailpit "recipient MTA". No real DNS, no real outbound port 25.

Marker (`e2e_mta`) is added by ``conftest.pytest_collection_modifyitems``;
tests in this file do not declare ``pytestmark``.
"""

from __future__ import annotations

import base64
import os
import re
import subprocess
import uuid
from collections.abc import Callable, Iterator
from email import message_from_bytes
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from postern_provisioner import cert as provisioner_cert
from postern_provisioner import lego_env

from ._helpers import E2E_MTA_IMAGE, E2E_PROVISIONER_IMAGE, run
from ._mta_helpers import (
    assert_mta_submit_network_is_internal_and_disjoint,
    compose_mta,
    docker_inspect,
    get_container_id,
    get_provisioner_state,
    mta_exec,
    follow_logs_until,
    negotiated_group,
    read_dkim_volume_file,
    s_client_starttls,
    wait_for_healthy,
)

SELECTOR_RE = re.compile(r"^s[12]$")


# Fixtures =============================================================================================================
@pytest.fixture(scope="session")
def active_selector(mta_e2e_stack) -> str:
    """The single active DKIM selector for this session.

    Resolves the selector from state.json once, used by every test that needs it.
    """
    state = get_provisioner_state()
    selectors = state.get("active_selectors", [])
    assert len(selectors) == 1, f"expected exactly 1 active selector, got {selectors!r}"
    selector = selectors[0]
    assert SELECTOR_RE.match(selector), f"selector {selector!r} does not match s1/s2"
    return selector


# Login flow helper ----------------------------------------------------------------------------------------------------
def _request_otp(portal_client, email: str) -> None:
    """POST /login to trigger an OTP email. Asserts the 303 redirect."""
    r = portal_client.post("/login", data={"email": email})
    assert r.status_code == 303, f"expected 303 from /login, got {r.status_code}: {r.text}"
    assert r.headers.get("location") == "/login/verify"


# Tests ================================================================================================================
def test_otp_email_is_dkim_signed(
    portal_mta_client,
    mailpit_mta_client,
    fresh_mta_user,
    active_selector,
):
    """Login flow → mailpit receives the OTP message; the DKIM-Signature header is
    present, signs `d=postern.test`, and uses the active selector.

    Reads the raw RFC 5322 source (not mailpit's parsed Headers dict, which
    may not surface every header in this version) and parses the
    DKIM-Signature line directly.
    """
    import email as _email_mod  # stdlib

    email = "dkim-signed@postern.test"
    fresh_mta_user("DKIM Signed Test", email)
    _request_otp(portal_mta_client, email)

    msg = mailpit_mta_client.latest_to(email, timeout=30)
    raw = mailpit_mta_client.get_raw_source(msg["ID"])
    parsed = _email_mod.message_from_bytes(raw)
    sig = parsed.get("DKIM-Signature")
    assert sig, f"no DKIM-Signature header on mailpit message; raw header keys were {parsed.keys()!r}"
    assert "v=1" in sig, f"DKIM-Signature missing v=1: {sig!r}"

    fields = {k.strip(): v.strip() for kv in sig.split(";") if "=" in kv for k, v in [kv.split("=", 1)]}
    assert fields.get("d") == "postern.test", f"expected d=postern.test, got d={fields.get('d')!r}"
    assert fields.get("s") == active_selector, (f"expected s={active_selector!r}, got s={fields.get('s')!r}")


def test_dkim_signature_verifies(
    portal_mta_client,
    mailpit_mta_client,
    fresh_mta_user,
    active_selector,
):
    """End-to-end DKIM verification: mailpit's raw RFC 5322 source is verified by
    dkimpy using the public key read from the shared opendkim volume.

    Pins the cryptographic correctness of the signing pipeline (opendkim +
    keypair on the volume) -- not just the presence of the header.
    """
    # Lazy import: dkimpy is in the e2e dependency group. Importing at module
    # level would break the unit job (which uses --all-extras and skips e2e).
    import dkim  # ty: ignore[unresolved-import]

    email = "dkim-verify@postern.test"
    fresh_mta_user("DKIM Verify Test", email)
    _request_otp(portal_mta_client, email)

    msg = mailpit_mta_client.latest_to(email, timeout=30)
    raw = mailpit_mta_client.get_raw_source(msg["ID"])
    assert raw, "mailpit returned empty raw source"

    # Read the opendkim public-key TXT file via the portal's :ro mount of the
    # shared volume. The file is in the canonical opendkim-genkey format:
    #   <selector>._domainkey IN TXT ("v=DKIM1; k=rsa; "
    #             "p=BASE64BASE64..."
    #             ) ; ----- DKIM key <selector> for ...
    pubkey_file = read_dkim_volume_file(f"{active_selector}.txt")
    m = re.search(r'p=([A-Za-z0-9+/=\s"]+)', pubkey_file)
    assert m, f"could not find p= in pubkey file:\n{pubkey_file!r}"
    pubkey = re.sub(r'[\s")]', "", m.group(1))

    expected_name = f"{active_selector}._domainkey.postern.test.".encode()
    record = f"v=DKIM1; k=rsa; p={pubkey}".encode()

    def dnsfunc(name: bytes, timeout: int = 5) -> bytes:
        # dkimpy passes the FQDN as bytes; we verify its shape and return the bytes record.
        assert name == expected_name, f"unexpected DKIM lookup: {name!r} (expected {expected_name!r})"
        return record

    assert dkim.verify(raw, dnsfunc=dnsfunc), "dkim.verify returned False against locally-rendered pubkey"


def test_provisioner_generates_initial_state_json(mta_e2e_stack):
    """The provisioner writes state.json with state=STABLE and a single
    toggling selector (s1) before the mta is allowed to start (mta's
    ``depends_on: provisioner: service_completed_successfully`` enforces order)."""
    state = get_provisioner_state()
    assert state.get("state") == "STABLE", f"expected state=STABLE, got {state.get('state')!r}"
    selectors = state.get("active_selectors", [])
    assert len(selectors) == 1, f"expected 1 active selector, got {selectors!r}"
    assert SELECTOR_RE.match(selectors[0]), f"selector {selectors[0]!r} not in s1/s2 form"
    assert state.get("retiring_selector"
                     ) in (None,
                           ""), (f"unexpected retiring_selector at session start: {state.get('retiring_selector')!r}")


def test_provisioner_exits_cleanly_when_dns_provider_none(mta_e2e_stack):
    """With DNS_PROVIDER=none, the provisioner exits 0 after the initial
    keypair is generated. The container is ``restart: 'no'`` so it stays
    exited; mta's ``depends_on`` condition relies on this exit semantics."""
    cid = get_container_id("provisioner")
    status = docker_inspect(cid, "{{.State.Status}}")
    assert status == "exited", f"expected provisioner status=exited, got {status!r}"
    exit_code = docker_inspect(cid, "{{.State.ExitCode}}")
    assert exit_code == "0", f"expected provisioner exit 0, got {exit_code!r}"


def test_mta_listens_on_smtp_and_submission_ports(mta_e2e_stack):
    """mta's compose healthcheck probes both 25 and 587; if either listener is
    down, the container is unhealthy. Pinning the health status here surfaces
    a regression of either listener as a clean failure mode."""
    cid = get_container_id("mta")
    status = docker_inspect(cid, "{{.State.Health.Status}}")
    assert status == "healthy", f"mta container is {status!r}, expected 'healthy'"


def test_mta_submit_network_is_internal(mta_e2e_stack):
    """See _mta_helpers.assert_mta_submit_network_is_internal_and_disjoint for
    what this pins and why -- shared with test_mta_outbound.py's real-mode
    equivalent."""
    assert_mta_submit_network_is_internal_and_disjoint(
        network_name=E2E_MTA_SUBMIT_NETWORK,
        container_id=get_container_id("mta"),
    )


def test_opendkim_runs_as_uid_gid_110(mta_e2e_stack, active_selector):
    """opendkim's UID/GID is pinned at 110:110 in BOTH mta and provisioner
    Dockerfiles. The shared `postern-mta-data` volume permissions depend on
    them matching (CLAUDE.md invariant). stat the .private key file (which
    the provisioner writes and opendkim reads)."""
    out = mta_exec("stat", "-c", "%u:%g", f"/var/lib/opendkim/{active_selector}.private").stdout.strip()
    assert out == "110:110", f"expected 110:110, got {out!r}"


def test_opendkim_table_signs_with_latest_selector(mta_e2e_stack, active_selector):
    """The opendkim KeyTable + SigningTable are emitted from rotation state by
    the entrypoint. SigningTable maps `*@postern.test` to the active selector;
    KeyTable maps the selector record to the .private file path."""
    keytable = mta_exec("cat", "/etc/opendkim/KeyTable").stdout
    signingtable = mta_exec("cat", "/etc/opendkim/SigningTable").stdout

    # SigningTable: `*@postern.test s1._domainkey.postern.test`
    expected_signing = f"*@postern.test {active_selector}._domainkey.postern.test"
    assert expected_signing in signingtable, (
        f"SigningTable does not contain {expected_signing!r}; got:\n{signingtable!r}"
    )

    # KeyTable: `<selector>._domainkey.postern.test postern.test:<selector>:/var/lib/opendkim/<selector>.private`
    expected_key = (
        f"{active_selector}._domainkey.postern.test "
        f"postern.test:{active_selector}:/var/lib/opendkim/{active_selector}.private"
    )
    assert expected_key in keytable, (f"KeyTable does not contain {expected_key!r}; got:\n{keytable!r}")


@pytest.mark.parametrize("image", [E2E_MTA_IMAGE, E2E_PROVISIONER_IMAGE])
def test_image_ships_no_pip(mta_e2e_stack, image):
    """pip's vendored certifi still trusts the compromised eMudhra chain (#254);
    nothing runs pip after the build."""
    result = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--entrypoint", "python3", image, "-c", "import pip"],
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0, f"{image} still ships pip"
    assert "No module named 'pip'" in result.stderr, result.stderr


# lego CLI contract (CI never runs `lego` against a CA) ================================================================
# Both tests need only the built provisioner image, not the stack. lego creates `.lego` in its working directory,
# which is `/` (not writable by the image's user) unless overridden.
def _lego(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [
            "docker", "run", "--rm", "--init", "--network", "none", "--workdir", "/tmp", "--entrypoint", "lego",
            E2E_PROVISIONER_IMAGE, *args
        ],
        capture_output=True,
        text=True,
    )


# urfave/cli indents each option declaration by exactly three spaces; the wrapped lines of its description sit deeper,
# and the group headings ("Flags related to hooks:") start with a letter.
_OPTION_DECLARATION = re.compile(r"^ {3}(--[\w.-]+)")


def _option_blocks(help_text: str) -> dict[str, tuple[str, str]]:
    """`lego run --help` options: flag name -> (its declaration column, its whole text incl. wrapped description).

    The declaration column is e.g. `--renew-days int` or `--accept-tos, -a`."""
    blocks: dict[str, tuple[str, str]] = {}
    current = None
    for line in help_text.splitlines():
        declared = _OPTION_DECLARATION.match(line)
        if declared:
            current = declared.group(1)
            blocks[current] = (re.split(r"\s{2,}", line.strip())[0], line.strip())
        elif current and line.startswith("    ") and line.strip():
            spec, text = blocks[current]
            blocks[current] = (spec, f"{text} {line.strip()}")
        else:
            current = None
    return blocks


@pytest.mark.parametrize("force", [True, False], ids=["forced", "unforced"])
def test_provisioner_lego_accepts_every_flag_postern_passes(monkeypatch, force):
    """A lego release that renames or drops a flag, or turns a boolean into a valued one, fails here, not at the next
    renewal."""
    argv: list[str] = []
    settings = provisioner_cert.CertSettings(
        domain="postern.test", dns_provider="cloudflare", cert_acme_email="a@b.test"
    )
    with monkeypatch.context() as patch:
        patch.setattr(provisioner_cert, "_run_lego", lambda cmd, env: argv.extend(cmd))
        provisioner_cert.LegoRunner(env={}).issue_or_renew(settings=settings, force=force)

    result = _lego("run", "--help")
    assert result.returncode == 0, result.stderr
    # Option lines only: usage prose names other flags ("Requires eab.kid..."), and a removed flag named in a
    # neighbour's description must not pass.
    documented = _option_blocks(result.stdout)
    passed = {a for a in argv if a.startswith("--")}
    assert passed, argv
    assert passed <= documented.keys(), f"lego run does not document: {sorted(passed - documented.keys())}"

    # Arity: help shows a value placeholder (`string`, `int`) only for flags that take one. Postern's own argv says
    # which it means: a flag followed by a non-flag is valued.
    for i, arg in enumerate(argv):
        if not arg.startswith("--"):
            continue
        valued_here = i + 1 < len(argv) and not argv[i + 1].startswith("--")
        spec = documented[arg][0]
        valued_in_help = re.match(r"--[\w.-]+\s+\w", spec) is not None
        passes = "with" if valued_here else "without"
        assert valued_here == valued_in_help, f"{arg}: Postern passes it {passes} a value; lego documents {spec!r}"

    key_types = re.search(r"Supported: ([\w, ]+)\.", documented["--key-type"][1])
    assert key_types, documented["--key-type"]
    assert argv[argv.index("--key-type") + 1].upper() in {k.strip() for k in key_types.group(1).split(",")}


class _EveryKey(dict):
    """An environment in which every credential variable is set, so each translator emits all it can."""

    def get(self, key, default=None):
        return "dummy"

    def __contains__(self, key):
        return True

    def __getitem__(self, key):
        return "dummy"


# Emitted by lego_env but never read by lego, which detects the egress IP itself.
_IGNORED_BY_LEGO = {"NAMECHEAP_CLIENT_IP"}


@pytest.mark.parametrize("provider", lego_env.supported_providers())
def test_provisioner_lego_knows_every_provider_slug_and_variable(provider):
    """A renamed provider slug or credential variable in a later lego fails here."""
    cfg = lego_env.lego_config(provider, _EveryKey())
    assert cfg.env, provider
    result = _lego("dnshelp", "-c", cfg.dns_slug)
    assert result.returncode == 0, result.stdout + result.stderr
    for var in cfg.env.keys() - _IGNORED_BY_LEGO:
        assert f'"{var}"' in result.stdout, f"lego {cfg.dns_slug} does not document {var}"


def test_smtp_tls_cafile_set_for_mta_sts_secure_policy(mta_e2e_stack):
    """Regression for #101: ``smtp_tls_CAfile`` must point at the system CA bundle
    so MTA-STS ``secure``-policy destinations (e.g. proton.me, which publishes
    both DANE and MTA-STS) succeed CA-based verification. Without it postfix
    fails the verify with ``untrusted issuer`` and outbound mail silently defers.

    ``postconf -h`` is the authoritative check: an unknown postfix parameter
    is silently dropped from the rendered config, so a template-string match
    wouldn't prove postfix actually accepted the directive."""
    out = mta_exec("postconf", "-h", "smtp_tls_CAfile").stdout.strip()
    assert out == "/etc/ssl/certs/ca-certificates.crt", (
        f"smtp_tls_CAfile is {out!r}, expected '/etc/ssl/certs/ca-certificates.crt'"
    )


# Mail from other servers ==============================================================================================
# Speaks SMTP to argv's host and port. Sends stdin as the message if the recipient gets 250; prints that reply, or the
# greeting if it refuses the client.
_SMTP_CLIENT = """
import smtplib, ssl, sys
host, port, sender, recipient = sys.argv[1:]
try:
    smtp = smtplib.SMTP(host, int(port), local_hostname="mail.elsewhere.test")
except smtplib.SMTPConnectError as refused:
    print(refused.smtp_code, refused.smtp_error.decode())
    sys.exit()
with smtp:
    smtp.ehlo()
    if port == "587":
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        smtp.starttls(context=context)
        smtp.ehlo()
    reply = smtp.mail(sender)
    assert reply[0] == 250, reply
    code, text = smtp.rcpt(recipient)
    if code == 250:
        reply = smtp.data(sys.stdin.read())
        assert reply[0] == 250, reply
    print(code, text.decode())
"""


def _rcpt_reply(network: str, host: str, port: int, sender: str, recipient: str, message: str = "") -> str:
    """The mta's ``<code> <text>`` reply to RCPT TO, or its greeting if that refuses the client. The client is in its own
    container on ``network``: inside the mta container it is in ``mynetworks`` and would skip the recipient checks."""
    return run(
        [
            "docker", "run", "--rm", "--init", "-i", "--network", network, "--entrypoint", "python3", E2E_MTA_IMAGE,
            "-c", _SMTP_CLIENT, host,
            str(port), sender, recipient
        ],
        input=message,
    ).stdout.strip()


def _from_another_server(sender: str, recipient: str, message: str = "") -> str:
    return _rcpt_reply(E2E_MTA_DEFAULT_NETWORK, "mta", 25, sender, recipient, message)


def _probe_message() -> tuple[str, str]:
    """A message and the unique ``To:`` header address that mailpit can find it by."""
    header_to = f"probe-{uuid.uuid4().hex}@elsewhere.test"
    return header_to, f"From: probe@elsewhere.test\r\nTo: {header_to}\r\nSubject: probe\r\n\r\nbody\r\n"


def _envelope(mailpit, header_to: str) -> tuple[str, list[str]]:
    """The envelope sender and recipients of the message with this ``To:`` header, as mailpit received it."""
    msg = mailpit.latest_to(header_to, timeout=30)
    # mailpit lists the envelope recipients that no header names as Bcc.
    return msg["ReturnPath"], [address["Address"] for address in msg["Bcc"]]


# What leaves the mta for mail it took from another server: nothing at postern.test, so no SPF result aligns with it.
FORWARDED = ("forwarded@mail.postern.test", ["admin@elsewhere.test"])


# login is SMTP_FROM's local part. `<postmaster>` needs no domain (RFC 5321 4.1.1.3).
@pytest.mark.parametrize(
    "recipient",
    ["postmaster@postern.test", "abuse@postern.test", "tls-rpt@postern.test", "login@postern.test", "postmaster"],
)
def test_another_server_can_write_to_a_role_address(mta_e2e_stack, mailpit_mta_client, recipient):
    header_to, message = _probe_message()

    reply = _from_another_server("sender@elsewhere.test", recipient, message)

    assert reply.startswith("250 "), reply
    assert _envelope(mailpit_mta_client, header_to) == FORWARDED


def test_a_message_from_the_null_sender_is_forwarded(mta_e2e_stack, mailpit_mta_client):
    header_to, message = _probe_message()

    reply = _from_another_server("", "postmaster@postern.test", message)

    assert reply.startswith("250 "), reply
    assert _envelope(mailpit_mta_client, header_to) == FORWARDED


def test_a_bounce_of_the_mtas_own_mail_is_forwarded(mta_e2e_stack, mailpit_mta_client):
    """A delivery report quotes the login-code message, ``From:`` at the domain and all."""
    header_to = f"probe-{uuid.uuid4().hex}@elsewhere.test"
    bounce = "\r\n".join([
        "From: MAILER-DAEMON@mail.elsewhere.test",
        f"To: {header_to}",
        "Subject: Undelivered Mail Returned to Sender",
        "MIME-Version: 1.0",
        'Content-Type: multipart/report; report-type=delivery-status; boundary="report"',
        "",
        "--report",
        "Content-Type: text/plain",
        "",
        "The message could not be delivered.",
        "--report",
        "Content-Type: message/rfc822",
        "",
        "From: login@postern.test",
        "Subject: Your login code",
        "",
        "code",
        "--report--",
        "",
    ])

    reply = _from_another_server("", "login@postern.test", bounce)

    assert reply.startswith("250 "), reply
    assert _envelope(mailpit_mta_client, header_to) == FORWARDED


def test_a_forged_sender_at_the_domain_is_forwarded_without_it(mta_e2e_stack, mailpit_mta_client):
    """DMARC passes on an aligned SPF or DKIM result; the forwarded forgery must offer a receiver neither."""
    header_to = f"probe-{uuid.uuid4().hex}@elsewhere.test"
    message = f"From: login@postern.test\r\nTo: {header_to}\r\nSubject: forged\r\n\r\nbody\r\n"

    reply = _from_another_server("login@postern.test", "postmaster@postern.test", message)

    assert reply.startswith("250 "), reply
    assert _envelope(mailpit_mta_client, header_to) == FORWARDED
    raw = mailpit_mta_client.get_raw_source(mailpit_mta_client.latest_to(header_to, timeout=30)["ID"])
    assert message_from_bytes(raw)["DKIM-Signature"] is None, raw


def test_a_forwarded_message_keeps_its_senders_dkim_signature_valid(mta_e2e_stack, mailpit_mta_client):
    """The sender's own signature is all that DMARC can pass on once the envelope sender is replaced."""
    import dkim  # ty: ignore[unresolved-import]

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()
    )
    public_der = key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    record = b"v=DKIM1; k=rsa; p=" + base64.b64encode(public_der)
    header_to, message = _probe_message()
    signature = dkim.sign(
        message.encode(), b"probe", b"elsewhere.test", private_pem, include_headers=[b"From", b"To", b"Subject"]
    )

    reply = _from_another_server("probe@elsewhere.test", "postmaster@postern.test", signature.decode() + message)

    assert reply.startswith("250 "), reply
    assert _envelope(mailpit_mta_client, header_to) == FORWARDED
    raw = mailpit_mta_client.get_raw_source(mailpit_mta_client.latest_to(header_to, timeout=30)["ID"])
    assert message_from_bytes(raw)["From"] == "probe@elsewhere.test", raw
    assert dkim.verify(raw, dnsfunc=lambda name, timeout=5: record), raw


@pytest.mark.parametrize(
    "recipient",
    [
        "forwarded@mail.postern.test",
        "nobody@postern.test",
        "noreply@postern.test",
        "SRS0=abcd=ef=elsewhere.test=author@postern.test",
        "someone@elsewhere.test",
        "double-bounce@postern.test",
    ],
)
def test_another_server_is_refused_every_other_address(mta_e2e_stack, recipient):
    reply = _from_another_server("sender@elsewhere.test", recipient)
    assert reply.startswith("554 "), reply


# Postfix exempts the last three from its check for unknown local users.
@pytest.mark.parametrize("local_part", ["root", "postmaster", "mailer-daemon", "double-bounce"])
@pytest.mark.parametrize("network", [None, "postern-e2e-mta-default"], ids=["loopback", "own-address"])
def test_another_server_is_refused_at_the_mtas_address_literal(mta_e2e_stack, network, local_part):
    ip = "127.0.0.1"
    if network is not None:
        ip = docker_inspect(get_container_id("mta"), f'{{{{(index .NetworkSettings.Networks "{network}").IPAddress}}}}')

    reply = _from_another_server("sender@elsewhere.test", f"{local_part}@[{ip}]")

    assert reply.startswith("550 5.1.1 "), reply


def test_the_mtas_own_bounce_of_a_forward_reaches_the_admin(mta_e2e_stack, mailpit_mta_client):
    header_to, message = _probe_message()

    reply = _rcpt_reply(E2E_MTA_SUBMIT_NETWORK, "mta-submit", 587, "", "forwarded@mail.postern.test", message)

    assert reply.startswith("250 "), reply
    _, recipients = _envelope(mailpit_mta_client, header_to)
    assert recipients == ["admin@elsewhere.test"]


def test_submission_takes_an_unlisted_address_at_the_domain(mta_e2e_stack, mailpit_mta_client):
    """Another MX may serve the address, so a login code to it is sent, with its envelope as submitted."""
    header_to, message = _probe_message()

    reply = _rcpt_reply(E2E_MTA_SUBMIT_NETWORK, "mta-submit", 587, "login@postern.test", "nobody@postern.test", message)

    assert reply.startswith("250 "), reply
    assert _envelope(mailpit_mta_client, header_to) == ("login@postern.test", ["nobody@postern.test"])


@pytest.fixture
def mta_without_admin(mta_e2e_stack) -> Iterator[str]:
    """The name of a second mta, started from the stack's service with an empty ``MTA_ADMIN_EMAIL``."""
    name = "postern-e2e-mta-without-admin"
    subprocess.run(["docker", "rm", "-fv", name], check=False, capture_output=True)
    try:
        # Its own queue: two Postfix instances cannot share one.
        run(
            compose_mta(
                "run", "-d", "--no-deps", "--name", name, "-e", "MTA_ADMIN_EMAIL=", "-v", "/var/spool/postfix", "mta"
            )
        )
        wait_for_healthy(name)
        yield name
    finally:
        subprocess.run(["docker", "rm", "-fv", name], check=False, capture_output=True)


def test_without_an_admin_address_only_submission_takes_mail(mta_without_admin, mailpit_mta_client):
    # Postfix accepts a bare <postmaster> whatever the recipient checks say.
    for recipient in ("postmaster", "postmaster@postern.test"):
        reply = _rcpt_reply(E2E_MTA_DEFAULT_NETWORK, mta_without_admin, 25, "sender@elsewhere.test", recipient)
        assert re.match(r"554 .*Client host rejected", reply), reply

    header_to, message = _probe_message()
    reply = _rcpt_reply(
        E2E_MTA_SUBMIT_NETWORK, mta_without_admin, 587, "login@postern.test", "user@elsewhere.test", message
    )
    assert reply.startswith("250 "), reply
    assert _envelope(mailpit_mta_client, header_to) == ("login@postern.test", ["user@elsewhere.test"])

    log = _container_output(mta_without_admin)
    assert "WARNING: no address takes mail from other servers: MTA_ADMIN_EMAIL is not set" in log, log


def test_the_mta_refuses_an_admin_address_it_would_forward_to_itself():
    """Also with ``MTA_VERIFY_DNS=false``."""
    env = {
        "DOMAIN": "postern.test",
        "MTA_VERIFY_DNS": "false",
        "MTA_SUBMIT_CIDR": "10.234.43.0/29",
        "MTA_ADMIN_EMAIL": "ops@postern.test",
    }
    settings = [arg for name, value in env.items() for arg in ("-e", f"{name}={value}")]
    result = subprocess.run(
        ["docker", "run", "--rm", "--init", "--network", "none", *settings, E2E_MTA_IMAGE],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 1, result.stderr
    assert "forwarding loop" in result.stderr, result.stderr


# TLS key exchange =====================================================================================================
HYBRID_GROUP = "X25519MLKEM768"
HYBRID_GROUP_CODE = 4588  # IANA TLS group id, as `openssl -trace` prints it

# Routed to the STARTTLS front by MTA_E2E_TRANSPORT_OVERRIDE in e2e-mta.compose.yaml.
PQ_RECIPIENT = "pq@elsewhere.test"
STARTTLS_FRONT_PORT = 10030
STARTTLS_SERVER_PORT = 10031
STARTTLS_FRONT_SCRIPT = Path(__file__).with_name("_starttls_trace_front.py")
# Outside the network's ip_range (see e2e-mta.compose.yaml), so Docker never assigns it.
STARTTLS_FRONT_IP = "10.234.45.250"
STARTTLS_FRONT_NAME = "postern-e2e-mta-starttls-front"
# networks.default.name and networks.mta-submit.name in e2e-mta.compose.yaml.
E2E_MTA_DEFAULT_NETWORK = "postern-e2e-mta-default"
E2E_MTA_SUBMIT_NETWORK = "mta-submit-mta-e2e"


@pytest.mark.parametrize("port", [25, 587])
def test_inbound_prefers_hybrid_over_client_preferred_x25519(mta_e2e_stack, port):
    """A client that lists X25519 first and sends only an X25519 key share still ends on the hybrid."""
    result = s_client_starttls(port, "-groups", f"X25519:{HYBRID_GROUP}")
    assert "CONNECTION ESTABLISHED" in result.stdout, result.stdout
    assert negotiated_group(result.stdout) == HYBRID_GROUP, result.stdout


@pytest.mark.parametrize("port", [25, 587])
def test_inbound_accepts_hybrid_only_client(mta_e2e_stack, port):
    result = s_client_starttls(port, "-groups", HYBRID_GROUP)
    assert "CONNECTION ESTABLISHED" in result.stdout, result.stdout
    assert negotiated_group(result.stdout) == HYBRID_GROUP, result.stdout


def _first_client_hello_groups(trace: str) -> tuple[set[int], set[int]]:
    """(supported_groups, key_share groups) of the first ClientHello in an ``openssl -trace`` dump."""
    hello = trace.split("ClientHello", 1)[1].split("TLS Record", 1)[0]
    extensions = {}
    for block in re.split(r"^\s*extension_type=", hello, flags=re.MULTILINE)[1:]:
        name, body = block.split("(", 1)
        extensions[name] = body
    # Each group is one line ending in its numeric id: "ecdh_x25519 (29)", "secp256r1 (P-256) (23)".
    supported = {int(c) for c in re.findall(r"\((\d+)\)$", extensions["supported_groups"], re.MULTILINE)}
    shares = {int(c) for c in re.findall(r"NamedGroup: .*\((\d+)\)$", extensions.get("key_share", ""), re.MULTILINE)}
    return supported, shares


_DELETE_QUEUED_FOR = """
import json, subprocess, sys
for line in subprocess.run(["postqueue", "-j"], check=True, capture_output=True, text=True).stdout.splitlines():
    entry = json.loads(line)
    if any(r["address"] == sys.argv[1] for r in entry["recipients"]):
        subprocess.run(["postsuper", "-d", entry["queue_id"]], check=True)
"""


def _container_output(container: str) -> str:
    """``container``'s stdout and stderr so far, interleaved."""
    return subprocess.run(["docker", "logs", container],
                          check=True,
                          stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT,
                          text=True).stdout


def _delivery_outcome_logged(message_id: str, recipient: str) -> Callable[[list[str]], bool]:
    """True once the log holds Postfix's delivery outcome for ``message_id`` to ``recipient``."""

    queued = re.compile(r" ([0-9A-Za-z]+): message-id=" + re.escape(message_id))
    queue_id: list[str] = []

    # cleanup logs the message-id before any delivery attempt is logged.
    def done(lines: list[str]) -> bool:
        if not queue_id:
            if m := queued.search(lines[-1]):
                queue_id.append(m.group(1))
            return False
        return f" {queue_id[0]}: to=<{recipient}>" in lines[-1] and " status=" in lines[-1]

    return done


def test_outbound_offers_hybrid_without_key_share_and_completes_on_it(mta_e2e_stack):
    """Postfix's smtp client lists the hybrid in its first ClientHello but sends no hybrid key share, so a server that
    wants the hybrid asks for it (HelloRetryRequest) and the handshake ends on it.

    The peer is a STARTTLS front (_starttls_trace_front.py) that answers 421 after the handshake, so the delivery
    defers.
    """
    since = mta_exec("date", "+%s").stdout.strip()
    tls_dir = os.environ["POSTERN_E2E_TLS_DIR"]
    subprocess.run(["docker", "rm", "-f", STARTTLS_FRONT_NAME], check=False, capture_output=True)
    try:
        run([
            "docker", "run", "-d", "--init", "--name", STARTTLS_FRONT_NAME, "--network", E2E_MTA_DEFAULT_NETWORK,
            "--ip", STARTTLS_FRONT_IP, "-v", f"{STARTTLS_FRONT_SCRIPT.as_posix()}:/front.py:ro", "-v",
            f"{Path(tls_dir).as_posix()}:/tls:ro", "--entrypoint", "python3", E2E_MTA_IMAGE, "/front.py",
            str(STARTTLS_FRONT_PORT),
            str(STARTTLS_SERVER_PORT), "/tls/fullchain.pem", "/tls/privkey.pem", HYBRID_GROUP
        ])
        follow_logs_until(STARTTLS_FRONT_NAME, lambda lines: lines[-1].strip() == "READY", "READY")

        message_id = f"<pq-{uuid.uuid4().hex}@postern.test>"
        mta_exec(
            "sendmail",
            "-i",
            PQ_RECIPIENT,
            stdin=(
                f"Message-ID: {message_id}\r\nFrom: probe@postern.test\r\nTo: {PQ_RECIPIENT}\r\n"
                "Subject: e2e outbound key exchange probe\r\n\r\nbody\r\n"
            ),
        )
        outcome = _delivery_outcome_logged(message_id, PQ_RECIPIENT)
        log = follow_logs_until(get_container_id("mta"), outcome, "the delivery outcome", since=since)
        # The front exits only after a client has reached it, so wait on it only once the handshake is logged.
        peer = f"{STARTTLS_FRONT_IP}[{STARTTLS_FRONT_IP}]:{STARTTLS_FRONT_PORT}"
        established = [line for line in log if f"TLS connection established to {peer}:" in line]
        if len(established) != 1:
            raise AssertionError("".join(log) + "\nSTARTTLS front so far:\n" + _container_output(STARTTLS_FRONT_NAME))
        front_status = run(["docker", "wait", STARTTLS_FRONT_NAME]).stdout.strip()
        front_output = _container_output(STARTTLS_FRONT_NAME)
        assert front_status == "0", f"STARTTLS front exited {front_status}:\n{front_output}"
    finally:
        try:
            subprocess.run(["docker", "rm", "-f", STARTTLS_FRONT_NAME], check=False, capture_output=True)
        finally:
            # The delivery defers by design; a queued copy would otherwise stay for the rest of the session.
            mta_exec("python3", "-c", _DELETE_QUEUED_FOR, PQ_RECIPIENT)

    assert "\nTRACE\n" in front_output, front_output
    supported, shares = _first_client_hello_groups(front_output.split("\nTRACE\n", 1)[1])
    assert HYBRID_GROUP_CODE in supported, f"first ClientHello supported_groups {sorted(supported)} lacks the hybrid"
    assert HYBRID_GROUP_CODE not in shares, f"first ClientHello sent a hybrid key share: {sorted(shares)}"

    key_exchange = re.search(r" key-exchange (\S+)", established[0])
    assert key_exchange and key_exchange.group(1) == HYBRID_GROUP, established[0]
