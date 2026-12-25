#!/usr/bin/env python3
"""mta entrypoint -- starts Unbound, mta-sts-daemon, opendkim, then Postfix.

Reads env, renders config templates, waits for the provisioner to have generated
the initial DKIM keypair (via state.json on the shared volume), verifies the DNS
records it needs to start (if MTA_VERIFY_DNS=true), then execs `postfix start-fg`.
The SPF record at mail.<domain> is not one of them, on purpose.

Watches /var/lib/opendkim/.reload-opendkim in the background and HUPs opendkim
when the provisioner advances the rotation state machine.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import shutil
import signal
import socket
import string
import subprocess
import sys
import threading
import time
from email.utils import parseaddr
from pathlib import Path
from typing import NoReturn

logging.basicConfig(level=logging.INFO, format="%(asctime)s mta-entrypoint %(levelname)s: %(message)s")
logger = logging.getLogger("entrypoint")

KEYDIR = Path("/var/lib/opendkim")
STATE_PATH = KEYDIR / "state.json"
RELOAD_TRIGGER = KEYDIR / ".reload-opendkim"
TLS_RELOAD_TRIGGER = KEYDIR / ".reload-mta-tls"
TEMPLATE_DIR = Path("/usr/local/share/mta-templates")


# Env parsing ==========================================================================================================
def _bool_env(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() not in ("false", "0", "no", "off", "")


def _require(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        die(f"required env var {name} is not set")
    return value


def _validate_admin_email(email: str, domain: str) -> None:
    addr = parseaddr(email)[1]
    if not addr or "@" not in addr:
        die(f"MTA_ADMIN_EMAIL={email!r} is not a valid email address")
    local, host = addr.rsplit("@", 1)
    if host.lower() in (domain.lower(), f"mail.{domain}".lower()):
        die(
            f"MTA_ADMIN_EMAIL ({email}) is at {host}, whose mail comes to this mta -- this would create "
            f"a forwarding loop. Use an external mailbox you read."
        )


def bounce_local_part(smtp_from: str) -> str:
    """The local part of ``SMTP_FROM``, where bounces of login codes go; ``noreply`` if it has none."""
    return (parseaddr(smtp_from)[1] or "noreply@x").rsplit("@", 1)[0] or "noreply"


def die(msg: str) -> NoReturn:
    logger.error(msg)
    sys.exit(1)


# Template rendering ===================================================================================================
def render_template(name: str, dest: Path, *, template_dir: Path = TEMPLATE_DIR, **vars: str) -> None:
    body = (template_dir / name).read_text(encoding="utf-8")
    rendered = string.Template(body).substitute(vars)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(rendered, encoding="utf-8")


def forwarded_sender(domain: str) -> str:
    """The envelope sender of forwarded mail. The mta's own bounces of it come here; other servers are refused."""
    return f"forwarded@mail.{domain}"


def render_role_tables(
    virtual: Path,
    recipients: Path,
    *,
    domain: str,
    bounce_local_part: str,
    admin_email: str,
    template_dir: Path = TEMPLATE_DIR,
) -> None:
    """Render the virtual alias table and the table of recipients admitted from other servers.

    Both list the role addresses. Only the alias table has ``forwarded_sender(domain)``, which nobody is admitted to.
    Without ``admin_email`` both are empty. That does not refuse a bare ``<postmaster>``, which Postfix accepts before
    it reads any table; ``port_25_clients`` does.
    """
    local_parts = ["postmaster", "abuse", "tls-rpt", bounce_local_part] if admin_email else []
    roles = [f"{local_part}@{domain}" for local_part in dict.fromkeys(local_parts)]
    aliased = [*roles, forwarded_sender(domain)] if admin_email else []
    render_template(
        "virtual.tmpl",
        virtual,
        template_dir=template_dir,
        ALIASES="\n".join(f"{address} {admin_email}" for address in aliased),
    )
    render_template(
        "local_recipients.tmpl",
        recipients,
        template_dir=template_dir,
        RECIPIENTS="\n".join(f"{address} OK" for address in roles),
    )


def port_25_clients(admin_email: str) -> str:
    """The master.cf options that refuse other servers when there is no ``admin_email`` to forward their mail to.

    They must be refused on connecting: by the default ``smtpd_delay_reject=yes`` the refusal waits for RCPT, where
    Postfix lets a bare ``<postmaster>`` past every restriction.
    """
    if admin_email:
        return ""
    return "  -o smtpd_delay_reject=no\n  -o smtpd_client_restrictions=permit_mynetworks,reject"


def regenerate_opendkim_tables(state: dict, submit_cidr: str) -> None:
    """Re-emit /etc/opendkim/{KeyTable,SigningTable,TrustedHosts} from rotation state."""
    selectors: list[str] = state.get("active_selectors", [])
    if not selectors:
        return
    domain = os.environ["DOMAIN"]
    keytable = "\n".join(
        f"{selector}._domainkey.{domain} {domain}:{selector}:/var/lib/opendkim/{selector}.private"
        for selector in selectors
    )
    # SigningTable points by domain to the *latest* selector that should sign new mail.
    # Older selectors stay verifiable via the KeyTable but no longer sign.
    signing_selector = selectors[-1]
    signingtable = f"*@{domain} {signing_selector}._domainkey.{domain}\n"
    # opendkim only signs mail from sources in TrustedHosts (treated as
    # "internal"); everything else is verify-only. The portal submits from the
    # mta-submit subnet, which must be listed here or every outbound message
    # leaves unsigned. `submit_cidr` is the MTA_SUBMIT_CIDR the main.cf rendering
    # consumes for `mynetworks`.
    trustedhosts = f"127.0.0.1\nlocalhost\n{submit_cidr}\n"
    Path("/etc/opendkim/KeyTable").write_text(keytable + "\n", encoding="utf-8")
    Path("/etc/opendkim/SigningTable").write_text(signingtable, encoding="utf-8")
    Path("/etc/opendkim/TrustedHosts").write_text(trustedhosts, encoding="utf-8")
    # opendkim runs as user `opendkim`, must be able to read the tables and key files.
    for path in ("/etc/opendkim/KeyTable", "/etc/opendkim/SigningTable", "/etc/opendkim/TrustedHosts"):
        shutil.chown(path, user="opendkim", group="opendkim")


# State.json ===========================================================================================================
def wait_for_state(timeout_s: int = 120) -> dict:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if STATE_PATH.exists():
            try:
                return json.loads(STATE_PATH.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as e:
                logger.warning("state.json unreadable, retrying: %s", e)
        time.sleep(1.0)
    die(
        f"provisioner has not generated initial DKIM keys after {timeout_s}s "
        f"(state.json at {STATE_PATH} missing); check provisioner logs"
    )


# Postmap helpers ======================================================================================================
# Alpine's postfix is built without Berkeley DB (`hash:` and `btree:` map types
# are NOT compiled in -- see `postconf -m`); lmdb is the supported in-process
# key-value backend on this distro. Function name kept for git-history continuity.
def postmap_hash(path: Path) -> None:
    subprocess.run(["postmap", f"lmdb:{path}"], check=True)


# DNS verification =====================================================================================================
def verify_dns(
    domain: str,
    admin_email: str,
    require_dnssec: bool,
    *,
    resolver: dns.resolver.Resolver,
) -> None:
    from postern_mta import dkim as mta_dkim
    from postern_mta import dns as mta_dns
    from postern_mta import rotation

    state = rotation.read_state(keydir=KEYDIR)
    pubkeys = {selector: mta_dkim.read_local_pubkey(selector, keydir=KEYDIR) for selector in state.active_selectors}
    if not pubkeys:
        die("DKIM keys not present after wait_for_state -- provisioner output is inconsistent")

    failures = mta_dns.verify(
        domain,
        pubkeys,
        admin_email=admin_email,
        require_dnssec=require_dnssec,
        resolver=resolver,
    )
    if failures:
        logger.error("DNS verification failed; the following records must be published or corrected:")
        for f in failures:
            logger.error("  %s", f)
        die("startup aborted (set MTA_VERIFY_DNS=false to bypass for dev/CI)")


# Service start helpers ================================================================================================
def start_unbound() -> subprocess.Popen:
    # auto-trust-anchor-file fetches the root key on first run (via unbound-anchor).
    Path("/var/lib/unbound").mkdir(parents=True, exist_ok=True)
    if not Path("/var/lib/unbound/root.key").exists():
        try:
            subprocess.run(["unbound-anchor", "-a", "/var/lib/unbound/root.key"], check=False)
        except OSError as e:
            logger.warning("unbound-anchor failed: %s", e)
    proc = subprocess.Popen(
        ["unbound", "-d", "-c", "/etc/unbound/unbound.conf"],
        stdout=sys.stdout,
        stderr=sys.stderr,
    )
    # Wait until it answers a query.
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", 53), timeout=1.0):
                return proc
        except OSError:
            time.sleep(0.5)
    die("Unbound did not start within 30s")


def start_mta_sts_daemon() -> subprocess.Popen:
    # The pip package `postfix-mta-sts-resolver` installs entry points named
    # `mta-sts-daemon` and `mta-sts-query` (no `postfix-` prefix).
    return subprocess.Popen(
        ["mta-sts-daemon", "-c", "/etc/mta-sts-daemon.yml"],
        stdout=sys.stdout,
        stderr=sys.stderr,
    )


def start_opendkim() -> subprocess.Popen:
    # `-l` forces logging to stderr; the alternative is syslog, but nothing in
    # the container reads syslog, so without `-l` we'd silently swallow every
    # opendkim message including signing failures.
    return subprocess.Popen(
        ["opendkim", "-f", "-l", "-x", "/etc/opendkim/opendkim.conf"],
        stdout=sys.stdout,
        stderr=sys.stderr,
    )


# Reload watcher (background) ==========================================================================================
async def reload_watcher(opendkim_proc: subprocess.Popen, submit_cidr: str, poll_seconds: float = 5.0) -> None:
    """Dispatch trigger files to handlers.

    .reload-opendkim   provisioner -> mta: HUP opendkim, re-render KeyTable/SigningTable
    .reload-mta-tls    provisioner -> mta: postfix reload (after a cert install)

    Existence is the signal; consumer deletes after handling. Same idempotent-state
    assumption as the DKIM rotation `.rotate-dkim` trigger.
    """
    while True:
        await asyncio.sleep(poll_seconds)
        if RELOAD_TRIGGER.exists():
            try:
                state = json.loads(STATE_PATH.read_text(encoding="utf-8"))
                regenerate_opendkim_tables(state, submit_cidr)
                opendkim_proc.send_signal(signal.SIGHUP)
                logger.info("opendkim reloaded after rotation")
            except (OSError, json.JSONDecodeError) as e:
                logger.warning("reload-opendkim trigger present but reload failed: %s", e)
            finally:
                try:
                    RELOAD_TRIGGER.unlink()
                except OSError:
                    pass
        if TLS_RELOAD_TRIGGER.exists():
            try:
                subprocess.run(["postfix", "reload"], check=False)
                logger.info("postfix reloaded after cert renewal")
            finally:
                try:
                    TLS_RELOAD_TRIGGER.unlink()
                except OSError:
                    pass


# Main =================================================================================================================
def main() -> NoReturn:
    import dns.resolver
    from postern_mta import dnssec

    domain = _require("DOMAIN")
    verify_dns_enabled = _bool_env("MTA_VERIFY_DNS", default=True)
    # Tri-state: True / False / "auto". Auto-detect runs after Unbound starts (below).
    try:
        require_dnssec_setting = dnssec.parse_setting(os.environ.get("MTA_REQUIRE_DNSSEC"))
    except ValueError as e:
        die(str(e))
    admin_email = os.environ.get("MTA_ADMIN_EMAIL", "").strip()
    dkim_selector_prefix = os.environ.get("MTA_DKIM_SELECTOR_PREFIX", "s")
    mta_submit_cidr = _require("MTA_SUBMIT_CIDR")
    e2e_transport_override = os.environ.get("MTA_E2E_TRANSPORT_OVERRIDE", "").strip()

    if admin_email:
        _validate_admin_email(admin_email, domain)
    elif verify_dns_enabled:
        die("MTA_ADMIN_EMAIL is required in production (set MTA_VERIFY_DNS=false to bypass)")
    else:
        logger.warning("no address takes mail from other servers: MTA_ADMIN_EMAIL is not set")

    logger.info("waiting for provisioner to generate initial DKIM key (state.json)...")
    state = wait_for_state()
    logger.info("rotation state: %s", state.get("state"))

    # Render configs.
    transport_override_block = ("transport_maps = lmdb:/etc/postfix/transport\n" if e2e_transport_override else "")
    render_template(
        "main.cf.tmpl",
        Path("/etc/postfix/main.cf"),
        DOMAIN=domain,
        MTA_SUBMIT_CIDR=mta_submit_cidr,
        TRANSPORT_OVERRIDE=transport_override_block,
    )
    render_template(
        "master.cf.tmpl",
        Path("/etc/postfix/master.cf"),
        FORWARDED_SENDER=forwarded_sender(domain),
        PORT_25_CLIENTS=port_25_clients(admin_email),
    )
    render_template("openssl.cnf.tmpl", Path("/etc/postfix/openssl.cnf"))
    render_template(
        "opendkim.conf.tmpl",
        Path("/etc/opendkim/opendkim.conf"),
        DOMAIN=domain,
    )
    render_template("unbound.conf.tmpl", Path("/etc/unbound/unbound.conf"))
    render_template("mta-sts-daemon.yml.tmpl", Path("/etc/mta-sts-daemon.yml"))
    render_role_tables(
        Path("/etc/postfix/virtual"),
        Path("/etc/postfix/local_recipients"),
        domain=domain,
        bounce_local_part=bounce_local_part(os.environ.get("SMTP_FROM", "")),
        admin_email=admin_email,
    )
    if e2e_transport_override:
        Path("/etc/postfix/transport").write_text(e2e_transport_override + "\n", encoding="utf-8")
        postmap_hash(Path("/etc/postfix/transport"))

    postmap_hash(Path("/etc/postfix/virtual"))
    postmap_hash(Path("/etc/postfix/local_recipients"))

    regenerate_opendkim_tables(state, mta_submit_cidr)

    # /etc/resolv.conf -> Unbound. Some Alpine images ship a default resolv.conf
    # we need to overwrite (read_only:false in compose for this reason).
    Path("/etc/resolv.conf").write_text("nameserver 127.0.0.1\n", encoding="utf-8")

    # Start sidecars.
    unbound_proc = start_unbound()
    mta_sts_proc = start_mta_sts_daemon()
    opendkim_proc = start_opendkim()
    logger.info("sidecars up: unbound, mta-sts-daemon, opendkim")

    if verify_dns_enabled:
        # Build the validating-Unbound resolver once and reuse it for both the
        # auto-detect probe and verify_dns() (every per-record check inside
        # mta_dns.verify shares this resolver).
        local_resolver = dns.resolver.Resolver(configure=False)
        local_resolver.nameservers = ["127.0.0.1"]
        local_resolver.lifetime = 10.0
        try:
            require_dnssec = dnssec.resolve_required(require_dnssec_setting, domain, resolver=local_resolver)
        except dnssec.ProbeFailed as e:
            die(
                f"DNSSEC auto-detect: local Unbound gave no usable answer for {e.domain} "
                f"after retrying for at least {e.deadline_s:g} s "
                f"({e.__cause__}); cannot tell whether to enforce DNSSEC"
            )
        verify_dns(domain, admin_email, require_dnssec, resolver=local_resolver)
        logger.info("DNS verification passed")

    # Spawn the reload watcher in a background thread (asyncio.run blocks until cancelled).
    def _watcher_thread() -> None:
        asyncio.run(reload_watcher(opendkim_proc, mta_submit_cidr))

    threading.Thread(target=_watcher_thread, daemon=True).start()

    # Hand off to Postfix. tini at PID 1 reaps unbound/mta-sts-daemon/opendkim.
    logger.info("execing postfix start-fg")
    os.execvp("postfix", ["postfix", "start-fg"])


if __name__ == "__main__":
    main()
