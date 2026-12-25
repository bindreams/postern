"""Tests for mta/entrypoint.py, which the mta image runs; loaded by path, as it is not a package."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

MTA_DIR = Path(__file__).parents[2] / "mta"


@pytest.fixture
def entrypoint():
    spec = importlib.util.spec_from_file_location("mta_entrypoint", MTA_DIR / "entrypoint.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _entries(table: Path) -> dict[str, str]:
    """The entries of a rendered postmap source file, each of which must have its own key."""
    lines = table.read_text(encoding="utf-8").splitlines()
    entries = [line.split() for line in lines if line.strip() and not line.startswith("#")]
    keys = [key for key, _ in entries]
    assert len(keys) == len(set(keys)), entries
    return dict(entries)


def _render(entrypoint, directory: Path, *, bounce_local_part: str, admin_email: str) -> tuple[dict, dict]:
    virtual, recipients = directory / "virtual", directory / "local_recipients"
    entrypoint.render_role_tables(
        virtual,
        recipients,
        domain="example.org",
        bounce_local_part=bounce_local_part,
        admin_email=admin_email,
        template_dir=MTA_DIR / "etc",
    )
    return _entries(virtual), _entries(recipients)


def test_the_role_addresses_are_admitted_and_forwarded_to_the_admin(entrypoint, tmp_path):
    aliases, admitted = _render(entrypoint, tmp_path, bounce_local_part="login", admin_email="admin@example.net")

    roles = ["postmaster@example.org", "abuse@example.org", "tls-rpt@example.org", "login@example.org"]
    assert admitted == dict.fromkeys(roles, "OK")
    # forwarded@mail.<domain> takes the bounce of a forward. The mta sends from it but admits nobody to it.
    assert aliases == dict.fromkeys([*roles, "forwarded@mail.example.org"], "admin@example.net")


@pytest.mark.parametrize("role", ["postmaster", "abuse", "tls-rpt"])
def test_a_role_name_as_the_bounce_address_is_listed_once(entrypoint, tmp_path, role):
    aliases, admitted = _render(entrypoint, tmp_path, bounce_local_part=role, admin_email="admin@example.net")

    roles = ["postmaster@example.org", "abuse@example.org", "tls-rpt@example.org"]
    assert admitted == dict.fromkeys(roles, "OK")
    assert aliases == dict.fromkeys([*roles, "forwarded@mail.example.org"], "admin@example.net")


@pytest.mark.parametrize(
    ("smtp_from", "expected"),
    [
        ("login@example.org", "login"),
        ("Postern VPN <login@example.org>", "login"),
        ("", "noreply"),
        ("@example.org", "noreply"),
    ],
)
def test_the_bounce_address_has_the_local_part_of_smtp_from(entrypoint, smtp_from, expected):
    assert entrypoint.bounce_local_part(smtp_from) == expected


@pytest.mark.parametrize("host", ["example.org", "mail.example.org", "Mail.Example.ORG"])
def test_an_admin_address_at_the_mtas_own_names_is_refused(entrypoint, caplog, host):
    with pytest.raises(SystemExit):
        entrypoint._validate_admin_email(f"ops@{host}", "example.org")
    assert "forwarding loop" in caplog.text


@pytest.mark.parametrize("host", ["example.net", "notmail.example.org"])
def test_an_admin_address_elsewhere_is_accepted(entrypoint, host):
    entrypoint._validate_admin_email(f"ops@{host}", "example.org")


def test_without_an_admin_address_no_address_is_admitted(entrypoint, tmp_path):
    assert _render(entrypoint, tmp_path, bounce_local_part="noreply", admin_email="") == ({}, {})
