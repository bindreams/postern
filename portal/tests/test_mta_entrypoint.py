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
    """The entries of a rendered postmap source file."""
    lines = table.read_text(encoding="utf-8").splitlines()
    return dict(line.split() for line in lines if line.strip() and not line.startswith("#"))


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


def test_without_an_admin_address_no_address_is_admitted(entrypoint, tmp_path):
    assert _render(entrypoint, tmp_path, bounce_local_part="noreply", admin_email="") == ({}, {})
