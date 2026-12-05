"""Regression tests for compose-level wiring the reconciler depends on:
COMPOSE_PROJECT_NAME forwarding, and SHADOWSOCKS_NETWORK's network-name /
portal-env sync.

This module exists because the network's `name:` and the portal's own
SHADOWSOCKS_NETWORK are two separate places that must resolve to the same value
(shell first, then ./.env, as Compose resolves any variable). Static YAML checks below;
`test_compose_config_*` shells out to the real Compose CLI.
"""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from ._compose import REPO_ROOT, compose_project, load_compose, resolve_compose, run_compose_config

COMPOSE_PROJECT_NAME_EXPR = "${COMPOSE_PROJECT_NAME:-}"


def _load_compose(relpath: str) -> dict:
    return load_compose(REPO_ROOT / relpath)


# COMPOSE_PROJECT_NAME forwarding ======================================================================================
def test_production_portal_forwards_compose_project_name():
    compose = _load_compose("compose.yaml")
    env = compose["services"]["portal"]["environment"]
    assert env.get("COMPOSE_PROJECT_NAME") == COMPOSE_PROJECT_NAME_EXPR, (
        "compose.yaml's portal service must forward COMPOSE_PROJECT_NAME so "
        "reconciler.resolve_instance_id can auto-derive this deployment's instance "
        f"id; got {env.get('COMPOSE_PROJECT_NAME')!r}"
    )


def test_e2e_portal_forwards_compose_project_name():
    compose = _load_compose("portal/tests/e2e/e2e.compose.yaml")
    env = compose["services"]["portal"]["environment"]
    assert env.get("COMPOSE_PROJECT_NAME") == COMPOSE_PROJECT_NAME_EXPR


def test_e2e_edge_portal_forwards_compose_project_name():
    compose = _load_compose("portal/tests/e2e/e2e-edge.compose.yaml")
    env = compose["services"]["portal"]["environment"]
    assert env.get("COMPOSE_PROJECT_NAME") == COMPOSE_PROJECT_NAME_EXPR


# shadowsocks network name sync ========================================================================================
SHADOWSOCKS_NETWORK_EXPR = "${SHADOWSOCKS_NETWORK:-shadowsocks}"


def test_production_shadowsocks_network_name_and_portal_env_read_the_same_expression():
    """Network name and portal env must interpolate the identical expression --
    see the module docstring for why they must not be typed independently."""
    compose = _load_compose("compose.yaml")

    net_name = compose["networks"]["shadowsocks"]["name"]
    assert net_name == SHADOWSOCKS_NETWORK_EXPR, (
        f"compose.yaml's networks.shadowsocks.name must be {SHADOWSOCKS_NETWORK_EXPR!r}; got {net_name!r}. "
        "A hardcoded literal means an operator's SHADOWSOCKS_NETWORK override renames nothing."
    )

    portal_env = compose["services"]["portal"]["environment"].get("SHADOWSOCKS_NETWORK")
    assert portal_env == SHADOWSOCKS_NETWORK_EXPR, (
        "compose.yaml's portal service must set SHADOWSOCKS_NETWORK in its own environment: block to the "
        f"identical expression as networks.shadowsocks.name ({SHADOWSOCKS_NETWORK_EXPR!r}), not rely on "
        f"a bare passthrough for it; got {portal_env!r}."
    )


def test_production_nginx_joins_the_shadowsocks_network():
    """nginx proxies `http://ss-<token>` by Docker-DNS name, so it must be
    on the network the portal creates tunnels on."""
    compose = _load_compose("compose.yaml")
    assert "shadowsocks" in compose["services"]["nginx"]["networks"]


@pytest.mark.parametrize(
    "compose_relpath", ["portal/tests/e2e/e2e.compose.yaml", "portal/tests/e2e/e2e-edge.compose.yaml"]
)
def test_e2e_portal_and_nginx_agree_on_the_shadowsocks_network(compose_relpath):
    """Each e2e stack hardcodes two independent literals -- the portal's env var
    and the network's `name:` -- rather than interpolating, keeping a name that
    can never collide with a production network on a shared daemon. Match them
    through the service that has to reach the tunnels: the portal's
    SHADOWSOCKS_NETWORK must resolve to a network `nginx` actually joins.
    Asserting merely that the name is *declared somewhere* in the file would
    pass for any decoy network (e2e.compose.yaml declares three)."""
    compose = _load_compose(compose_relpath)
    portal_env = compose["services"]["portal"]["environment"]["SHADOWSOCKS_NETWORK"]
    networks = compose["networks"] or {}
    nginx_net_names = {(networks.get(key) or {}).get("name") for key in compose["services"]["nginx"]["networks"]}
    assert portal_env in nginx_net_names, (
        f"portal's SHADOWSOCKS_NETWORK={portal_env!r} is not a network nginx joins "
        f"(nginx is on {sorted(n for n in nginx_net_names if n)}); nginx could not reach any ss-* container"
    )


# Real Compose-CLI resolution ==========================================================================================
def _compose_config(tmp_path: Path, shell_env: str | None, env_file_value: str | None) -> dict:
    """Resolve compose.yaml with the real Compose CLI and return its JSON."""
    dotenv = {"SECRET_KEY": "test-only"}
    if env_file_value is not None:
        dotenv["SHADOWSOCKS_NETWORK"] = env_file_value
    project = compose_project(tmp_path, ["compose.yaml"], dotenv)
    shell = {} if shell_env is None else {"SHADOWSOCKS_NETWORK": shell_env}
    return resolve_compose(project, ["compose.yaml"], shell)


@pytest.mark.compose_cli
@pytest.mark.parametrize(
    ("shell_env", "env_file_value", "expected"),
    [
        (None, None, "shadowsocks"),  # nothing set anywhere -> the documented default
        (None, "", "shadowsocks"),  # set-but-empty in .env -> `:-` falls back, matching Settings
        ("", None, "shadowsocks"),  # set-but-empty in the SHELL -- the `:-` vs `-` distinction
        (None, "from-env-file", "from-env-file"),  # .env alone feeds interpolation too
        ("from-shell", None, "from-shell"),  # shell alone
        ("from-shell", "from-env-file", "from-shell"),  # THE regression: the two sources disagree
    ],
)
def test_compose_config_resolves_network_name_and_portal_env_identically(
    tmp_path: Path, shell_env: str | None, env_file_value: str | None, expected: str
):
    """The real Compose CLI must resolve the network's name and the portal's
    SHADOWSOCKS_NETWORK to the SAME value under every source combination --
    the last case being the one no YAML parse can check (shell and .env disagree).
    """
    config = _compose_config(tmp_path, shell_env, env_file_value)
    net_name = config["networks"]["shadowsocks"]["name"]
    # `.get` with a sentinel, not `[...]`: with the wiring absent the portal has
    # no such key at all, and a KeyError would report as an error rather than as
    # this assertion's diff.
    portal_env = config["services"]["portal"]["environment"].get("SHADOWSOCKS_NETWORK", "<absent>")
    assert (net_name, portal_env) == (expected, expected)


# e2e overlay merges ===================================================================================================
# e2e-mta.compose.yaml / e2e-mta-real.compose.yaml each rename
# networks.e2e-shadowsocks.name relative to the base e2e.compose.yaml they're
# layered onto -- a single-file YAML parse (the test above) cannot see what
# THAT merge resolves to, which is exactly how this bug stayed invisible: the
# portal's SHADOWSOCKS_NETWORK, read from e2e.compose.yaml alone, looked fine
# in isolation while actually pointing at a network no service in the merged
# project joins. Real Compose CLI merge is the only way to check this.
# `config` never touches the filesystem at this path -- required (`:?`) by
# e2e.compose.yaml itself (both overlays layer on top of it), but only
# interpolated, never read.
_E2E_BASE_ENV = {"POSTERN_E2E_TLS_DIR": "/nonexistent-for-config-resolution-only"}
_E2E_MTA_REAL_ENV = {
    **_E2E_BASE_ENV,
    "MTA_TEST_DOMAIN": "test.example",
    "MTA_TEST_DNS_PROVIDER": "cloudflare",
    "MTA_TEST_ADMIN_EMAIL": "admin@test.example",
}


@pytest.mark.compose_cli
@pytest.mark.parametrize(
    ("overlay_relpath", "project_name", "extra_env"),
    [
        ("portal/tests/e2e/e2e-mta.compose.yaml", "postern-e2e-mta", _E2E_BASE_ENV),
        ("portal/tests/e2e/e2e-mta-real.compose.yaml", "postern-e2e-mta-real", _E2E_MTA_REAL_ENV),
    ],
)
def test_e2e_mta_overlay_merge_agrees_on_the_shadowsocks_network(overlay_relpath, project_name, extra_env):
    """Resolve e2e.compose.yaml + the overlay together, the same way
    conftest.py and .github/workflows/test.yaml invoke them (`-f
    e2e.compose.yaml -f <overlay>`), and check the SAME invariant as
    test_e2e_portal_and_nginx_agree_on_the_shadowsocks_network: the portal's
    resolved SHADOWSOCKS_NETWORK must be a network nginx actually joins in
    the MERGED project, not just in either file read alone."""
    env = dict(os.environ, **extra_env)
    config = run_compose_config(["-f", "portal/tests/e2e/e2e.compose.yaml", "-f", overlay_relpath, "-p", project_name],
                                REPO_ROOT, env)
    portal_env = config["services"]["portal"]["environment"]["SHADOWSOCKS_NETWORK"]
    networks = config["networks"] or {}
    nginx_net_names = {(networks.get(key) or {}).get("name") for key in config["services"]["nginx"]["networks"]}
    assert portal_env in nginx_net_names, (
        f"portal's SHADOWSOCKS_NETWORK={portal_env!r} is not a network nginx joins in the merged "
        f"{overlay_relpath} project (nginx is on {sorted(n for n in nginx_net_names if n)}); nginx could not "
        "reach any ss-* container"
    )


# Tunnel network shape =================================================================================================
_PRODUCTION_STACKS = [
    ["compose.yaml"],
    ["compose.yaml", "compose.cert.yaml"],
    ["compose.yaml", "compose.cert.yaml", "compose.gateway.yaml"],
    ["compose.yaml", "compose.edge.yaml"],
]
_E2E_STACKS = [
    ["portal/tests/e2e/e2e.compose.yaml"],
    ["portal/tests/e2e/e2e-edge.compose.yaml"],
    ["portal/tests/e2e/e2e.compose.yaml", "portal/tests/e2e/e2e-mta.compose.yaml"],
    ["portal/tests/e2e/e2e.compose.yaml", "portal/tests/e2e/e2e-mta-real.compose.yaml"],
]
_E2E_STACK_ENV = {
    **_E2E_MTA_REAL_ENV,
    "POSTERN_E2E_EDGE_CLIENT_CA_DIR": "/nonexistent-for-config-resolution-only",
}


def _tunnel_network_shape(config: dict) -> dict:
    """The resolved definition of the network the portal creates tunnels on, minus its name."""
    tunnel_net = config["services"]["portal"]["environment"]["SHADOWSOCKS_NETWORK"]
    matches = [net for net in (config.get("networks") or {}).values() if net.get("name") == tunnel_net]
    assert len(matches) == 1, f"expected one network named {tunnel_net!r}, found {len(matches)}"
    return {key: value for key, value in matches[0].items() if key != "name"}


@pytest.mark.compose_cli
def test_e2e_tunnel_networks_are_shaped_like_production(tmp_path: Path):
    """The e2e suites prove tunnel behaviour (an IPv6 route, for one) on their own copy of the shadowsocks network.
    That proof holds for production only while every copy resolves to the same definition as every production stack.
    """
    shapes = {}
    production = [name for files in _PRODUCTION_STACKS for name in files]
    project = compose_project(tmp_path, dict.fromkeys(production), {"SECRET_KEY": "x", "DOMAIN": "postern.test"})
    for files in _PRODUCTION_STACKS:
        config = resolve_compose(project, files, {"COMPOSE_PROFILES": "with-mta,with-cert-renewal,with-edge"})
        shapes["+".join(files)] = _tunnel_network_shape(config)
    for files in _E2E_STACKS:
        compose_args = [arg for name in files for arg in ("-f", name)] + ["-p", "postern-e2e-shape"]
        config = run_compose_config(compose_args, REPO_ROOT, dict(os.environ, **_E2E_STACK_ENV))
        shapes["+".join(files)] = _tunnel_network_shape(config)

    expected = shapes["compose.yaml"]
    differing = {stack: shape for stack, shape in shapes.items() if shape != expected}
    assert not differing, f"compose.yaml's tunnel network is {expected!r}; these stacks differ: {differing!r}"
