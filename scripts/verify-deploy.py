#!/usr/bin/env python3
"""Assert the running stack is the stack this checkout describes (issue #195).

Runs on the *host*, not in a container, for three reasons:

  1. Desired state lives in `docker compose config`, which the portal cannot
     see -- it has the Docker API but not the compose files. Only the host can
     notice that a service which should exist does not.
  2. A check that ships inside the artifact it verifies is circular: a stale
     portal runs a stale check.
  3. A failed deploy often means the portal is not healthy, and the gate must
     still produce a diagnosis rather than an `exec` error.

Stdlib only: the deploy host is documented to have Docker Engine and Compose,
nothing else.

Two staleness modes, each with a different fix:

  * stale revision -- the image was never rebuilt from this checkout
    (`docker compose up -d --build` was skipped). This is issue #195's incident.
  * stale image ID -- the tag was rebuilt but the container was not recreated,
    OR something else on this host moved the tag (a manual build, a different
    checkout, a restored image).
  * unconverged tunnels -- the reconcile pass finished, but the ss-* containers
    are not the set the deployment's enabled connections call for. Only checked
    when the caller supplies `--expected-tunnels-from`: the answer lives in the
    portal's database, and asking the portal how the deploy went would cost this
    script the property in reason 3 above. scripts/deploy.sh supplies it, after
    blocking on a completed pass. The two observations are not simultaneous and
    nothing locks either of them -- see docs/operations/index.md for the
    no-mutation-during-a-deploy assumption that follows.

Plus a liveness check: a container's health status (from its Docker
HEALTHCHECK, when one is defined) must not be `unhealthy`. This is
point-in-time, not polled: `starting` (the status right after `up -d`, before
the first probe has run) passes, `unhealthy` fails.

And the network the portal attaches tunnels to must have IPv6: Compose can keep an
older one without it in place of the definition it was given.

Exit codes are three-valued and the distinction matters to callers:

  0 -- every check passed.
  1 -- a check FAILED: the deployment is stale.
  2 -- verify-deploy could not run (bad --repo or --project-dir, docker not on
       PATH, unparseable compose output, usage error). NOT a verdict about the
       deployment. Issue #196's deploy entrypoint must not read 2 as 1.

No failure path produces a traceback.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Literal, NamedTuple, Protocol

# Types ================================================================================================================
Status = Literal["ok", "fail", "skip"]

# Label column width. Pinned by test_render_text_columns_align, whose fixture
# includes the longest label the tool emits:
# `tunnel ss-<24 hex>: image identity` is 50 characters.
_LABEL_W = 52


@dataclass(frozen=True)
class Check:
    """One row of output. A FAIL always carries a fix hint so the operator has
    somewhere to go; OK and SKIP rows leave it empty."""
    label: str
    status: Status
    detail: str = ""
    fix: str = ""


@dataclass
class Report:
    project: str
    revision: str
    checks: list[Check] = field(default_factory=list)
    # Overrides the computed 0/1 below. Exists solely for main()'s CollectError
    # path: that Report carries one failing Check (so the printed text/JSON
    # reads as a failure), but the process must exit 2, not 1 -- "could not
    # run" is not a verdict, and the JSON payload's exit_code field must agree
    # with the real process exit code or a caller parsing the JSON is misled.
    exit_code_override: int | None = None

    @property
    def failures(self) -> list[Check]:
        return [c for c in self.checks if c.status == "fail"]

    @property
    def exit_code(self) -> int:
        if self.exit_code_override is not None:
            return self.exit_code_override
        return 1 if self.failures else 0


class Completed(NamedTuple):
    """A finished subprocess. Errors are returned, not raised: `docker inspect`
    over a list of names exits non-zero when one is gone but still prints the
    ones that were found, and that partial output is exactly what we want."""
    returncode: int
    stdout: str
    stderr: str


class Runner(Protocol):
    """Runs `argv` in `cwd`. `stdin` is a `subprocess` stdin value; None inherits this process's."""

    def __call__(self, argv: Sequence[str], cwd: Path | None, /, *, stdin: int | None = None) -> Completed:
        ...


class CollectError(RuntimeError):
    """A command we cannot proceed without failed (compose config / ps)."""


# Revision oracle ======================================================================================================
class RevisionError(RuntimeError):
    """`--repo` is not a usable git checkout."""


def git_revision(repo: Path) -> str:
    """The revision a build from `repo` would carry.

    Untracked files count as dirty: anything git does not track is not
    described by any commit, so the resulting image is not either. `-dirty` is
    a flag, not an identifier -- two different dirty trees produce the same
    string, which is why `evaluate` refuses to certify a dirty deployment
    unless the operator passes --allow-dirty.

    Raises RevisionError rather than CalledProcessError/FileNotFoundError, so
    a missing git or a non-checkout --repo surfaces as a message and not a
    stack dump -- issue #196's deploy entrypoint calls --print-revision first,
    and a traceback there would kill the deploy with no explanation.
    """

    def git(*args: str) -> str:
        try:
            # errors="replace": a git output byte sequence invalid for the
            # locale's encoding must not raise UnicodeDecodeError -- that would
            # violate "no failure path produces a traceback" the same way an
            # uncaught OSError would.
            proc = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, errors="replace")
        except OSError as exc:  # git not installed
            raise RevisionError(f"cannot run git: {exc}") from exc
        if proc.returncode != 0:
            raise RevisionError(f"git {' '.join(args)} failed in {repo}: {proc.stderr.strip()}")
        return proc.stdout.strip()

    head = git("rev-parse", "HEAD")
    return f"{head}-dirty" if git("status", "--porcelain") else head


# Observation ==========================================================================================================
MANAGED_FILTER = "label=postern.managed=true"
INSTANCE_LABEL = "postern.instance"
DEFAULT_SS_IMAGE = "local/shadowsocks-server"
# `docker compose run` leftovers carry the project AND service labels. Including
# them would shadow the real container in the service lookup, or be reported as
# an orphan.
ONEOFF_FILTER = "label=com.docker.compose.oneoff=False"


@dataclass(frozen=True)
class ServiceSpec:
    name: str
    image: str
    first_party: bool  # declares `build:`, so it should carry a revision label


@dataclass(frozen=True)
class ContainerState:
    service: str  # "" for containers outside the compose project (ss-*)
    name: str
    state: str
    exit_code: int
    restart_policy: str
    image_id: str
    revision: str  # "" when the image carries no revision label
    health: str  # "" when no HEALTHCHECK is configured for this container

    @property
    def completed_one_shot(self) -> bool:
        """A service that ran to completion and was not meant to stay up.

        The provisioner is exactly this in the default topology: with no
        DNS_PROVIDER it logs "nothing to publish" and exits 0, and compose.yaml
        gives it `restart: "no"` precisely so it stays exited. Reporting that
        as a failed deploy would red-flag a correct install.
        """
        return self.state == "exited" and self.exit_code == 0 and self.restart_policy in ("", "no")


@dataclass
class Observation:
    project: str
    services: tuple[ServiceSpec, ...]
    containers: tuple[ContainerState, ...]
    tag_ids: dict[str, str]  # image ref -> current ID; "" when the tag is gone
    tag_revisions: dict[str, str]
    ss_image: str
    ss_containers: tuple[ContainerState, ...]
    tunnel_network: str
    tunnel_network_ipv6: bool | None  # None when the network does not exist


def run_command(argv: Sequence[str], cwd: Path | None = None, /, *, stdin: int | None = None) -> Completed:
    try:
        # errors="replace": see the matching comment in git_revision.git().
        proc = subprocess.run(list(argv), cwd=cwd, stdin=stdin, capture_output=True, text=True, errors="replace")
    except OSError as exc:
        # A typo'd --project-dir, or `docker` missing from PATH. Same class as
        # RevisionError: a misconfiguration must read as a message, not a stack
        # dump, and must not be mistaken for "the deployment is stale".
        raise CollectError(f"cannot run {argv[0]}: {exc}") from exc
    return Completed(proc.returncode, proc.stdout, proc.stderr)


def _bad_environment_entry(env: object, where: str) -> str | None:
    """Why `env` is not a valid service `environment`, else None."""
    if env is None:
        return None
    if isinstance(env, dict):
        for key, value in env.items():
            if value is not None and not isinstance(value, str):
                return f"{where}.{key} is {type(value).__name__}, not a string or null"
        return None
    if isinstance(env, list):
        for item in env:
            if not isinstance(item, str):
                return f"{where} has a non-string entry {item!r:.100}"
        return None
    return f"{where} is {type(env).__name__}, not a mapping or list"


def validate_compose_config(config: object) -> dict:
    """Validate the shape of `docker compose config --format json` once, where it enters, and return it.

    Raises CollectError on any field this script reads (`name`, `services`, per-service `image` and
    `environment`, per-network `name`) that has the wrong type, so later readers may assume the shape.
    """
    if not isinstance(config, dict):
        raise CollectError(f"compose config: expected a JSON object, got {type(config).__name__}")
    name = config.get("name")
    if name is not None and not isinstance(name, str):
        raise CollectError(f"compose config: `name` is {type(name).__name__}, not a string")
    _validate_networks(config.get("networks"))
    services = config.get("services")
    if services is None:
        return config
    if not isinstance(services, dict):
        raise CollectError(f"compose config: `services` is {type(services).__name__}, not a mapping")
    for service_name, service in services.items():
        if not isinstance(service, dict):
            raise CollectError(f"compose config: service {service_name!r} is {type(service).__name__}, not a mapping")
        where = f"services.{service_name}"
        image = service.get("image")
        if image is not None and not isinstance(image, str):
            raise CollectError(f"compose config: {where}.image is {type(image).__name__}, not a string")
        problem = _bad_environment_entry(service.get("environment"), f"{where}.environment")
        if problem:
            raise CollectError(f"compose config: {problem}")
    return config


def _validate_networks(networks: object) -> None:
    if networks is None:
        return
    if not isinstance(networks, dict):
        raise CollectError(f"compose config: `networks` is {type(networks).__name__}, not a mapping")
    for key, network in networks.items():
        if not isinstance(network, dict):
            raise CollectError(f"compose config: network {key!r} is {type(network).__name__}, not a mapping")
        name = network.get("name")
        if name is not None and not isinstance(name, str):
            raise CollectError(f"compose config: networks.{key}.name is {type(name).__name__}, not a string")


def service_environment(service: dict | None) -> dict[str, str | None]:
    """A service's `environment` as `{name: value}`, whichever Compose form it is in (which one `compose config`
    returns depends on the overlay set). A value is None for a null mapping value or a bare list `NAME`
    (passthrough). Only the first `=` splits a list entry. Assumes the shape `validate_compose_config` checks.
    """
    env = (service or {}).get("environment") or {}
    if isinstance(env, dict):
        return dict(env)
    out: dict[str, str | None] = {}
    for item in env:
        name, sep, value = item.partition("=")
        out[name] = value if sep else None
    return out


def _portal_env(config: dict) -> dict[str, str | None]:
    """The compose-resolved portal environment, keyed upper-case.

    `Settings` (pydantic-settings) matches environment names case-insensitively,
    so the lookup here does too: a case-sensitive `dict.get` would miss a
    differently-spelled name -- silently, in the passing direction, which is the
    one failure mode this script exists to eliminate. compose.yaml itself
    delivers upper-case names only. A value is None for a bare passthrough key
    that compose could not resolve (JSON null, or a bare list-form `NAME`); every caller treats that as unset.
    """
    raw = service_environment((config.get("services") or {}).get("portal"))
    return {k.upper(): v for k, v in raw.items()}


def resolve_ss_image(config: dict, flag: str) -> str:
    """The tunnel image ref the portal will actually spawn.

    SHADOWSOCKS_IMAGE is a portal Settings field that compose.yaml passes through
    to the container from the deploying shell, then .env. Reading $SHADOWSOCKS_IMAGE
    here directly would skip that resolution (and .env) and could verify an image
    nothing uses.

    `docker compose config --format json` already resolves the portal's
    `environment` from both sources, so the authoritative value is in the config
    we have already parsed. That is why there is no .env parser in this script.
    """
    if flag:
        return flag
    return _portal_env(config).get("SHADOWSOCKS_IMAGE") or DEFAULT_SS_IMAGE


def resolve_tunnel_network(config: dict) -> str:
    """The name of the compose network the portal attaches tunnels to: the one whose `name` is the portal's
    compose-resolved SHADOWSOCKS_NETWORK. Raises CollectError when either is missing or empty: there is no default.
    """
    wanted = _portal_env(config).get("SHADOWSOCKS_NETWORK")
    if not wanted:
        raise CollectError("compose config: the portal has no SHADOWSOCKS_NETWORK, so the tunnel network is unknown")
    names = {network.get("name") for network in (config.get("networks") or {}).values()}
    if wanted not in names:
        raise CollectError(f"compose config: no network is named {wanted!r}, the portal's tunnel network")
    _reject_control_chars(wanted, "the tunnel network's name")
    return wanted


# The only instance ids the portal and the docker-proxy accept; stated again here because this script imports nothing
# from the portal. tests/test_docker_proxy_policy.py compares all three validators case by case.
INSTANCE_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$")
_ASCII_WHITESPACE = " \t\n\v\f\r"


def resolve_instance_id(config: dict, project: str) -> str:
    """The `postern.instance` label value `--tunnels` filters on.

    Mirrors `reconciler.resolve_instance_id`: an explicit INSTANCE_ID override
    (already resolved into services.portal.environment by `docker compose
    config`, the same way SHADOWSOCKS_IMAGE is) wins; otherwise the compose
    project name IS the value the reconciler derives, because compose.yaml's
    `COMPOSE_PROJECT_NAME: ${COMPOSE_PROJECT_NAME:-}` passthrough feeds
    Settings.compose_project_name from the exact same project-name resolution
    `docker compose config`'s "name" already reports. Both are stripped of
    ASCII whitespace only, and the result must match INSTANCE_ID_PATTERN (an
    invalid override does not fall back to the project name): an id the portal
    refuses to run with cannot be the id its containers carry, so the gate
    fails rather than filter on it.

    Scoping tunnels this way keeps a host running more than one Postern
    deployment (production + an e2e run, two checkouts, ...) from reporting
    a DIFFERENT deployment's tunnels as this one's.
    """
    override = (_portal_env(config).get("INSTANCE_ID") or "").strip(_ASCII_WHITESPACE)
    chosen = override or project.strip(_ASCII_WHITESPACE)
    if not INSTANCE_ID_PATTERN.fullmatch(chosen):
        raise CollectError(
            f"instance id {chosen!r} is not valid: it must match {INSTANCE_ID_PATTERN.pattern} "
            "(set INSTANCE_ID, or fix the compose project name when INSTANCE_ID is empty)"
        )
    return chosen


_ENV_REFERENCE = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)")


def _compose_resolved(run: Runner, project_dir: Path, unset: str = "") -> dict:
    """`docker compose config --format json`, with `unset` removed from the shell when given."""
    argv = ["docker", "compose", "config", "--format", "json"]
    result = run(["env", "-u", unset, *argv] if unset else argv, project_dir)
    if result.returncode != 0:
        raise CollectError(f"docker compose config failed: {result.stderr.strip()}")
    try:
        return json.loads(result.stdout)
    except ValueError as exc:
        raise CollectError(f"docker compose config emitted unparseable JSON: {exc}") from exc


def shell_overrides(config: dict, environ: Mapping[str, str], run: Runner, project_dir: Path) -> list[str]:
    """Names the deploying shell exports that change what compose delivers to a service.

    `config` is `docker compose config --no-interpolate --format json`, so a bare passthrough key (a null
    mapping value or a bare list-form `NAME`) is None and an interpolated one is its `${NAME...}` text;
    `$${NAME}` is Compose's escaped literal and `COMPOSE_*` names are the shell's by design, so neither
    counts. Compose lets a shell value win over `.env` and the interpolation default, which an operator who
    exported the name for another purpose does not expect. A name is reported when it is exported and the
    resolved config changes with it removed from the shell, whether or not `.env` sets it. Names only: the
    caller prints them, and a value could be a secret. A variant that fails to resolve or parse (a
    `${NAME:?}` that only the shell satisfies) counts as differing; only a failing baseline raises
    CollectError.
    """
    names: set[str] = set()
    for service in (config.get("services") or {}).values():
        for key, value in service_environment(service).items():
            if value is None:
                names.add(key)
            else:
                names.update(_ENV_REFERENCE.findall(value.replace("$$", "")))
    candidates = sorted(name for name in names if name in environ and not name.startswith("COMPOSE_"))
    if not candidates:
        return []
    baseline = _compose_resolved(run, project_dir)
    overrides = []
    for name in candidates:
        try:
            differs = _compose_resolved(run, project_dir, name) != baseline
        except CollectError:
            differs = True
        if differs:
            overrides.append(name)
    return overrides


def _optional_dict(obj: dict, key: str, label: str, context: str) -> dict:
    """Read `key` from `obj`: `{}` when absent or JSON null (real Docker
    optionality -- no labels, no HEALTHCHECK, no explicit restart policy),
    but raise if present with any other type. `label` is the dotted name
    used in the error message (e.g. "Config.Labels"), independent of `key`
    (the literal dict key, e.g. "Labels") so nested lookups still read
    naturally: `_optional_dict(config, "Labels", "Config.Labels", ctx)`.
    """
    value = obj.get(key)
    if value is not None and not isinstance(value, dict):
        raise CollectError(f"{context} has a non-object {label!r}")
    return value or {}


# C0 controls, DEL, C1 controls (covers tab/newline/CR/NEL), plus the two
# Unicode line-breaking separators outside that range -- deliberately NOT
# `str.isprintable()`, which also rejects harmless categories (NBSP,
# zero-width space, soft hyphen, private-use characters, ...) that cannot
# corrupt `render_text`'s fixed-width table.
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")


def _reject_control_chars(value: str, label: str) -> None:
    """Raise CollectError if `value` contains a control character (tab,
    newline, ...). Every string this file extracts from a `docker
    inspect`/`docker image inspect` record ends up interpolated into a
    `Check.label`/`Check.detail`, which `render_text` emits inside a
    fixed-width table with no further escaping -- a newline there forges an
    extra row a log/CI scraper matching `^\\[OK\\]`/`^\\[FAIL\\]` would misread
    as a real check result.
    """
    if _CONTROL_CHARS.search(value):
        raise CollectError(f"{label} contains control characters: {value!r:.200}")


def _optional_leaf_str(d: dict, key: str, context: str) -> str:
    """Read `key` from an already-validated dict: `""` when absent or JSON
    null, or the string value -- but raise if present with any other type.
    Applying this to every leaf, not just the containing dict, is what keeps
    a wrong-typed label/Name/Status value from being silently stored into a
    `ContainerState`/`tag_revisions` field typed `str`.
    """
    value = d.get(key)
    if value is None:
        return ""
    if not isinstance(value, str):
        raise CollectError(f"{context} has a non-string {key!r}: {value!r:.200}")
    _reject_control_chars(value, f"{context}'s {key!r}")
    return value


def _labels(obj: dict, ctx: str) -> dict:
    """Read `obj.Config.Labels`, the identical Config -> Labels walk
    `_container_from_inspect` and `_parse_image` both need before reading
    any label leaf out of it."""
    config = _optional_dict(obj, "Config", "Config", ctx)
    return _optional_dict(config, "Labels", "Config.Labels", ctx)


def _container_from_inspect(obj: object) -> ContainerState:
    """Extract the fields `evaluate()` needs from one inspect record.

    `image_id == ""` and `exit_code == 0` already mean something specific
    downstream, so a missing/wrong-typed/empty required field must raise
    rather than collapse into those values by accident; optional fields fall
    back to `_optional_dict`/`_optional_leaf_str` for that behavior.
    """
    if not isinstance(obj, dict):
        raise CollectError(f"docker inspect record is not an object: {obj!r:.200}")

    name = obj.get("Name")
    if not isinstance(name, str) or not name:
        raise CollectError(f"docker inspect record has no usable 'Name': {obj!r:.200}")
    _reject_control_chars(name, "docker inspect record's 'Name'")
    ctx = f"docker inspect record for {name!r}"

    image_id = obj.get("Image")
    if not isinstance(image_id, str) or not image_id:
        raise CollectError(f"{ctx} has no usable 'Image'")
    _reject_control_chars(image_id, f"{ctx}: 'Image'")

    state = obj.get("State")
    if not isinstance(state, dict):
        raise CollectError(f"{ctx} has no usable 'State'")
    status = state.get("Status")
    if not isinstance(status, str) or not status:
        raise CollectError(f"{ctx} has no usable 'State.Status'")
    _reject_control_chars(status, f"{ctx}: 'State.Status'")
    exit_code = state.get("ExitCode")
    if not isinstance(exit_code, int) or isinstance(exit_code, bool):
        raise CollectError(f"{ctx} has a non-integer ExitCode: {exit_code!r:.200}")

    labels = _labels(obj, ctx)

    # `HostConfig`/`RestartPolicy` are required dicts, not `_optional_dict`,
    # even though the `Name` leaf inside is legitimately `""` for "no restart
    # policy" (real Docker output, handled by `_optional_leaf_str` below): a
    # *missing* RestartPolicy must not collapse into that same `""`, which
    # `ContainerState.completed_one_shot` reads as "not meant to stay up" --
    # the exact "ambiguous absence collapses into a meaningful default"
    # hazard this function's docstring already guards Image/ExitCode against.
    host_config = obj.get("HostConfig")
    if not isinstance(host_config, dict):
        raise CollectError(f"{ctx} has no usable 'HostConfig'")
    restart_policy = host_config.get("RestartPolicy")
    if not isinstance(restart_policy, dict):
        raise CollectError(f"{ctx} has no usable 'HostConfig.RestartPolicy'")

    health = _optional_dict(state, "Health", "State.Health", ctx)

    service = _optional_leaf_str(labels, "com.docker.compose.service", f"{ctx}: Config.Labels")
    revision = _optional_leaf_str(labels, "org.opencontainers.image.revision", f"{ctx}: Config.Labels")
    restart_policy_name = _optional_leaf_str(restart_policy, "Name", f"{ctx}: HostConfig.RestartPolicy")
    health_status = _optional_leaf_str(health, "Status", f"{ctx}: State.Health")

    return ContainerState(
        service=service,
        name=name.lstrip("/"),
        state=status,
        exit_code=exit_code,
        restart_policy=restart_policy_name,
        image_id=image_id,
        revision=revision,
        health=health_status,
    )


def _parse_json_array(stdout: str, label: str) -> list:
    """Decode `stdout` as a JSON array, or raise CollectError -- the shared
    first step `_parse_containers` and `_parse_image` both need, since
    `docker inspect`/`docker image inspect` with no `--format` always print a
    JSON array (`[]` when nothing was found), never blank text. The array
    itself is Docker's record boundary, decided by json.loads's own grammar,
    so no byte inside any field -- a tab, a newline, anything -- can be
    mistaken for structure. `label` names the command in the error message,
    e.g. "docker inspect" or "docker image inspect local/nginx".
    """
    try:
        records = json.loads(stdout)
    except ValueError as exc:
        raise CollectError(f"{label} produced unparseable JSON: {exc}") from exc
    if not isinstance(records, list):
        raise CollectError(f"{label} produced a JSON value that is not an array: {stdout[:200]!r}")
    return records


def _parse_containers(stdout: str) -> tuple[ContainerState, ...]:
    """Parse `docker inspect`'s native JSON array (no `--format`). (The
    legitimate "zero containers" result, when `names` itself is empty, is
    handled earlier in `_inspect`, which never calls this function at all.)
    """
    records = _parse_json_array(stdout, "docker inspect")
    return tuple(_container_from_inspect(obj) for obj in records)


def _parse_image(stdout: str, ref: str) -> tuple[str, str]:
    """Parse `docker image inspect`'s native JSON array (no `--format`) for
    a single ref into (image_id, revision). Only called after a zero exit
    code -- the nonzero-exit "tag not present locally" case is handled by
    the caller before this runs, and is a distinct meaning from anything
    raised here. Requires exactly one record: zero is an unexplained
    zero-exit anomaly, and more than one is a shape a single-ref inspect
    should never produce -- picking `records[0]` and silently ignoring the
    rest would be the same arbitrary-pick hazard `evaluate()` already
    refuses for multiple containers claiming one service.

    `ref` is threaded into every error message: `collect()` inspects several
    refs per pass, and an unattributed error leaves the operator unable to
    tell which one failed.
    """
    records = _parse_json_array(stdout, f"docker image inspect {ref}")
    if len(records) != 1:
        raise CollectError(f"docker image inspect for {ref} reported {len(records)} image records: {stdout[:200]!r}")
    obj = records[0]
    if not isinstance(obj, dict):
        raise CollectError(f"docker image inspect {ref} record is not an object: {obj!r:.200}")

    image_id = obj.get("Id")
    if not isinstance(image_id, str) or not image_id:
        raise CollectError(f"docker image inspect {ref} record has no usable 'Id': {obj!r:.200}")
    _reject_control_chars(image_id, f"docker image inspect {ref} record's 'Id'")
    ctx = f"docker image inspect record for {ref} ({image_id!r})"

    labels = _labels(obj, ctx)
    revision = _optional_leaf_str(labels, "org.opencontainers.image.revision", f"{ctx}: Config.Labels")
    return image_id, revision


def _parse_network_ipv6(stdout: str, name: str) -> bool:
    """`EnableIPv6` from `docker network inspect`'s native JSON array (no `--format`) for the one network `name`."""
    label = f"docker network inspect {name}"
    records = _parse_json_array(stdout, label)
    if len(records) != 1:
        raise CollectError(f"{label} reported {len(records)} network records: {stdout[:200]!r}")
    record = records[0]
    if not isinstance(record, dict):
        raise CollectError(f"{label} record is not an object: {record!r:.200}")
    # The daemon also matches `name` against network ID prefixes.
    if record.get("Name") != name:
        raise CollectError(f"{label} returned another network: {record.get('Name')!r:.200}")
    enable_ipv6 = record.get("EnableIPv6")
    if not isinstance(enable_ipv6, bool):
        raise CollectError(f"{label} record has no boolean 'EnableIPv6': {enable_ipv6!r:.200}")
    return enable_ipv6


def network_ipv6(run: Runner, name: str) -> bool | None:
    """Whether the network `name` has IPv6, or None when the daemon has no such network. Raises CollectError."""
    result = run(["docker", "network", "inspect", name], None)
    if result.returncode == 0:
        return _parse_network_ipv6(result.stdout, name)
    # The daemon's not-found error (libnetwork.ErrNoSuchNetwork); anything else is no answer.
    if f"network {name} not found" in result.stderr:
        return None
    raise CollectError(f"docker network inspect {name} failed: {result.stderr.strip()}")


def tunnel_network_without_ipv6(run: Runner, project_dir: Path) -> str:
    """The tunnel network's name when it exists without IPv6, else "". Raises CollectError."""
    network = resolve_tunnel_network(validate_compose_config(_compose_resolved(run, project_dir)))
    return network if network_ipv6(run, network) is False else ""


def _inspect(run: Runner, names: Sequence[str]) -> tuple[ContainerState, ...]:
    """Inspect every name in one call.

    A non-zero exit means at least one name was gone -- but docker still prints
    the ones it found, and that partial output is the answer we want. Names
    that came back empty simply do not appear, which `evaluate` reports as a
    missing container. Pre-checking existence would only move the race.
    """
    if not names:
        return ()
    result = run(["docker", "inspect", "--type", "container", *names], None)
    return _parse_containers(result.stdout)


def _names(run: Runner, *filters: str) -> list[str]:
    argv = ["docker", "ps", "-a"]
    for docker_filter in filters:
        argv += ["--filter", docker_filter]
    result = run([*argv, "--format", "{{.Names}}"], None)
    if result.returncode != 0:
        # Unlike `docker inspect` (see `_inspect`'s docstring), a non-zero
        # `docker ps` has no useful partial output -- it means the daemon or
        # the filter expression is broken, not "some names were not found".
        # Reading it as "zero containers" would misreport a broken
        # environment as every service missing (exit 1), when it must be
        # exit 2: not a verdict about the deployment.
        raise CollectError(f"docker ps failed: {result.stderr.strip()}")
    return [n.strip() for n in result.stdout.splitlines() if n.strip()]


# A container name, not the token inside it: deliberately NOT `ss-[a-f0-9]{24}`.
# The token's width lives in three places already (nginx.conf's regex, cli.py's
# token_hex(12), reconciler.py's _container_name) and CLAUDE.md pins them to each
# other; a fourth copy here would drift silently. This only has to reject text
# that is not a container name at all.
_TUNNEL_NAME = re.compile(r"^ss-\S+$")


def read_expected_tunnels(path: str) -> frozenset[str]:
    """The tunnel container names the caller says should exist, one per line.

    `-` reads stdin, which is how scripts/deploy.sh passes them: a container
    name embeds its connection's path token, and argv is world-readable through
    `ps` on the deploy host while `docker ps` is not.

    Blank lines are ignored so an empty input is the empty set -- a real answer
    (a deployment with no enabled connections), distinct from not passing the
    flag at all. Anything else that is not a container name raises rather than
    being skipped: if the portal ever printed a warning on stdout, silently
    dropping it would be indistinguishable from a shorter expected set.
    """
    try:
        if path == "-":
            # sys.stdin is None with fd 0 closed (CPython sets it that way), not an
            # object that raises on .read() -- must be caught before dereferencing.
            if sys.stdin is None:
                raise CollectError("cannot read the expected tunnel list: stdin is closed")
            text = sys.stdin.read()
        else:
            text = Path(path).read_text(errors="replace")
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        # UnicodeDecodeError is not an OSError. The file branch cannot raise either
        # (errors="replace"), but sys.stdin decodes strictly and raises ValueError
        # on an already-closed stream -- "no failure path produces a traceback"
        # applies to both halves of this function.
        raise CollectError(f"cannot read the expected tunnel list: {exc}") from exc
    names = set()
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if not _TUNNEL_NAME.match(line):
            raise CollectError(f"expected tunnel list contains something that is not a container name: {line!r}")
        names.add(line)
    return frozenset(names)


def collect(run: Runner, project_dir: Path, ss_image_flag: str = "", *, tunnels: bool) -> Observation:
    """Gather desired state (compose) and observed state (docker).

    Compose subprocesses run with cwd=project_dir: --project-directory sets the
    base for relative paths but does NOT control compose-file discovery, and
    -f would break COMPOSE_FILE overlay chains.
    """
    compose = ["docker", "compose"]

    config_result = run([*compose, "config", "--format", "json"], project_dir)
    if config_result.returncode != 0:
        raise CollectError(f"docker compose config failed: {config_result.stderr.strip()}")
    try:
        config = json.loads(config_result.stdout)
    except ValueError as exc:
        raise CollectError(f"docker compose config emitted unparseable JSON: {exc}") from exc
    validate_compose_config(config)

    # Refuse to verify nothing. A wrong --project-dir, or a COMPOSE_PROFILES
    # that gates every service off, would otherwise exit 0 having checked
    # nothing -- the same vacuous-pass failure the docs gates guard against.
    if not config.get("services"):
        raise CollectError(
            "compose resolved zero services -- wrong --project-dir, or every service is "
            "gated off by COMPOSE_PROFILES"
        )
    if not config.get("name"):
        raise CollectError("compose resolved no project name")
    missing_image = sorted(n for n, s in config["services"].items() if not s.get("image"))
    if missing_image:
        raise CollectError(f"services with no `image:` tag, so identity cannot be checked: {missing_image}")

    ss_image = resolve_ss_image(config, ss_image_flag)
    tunnel_network = resolve_tunnel_network(config)
    services = tuple(
        ServiceSpec(name=name, image=spec.get("image", ""), first_party="build" in spec)
        for name, spec in sorted(config["services"].items())
    )

    project = config["name"]
    # `docker ps` on the project label rather than `docker compose ps`: a
    # container whose service was deleted from compose.yaml still carries the
    # project label, so orphans stay visible.
    containers = _inspect(run, _names(run, f"label=com.docker.compose.project={project}", ONEOFF_FILTER))

    tag_ids: dict[str, str] = {}
    tag_revisions: dict[str, str] = {}
    for ref in sorted({s.image for s in services if s.image} | {ss_image}):
        result = run(["docker", "image", "inspect", ref], None)
        if result.returncode != 0:
            tag_ids[ref], tag_revisions[ref] = "", ""
            continue
        tag_ids[ref], tag_revisions[ref] = _parse_image(result.stdout, ref)

    tunnel_network_ipv6 = network_ipv6(run, tunnel_network)

    if tunnels:
        instance_id = resolve_instance_id(config, project)
        ss_containers = _inspect(run, _names(run, MANAGED_FILTER, f"label={INSTANCE_LABEL}={instance_id}"))
    else:
        ss_containers = ()
    # `docker inspect` is a separate call from `docker ps`; a concurrent
    # `docker compose up` can therefore be observed mid-flight. Run this after
    # `up -d` has returned (the runbook says so).

    return Observation(
        project=project,
        services=services,
        containers=containers,
        tag_ids=tag_ids,
        tag_revisions=tag_revisions,
        ss_image=ss_image,
        ss_containers=ss_containers,
        tunnel_network=tunnel_network,
        tunnel_network_ipv6=tunnel_network_ipv6,
    )


# Networks a deploy would recreate =====================================================================================
# deploy.sh's `docker compose up -d --build`, planned only. Compose writes the plan to stderr, one JSON event per line.
# Compose 5 puts the action in `text` (`status` is Working/Done); Compose 2 puts it in `status` and omits `text`.
PLAN_ARGV = ("docker", "compose", "--progress", "json", "up", "-d", "--build", "--dry-run")


def plan_recreated_networks(plan: str) -> list[str]:
    """The networks a compose `--progress json` plan removes to recreate them, sorted.

    Raises CollectError when the plan holds no events: text compose did not write as events could hide a removal.
    """
    networks: set[str] = set()
    events = 0
    for line in plan.splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue  # compose's own warnings stay plain text
        if not isinstance(event, dict) or not isinstance(event.get("id"), str):
            continue
        actions = {value for value in (event.get("status"), event.get("text")) if isinstance(value, str)}
        if not actions:
            continue
        events += 1
        kind, _, name = event["id"].partition(" ")
        if kind == "Network" and actions & {"Removing", "Removed"}:
            networks.add(name)
    if not events:
        raise CollectError(
            "docker compose up --dry-run printed no plan events (Postern needs Docker Compose 2.31 or newer); "
            f"it printed: {plan.strip() or 'nothing'}"
        )
    return sorted(networks)


def recreated_networks(run: Runner, project_dir: Path) -> list[str]:
    """The networks `docker compose up -d --build` in `project_dir` would remove and recreate. Raises CollectError."""
    # No stdin: a compose prompt fails instead of waiting on the operator's terminal.
    result = run(PLAN_ARGV, project_dir, stdin=subprocess.DEVNULL)
    if result.returncode != 0:
        raise CollectError(f"docker compose up --dry-run failed: {result.stderr.strip()}")
    return plan_recreated_networks(result.stderr)


# Evaluation ===========================================================================================================
# Fix hints must be copy-pasteable and must actually fix the thing.
#
# `docker compose up -d --build` ALONE does not: with GIT_REVISION unset,
# `${GIT_REVISION:-}` resolves to empty, the rebuilt image is byte-identical,
# compose does not recreate, and the same check fails again. The export is not
# decoration.
#
# `VAR=x cmd --flag "$VAR"` does not work either -- the shell expands "$VAR"
# before the assignment takes effect, so the build arg arrives empty. Hence two
# statements, not a one-line prefix.
#
# The two statements must be `VAR=$(cmd) && export VAR`, NOT `export
# VAR=$(cmd)`: `export` is a declaration command and always returns 0
# regardless of the substitution's exit status (verified: `export
# FOO="$(exit 3)"; echo $?` prints 0 in both bash and zsh), so a failing
# --print-revision would be swallowed and the chained `&&` would proceed to
# rebuild yet another unstamped image -- the exact failure mode
# docs/operations/index.md's runbook calls out avoiding.
_EXPORT = 'GIT_REVISION="$(scripts/verify-deploy.py --print-revision)" && export GIT_REVISION'
_UP = f"{_EXPORT} && docker compose up -d --build"
# Builds while the old stack still serves; the outage runs from `down` to the end of `up`.
_RECREATE_NETWORKS = f"{_EXPORT} && docker compose build && docker compose down && docker compose up -d"


def _ss_build(ref: str) -> str:
    """The build command for the tunnel image, tagged as whatever `ref` the
    portal actually resolved -- not hardcoded to the `local/shadowsocks-server`
    default. A deployment with a custom SHADOWSOCKS_IMAGE would otherwise get a
    fix hint that builds a different tag than the one the row says is missing,
    leaving the check failing on every re-run.
    """
    return f'{_EXPORT} && docker build --pull -f shadowsocks/Dockerfile --build-arg GIT_REVISION="$GIT_REVISION" -t {ref} .'


_RECONCILE = "docker compose exec portal postern reconcile"
# Distinct from _RECONCILE: a set mismatch means the pass FINISHED without
# converging, so "trigger a pass" alone is not the whole fix -- the operator
# needs the blocking form. Fix hints must stay copy-pasteable (see the section
# comment below); the repeats-anyway guidance lives in the check details instead.
_RECONVERGE = "docker compose exec -T portal postern reconcile --wait"


def _short(revision: str) -> str:
    return revision[:12] if revision else "(none)"


def _check_identity(label: str, container: ContainerState, service: ServiceSpec, obs: Observation) -> Check:
    ref = service.image
    tag_id = obs.tag_ids.get(ref, "")
    fix = _UP if service.first_party else f"docker compose pull {container.service}".strip()
    if not tag_id:
        return Check(label, "fail", f"image tag {ref} is not present locally", fix)
    if container.image_id == tag_id:
        return Check(label, "ok", f"on {tag_id[:19]}")

    moved = f"container is on {container.image_id[:19]} but {ref} now points at {tag_id[:19]}"
    if not service.first_party:
        # Third-party images carry the UPSTREAM project's revision label
        # (docker-socket-proxy ships one), so the first-party diagnosis below
        # would read that SHA and blame a postern rebuild for a plain pull.
        return Check(
            label, "fail", f"{moved}: the tag moved (a pull or an upstream rebuild)",
            f"docker compose up -d {container.service}".strip()
        )

    tag_revision = obs.tag_revisions.get(ref, "")
    if not tag_revision:
        detail = (
            f"{moved}: the tag was rebuilt without provenance -- something other than a "
            "postern deploy moved it (a manual `docker build`, a different checkout, or a "
            "restored image)"
        )
    elif tag_revision == container.revision:
        detail = f"{moved}: same revision, so the tag was rebuilt rather than advanced"
    else:
        detail = f"{moved}: built, not recreated"
    return Check(label, "fail", detail, fix)


def _check_tunnel_set(obs: Observation, expected: frozenset[str] | None) -> list[Check]:
    """Compare the tunnel containers found against the set the caller supplied
    (see the module docstring for why the set is an argument).

    By name, never by cardinality: a pass that fails to create one container
    and fails to remove another has the right count and the wrong state, and
    the reconciler logs and swallows exactly those per-container failures.

    A concurrent mutation produces these same rows, so the detail names that
    possibility rather than asserting non-convergence as fact.
    """
    label = "tunnels: expected set"
    observed = {c.name for c in obs.ss_containers}
    if expected is None:
        return [
            Check(
                label, "skip", f"{len(observed)} found; not verified -- pass --expected-tunnels-from FILE "
                "(scripts/deploy.sh does) to make this a check"
            )
        ]
    missing = sorted(expected - observed)
    surplus = sorted(observed - expected)
    if not missing and not surplus:
        return [Check(label, "ok", f"all {len(expected)} present")]

    if not obs.tag_ids.get(obs.ss_image):
        # One row, not one per name -- and it covers surplus as well as missing.
        # reconcile() short-circuits its ENTIRE container branch when the tunnel
        # image is absent: it logs, returns, and neither creates nor removes
        # anything. So every row here is wrong for the identical reason, and
        # `postern reconcile` is a guaranteed no-op for all of them.
        return [
            Check(
                label, "fail", f"{len(missing)} missing, {len(surplus)} unexpected: image {obs.ss_image} is not "
                "present locally, so the reconciler neither created nor removed anything", _ss_build(obs.ss_image)
            )
        ]

    checks: list[Check] = []
    for name in missing:
        checks.append(
            Check(
                f"tunnel {name}: exists", "fail",
                "no container for this connection: the reconcile pass finished without converging, or the "
                "connection was added while this ran. If a fresh reconcile doesn't fix it, check `docker "
                "compose logs portal` -- a pre-instance-labelling legacy container squatting on this name "
                "is a standing cause the reconciler backs off on rather than removes (see "
                "docs/operations/index.md's post-upgrade migration)", _RECONVERGE
            )
        )
    for name in surplus:
        checks.append(
            Check(
                f"tunnel {name}: not expected", "fail",
                "no enabled connection for this container: the reconciler did not remove it, or the connection "
                "was disabled while this ran. If a fresh reconcile doesn't fix it, check `docker compose logs "
                "portal`", _RECONVERGE
            )
        )
    return checks


def evaluate(
    obs: Observation,
    expected_revision: str,
    *,
    allow_dirty: bool = False,
    tunnels: bool = False,
    expected_tunnels: frozenset[str] | None = None,
) -> Report:
    """Compare desired state against observed state. Pure.

    `expected_tunnels` is only consulted when `tunnels` is set; main() rejects
    the combination rather than silently discarding it.
    """
    checks: list[Check] = []

    # Checkout ---------------------------------------------------------------------------------------------------------
    if not expected_revision.endswith("-dirty"):
        checks.append(Check("checkout: clean", "ok", _short(expected_revision)))
    elif allow_dirty:
        checks.append(Check("checkout: clean", "skip", "dirty, acknowledged via --allow-dirty"))
    else:
        checks.append(
            Check(
                "checkout: clean", "fail", "the checkout has uncommitted or untracked files, so `-dirty` matching "
                "proves nothing: two different dirty trees produce the same string",
                "commit or stash, rebuild, and re-run; or pass --allow-dirty to acknowledge"
            )
        )

    by_service: dict[str, list[ContainerState]] = {}
    for container in obs.containers:
        if container.service:
            by_service.setdefault(container.service, []).append(container)
    declared = {s.name for s in obs.services}

    # Compose services -------------------------------------------------------------------------------------------------
    for service in obs.services:
        found = by_service.get(service.name, [])
        running_label = f"service {service.name}: running"
        if not found:
            checks.append(Check(running_label, "fail", "no container for this service", _UP))
            continue
        if len(found) > 1:
            # Never pick one arbitrarily: which container "is" the service
            # would then depend on docker's return order.
            checks.append(
                Check(
                    running_label, "fail",
                    f"{len(found)} containers claim this service ({', '.join(c.name for c in found)})",
                    "docker compose up -d --remove-orphans, or remove the stale container"
                )
            )
            continue
        container = found[0]
        if container.completed_one_shot:
            # A `restart: "no"` service that exited 0 finished its job. The
            # provisioner does this by design in the default topology.
            checks.append(Check(running_label, "skip", f"{container.name} ran to completion (exit 0, restart=no)"))
        elif container.state != "running":
            # No `continue`: an operator whose portal is restarting still needs
            # to know whether it is ALSO stale. The image rows below read the
            # container's recorded image and work regardless of its state.
            checks.append(
                Check(
                    running_label, "fail",
                    f"container {container.name} is {container.state} (exit {container.exit_code})", _UP
                )
            )
        else:
            checks.append(Check(running_label, "ok", container.name))

        checks.append(_check_identity(f"service {service.name}: image identity", container, service, obs))

        revision_label = f"service {service.name}: revision"
        if not service.first_party:
            checks.append(Check(revision_label, "skip", "third-party image, no postern revision"))
        elif not container.revision:
            checks.append(
                Check(
                    revision_label, "fail", "image carries no revision label: it was built without GIT_REVISION", _UP
                )
            )
        elif container.revision != expected_revision:
            checks.append(
                Check(
                    revision_label, "fail",
                    f"running {_short(container.revision)}, checkout is {_short(expected_revision)}", _UP
                )
            )
        else:
            checks.append(Check(revision_label, "ok", _short(container.revision)))

        # Health: point-in-time, not polled. `starting` (right after `up -d`,
        # before the first probe) passes; only `unhealthy` fails. A container
        # with no HEALTHCHECK reports "" and is skipped, not blamed.
        #
        # Gated on state == "running": Docker stops probing on exit and
        # freezes Health.Status at whatever the last probe said, so an exited
        # `restart: "no"` container (the provisioner, exactly the case
        # `completed_one_shot` above exists to not red-flag) can carry a
        # stale "unhealthy" from its last probe before it shut down cleanly,
        # or a stale "healthy" from before it crashed. Neither says anything
        # about a container that is not running right now.
        health_label = f"service {service.name}: health"
        if container.state != "running":
            checks.append(Check(health_label, "skip", "not running; health status is a frozen last-probe value"))
        elif not container.health:
            checks.append(Check(health_label, "skip", "no healthcheck configured"))
        elif container.health == "unhealthy":
            checks.append(
                Check(health_label, "fail", "container reports unhealthy", f"docker compose logs {container.service}")
            )
        else:
            checks.append(Check(health_label, "ok", container.health))

    # Orphans ----------------------------------------------------------------------------------------------------------
    for container in obs.containers:
        if container.service and container.service not in declared:
            # Two causes: the service was deleted from compose.yaml, or it was
            # gated off by COMPOSE_PROFILES (compose config omits those
            # entirely). Whether `--remove-orphans` clears the profile-gated
            # case depends on the compose version, so the hint names the
            # unambiguous fallback too.
            checks.append(
                Check(
                    f"orphan container {container.name}", "fail",
                    f"service {container.service} is not declared in this compose project "
                    "(deleted, or gated off by COMPOSE_PROFILES)",
                    f"docker compose up -d --remove-orphans, or docker rm -f {container.name}"
                )
            )

    # Tunnel network ---------------------------------------------------------------------------------------------------
    # Compose keeps a network with no definition hash whatever its definition asks. deploy.sh refuses one without IPv6;
    # this row catches a deploy by hand.
    network_label = "tunnel network: IPv6"
    if obs.tunnel_network_ipv6 is None:
        checks.append(Check(network_label, "fail", f"network {obs.tunnel_network} does not exist", _UP))
    elif not obs.tunnel_network_ipv6:
        checks.append(
            Check(
                network_label, "fail",
                f"network {obs.tunnel_network} has no IPv6, so tunnels cannot reach IPv6 destinations. Recreating it "
                'takes the portal and every tunnel down (docs/operations/index.md, "Recreating a network")',
                _RECREATE_NETWORKS
            )
        )
    else:
        checks.append(Check(network_label, "ok", obs.tunnel_network))

    # Tunnel image -----------------------------------------------------------------------------------------------------
    # Compose neither builds this image nor owns these containers; the
    # reconciler does. The image check has no race; the per-container checks do.
    ss_revision = obs.tag_revisions.get(obs.ss_image, "")
    ss_label = "shadowsocks image: revision"
    if not obs.tag_ids.get(obs.ss_image):
        checks.append(Check(ss_label, "fail", f"image {obs.ss_image} is not present locally", _ss_build(obs.ss_image)))
    elif not ss_revision:
        checks.append(
            Check(
                ss_label, "fail", "image carries no revision label: it was built without GIT_REVISION",
                _ss_build(obs.ss_image)
            )
        )
    elif ss_revision != expected_revision:
        checks.append(
            Check(
                ss_label, "fail", f"image is {_short(ss_revision)}, checkout is {_short(expected_revision)}",
                _ss_build(obs.ss_image)
            )
        )
    else:
        checks.append(Check(ss_label, "ok", _short(ss_revision)))

    # Tunnel containers ------------------------------------------------------------------------------------------------
    if not tunnels:
        checks.append(
            Check(
                "tunnels: image identity", "skip",
                "not checked; the reconciler recreates tunnels asynchronously after a "
                "portal restart. Run `postern reconcile`, then re-run with --tunnels"
            )
        )
    else:
        checks.extend(_check_tunnel_set(obs, expected_tunnels))
        if not obs.ss_containers:
            if expected_tunnels is None:
                # Without a caller-supplied set this tool cannot tell "no
                # connections are enabled" from "the pass finished without
                # converging" (see the module docstring).
                checks.append(
                    Check(
                        "tunnels: image identity", "skip", "no tunnel containers for this instance -- either no "
                        "connections are enabled, or the reconcile pass this check trusts has not converged yet"
                    )
                )
        else:
            ss_tag_id = obs.tag_ids.get(obs.ss_image, "")
            if not ss_tag_id:
                checks.append(
                    Check(
                        "tunnels: image identity", "fail", f"image {obs.ss_image} is not present locally",
                        _ss_build(obs.ss_image)
                    )
                )
            else:
                # Surplus containers are skipped here: `_check_tunnel_set` has
                # already condemned them as containers that should not exist,
                # and "tunnel X: running ok" underneath that reads as a passing
                # health check for the very thing the report is failing on.
                for tunnel in obs.ss_containers:
                    if expected_tunnels is not None and tunnel.name not in expected_tunnels:
                        continue
                    if tunnel.state != "running":
                        checks.append(Check(f"tunnel {tunnel.name}: running", "fail", f"is {tunnel.state}", _RECONCILE))
                        continue
                    checks.append(Check(f"tunnel {tunnel.name}: running", "ok", tunnel.state))
                    label = f"tunnel {tunnel.name}: image identity"
                    if tunnel.image_id == ss_tag_id:
                        checks.append(Check(label, "ok", f"on {ss_tag_id[:19]}"))
                    else:
                        checks.append(
                            Check(
                                label, "fail",
                                f"tunnel is on {tunnel.image_id[:19]}, {obs.ss_image} is {ss_tag_id[:19]}", _RECONCILE
                            )
                        )

    return Report(project=obs.project, revision=expected_revision, checks=checks)


# Rendering ============================================================================================================
def render_text(report: Report) -> str:
    lines = [f"project:  {report.project}", f"revision: {report.revision}", ""]
    markers: dict[Status, str] = {"ok": "[OK]  ", "fail": "[FAIL]", "skip": "[SKIP]"}
    for check in report.checks:
        lines.append(f"{markers[check.status]} {check.label.ljust(_LABEL_W)} {check.detail}")
        if check.fix:
            lines.append(f"{' ' * 7}{' ' * _LABEL_W} fix: {check.fix}")
    lines.append("")
    failed, total = len(report.failures), len(report.checks)
    lines.append(f"{failed} of {total} checks failed" if failed else f"All {total} checks passed.")
    return "\n".join(lines) + "\n"


def render_json(report: Report) -> str:
    return json.dumps(
        {
            "exit_code": report.exit_code,
            "project": report.project,
            "revision": report.revision,
            "checks": [asdict(c) for c in report.checks],
        },
        indent=2,
    )


# CLI ==================================================================================================================
# The script lives at <repo>/scripts/, so the repo root is one level up. In
# every documented deployment that is also the compose project directory, but
# the two are separate flags because they answer different questions.
REPO_ROOT = Path(__file__).resolve().parents[1]


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="verify-deploy.py",
        description="Assert every running container is on an image built from this checkout.",
    )
    print_modes = parser.add_mutually_exclusive_group()
    print_modes.add_argument(
        "--print-revision",
        action="store_true",
        help="Print the revision a build from --repo would carry, and exit. Export this "
        "as GIT_REVISION before building so both halves agree.",
    )
    print_modes.add_argument(
        "--print-shell-overrides",
        action="store_true",
        help="Read `docker compose config --no-interpolate --format json` on stdin and print, one per "
        "line, the variables compose passes to a service that are exported in this shell and change "
        "what compose resolves (names only), then exit."
    )
    print_modes.add_argument(
        "--print-recreated-networks",
        action="store_true",
        help="Ask compose to plan `up -d --build` in --project-dir (`--dry-run`), print, one per line, the networks "
        "it would remove and recreate, and exit."
    )
    print_modes.add_argument(
        "--print-tunnel-network-without-ipv6",
        action="store_true",
        help="Print the name of the portal's tunnel network in --project-dir's compose config if it exists without "
        "IPv6, and exit."
    )
    parser.add_argument("--json", dest="output_json", action="store_true", help="Emit structured JSON")
    parser.add_argument(
        "--project-dir",
        type=Path,
        default=REPO_ROOT,
        help="Compose project directory, holding compose.yaml and .env (default: this checkout)"
    )
    parser.add_argument(
        "--repo",
        type=Path,
        default=REPO_ROOT,
        help="Git checkout the images must have been built from (default: this checkout)"
    )
    parser.add_argument(
        "--expected-revision", default="", help="Revision to require (default: computed from git in --repo)"
    )
    parser.add_argument(
        "--shadowsocks-image",
        default="",
        help="Tunnel image ref (default: the portal's resolved SHADOWSOCKS_IMAGE, then "
        f"{DEFAULT_SS_IMAGE})"
    )
    parser.add_argument(
        "--allow-dirty",
        action="store_true",
        help="Acknowledge that the checkout is dirty and the match proves nothing"
    )
    parser.add_argument(
        "--tunnels",
        action="store_true",
        help="Also check every ss-* container belonging to this deployment. Run "
        "`postern reconcile` first: the reconciler recreates tunnels asynchronously "
        "after a portal restart. Pass --expected-tunnels-from to also assert exactly "
        "which ones should exist."
    )
    parser.add_argument(
        "--expected-tunnels-from",
        # None, not "": an explicitly-supplied empty value (`--expected-tunnels-from
        # ""`, or an unset variable in a wrapper) must NOT be read as "the flag was
        # not passed" -- that would silently downgrade the strictest check the tool
        # has to the weakest, with a green exit code. An empty value falls through to
        # read_expected_tunnels(""), which fails as an unreadable path: exit 2, loudly.
        default=None,
        metavar="FILE",
        help="File listing the ss-* container names this deployment should have, one per "
        "line (`-` reads stdin); `postern connection tunnels` produces it. Requires "
        "--tunnels. Without it, zero tunnels is reported as an honest SKIP, because it "
        "cannot be told apart from a deployment with no connections. Only sound if a "
        "reconcile pass has completed since the last restart -- scripts/deploy.sh "
        "guarantees that with `postern reconcile --wait`."
    )
    return parser.parse_args(list(argv))


def _stdin_compose_config(flag: str) -> dict:
    """Compose config JSON from stdin, shape-checked. Raises CollectError naming `flag` when there is none."""
    # sys.stdin is None with fd 0 closed (see read_expected_tunnels).
    if sys.stdin is None:
        raise CollectError(f"{flag} needs compose config JSON on stdin: stdin is closed")
    try:
        config = json.loads(sys.stdin.read())
    except (OSError, ValueError) as exc:
        raise CollectError(f"{flag} needs compose config JSON on stdin: {exc}") from exc
    return validate_compose_config(config)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)

    if args.print_revision:
        try:
            print(git_revision(args.repo))
        except RevisionError as exc:
            print(f"verify-deploy: {exc}", file=sys.stderr)
            return 2
        return 0

    if args.print_shell_overrides:
        try:
            config = _stdin_compose_config("--print-shell-overrides")
            names = shell_overrides(config, os.environ, run_command, args.project_dir)
        except CollectError as exc:
            print(f"verify-deploy: {exc}", file=sys.stderr)
            return 2
        for name in names:
            print(name)
        return 0

    if args.print_recreated_networks:
        try:
            networks = recreated_networks(run_command, args.project_dir)
        except CollectError as exc:
            print(f"verify-deploy: {exc}", file=sys.stderr)
            return 2
        for network in networks:
            print(network)
        return 0

    if args.print_tunnel_network_without_ipv6:
        try:
            network = tunnel_network_without_ipv6(run_command, args.project_dir)
        except CollectError as exc:
            print(f"verify-deploy: {exc}", file=sys.stderr)
            return 2
        if network:
            print(network)
        return 0

    if args.expected_tunnels_from is not None and not args.tunnels:
        # 2, not 1 -- a usage error is not a verdict (see the flag's own comment
        # above for why an unset value is never read as "flag not passed").
        print("verify-deploy: --expected-tunnels-from requires --tunnels", file=sys.stderr)
        return 2

    try:
        expected = args.expected_revision or git_revision(args.repo)
    except RevisionError as exc:
        print(f"verify-deploy: {exc}", file=sys.stderr)
        return 2

    def _collect_error_report(check: Check) -> Report:
        # A broken environment is not a stale deployment. Exit 2 so issue #196's
        # deploy entrypoint can tell "verify-deploy is misconfigured" apart from
        # "the deploy did not take".
        return Report(
            project="",
            revision=expected,
            checks=[check],
            exit_code_override=2,  # a CollectError is "could not run", not "stale" -- keep JSON and $? in agreement
        )

    expected_tunnels = None
    if args.expected_tunnels_from is not None:
        try:
            expected_tunnels = read_expected_tunnels(args.expected_tunnels_from)
        except CollectError as exc:
            # Its own Check, not the compose one below: a bad --expected-tunnels-from
            # is not a bad --project-dir, and "run from the deployment's project
            # directory" is not a fix for it.
            print(f"verify-deploy: {exc}", file=sys.stderr)
            report = _collect_error_report(
                Check(
                    "expected tunnels: readable", "fail", str(exc),
                    "check the file/pipe named by --expected-tunnels-from, or the `postern connection tunnels` command that produced it"
                )
            )
            print(render_json(report) if args.output_json else render_text(report), end="")
            return report.exit_code

    try:
        observation = collect(run_command, args.project_dir, args.shadowsocks_image, tunnels=args.tunnels)
    except CollectError as exc:
        print(f"verify-deploy: {exc}", file=sys.stderr)
        report = _collect_error_report(
            Check(
                "compose: readable", "fail", str(exc),
                "run from the deployment's project directory, or pass --project-dir"
            )
        )
        print(render_json(report) if args.output_json else render_text(report), end="")
        return report.exit_code
    report = evaluate(
        observation,
        expected,
        allow_dirty=args.allow_dirty,
        tunnels=args.tunnels,
        expected_tunnels=expected_tunnels,
    )
    print(render_json(report) if args.output_json else render_text(report), end="")
    return report.exit_code


if __name__ == "__main__":
    sys.exit(main())
