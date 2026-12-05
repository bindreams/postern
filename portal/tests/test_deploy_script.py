"""scripts/deploy.sh: the one-command deploy sequence (issue #196).

No Docker, no network, no deploy host. Fake `git`, `docker`, and `python3`
executables are put first on PATH; each one appends `<name>|<cwd>|<args>` to a log
file, so the tests assert on the exact commands issued and on their order. Same
harness idea as test_nginx_render.py / test_nginx_edge.py, which drive the nginx
shell scripts through injected seams.

`python3` is faked (not the real `scripts/verify-deploy.py`) because that script
shells out to `git` itself, and deploy.sh's own precondition git calls (this file's
GIT_SHIM) are bare (`git rev-parse HEAD`) rather than `-C`-qualified, so the two
would collide on one fake `git`. Faking the python3 entry point keeps this file
about deploy.sh's own command sequencing; scripts/verify-deploy.py has its own
test suite.
"""
from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
DEPLOY_SH = REPO_ROOT / "scripts" / "deploy.sh"

# Fake git. Behaviour is driven entirely by FAKE_GIT_* env vars so each test
# states its own repo state.
GIT_SHIM = r"""#!/usr/bin/env bash
printf 'git|%s|%s\n' "$PWD" "$*" >> "$DEPLOY_TEST_LOG"
case "$1 ${2:-}" in
"status --porcelain")
    printf '%s' "${FAKE_GIT_DIRTY:-}"
    ;;
"fetch --quiet")
    exit "${FAKE_GIT_FETCH_RC:-0}"
    ;;
"rev-parse HEAD")
    echo "${FAKE_GIT_HEAD:-1111111111111111111111111111111111111111}"
    ;;
"rev-parse origin/main")
    echo "${FAKE_GIT_UPSTREAM:-1111111111111111111111111111111111111111}"
    ;;
"rev-parse --short")
    echo "${FAKE_GIT_HEAD:-1111111}" | cut -c1-7
    ;;
"merge-base --is-ancestor")
    exit "${FAKE_GIT_ANCESTOR_RC:-0}"
    ;;
*)
    echo "fake git: unhandled: $*" >&2
    exit 99
    ;;
esac
"""

# Fake docker. FAKE_DOCKER_FAIL is a substring match against the joined args;
# when it matches, the call fails. Checked after the branches with their own
# canned stdout, so a fixture can still fail e.g. "compose config -q" (which
# has no output of its own to fake) without special-casing it here.
DOCKER_SHIM = r"""#!/usr/bin/env bash
printf 'docker|%s|%s\n' "$PWD" "$*" >> "$DEPLOY_TEST_LOG"
if [[ "$1" == "version" ]]; then
    printf '%s\n' "${FAKE_DOCKER_ENGINE_VERSION-29.1.3}"
    exit 0
fi
if [[ "$1 ${2:-} ${3:-}" == "compose config --services" ]]; then
    printf '%s\n' ${FAKE_COMPOSE_SERVICES:-nginx portal docker-proxy}
    exit 0
fi
if [[ "$1 ${2:-} ${3:-}" == "compose config --no-interpolate" ]]; then
    if [[ -n "${FAKE_DOCKER_FAIL:-}" && "$*" == *"$FAKE_DOCKER_FAIL"* ]]; then
        exit 1
    fi
    echo '{"services": {}}'
    exit 0
fi
if [[ "$1 ${2:-}" == "compose run" ]]; then
    printf '%s\n' "${FAKE_PORTAL_SS_IMAGE-local/shadowsocks-server}"
    exit 0
fi
if [[ "$*" == *"postern connection tunnels"* ]]; then
    if [[ -n "${FAKE_DOCKER_FAIL:-}" && "$*" == *"$FAKE_DOCKER_FAIL"* ]]; then
        exit 1
    fi
    # Real portals write warnings to stderr; deploy.sh captures stdout only, and
    # the shim must exercise that rather than hand it an unnaturally clean stream.
    echo "fake portal chatter on stderr" >&2
    if [[ -n "${FAKE_TUNNELS_2:-}" && -f "$DEPLOY_TEST_LOG.counted" ]]; then
        printf '%s\n' ${FAKE_TUNNELS_2}
        exit 0
    fi
    touch "$DEPLOY_TEST_LOG.counted"
    printf '%s\n' ${FAKE_TUNNELS-ss-aaa ss-bbb}
    exit 0
fi
if [[ -n "${FAKE_DOCKER_FAIL:-}" && "$*" == *"$FAKE_DOCKER_FAIL"* ]]; then
    exit 1
fi
exit 0
"""

# Fake python3. deploy.sh's python3 invocations are all `scripts/verify-deploy.py`,
# matched by their distinguishing flag.
PYTHON_SHIM = r"""#!/usr/bin/env bash
printf 'python3|%s|%s\n' "$PWD" "$*" >> "$DEPLOY_TEST_LOG"
if [[ "$1 ${2:-}" == "scripts/verify-deploy.py --print-revision" ]]; then
    printf '%s\n' "${FAKE_GIT_REVISION:-abc1234}"
    exit "${FAKE_PRINT_REVISION_RC:-0}"
fi
if [[ "$1 ${2:-}" == "scripts/verify-deploy.py --print-shell-overrides" ]]; then
    cat > /dev/null
    printf '%s\n' ${FAKE_SHELL_OVERRIDES:-}
    exit "${FAKE_SHELL_OVERRIDES_RC:-0}"
fi
if [[ "$1 ${2:-}" == "scripts/verify-deploy.py --print-tunnel-network-without-ipv6" ]]; then
    if [[ -n "${FAKE_IPV4_TUNNEL_NETWORK:-}" ]]; then
        printf '%s\n' "$FAKE_IPV4_TUNNEL_NETWORK"
    fi
    exit "${FAKE_IPV4_TUNNEL_NETWORK_RC:-0}"
fi
if [[ "$1 ${2:-}" == "scripts/verify-deploy.py --print-recreated-networks" ]]; then
    if [[ -n "${FAKE_RECREATED_NETWORKS:-}" ]]; then
        printf '%s\n' ${FAKE_RECREATED_NETWORKS}
    fi
    exit "${FAKE_RECREATED_NETWORKS_RC:-0}"
fi
if [[ "$1 ${2:-}" == "scripts/verify-deploy.py --tunnels" ]]; then
    printf 'python3-stdin|%s|%s\n' "$PWD" "$(tr '\n' ' ')" >> "$DEPLOY_TEST_LOG"
    exit "${FAKE_VERIFY_RC:-0}"
fi
echo "fake python3: unhandled: $*" >&2
exit 99
"""


def _harness(tmp_path: Path, **env_over: str) -> tuple[list[str], dict[str, str], Path]:
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    for name, body in (("git", GIT_SHIM), ("docker", DOCKER_SHIM), ("python3", PYTHON_SHIM)):
        shim = bindir / name
        shim.write_text(body)
        shim.chmod(0o755)
    log = tmp_path / "calls.log"
    log.touch()
    env = dict(os.environ)
    env["PATH"] = f"{bindir}:{env['PATH']}"
    env["DEPLOY_TEST_LOG"] = str(log)
    env.pop("SHADOWSOCKS_IMAGE", None)  # a host value must never influence a test
    env.pop("GIT_REVISION", None)  # ditto -- deploy.sh must resolve its own
    env.update(env_over)
    return [str(DEPLOY_SH)], env, log


def _run(tmp_path: Path, *args: str, **env_over: str):
    cmd, env, log = _harness(tmp_path, **env_over)
    proc = subprocess.run([*cmd, *args], env=env, capture_output=True, text=True, cwd=str(tmp_path))
    calls = [line.split("|", 2) for line in log.read_text().splitlines()]
    return proc, calls


def _args_of(calls, tool: str) -> list[str]:
    return [args for name, _cwd, args in calls if name == tool]


# Preconditions ========================================================================================================
def test_refuses_a_dirty_worktree(tmp_path):
    proc, calls = _run(tmp_path, FAKE_GIT_DIRTY=" M portal/src/postern/cli.py\n")
    assert proc.returncode != 0
    assert "dirty" in (proc.stdout + proc.stderr).lower()
    assert _args_of(calls, "docker") == []


def test_untracked_files_count_as_dirty(tmp_path):
    """An untracked file is not inert: both Dockerfiles COPY whole directories, so a
    stray file changes what gets baked into the image."""
    proc, calls = _run(tmp_path, FAKE_GIT_DIRTY="?? portal/src/postern/scratch.py\n")
    assert proc.returncode != 0
    assert _args_of(calls, "docker") == []


def test_allow_dirty_warns_instead_of_refusing(tmp_path):
    proc, _calls = _run(tmp_path, "--allow-dirty", FAKE_GIT_DIRTY=" M portal/src/postern/cli.py\n")
    combined = proc.stdout + proc.stderr
    assert "--allow-dirty" in combined  # the warning
    assert "commit, stash" not in combined  # not the refusal


def test_refuses_when_head_is_behind_origin_main(tmp_path):
    proc, calls = _run(tmp_path, FAKE_GIT_ANCESTOR_RC="1")
    assert proc.returncode != 0
    assert "origin/main" in (proc.stdout + proc.stderr)
    assert _args_of(calls, "docker") == []


def test_allow_behind_warns_instead_of_refusing(tmp_path):
    proc, _calls = _run(tmp_path, "--allow-behind", FAKE_GIT_ANCESTOR_RC="1")
    combined = proc.stdout + proc.stderr
    assert "--allow-behind" in combined
    assert "git pull" not in combined


def test_refuses_a_branch_deploy_without_allow_branch(tmp_path):
    proc, calls = _run(tmp_path, FAKE_GIT_HEAD="a" * 40, FAKE_GIT_UPSTREAM="b" * 40)
    assert proc.returncode != 0
    assert "--allow-branch" in (proc.stdout + proc.stderr)
    assert _args_of(calls, "docker") == []


def test_allow_branch_warns_instead_of_refusing(tmp_path):
    proc, _calls = _run(tmp_path, "--allow-branch", FAKE_GIT_HEAD="a" * 40, FAKE_GIT_UPSTREAM="b" * 40)
    combined = proc.stdout + proc.stderr
    assert "--allow-branch" in combined
    assert "must be explicit" not in combined


def test_fetches_origin_main_before_comparing(tmp_path):
    _proc, calls = _run(tmp_path)
    git_calls = _args_of(calls, "git")
    assert "fetch --quiet origin main" in git_calls
    assert git_calls.index("fetch --quiet origin main") < git_calls.index("merge-base --is-ancestor origin/main HEAD")


def test_no_fetch_skips_the_network_call(tmp_path):
    _proc, calls = _run(tmp_path, "--no-fetch")
    assert not any(a.startswith("fetch") for a in _args_of(calls, "git"))


def test_a_failed_fetch_aborts_the_deploy(tmp_path):
    proc, calls = _run(tmp_path, FAKE_GIT_FETCH_RC="1")
    assert proc.returncode != 0
    assert _args_of(calls, "docker") == []


def test_runs_from_the_repo_root_regardless_of_cwd(tmp_path):
    _proc, calls = _run(tmp_path)
    assert calls, "no commands recorded"
    assert all(cwd == str(REPO_ROOT) for _name, cwd, _args in calls)


def test_unknown_option_is_rejected(tmp_path):
    proc, calls = _run(tmp_path, "--turbo")
    assert proc.returncode != 0
    assert "--turbo" in (proc.stdout + proc.stderr)
    assert calls == []


def test_help_exits_zero_and_touches_nothing(tmp_path):
    proc, calls = _run(tmp_path, "--help")
    assert proc.returncode == 0
    assert calls == []


# Docker Engine version ================================================================================================
@pytest.mark.parametrize(
    "version, accepted",
    [
        ("26.1.4", False),
        ("26.99.0", False),
        ("20.10.24", False),
        ("3.0.0", False),  # a string compare would put "3" after "27"
        ("27.0.0", True),
        ("27.0.0-rc.1", True),
        ("29.1.3", True),
        ("100.0.0", True),  # ...and "100" before "27"
    ],
)
def test_the_docker_engine_floor_is_27(tmp_path, version, accepted):
    """An engine before 27.0 fails at tunnel-network creation, after the stack has stopped."""
    proc, calls = _run(tmp_path, FAKE_DOCKER_ENGINE_VERSION=version)
    if accepted:
        assert proc.returncode == 0, proc.stderr
        return
    assert proc.returncode != 0
    assert f"{version}" in proc.stderr and "27.0" in proc.stderr
    assert [a for a in _args_of(calls, "docker") if not a.startswith("version ")] == []


def test_an_unreadable_docker_engine_version_is_refused(tmp_path):
    proc, calls = _run(tmp_path, FAKE_DOCKER_ENGINE_VERSION="dev")
    assert proc.returncode != 0
    assert "'dev'" in proc.stderr and "27.0" in proc.stderr
    assert [a for a in _args_of(calls, "docker") if not a.startswith("version ")] == []


def test_the_engine_version_is_the_servers(tmp_path):
    """The client and the daemon can differ; the daemon creates the network."""
    _proc, calls = _run(tmp_path)
    assert "version --format {{.Server.Version}}" in _args_of(calls, "docker")


def test_deploy_script_is_executable():
    assert os.access(DEPLOY_SH, os.X_OK), "scripts/deploy.sh must be committed with the executable bit"


# Tunnel image resolution + build ======================================================================================
def test_builds_the_tag_the_portal_reports(tmp_path):
    _proc, calls = _run(tmp_path, FAKE_PORTAL_SS_IMAGE="local/ss-from-portal")
    build = [(cwd, args) for name, cwd, args in calls if name == "docker" and args.startswith("build ")]
    assert len(build) == 1
    cwd, args = build[0]
    assert cwd == str(REPO_ROOT)
    assert args.startswith("build --pull -f shadowsocks/Dockerfile ")
    assert args.endswith("-t local/ss-from-portal .")


def test_default_tag_when_the_portal_reports_the_default(tmp_path):
    _proc, calls = _run(tmp_path)
    assert any(
        a.startswith("build --pull -f shadowsocks/Dockerfile ") and a.endswith("-t local/shadowsocks-server .")
        for a in _args_of(calls, "docker")
    )


def test_the_tag_comes_from_the_portal_not_the_shell_environment(tmp_path):
    """The tag is whatever the portal itself resolves (compose passes SHADOWSOCKS_IMAGE
    through from the shell and .env). Reading the shell here instead would skip .env and
    could build a tag the reconciler never looks up."""
    _proc, calls = _run(tmp_path, SHADOWSOCKS_IMAGE="local/ss-shell", FAKE_PORTAL_SS_IMAGE="local/ss-portal")
    assert any(a.endswith("-t local/ss-portal .") for a in _args_of(calls, "docker"))
    assert not any("ss-shell" in a for a in _args_of(calls, "docker"))


def test_the_portal_image_is_built_before_it_is_queried(tmp_path):
    _proc, calls = _run(tmp_path)
    docker_calls = _args_of(calls, "docker")
    built = docker_calls.index("compose build portal")
    queried = next(i for i, a in enumerate(docker_calls) if a.startswith("compose run "))
    assert built < queried


def test_the_query_uses_a_throwaway_container_with_no_dependencies(tmp_path):
    _proc, calls = _run(tmp_path)
    query = next(a for a in _args_of(calls, "docker") if a.startswith("compose run "))
    assert query.startswith("compose run --rm --no-deps -T portal python -c ")
    assert "shadowsocks_image" in query


def test_a_failed_portal_build_stops_the_deploy(tmp_path):
    proc, calls = _run(tmp_path, FAKE_DOCKER_FAIL="compose build portal")
    assert proc.returncode != 0
    assert not any(a.startswith("build ") for a in _args_of(calls, "docker"))
    assert not any(a.startswith("compose up") for a in _args_of(calls, "docker"))


def test_a_failed_shadowsocks_build_stops_the_deploy(tmp_path):
    proc, calls = _run(tmp_path, FAKE_DOCKER_FAIL="build --pull -f shadowsocks/Dockerfile")
    assert proc.returncode != 0
    assert not any(a.startswith("compose up") for a in _args_of(calls, "docker"))


# Build provenance (GIT_REVISION) ======================================================================================
def test_resolves_and_stamps_the_git_revision_before_building(tmp_path):
    _proc, calls = _run(tmp_path, FAKE_GIT_REVISION="deadbeef-fake")
    python_calls = _args_of(calls, "python3")
    assert "scripts/verify-deploy.py --print-revision" in python_calls

    build = next(a for a in _args_of(calls, "docker") if a.startswith("build "))
    assert "--build-arg GIT_REVISION=deadbeef-fake" in build


def test_shadowsocks_build_pulls_base_images(tmp_path):
    """compose.yaml sets `build.pull` for the images compose builds; this one is
    built outside compose and needs its own --pull (issue #254)."""
    _proc, calls = _run(tmp_path)
    build = next(a for a in _args_of(calls, "docker") if a.startswith("build "))
    assert "--pull" in build.split()


def test_revision_is_resolved_before_the_shadowsocks_build(tmp_path):
    _proc, calls = _run(tmp_path)
    python_calls = _args_of(calls, "python3")
    docker_calls = _args_of(calls, "docker")
    resolved = python_calls.index("scripts/verify-deploy.py --print-revision")
    built = next(i for i, a in enumerate(docker_calls) if a.startswith("build "))
    # Different logs, but both append in issue order relative to the merged log:
    all_calls = [(name, args) for name, _cwd, args in calls]
    resolved_pos = all_calls.index(("python3", python_calls[resolved]))
    built_pos = all_calls.index(("docker", docker_calls[built]))
    assert resolved_pos < built_pos


def test_a_failed_revision_resolution_stops_the_deploy_before_any_build(tmp_path):
    proc, calls = _run(tmp_path, FAKE_PRINT_REVISION_RC="1")
    assert proc.returncode != 0
    assert not any(a.startswith("build ") for a in _args_of(calls, "docker"))
    assert not any(a.startswith("compose build") for a in _args_of(calls, "docker"))


# Compose + reconcile ==================================================================================================
def test_compose_up_builds_and_detaches(tmp_path):
    _proc, calls = _run(tmp_path)
    assert "compose up -d --build" in _args_of(calls, "docker")


def test_compose_calls_pass_no_file_or_profile_flags(tmp_path):
    """COMPOSE_FILE / COMPOSE_PROFILES come from .env; re-deriving them here would
    silently break the cert / gateway / edge overlays. Scoped to `compose` calls --
    the shadowsocks build legitimately uses `-f shadowsocks/Dockerfile`."""
    _proc, calls = _run(tmp_path)
    compose_calls = [a for a in _args_of(calls, "docker") if a.startswith("compose ")]
    assert compose_calls, "no compose calls recorded"
    for args in compose_calls:
        assert " -f " not in f" {args} "
        assert "--profile" not in args


def test_allow_flags_let_the_whole_deploy_proceed(tmp_path):
    """The precondition tests above prove the refusal is skipped; this proves the
    deploy that follows actually runs."""
    _proc, calls = _run(
        tmp_path,
        "--allow-dirty",
        "--allow-behind",
        "--allow-branch",
        FAKE_GIT_DIRTY=" M portal/src/postern/cli.py\n",
        FAKE_GIT_ANCESTOR_RC="1",
        FAKE_GIT_HEAD="a" * 40,
        FAKE_GIT_UPSTREAM="b" * 40,
    )
    docker_calls = _args_of(calls, "docker")
    assert any(a.startswith("build ") for a in docker_calls)
    assert "compose up -d --build" in docker_calls


def test_reconcile_is_triggered_and_waited_on(tmp_path):
    _proc, calls = _run(tmp_path)
    assert any(a.startswith("compose exec -T portal postern reconcile --wait") for a in _args_of(calls, "docker"))


def test_reconcile_wait_has_a_bounded_default_timeout(tmp_path):
    """Unbounded would hang this script (and every deploy after it) forever if the
    reconciler's single background task ever died for a reason unrelated to a slow
    pass -- see reconcile_and_wait's comment. A generous but real default replaces
    it."""
    _proc, calls = _run(tmp_path)
    assert "compose exec -T portal postern reconcile --wait --wait-timeout 1800" in _args_of(calls, "docker")


def test_wait_timeout_is_passed_through_when_asked_for(tmp_path):
    _proc, calls = _run(tmp_path, "--wait-timeout", "300")
    assert "compose exec -T portal postern reconcile --wait --wait-timeout 300" in _args_of(calls, "docker")
    assert not any("1800" in a for a in _args_of(calls, "docker"))


def test_wait_timeout_without_a_value_is_rejected(tmp_path):
    proc, calls = _run(tmp_path, "--wait-timeout")
    assert proc.returncode != 0
    assert calls == []


def test_a_non_numeric_wait_timeout_is_rejected_before_anything_runs(tmp_path):
    """Letting the failure surface at the reconcile step would mean two image builds
    and a stack restart first -- the same argument that put check_compose_config up
    front."""
    proc, calls = _run(tmp_path, "--wait-timeout", "abc")
    assert proc.returncode != 0
    assert calls == []


def test_wait_timeout_does_not_swallow_a_following_flag(tmp_path):
    proc, calls = _run(tmp_path, "--wait-timeout", "--no-fetch")
    assert proc.returncode != 0
    assert calls == []


def test_a_zero_wait_timeout_is_rejected(tmp_path):
    """The CLI reads 0 as 'wait forever', which is the opposite of a bound -- and
    this script always wants one (DEFAULT_WAIT_TIMEOUT unless overridden)."""
    proc, calls = _run(tmp_path, "--wait-timeout", "0")
    assert proc.returncode != 0
    assert calls == []


def test_steps_run_in_order(tmp_path):
    _proc, calls = _run(tmp_path)
    all_calls = [(name, args) for name, _cwd, args in calls]

    def pos(name: str, predicate) -> int:
        return next(i for i, (n, a) in enumerate(all_calls) if n == name and predicate(a))

    resolved = pos("python3", lambda a: a == "scripts/verify-deploy.py --print-revision")
    portal_build = pos("docker", lambda a: a == "compose build portal")
    query = pos("docker", lambda a: a.startswith("compose run "))
    ss_build = pos("docker", lambda a: a.startswith("build "))
    up = pos("docker", lambda a: a == "compose up -d --build")
    reconcile = pos("docker", lambda a: a.startswith("compose exec -T portal postern reconcile --wait"))
    tunnels = pos("docker", lambda a: a == "compose exec -T portal postern connection tunnels")
    verify = pos("python3", lambda a: a.startswith("scripts/verify-deploy.py --tunnels"))
    assert resolved < portal_build < query < ss_build < up < reconcile < tunnels < verify


def test_a_failed_compose_up_stops_before_reconcile(tmp_path):
    proc, calls = _run(tmp_path, FAKE_DOCKER_FAIL="compose up")
    assert proc.returncode != 0
    assert not any("reconcile" in a for a in _args_of(calls, "docker"))


def test_a_failed_reconcile_stops_before_verification(tmp_path):
    """`--print-revision` legitimately ran earlier (build provenance); it's the
    `--tunnels` verification call specifically that must never happen."""
    proc, calls = _run(tmp_path, FAKE_DOCKER_FAIL="postern reconcile")
    assert proc.returncode != 0
    assert not any(a.startswith("scripts/verify-deploy.py --tunnels") for a in _args_of(calls, "python3"))


# Networks compose would recreate ======================================================================================
RECREATES = {"FAKE_RECREATED_NETWORKS": "shadowsocks"}


def _built_or_stopped(calls) -> list[str]:
    """Docker calls that build an image or change a container or network."""
    return [
        a for a in _args_of(calls, "docker") if a.startswith((
            "build ", "compose build", "compose run", "compose up", "compose down", "compose stop", "compose rm",
            "stop", "rm", "network rm", "network disconnect", "container"
        ))
    ]


def test_a_deploy_that_recreates_a_network_is_refused_before_anything_is_built_or_stopped(tmp_path):
    proc, calls = _run(tmp_path, **RECREATES)
    assert proc.returncode != 0
    assert "aborted at line" not in proc.stderr, "a refusal with its own message, not the ERR trap"
    assert _built_or_stopped(calls) == []


def test_the_refusal_names_the_networks_what_goes_down_and_where_the_steps_are(tmp_path):
    proc, _calls = _run(tmp_path, FAKE_RECREATED_NETWORKS="shadowsocks mta-submit")
    assert "shadowsocks" in proc.stderr and "mta-submit" in proc.stderr
    assert "every tunnel" in proc.stderr and "portal" in proc.stderr
    assert '"Recreating a network" in docs/operations/index.md' in proc.stderr


def test_a_deploy_that_recreates_no_network_runs_after_asking_before_any_build(tmp_path):
    proc, calls = _run(tmp_path)
    assert proc.returncode == 0, proc.stderr
    assert "Deploy complete" in proc.stdout
    all_calls = [(name, args) for name, _cwd, args in calls]
    asked = all_calls.index(("python3", "scripts/verify-deploy.py --print-recreated-networks"))
    first_build = next(i for i, (n, a) in enumerate(all_calls) if n == "docker" and "build" in a)
    assert asked < first_build


def test_an_unreadable_plan_stops_the_deploy_before_anything_is_built(tmp_path):
    proc, calls = _run(tmp_path, FAKE_RECREATED_NETWORKS_RC="2")
    assert proc.returncode != 0
    assert "compose's plan" in proc.stderr and "aborted at line" not in proc.stderr
    assert _built_or_stopped(calls) == []


# A tunnel network Compose keeps without IPv6 --------------------------------------------------------------------------
IPV4_NETWORK = {"FAKE_IPV4_TUNNEL_NETWORK": "shadowsocks"}


def test_a_tunnel_network_without_ipv6_is_refused_before_anything_is_built_or_stopped(tmp_path):
    proc, calls = _run(tmp_path, **IPV4_NETWORK)
    assert proc.returncode != 0
    assert "aborted at line" not in proc.stderr, "a refusal with its own message, not the ERR trap"
    assert _built_or_stopped(calls) == []


def test_the_ipv6_refusal_names_the_network_what_goes_down_and_where_the_steps_are(tmp_path):
    proc, _calls = _run(tmp_path, **IPV4_NETWORK)
    assert "tunnel network shadowsocks has no IPv6" in proc.stderr
    assert "every tunnel" in proc.stderr and "portal" in proc.stderr
    assert '"Recreating a network" in docs/operations/index.md' in proc.stderr


def test_the_tunnel_network_is_checked_before_any_build(tmp_path):
    proc, calls = _run(tmp_path)
    assert proc.returncode == 0, proc.stderr
    all_calls = [(name, args) for name, _cwd, args in calls]
    asked = all_calls.index(("python3", "scripts/verify-deploy.py --print-tunnel-network-without-ipv6"))
    first_build = next(i for i, (n, a) in enumerate(all_calls) if n == "docker" and "build" in a)
    assert asked < first_build


def test_an_unreadable_tunnel_network_stops_the_deploy_before_anything_is_built(tmp_path):
    proc, calls = _run(tmp_path, FAKE_IPV4_TUNNEL_NETWORK_RC="2")
    assert proc.returncode != 0
    assert "tunnel network" in proc.stderr and "aborted at line" not in proc.stderr
    assert _built_or_stopped(calls) == []


def test_the_override_warning_comes_before_the_ipv6_refusal(tmp_path):
    proc, _calls = _run(tmp_path, FAKE_SHELL_OVERRIDES="SHADOWSOCKS_NETWORK", **IPV4_NETWORK)
    assert proc.returncode != 0
    warned = proc.stderr.find("exported in this shell, overriding .env or its default: SHADOWSOCKS_NETWORK")
    assert warned != -1, proc.stderr
    assert warned < proc.stderr.index("has no IPv6")


# Operator notices =====================================================================================================
def test_warns_that_every_tunnel_drops(tmp_path):
    proc, _calls = _run(tmp_path)
    out = proc.stdout + proc.stderr
    assert "tunnel" in out.lower()
    assert "ss-" in out


def test_notes_the_provisioner_startup_gate_when_the_provisioner_is_active(tmp_path):
    proc, _calls = _run(tmp_path, FAKE_COMPOSE_SERVICES="nginx portal provisioner")
    out = proc.stdout + proc.stderr
    assert "provisioner" in out
    assert "compose.cert.yaml" in out


def test_no_provisioner_note_when_it_is_not_in_the_active_profiles(tmp_path):
    proc, _calls = _run(tmp_path, FAKE_COMPOSE_SERVICES="nginx portal docker-proxy")
    assert "compose.cert.yaml" not in (proc.stdout + proc.stderr)


def test_warns_by_name_when_the_shell_exports_a_variable_compose_passes_through(tmp_path):
    """A shell value silently wins over the same name in .env; INSTANCE_ID or AWS_* exported
    for another purpose would otherwise change what a service receives with no sign of it."""
    proc, calls = _run(tmp_path, FAKE_SHELL_OVERRIDES="AWS_REGION INSTANCE_ID")
    assert proc.returncode == 0, proc.stderr
    assert "AWS_REGION INSTANCE_ID" in proc.stderr
    assert ".env" in proc.stderr
    # Before anything is built: the operator can still stop the deploy.
    tools = [a for _n, _c, a in calls]
    warned_at = next(i for i, a in enumerate(tools) if a.endswith("--print-shell-overrides"))
    assert warned_at < next(i for i, a in enumerate(tools) if a.startswith("compose build"))


def test_the_override_warning_comes_before_the_network_refusal(tmp_path):
    """An exported SHADOWSOCKS_NETWORK changes which network the refusal names; the operator needs to see why."""
    proc, _calls = _run(tmp_path, FAKE_SHELL_OVERRIDES="SHADOWSOCKS_NETWORK", **RECREATES)
    assert proc.returncode != 0
    warned = proc.stderr.find("exported in this shell, overriding .env or its default: SHADOWSOCKS_NETWORK")
    assert warned != -1, proc.stderr
    assert warned < proc.stderr.index("would recreate")


def test_no_override_warning_when_the_shell_exports_nothing_compose_passes_through(tmp_path):
    proc, _calls = _run(tmp_path)
    assert proc.returncode == 0, proc.stderr
    assert "exported in this shell" not in proc.stderr


def test_a_failing_override_check_does_not_abort_the_deploy(tmp_path):
    """The warning is advisory: when the check itself cannot run, say so and deploy on."""
    proc, calls = _run(tmp_path, FAKE_SHELL_OVERRIDES_RC="2")
    assert proc.returncode == 0, proc.stderr
    assert "could not check" in proc.stderr
    assert "Deploy complete" in proc.stdout
    assert any(a.startswith("scripts/verify-deploy.py --tunnels") for a in _args_of(calls, "python3"))


def test_a_failing_no_interpolate_config_does_not_abort_the_deploy(tmp_path):
    proc, _calls = _run(tmp_path, FAKE_DOCKER_FAIL="compose config --no-interpolate")
    assert proc.returncode == 0, proc.stderr
    assert "could not check" in proc.stderr
    assert "Deploy complete" in proc.stdout


def test_a_broken_compose_config_is_refused_before_anything_is_built(tmp_path):
    """A missing .env is fatal (the portal's `${SECRET_KEY:?}`). Finding out at `compose up`
    would mean two image builds and a restarted stack first."""
    proc, calls = _run(tmp_path, FAKE_DOCKER_FAIL="compose config -q")
    assert proc.returncode != 0
    assert "docker compose config" in (proc.stdout + proc.stderr)
    docker_calls = _args_of(calls, "docker")
    assert not any(a.startswith("build ") for a in docker_calls)
    assert "compose build portal" not in docker_calls


# Verification (scripts/verify-deploy.py) ==============================================================================
def test_verification_runs_last_scoped_to_tunnels(tmp_path):
    _proc, calls = _run(tmp_path)
    python_calls = _args_of(calls, "python3")
    assert python_calls[-1].startswith("scripts/verify-deploy.py --tunnels")


def test_a_clean_verification_reports_success(tmp_path):
    proc, _calls = _run(tmp_path)
    assert proc.returncode == 0
    assert "Deploy complete" in proc.stdout


def test_a_stale_deploy_fails_the_script(tmp_path):
    proc, _calls = _run(tmp_path, FAKE_VERIFY_RC="1")
    assert proc.returncode != 0
    assert "Deploy complete" not in proc.stdout
    # Any row can fail the gate, not only an image row.
    assert proc.stderr.endswith("deploy.sh: deploy verification failed -- see the failed checks above\n")


def test_a_verifier_that_could_not_run_is_reported_distinctly_from_a_stale_deploy(tmp_path):
    """Exit 2 from verify-deploy.py means the gate itself could not run (bad
    --project-dir, docker missing, ...) -- not a verdict on the deployment. The
    operator-facing message must not say the deploy is stale when it might not be."""
    stale_proc, _ = _run(tmp_path, FAKE_VERIFY_RC="1")
    broken_proc, _ = _run(tmp_path, FAKE_VERIFY_RC="2")
    assert stale_proc.returncode != 0
    assert broken_proc.returncode != 0
    assert (stale_proc.stdout + stale_proc.stderr) != (broken_proc.stdout + broken_proc.stderr)
    broken_out = (broken_proc.stdout + broken_proc.stderr).lower()
    assert "could not run" in broken_out


def test_allow_dirty_is_forwarded_to_verification(tmp_path):
    """--allow-dirty means the built image corresponds to no committed revision;
    verify-deploy.py must be told, or its own dirty-checkout check fails a deploy
    the operator explicitly acknowledged."""
    _proc, calls = _run(tmp_path, "--allow-dirty", FAKE_GIT_DIRTY=" M portal/src/postern/cli.py\n")
    verify_call = next(a for a in _args_of(calls, "python3") if a.startswith("scripts/verify-deploy.py --tunnels"))
    assert "--allow-dirty" in verify_call


def test_allow_dirty_is_not_forwarded_on_a_clean_deploy(tmp_path):
    _proc, calls = _run(tmp_path)
    verify_call = next(a for a in _args_of(calls, "python3") if a.startswith("scripts/verify-deploy.py --tunnels"))
    assert "--allow-dirty" not in verify_call


@pytest.mark.parametrize(
    "argv, env",
    [
        pytest.param([], {}, id="clean"),
        pytest.param(["--allow-dirty"], {"FAKE_GIT_DIRTY": " M portal/src/postern/cli.py\n"}, id="allow-dirty"),
    ],
)
def test_verification_log_line_quotes_the_command_actually_run(tmp_path, argv, env):
    """The progress line prints the gate's command in parentheses, and both failure
    paths below tell the operator to re-run the gate by hand -- so that parenthetical
    is a paste target, not decoration. A flag dropped from it is not a typo: the
    weaker `--tunnels`-only form takes verify-deploy's zero-container SKIP branch and
    exits 0, reporting the half-finished deploy that just failed as fine.

    Both flag paths, because they are the two the function can emit and only one of
    them used to be covered: `--allow-dirty` reaches the real argv through
    `${extra[@]}`, so a log line that did not read the same array diverged there and
    nowhere else.

    Equality after normalizing the producer, not startswith: dropping a flag leaves
    the logged form a strict PREFIX of the real argv, which is the bug itself and
    exactly what a prefix check waves through (an earlier draft of this test used
    startswith and passed with the bug reintroduced). The logged form names a process
    substitution where the real invocation reads stdin from a heredoc -- the logged
    one has to be runnable standalone, and bare `-` on a terminal blocks forever."""
    proc, calls = _run(tmp_path, *argv, **env)
    assert proc.returncode == 0

    logged = re.search(r"Verifying the deploy actually took \((.+?)\)$", proc.stdout, re.MULTILINE)
    assert logged, f"no verification progress line in stdout:\n{proc.stdout}"
    normalized = re.sub(r"--expected-tunnels-from <\(.+?\)", "--expected-tunnels-from -", logged.group(1))

    actual = next(a for a in _args_of(calls, "python3") if a.startswith("scripts/verify-deploy.py --tunnels"))
    assert actual == normalized, (
        f"deploy.sh logs {logged.group(1)!r} but runs {actual!r} -- an operator copying the logged "
        "form out of a failed deploy would run a different gate than the one that just failed"
    )


def test_verification_log_line_is_runnable_standalone(tmp_path):
    """`--expected-tunnels-from -` with no producer blocks on the terminal with no
    prompt, and Ctrl-D out of that hang reads as an EMPTY expected set -- which
    condemns every running tunnel as surplus and prints a louder, fabricated failure
    than the one being investigated. So the advertised form must name its own
    producer. Process substitution rather than a pipe, so the gate's exit status is
    the gate's and not the producer's."""
    proc, _calls = _run(tmp_path)
    logged = re.search(r"Verifying the deploy actually took \((.+?)\)$", proc.stdout, re.MULTILINE)
    assert logged, f"no verification progress line in stdout:\n{proc.stdout}"

    advertised = logged.group(1)
    assert "--expected-tunnels-from <(" in advertised, (
        f"logged gate command is not runnable standalone: {advertised!r} -- reading stdin with no "
        "producer hangs, and an empty read condemns every tunnel as surplus"
    )
    assert "| scripts/verify-deploy.py" not in advertised, "a pipe would report the producer's exit status, not the gate's"


def test_success_line_marks_a_dirty_deploy(tmp_path):
    """--allow-dirty means the built image matches no commit; the closing line must
    not claim a clean SHA without saying so."""
    proc, _calls = _run(tmp_path, "--allow-dirty", FAKE_GIT_DIRTY=" M portal/src/postern/cli.py\n")
    assert proc.returncode == 0
    assert "dirty worktree" in proc.stdout


def test_the_expected_tunnel_set_is_read_from_the_portal_and_piped_in(tmp_path):
    """The portal's DB is the only authority on which tunnels should exist, and
    scripts/verify-deploy.py deliberately never asks it. stdin rather than argv:
    container names embed path tokens, and argv is world-readable via `ps`."""
    _proc, calls = _run(tmp_path, FAKE_TUNNELS="ss-aaa ss-bbb")
    assert "compose exec -T portal postern connection tunnels" in _args_of(calls, "docker")
    verify = next(a for a in _args_of(calls, "python3") if a.startswith("scripts/verify-deploy.py --tunnels"))
    assert "--expected-tunnels-from -" in verify
    assert "ss-aaa" not in verify  # never on the command line
    piped = _args_of(calls, "python3-stdin")[0]
    assert piped.split() == ["ss-aaa", "ss-bbb"]


def test_an_empty_expected_set_is_still_passed_in(tmp_path):
    """Zero is a real answer ("this deployment has no connections"), not a
    missing one: without the flag the gate falls back to the SKIP that lets a
    converged-to-nothing deploy pass."""
    _proc, calls = _run(tmp_path, FAKE_TUNNELS="")
    verify = next(a for a in _args_of(calls, "python3") if a.startswith("scripts/verify-deploy.py --tunnels"))
    assert "--expected-tunnels-from -" in verify
    assert _args_of(calls, "python3-stdin")[0].strip() == ""


def test_the_expected_set_is_read_after_the_reconcile_pass_finished(tmp_path):
    """Read after the wait and as late as possible. It does not make the two
    observations simultaneous -- nothing can -- it only makes the window as
    small as this script can make it."""
    _proc, calls = _run(tmp_path)
    all_calls = [(name, args) for name, _cwd, args in calls]

    def pos(name, predicate):
        return next(i for i, (n, a) in enumerate(all_calls) if n == name and predicate(a))

    reconcile = pos("docker", lambda a: a.startswith("compose exec -T portal postern reconcile --wait"))
    read = pos("docker", lambda a: a == "compose exec -T portal postern connection tunnels")
    verify = pos("python3", lambda a: a.startswith("scripts/verify-deploy.py --tunnels"))
    assert reconcile < read < verify


def test_stderr_from_the_portal_does_not_corrupt_the_expected_set(tmp_path):
    """The portal writes warnings (an unresolved instance id) to stderr, and
    `$(...)` captures stdout only. If that stopped holding, the warning text
    would arrive as a phantom tunnel name."""
    _proc, calls = _run(tmp_path, FAKE_TUNNELS="ss-aaa")
    assert _args_of(calls, "python3-stdin")[0].split() == ["ss-aaa"]


def test_a_non_tunnel_line_stops_the_deploy_instead_of_weakening_the_gate(tmp_path):
    """Falling back to a setless run would turn a broken portal into a silently
    weaker gate."""
    proc, calls = _run(tmp_path, FAKE_TUNNELS="ss-aaa not-a-tunnel-name")
    assert proc.returncode != 0
    assert "usable tunnel list" in (proc.stdout + proc.stderr)
    assert not any(a.startswith("scripts/verify-deploy.py --tunnels") for a in _args_of(calls, "python3"))


def test_a_non_tunnel_line_is_named_in_the_output(tmp_path):
    """The generic "usable tunnel list" message alone would send the operator
    to re-run `postern connection tunnels` by hand to find out what was
    actually wrong; the script already has the offending line and must not
    discard it."""
    proc, _calls = _run(tmp_path, FAKE_TUNNELS="ss-aaa not-a-tunnel-name")
    assert "not-a-tunnel-name" in (proc.stdout + proc.stderr)


def test_a_failed_tunnels_query_stops_the_deploy(tmp_path):
    """`postern connection tunnels` exits non-zero when the portal cannot
    resolve its instance id -- in which case the reconciler creates nothing and
    the list is not what will exist."""
    proc, calls = _run(tmp_path, FAKE_DOCKER_FAIL="postern connection tunnels")
    assert proc.returncode != 0
    assert not any(a.startswith("scripts/verify-deploy.py --tunnels") for a in _args_of(calls, "python3"))


def test_a_connection_set_that_changed_under_the_gate_is_named_as_such(tmp_path):
    """The expected set and the container listing are two unsynchronized
    observations. When verification fails AND the set has since moved, the
    tunnel rows may be that change rather than the reconciler -- say so instead
    of sending the operator to hunt the wrong subsystem. The deploy still
    fails: other rows may be real failures."""
    proc, _calls = _run(tmp_path, FAKE_TUNNELS="ss-aaa", FAKE_TUNNELS_2="ss-bbb", FAKE_VERIFY_RC="1")
    combined = proc.stdout + proc.stderr
    assert proc.returncode != 0
    assert "changed since this deploy read it" in combined
    assert "deploy verification failed" in combined


def test_a_changed_connection_set_does_not_exonerate_the_reconciler(tmp_path):
    """The re-read compares a set taken before the gate started against one taken
    after it exited -- a window that strictly contains the one that decides the
    rows (up to the gate's own container listing). A mutation landing in the
    trailing part moved the set without affecting anything the gate printed, so
    the warn must not name it as THE cause. Concretely: a tunnel genuinely missing
    because a legacy container squats on its name, plus a connection added after
    the listing, would otherwise send the operator to re-run a full deploy instead
    of reading the portal log -- and the re-run fails identically, having dropped
    every tunnel on the way."""
    proc, _calls = _run(tmp_path, FAKE_TUNNELS="ss-aaa", FAKE_TUNNELS_2="ss-bbb", FAKE_VERIFY_RC="1")
    combined = proc.stdout + proc.stderr
    assert "not the reconciler" not in combined, "the warn must not exonerate the reconciler; the re-read cannot prove that"
    assert "docker compose logs portal" in combined, "the warn must still point at the reconciler as a live possibility"


def test_a_swap_that_keeps_the_count_identical_is_still_detected(tmp_path):
    """The reason this compares the list and not its length: one connection
    deleted and another added leaves the count untouched."""
    proc, _calls = _run(tmp_path, FAKE_TUNNELS="ss-aaa ss-bbb", FAKE_TUNNELS_2="ss-aaa ss-ccc", FAKE_VERIFY_RC="1")
    assert proc.returncode != 0  # the note explains the failure; it does not clear it
    assert "changed since this deploy read it" in (proc.stdout + proc.stderr)


def test_an_emptied_connection_set_is_still_reported_as_a_change(tmp_path):
    """The case that most needs the note: every connection disabled during
    verification makes every surviving container surplus, and the gate fails
    loudly. Inferring "unusable" from an empty re-read would silence exactly
    this."""
    # `" "` rather than `""`: the shim reads an unset/empty FAKE_TUNNELS_2 as
    # "no second answer staged", and a whitespace-only value word-splits to an
    # empty list.
    proc, _calls = _run(tmp_path, FAKE_TUNNELS="ss-aaa", FAKE_TUNNELS_2=" ", FAKE_VERIFY_RC="1")
    assert proc.returncode != 0  # the note explains the failure; it does not clear it
    assert "changed since this deploy read it" in (proc.stdout + proc.stderr)


def test_no_change_note_when_the_set_held_still(tmp_path):
    proc, _calls = _run(tmp_path, FAKE_TUNNELS="ss-aaa", FAKE_VERIFY_RC="1")
    assert proc.returncode != 0
    assert "changed since this deploy read it" not in (proc.stdout + proc.stderr)


def test_no_re_read_when_the_gate_could_not_run(tmp_path):
    """Exit 2 means verify-deploy.py aborted in collect() and printed no tunnel
    rows at all, so a "the set changed" note would blame a row that does not
    exist -- and it would spend another Docker round-trip on a stack that may be
    exactly what is broken. The script's own comment says the 1-vs-2 distinction
    must not be conflated."""
    _proc, calls = _run(tmp_path, FAKE_TUNNELS="ss-aaa", FAKE_TUNNELS_2="ss-bbb", FAKE_VERIFY_RC="2")
    reads = [a for a in _args_of(calls, "docker") if a.endswith("postern connection tunnels")]
    assert len(reads) == 1


def test_the_set_is_not_re_read_when_verification_passed(tmp_path):
    """The happy path pays nothing for the re-blame machinery."""
    _proc, calls = _run(tmp_path)
    reads = [a for a in _args_of(calls, "docker") if a.endswith("postern connection tunnels")]
    assert len(reads) == 1


def test_an_unusable_re_read_does_not_replace_the_verification_verdict(tmp_path):
    """The re-read is a diagnostic refinement, never a verdict of its own. If it
    cannot be taken, the operator must still get the original stale-deploy
    message rather than a complaint about the re-read."""
    proc, _calls = _run(tmp_path, FAKE_TUNNELS="ss-aaa", FAKE_TUNNELS_2="not-a-tunnel-name", FAKE_VERIFY_RC="1")
    assert proc.returncode != 0
    combined = proc.stdout + proc.stderr
    assert "deploy verification failed" in combined
    assert "usable tunnel list" not in combined
