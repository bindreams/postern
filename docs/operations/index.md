# Operations

Day-2 guide for a running deployment: managing users, watching the stack, and routine upkeep.

## Managing users and connections

Postern has no self-serve signup. The operator creates users and their connections with the `postern` CLI, which ships inside the portal image:

```bash
# Add a user
docker compose exec portal postern user add "Alice" alice@example.com

# Give them a connection (creates a 24-hex-char path token + random password)
docker compose exec portal postern connection add alice@example.com "laptop"

# Inspect
docker compose exec portal postern user list
docker compose exec portal postern connection list --user-email alice@example.com

# Disable / enable / delete
docker compose exec portal postern connection disable <connection_id>
docker compose exec portal postern connection enable  <connection_id>
docker compose exec portal postern user disable alice@example.com
docker compose exec portal postern user delete  alice@example.com
```

Disabling is reversible: the database row (path token, password, label) stays, only the tunnel container is torn down, and `enable` brings the same tunnel back — the user's downloaded config keeps working. Deleting (`user delete`) removes the user and every connection they own; their tokens and configs stop working permanently.

Commands that change connection state (`connection add`/`enable`/`disable`, `user disable`/`delete`) trigger an immediate reconcile, so the corresponding container appears or disappears within a few seconds. Pure reads (`list`) and `user add` do not — a user with no connections needs no container.

Full command reference: [CLI](cli.md).

## The reconciler

The portal runs a background loop ([reconciler.py](https://github.com/bindreams/postern/blob/main/portal/src/postern/reconciler.py)) every `RECONCILE_INTERVAL_SECONDS` (default 60 s; see [configuration](../deployment/configuration.md)) that makes Docker match the database. Each pass it:

- creates a container for every enabled connection that lacks one, and removes orphans;
- restarts `ss-*` containers that have exited;
- recreates containers whose `local/shadowsocks-server` image ID differs from the current image (see [Updates](#updates));
- cleans up expired sessions and OTP codes from the database.

To trigger a pass immediately instead of waiting for the next poll:

```bash
docker compose exec portal postern reconcile
```

Under the hood, `postern reconcile` and every state-mutating CLI command create a `.reconcile-now` trigger file next to the database (`/data/.reconcile-now` in the default deployment); the loop notices it within a second, deletes it, and runs a pass. This is why CLI changes take effect in seconds rather than a minute.

`postern reconcile --wait` additionally registers a FIFO under `.reconcile-waiters/` (next to `.reconcile-now`) before touching the trigger, and blocks until the loop reports that the pass it triggered has finished — instead of returning as soon as the trigger file is written. This is what `scripts/deploy.sh` uses to guarantee a completed pass before it runs `scripts/verify-deploy.py --tunnels`. A finished pass is not the same as a *converged* one: `reconcile()` returns normally even if the tunnel image is missing, and per-container failures are logged and swallowed rather than raised. `--wait-timeout SECONDS` bounds the wait (0, the default, waits indefinitely); see [CLI](cli.md).

## Logs

- **nginx** writes `access.log` and `error.log` to the host at `nginx/log/` in your checkout (bind mount).
- **portal**: `docker compose logs -f portal`.
- **`ss-*` tunnel containers** are deliberately logless — the reconciler creates them with Docker's `none` log driver, so no traffic metadata accumulates on disk. `docker logs` on them returns nothing by design.

## Restarts

```{warning}
Restarting the portal stops **all** tunnels. On shutdown the portal removes every `ss-*` container; the reconciler recreates them a few seconds after startup, but every user's connection is interrupted. Plan portal restarts (including `docker compose up -d --build`) accordingly.
```

Shutdown cleanup is best-effort: if the docker-proxy is unavailable while the portal is stopping, the `ss-*` containers survive into the next portal start. This is harmless — the reconciler adopts them on its next pass by their `postern.managed=true` + `postern.instance=<id>` labels.

### Instance identity

Every `ss-*` container the reconciler creates is stamped with a `postern.instance=<id>` label alongside `postern.managed=true`, and every reconciler listing (orphan sweep, shutdown wipe) filters on both. This matters if you ever run more than one Postern deployment against the same Docker daemon — for example a production stack plus a local e2e test run: without an instance-scoped filter, one deployment's reconciler would treat every *other* deployment's containers as orphans and delete them.

`<id>` needs no configuration in the normal case: `compose.yaml` sets `COMPOSE_PROJECT_NAME: ${COMPOSE_PROJECT_NAME:-}` on the portal service, which Docker Compose populates automatically from its own project name (the checkout's directory basename, or whatever `-p`/`COMPOSE_PROJECT_NAME` you used to bring the stack up). Set `INSTANCE_ID` explicitly only if that default could collide — e.g. two checkouts on one host whose directory basenames happen to sanitize to the same compose project name. If you do set it, **do not copy it** when cloning this stack to a second host or a second checkout; a copied `INSTANCE_ID` collision silently defeats the whole isolation mechanism (two deployments would treat each other's containers as their own). The reconciler logs both values at INFO at startup ("Resolved own instance id to ... (from INSTANCE_ID override; COMPOSE_PROJECT_NAME=...)") so a suspected collision can be confirmed by inspecting the logs — it's not a WARNING, because a deliberate override is indistinguishable, from inside one process, from a copied one.

Two Postern deployments on one Docker daemon must resolve **different** instance ids. The docker-proxy tells deployments apart by that id alone: with equal ids each proxy treats the other deployment's labelled containers as its own. To check, read the `Resolved own instance id to ...` line in each deployment's portal log at startup; the values must differ.

An instance id must match `^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$` (the docker-proxy refuses any other). If the portal cannot determine its own instance id at all (neither variable is set — e.g. the portal wasn't started via `docker compose`, or an old `compose.yaml` is in use — or the one in use does not match that pattern), it fails safe: it skips *all* container creation, removal, and restart for that pass (session/OTP cleanup still runs), logs an error every pass to that effect, and every state-mutating `postern` CLI command prints a `WARNING` to that effect too.

```{important}
**Required reading when upgrading past per-service environment delivery.** Services now receive only the variables they read; if you put DNS provider credentials or `SMTP_PASSWORD` in `.env`, consider rotating them. Your `.env` values need no move. Before `scripts/deploy.sh`, check three things:

1. Every name in `.env` is `UPPER_SNAKE_CASE`; a lowercase name (`smtp_host=...`) is no longer read.
2. You do not export any of these names in the shell that runs `docker compose`: a shell value now overrides `.env` or the compose default. `scripts/deploy.sh` prints a warning naming every such variable that is exported in the shell and changes what compose delivers, whether or not `.env` sets it (never the value). An export equal to what compose would resolve anyway is not reported.
3. You do not rely on a name that is not documented in [configuration](../deployment/configuration.md) reaching a container: only documented names are passed. For the DNS provider that includes the variables lego documents for it, but not their `*_FILE` forms, lego's own `LEGO_*` settings or route53's profile-based credentials (`AWS_PROFILE`, `AWS_SHARED_CREDENTIALS_FILE`, `AWS_SDK_LOAD_CONFIG`).

`scripts/deploy.sh` also refuses to run when neither the shell nor `.env` provides `SECRET_KEY`.
```

## Updates

```bash
git pull
scripts/deploy.sh
```

`deploy.sh` refuses to run on a Docker Engine older than 27.0, when Compose would recreate a network
([below](#recreating-a-network)), from a dirty worktree, or from a checkout that is behind or
diverged from `origin/main`, stamps the revision it is building into every image
(`GIT_REVISION`, so a deploy that silently did not happen can be detected
afterwards), builds `local/shadowsocks-server` from the repo root (compose does not
build it — the reconciler spawns it at runtime), runs `docker compose up -d --build`,
blocks on `postern reconcile --wait`, asks the portal which tunnel containers should exist, and finally runs `scripts/verify-deploy.py --tunnels --expected-tunnels-from -` — exiting non-zero if anything is stale or if the tunnels are not the set the enabled connections call for.

Escape hatches, all deliberately explicit: `--allow-dirty`, `--allow-behind`,
`--allow-branch`, `--no-fetch`. An untracked file counts as dirty — both Dockerfiles
`COPY` whole directories, so a stray file changes what gets built.

The reconcile step waits up to 30 minutes by default (`--wait-timeout SECONDS` to
change it) — generous for a host with many connections, where recreating every
tunnel container sequentially legitimately takes a while, but still a real bound: an
unbounded wait would hang the script forever if the reconciler's background task
ever died for a reason unrelated to a slow pass. Interrupting `deploy.sh` stops the
deploy, but the `postern` process inside the portal is left parked in `select()` on
its own FIFO, waiting harmlessly for the next pass or for its own timeout; it is not
reliably killed by Ctrl-C on the `docker compose exec` client.

```{warning}
A deploy restarts the portal, which removes every `ss-*` container; the reconciler
recreates them seconds later. Every tunnel drops briefly. Path tokens are unchanged,
so client configs stay valid.
```

Under `compose.cert.yaml`, nginx and mta wait on the provisioner's healthcheck. A
provisioner that cannot reach its DNS provider blocks startup rather than degrading,
and `deploy.sh` will sit in `compose up` until it resolves. `deploy.sh` prints this
notice up front whenever the provisioner is in the active profile set.

### Recreating a network

Compose recreates a network whose definition changed, as the tunnel network's did when it gained IPv6. It stops the
stack first, then fails if anything outside the stack is attached to the network, such as tunnel containers, and leaves
the stack stopped. So `deploy.sh` asks Compose for its plan (`docker compose up -d --build --dry-run`) and refuses,
before it builds or stops anything, when the plan recreates a network. Compose keeps a network whatever its new
definition asks when an older Compose created it without a definition hash, so the plan shows nothing for it;
`deploy.sh` also refuses, at the same point, when the tunnel network exists without IPv6, and `verify-deploy.py` fails a
deploy that leaves it so. Recreate it by hand. The refused or failed run has already fetched and checked this checkout,
so build the images next, while the old stack still serves; `deploy.sh` then rebuilds them from cache. The portal and
every tunnel are down from `docker compose down` until `deploy.sh` finishes:

```bash
# Build everything deploy.sh builds, as it builds it. Use your SHADOWSOCKS_IMAGE in place of local/shadowsocks-server.
GIT_REVISION="$(scripts/verify-deploy.py --print-revision)"
export GIT_REVISION
docker compose build
docker build --pull -f shadowsocks/Dockerfile --build-arg GIT_REVISION="$GIT_REVISION" -t local/shadowsocks-server .

# The outage starts here. Use each network deploy.sh or verify-deploy.py named in place of `shadowsocks`.
docker compose down
docker network inspect shadowsocks  # must fail: network shadowsocks not found
scripts/deploy.sh --no-fetch  # the first run already fetched
```

`docker compose down` stops the portal, which removes its tunnel containers, then removes the stack's networks. If a
network is still there, something outside this stack is attached to it, such as another Postern deployment sharing the
network or tunnel containers a failed shutdown left behind. List them with
`docker network inspect --format '{{range .Containers}}{{.Name}} {{end}}' shadowsocks`, stop or remove them, and run
the steps again.

### Deploying by hand

The same sequence, spelled out, for debugging or a host without `deploy.sh`:

```bash
# Stamp the revision into every image so a deploy that silently did not happen
# can be detected afterwards. Two statements: `export VAR=$(cmd)` swallows
# cmd's exit status, so a git failure would go unnoticed.
GIT_REVISION="$(scripts/verify-deploy.py --print-revision)"
export GIT_REVISION

# Rebuild the per-connection tunnel image. Compose does NOT build this one --
# the reconciler spawns it at runtime.
docker build --pull -f shadowsocks/Dockerfile --build-arg GIT_REVISION="$GIT_REVISION" -t local/shadowsocks-server .

# A network Compose would recreate, or a tunnel network without IPv6, must be recreated
# by hand first: see "Recreating a network" above.
docker compose up -d --build --dry-run  # must print no "Network ... Removing" or "Network ... Removed" line
scripts/verify-deploy.py --print-tunnel-network-without-ipv6  # must print nothing

# Rebuild and restart the rest of the stack
docker compose up -d --build

# Block until the post-restart reconcile pass has actually finished, so the tunnel
# checks below don't race the reconciler's asynchronous container recreation.
docker compose exec -T portal postern reconcile --wait

# Ask the portal which tunnels should exist. NOT piped straight into the gate: a
# pipeline's exit status is the last command's, so the non-zero this command
# returns when the portal cannot resolve its instance id -- meaning the reconciler
# creates nothing and the list is not what will exist -- would be discarded.
expected_tunnels="$(docker compose exec -T portal postern connection tunnels)" || exit 1

# Prove it. Non-zero exit means something did not actually deploy.
# --expected-tunnels-from is what makes a missing tunnel a failure rather than an
# ambiguous SKIP; the portal is the only authority on which tunnels should exist.
scripts/verify-deploy.py --tunnels --expected-tunnels-from - <<<"$expected_tunnels"
```

The [shadowsocks image](https://github.com/bindreams/postern/blob/main/shadowsocks/Dockerfile) must be built from the repo root (it copies from `external/`); `docker build ./shadowsocks/` fails. After a rebuild, the reconciler detects the changed image ID and recreates each tunnel container — path tokens are unchanged, so client configs stay valid; each tunnel just drops briefly.

`scripts/verify-deploy.py` is the gate. For every Compose service it asserts a container exists, is running, is not `unhealthy`, and is on the image its tag currently points at — and, for images this repo builds, carries `org.opencontainers.image.revision` equal to the checkout's `HEAD`. It also reports orphan containers and the tunnel image's revision, and fails when the tunnel network has no IPv6. It runs on the host and needs nothing but Docker; it deliberately does not go through the portal, because a portal that failed to deploy cannot be trusted to report that it failed to deploy.

With `--expected-tunnels-from FILE` (`-` for stdin) it also asserts that this deployment's `ss-*` containers are exactly the ones its enabled connections call for, naming any that are missing and any that should have been removed. The list comes from `postern connection tunnels` and is passed *in* rather than looked up: the gate never talks to the portal, because a portal that failed to deploy cannot be trusted to report that it failed to deploy. Without the flag, zero tunnel containers is reported as a SKIP — it cannot be told apart from a deployment that has no connections. The flag is only sound after a completed reconcile pass, which is why `deploy.sh` passes it and a bare hand-run does not have to.

The expected set and the container listing are two separate observations and nothing locks either one in between, so: **do not add, disable, or delete a connection while a deploy is running.** The exposure starts when the reconcile pass reads the database — not when `postern reconcile --wait` returns — and ends when the gate has listed containers. A mutation in that window can fail a tunnel row for a connection the awaited pass genuinely never saw, which is a real (if self-correcting) gap, not a false alarm. `deploy.sh` re-reads the list whenever verification fails and warns when it has moved *since deploy.sh itself first read it* — which only covers a mutation after `postern reconcile --wait` returned. A mutation during the pass itself is already reflected in deploy.sh's first read (a fresh query, not the pass's own stale snapshot), so both reads agree and no warning fires; the affected row's own detail text ("...or the connection was added while this ran") is the only signal for that half of the window. In the narrow case where the mutation removes the very connection the reconciler failed on, it can also hide a real failure — that residual is accepted, and re-running the gate afterwards catches it.

Skipping `export GIT_REVISION` builds images with no provenance, and the gate fails with `image carries no revision label`. A dirty checkout also fails: `-dirty` is the same string for any two dirty trees, so matching it proves nothing — commit, or pass `--allow-dirty` to acknowledge.

Per-tunnel checks are opt-in (`--tunnels`) because restarting the portal wipes every `ss-*` container and the reconciler recreates them asynchronously; run `postern reconcile --wait` first (a plain `postern reconcile` only touches the trigger file and returns immediately, without waiting for the pass it triggered — see [The reconciler](#the-reconciler) above). The default run still checks that the tunnel *image* was rebuilt.

A finished pass is still not a converged one: `reconcile()` returns normally when the tunnel image is missing, and per-container failures are logged rather than raised — `--expected-tunnels-from` is the check that catches both.

Because the revision is part of the image, every commit now produces a new image ID and `docker compose up -d --build` recreates every service — which restarts the portal and therefore drops every tunnel, even for a commit that changed nothing a user depends on. It also leaves one dangling image per service behind, so run `docker image prune` periodically.

Run the gate *after* `docker compose up -d` has returned. It takes several `docker` calls and does not snapshot atomically, so a concurrent `up` produces transient failures.

A service that legitimately runs to completion (the provisioner, when no `DNS_PROVIDER` is set) reports `[SKIP] … ran to completion` rather than failing; its image is still verified.

`docker compose ps` showing `Up` and `/healthz` returning 200 are liveness, not version — neither is deploy evidence.

## Backup

State lives in named Docker volumes, declared in [compose.yaml](https://github.com/bindreams/postern/blob/main/compose.yaml):

```{list-table}
---
header-rows: 1
---
- - Volume
  - Contents
- - `postern-data`
  - The portal's SQLite database — users, connections (path tokens and passwords), sessions.
- - `postern-mta-data`
  - DKIM signing keys and rotation state (built-in MTA).
- - `postern-mta-queue`
  - The Postfix queue — in-flight mail, including deferred OTP emails awaiting retry.
```

The remaining volumes (`postern-letsencrypt`, `postern-edge`) are regenerated by the provisioner and need no backup.

```{note}
`./data/` in the checkout is **not** used — it is gitignored and nothing writes to it. The database exists only inside the `postern-data` volume.
```

To back up a volume to the current directory:

```bash
docker run --rm --network none -v postern-data:/data -v "$PWD:/backup" alpine:3 \
  tar czf /backup/postern-data.tgz -C /data .
```

Repeat with the other volume names. For a consistent snapshot of the SQLite database, stop the stack first with `docker compose down` (without `-v` — that flag deletes the volumes) and back up cold.

```{seealso}
[Renaming the deployment hostname](rename.md) — the domain-change runbook, which preserves all three volumes.
```

```{toctree}
---
maxdepth: 1
---
cli.md
rename.md
```
