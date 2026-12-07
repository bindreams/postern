# TLS certificates

Postern supports two certificate deployment modes: bring your own certs (the default), or automatic issuance and renewal via ACME DNS-01.

## Mode 1: bring your own (default)

The base `compose.yaml` bind-mounts the host's `/etc/letsencrypt` into nginx (read-write) and mta (read-only). You provision Let's Encrypt certs externally — typically:

```bash
certbot certonly --standalone \
    -d <domain> -d mail.<domain> -d mta-sts.<domain>
```

A wildcard covering `<domain>` + `*.<domain>` works too — see mode 2 for why you might prefer one.

Renewal is your responsibility (cron, systemd timer, etc.). Nginx self-reloads every 6 hours via a background loop in its entrypoint ([nginx/Dockerfile](https://github.com/bindreams/postern/blob/main/nginx/Dockerfile)), picking up renewed certs without a restart.

## Mode 2: auto-renewal via ACME DNS-01

With the [compose.cert.yaml](https://github.com/bindreams/postern/blob/main/compose.cert.yaml) overlay, the `provisioner` container obtains and renews a single wildcard cert covering `<domain>` and `*.<domain>`. One cert serves the portal, the MTA-STS subdomain, and Postfix on `mail.<domain>`. The wildcard SAN list intentionally hides subdomain enumeration from Certificate Transparency logs — only `<domain>` itself is publicly logged.

DNS-01 talks to the DNS provider's API directly, so issuance does not depend on nginx being up. The same `DNS_PROVIDER` credentials also drive DKIM rotation — see [email](email.md).

```{warning}
Never run a host-side certbot (or any other ACME client) while `compose.cert.yaml` is active — two writers on the same cert paths will fight. Under this overlay, certs live in the `postern-letsencrypt` named volume written only by the provisioner; the host `/etc/letsencrypt` bind-mount is replaced.
```

### Setup

In `.env` (see [configuration](configuration.md) for the full reference):

```
COMPOSE_FILE=compose.yaml:compose.cert.yaml
COMPOSE_PROFILES=with-mta,with-cert-renewal     # drop with-mta if no built-in MTA
DNS_PROVIDER=cloudflare                          # or route53, gandi, etc.
CERT_RENEWAL=true
CERT_ACME_EMAIL=ops@example.com
PUBLIC_IPV4=203.0.113.10
CLOUDFLARE_API_TOKEN=...                         # provider-specific creds (provisioner only)
```

- Profiles must be set in `.env` — a CLI-only `docker compose --profile` flag is not visible to the provisioner container.
- `CERT_ACME_EMAIL` is required when `CERT_RENEWAL=true`; Let's Encrypt sends expiry warnings there.
- `PUBLIC_IPV4` is required whenever the provisioner manages DNS (it publishes apex A/AAAA records); the provisioner refuses to start without it. `PUBLIC_IPV6` is optional — if previously set and now unset, AAAA records are deleted (delete-on-unset, no stale-IP foot-gun).

Then:

```bash
docker compose up -d --build
docker compose logs -f provisioner    # watch for the INSTALLED transition
docker compose exec portal postern cert show
```

### What happens on first start

1. The provisioner starts, runs DKIM init, then enters the cert state machine: `NO_CERT → ISSUING`.
1. Lego runs DNS-01 — it talks to the DNS provider directly (no nginx required). It then waits until every authoritative nameserver of the zone serves the challenge record, querying them directly, so the provisioner needs outbound DNS (port 53) to them. The host's own resolver is not consulted for this, so a cached "no such name" answer there cannot stall issuance.
1. Cert files are written via symlink-flip to `/etc/letsencrypt/live/<domain>/`. State → `INSTALLED`; the healthcheck flips healthy.
1. nginx and mta start (they were waiting on `depends_on: condition: service_healthy`).
1. The provisioner ticks every 60 minutes thereafter; it renews when `not_after - now < 30 days` (`CERT_RENEWAL_DAYS_BEFORE_EXPIRY` — must stay shorter than cert validity, currently 90 days for LE).

````{tip}
Test against the Let's Encrypt staging directory first — rate limits are relaxed and mistakes are cheap (the certs are untrusted):

```bash
echo CERT_ACME_DIRECTORY=https://acme-staging-v02.api.letsencrypt.org/directory >> .env
docker compose up -d --build
docker compose exec portal postern cert show
# Expect: issuer "(STAGING) Pretend Pear X1" or similar
```

When happy, remove the `CERT_ACME_DIRECTORY` line and restart the provisioner. The state machine sees that the cert in `state.json` came from another directory and transitions `INSTALLED → ISSUING` to run a fresh issuance under the new directory. The staging issuance does not count toward the 24-hour guard below. Each state change waits for the provisioner's hourly tick, and the switch takes three (`INSTALLED → ISSUING`, issuance, install), so expect the real cert within about three hours; `postern cert renewal-status` shows progress. Until it succeeds, the staging cert stays live, and a failed attempt is retried (the 24-hour guard, then the FAILED hold-off, pace it) until one succeeds.

The provisioner discards every account under `/etc/letsencrypt/lego/accounts` and registers a new one on the first Lego run after `CERT_ACME_EMAIL` differs from the email of the last recorded Lego attempt, or `CERT_ACME_DIRECTORY` (including a respelling of the same URL) differs from the directory of that attempt. That run may be at expiry rather than right after the change, and a state with no recorded attempt (an adopted BYO cert, a lost `state.json`) never triggers a reset. If the removal fails, the provisioner logs an error and retries on the next tick. An operator who pins `accounturi` in a CAA record must update the pin.

**Upgrading from an earlier release.** A deployment that switched to production under an earlier release and still serves the staging cert (`postern cert show` prints the issuer) is not detected. Run `postern cert renew`, and if the provisioner logs that the 24-hour guard is active, set `CERT_FORCE_REISSUE=true` for that one run, then reset it.

**Upgrading from lego v4 to v5.** The provisioner image now ships lego v5. It reads the v4 certificate files as they are, so nothing is required: on the next issuance tick it registers a new ACME account under `CERT_ACME_EMAIL` and issues. The old account's key stays orphaned under `/etc/letsencrypt/lego/accounts/*/*/keys/` after a successful registration, and is deleted with the account directory if that registration fails. An operator who pins `accounturi` in a CAA record must update the pin to the new account, or keep the old one: stop the provisioner (`docker compose stop provisioner`, which is already ticking on the new image), back up the `postern-letsencrypt` volume (`migrate` rewrites it in place), run `docker compose run --rm -it --no-deps --entrypoint lego provisioner migrate --path /etc/letsencrypt/lego` and answer `Y`, then start the provisioner. Where lego cannot determine the system resolvers, its fallback resolvers are now Cloudflare's (`1.1.1.1`, `1.0.0.1`) instead of Google's.
````

### CLI commands

```bash
docker compose exec portal postern cert show             # path, issuer, expiry, SANs
docker compose exec portal postern cert verify           # 5-check verifier (parseable, exact-SAN, nginx-served, CAA, state.json)
docker compose exec portal postern cert renew            # force a renewal (writes the .renew-cert trigger)
docker compose exec portal postern cert renewal-status   # show the state machine
```

### Migrating from BYO certs

If you already have certs in `/etc/letsencrypt` on the host, the simplest path is to run with `compose.cert.yaml` from a clean install: the provisioner issues a fresh wildcard against ACME — wasteful but unambiguous. To keep the existing cert until the wildcard is ready, leave `compose.cert.yaml` out of `COMPOSE_FILE` until the auto-renewal stack is verified, then switch.

### Rate-limit defences

Two layers protect Let's Encrypt's 5-issuances-per-7-days limit:

1. **24-hour guard** — the attempt time is recorded in the state the provisioner writes after Lego returns, so a new issuance within 24 hours is refused. A crash during a Lego run loses the attempt, so a forced run can cost one more issuance. The guard is per ACME directory (`last_issued_by_directory`, shown by `postern cert renewal-status`), like Let's Encrypt's own limits: an issuance under staging never delays or resets production's clock.
1. **`CERT_FORCE_REISSUE=true`** — a one-shot bypass of the 24-hour guard, used after a cert revocation or compromise. A `postern cert renew` request made while the guard is active is consumed and dropped, so set `CERT_FORCE_REISSUE=true`, recreate the provisioner (`docker compose up -d provisioner`), then run `postern cert renew` again. The reissue takes three hourly ticks; it has run when `postern cert renewal-status` shows `INSTALLED` with a newer `last_issued[<directory>]` and `postern cert show` prints the new issuer and expiry. Then reset the variable to `false`.

````{dropdown} State machine detail

```
NO_CERT  ──(adopt: existing on-disk cert with valid SANs)──▶  INSTALLED
NO_CERT  ──(no on-disk cert; or SAN mismatch)──▶  ISSUING
ISSUING  ──(lego success and its output validated; record pending paths and the directory)──▶  ISSUED_PENDING_INSTALL
ISSUED_PENDING_INSTALL  ──(symlink-flip success)──▶  INSTALLED
INSTALLED  ──(ACME directory drift / SAN mismatch / .renew-cert; 24-hour guard clear)──▶  ISSUING   (`lego run --renew-force`)
INSTALLED  ──(expiry)──▶  RENEWING   (`lego run --renew-days <CERT_RENEWAL_DAYS_BEFORE_EXPIRY>`; `--renew-force` when the ACME directory or email changed, or no earlier attempt under this directory is on record)
RENEWING   ──(success)──▶  ISSUED_PENDING_INSTALL
*  ──(consecutive_failures >= 6)──▶  FAILED
FAILED  ──(60-min hold-off)──▶  prior pre-FAILED state retried
```

`FAILED` is non-terminal: after the 60-min hold-off the prior pre-FAILED state is retried, so a transient outage longer than ~64 minutes self-heals. Failures recorded under a different ACME directory than the configured one do not hold off the switch or count toward `FAILED`; with no cert installed the switch goes straight to `ISSUING`. While the 24-hour guard is active, `INSTALLED` stays `INSTALLED` (one log line per tick) instead of cycling through `ISSUING`, unless no cert is on disk, in which case it waits in `ISSUING`. A `postern cert renew` request made while the guard is active is dropped, and the provisioner logs it. A `RENEWING` run applies Postern's own threshold. When lego declines (the certificate's serial is unchanged, so no order was placed), the certificate it holds is installed if it is not due, which is the recovery of a tick that crashed after lego issued; if it is due, it is rejected, lego's copy is deleted and the 24-hour guard stays clear. Whatever lego issues is validated before it can be installed: the private key must be the certificate's, `.issuer.crt` must be the certificate that issued it, the SANs must be exactly `{<domain>, *.<domain>}`, and it must be valid when lego returns. `CERT_RENEWAL_DAYS_BEFORE_EXPIRY` must be shorter than the certificate's lifetime, or every certificate would be due as soon as it is issued: the certificate is installed and the provisioner logs an error naming the setting and the lifetime, and renews again whenever the 24-hour guard allows until you lower it. A set that fails the other checks (for example a crash that left a new certificate beside the old key) is logged, counted as a failure and never installed, and lego's stored copy is deleted so the next run issues anew; the 24-hour guard still applies. A failed run whose lego state lego could not load when it began is cleaned up and does not start the 24-hour guard, so the next tick starts afresh at once (state the run broke itself, after the CA issued, is cleaned up too but the guard still applies): an account the CA does not know (`accountDoesNotExist`) or whose `account.json` or key lego cannot read is removed, and a stored certificate whose resource file or `.crt` lego cannot read is deleted. A `CERT_RENEWAL_DAYS_BEFORE_EXPIRY` below 1 stops the provisioner at startup. State is persisted at `/etc/letsencrypt/state.json`.
````

### Threat-model notes

- The DNS provider API token lives **only** in the provisioner container (zero inbound listeners). A Postfix RCE on port 25 cannot escalate to DNS-record hijack.
- The wildcard SAN list is exactly `{<domain>, *.<domain>}`, nothing else. Adding subdomain SANs leaks them to CT logs and is rejected by `postern cert verify`.
- `os.replace` on a non-empty directory is **not** atomic; the install path uses symlink-flip (atomic on Linux).
- Lego account keys live at `/etc/letsencrypt/lego/accounts/`. Account-key rotation is out of scope for v1; delete the directory if you need to rotate.
