# Deployment: putting FENGARDE behind TLS

In the default stack nothing terminates TLS. This is still true even
though the rest of SECURITY.md §2's original v0.4 scope has moved well past
"no users, roles" — real per-user accounts, roles, and RBAC shipped in M4.2
(`services/shared/users.py`/`rbac.py`, part of the v0.5.0 release line; tags
went through v0.11.3 as of 2026-10-22; the latest tag is v0.13.0) and MFA/audit-logging landed
since. If analysts need to reach the dashboard from outside the machine it
runs on, a reverse proxy is the answer. FENGARDE now ships one as an opt-in
overlay: Caddy in `infra/docker-compose.tls.yml`
([tls-profile.md](tls-profile.md)), also part of `make up-hardened`
([hardened-profile.md](hardened-profile.md)). WS-1 can also terminate TLS
itself for log senders with client certificates (opt-in, same page). This doc
is the third way: your own proxy on the host.

**This way changes nothing in FENGARDE.** Its containers and code stay as
they are; the example below runs *alongside* the existing
stack, not instead of it.

## What's already true without this doc

Per `infra/docker-compose.yml` (v0.4 Track S) and `SECURITY.md`:

- Redis (`6379`), OpenSearch (`9200`), OpenSearch Dashboards (`5601`), and
  the inventory API (`8000`) are bound to `127.0.0.1` by default — never
  reachable from another machine unless you deliberately rebind them.
- The FENGARDE dashboard (`8080`) is also `127.0.0.1`-bound by default.
- `FENGARDE_API_KEY` (shared-secret auth on the triage/inventory APIs) and
  dashboard basic-auth (`infra/docker-compose.auth.yml` override) are both
  opt-in.

So the starting point for "analysts need to reach this remotely" is: the
dashboard's `8080` port needs to become reachable from outside `127.0.0.1`,
and that exposure needs TLS + (at minimum) basic-auth in front of it. FENGARDE's
default auth is a shared API key, not per-user identity; per-user accounts,
roles and MFA exist but are opt-in (`FENGARDE_RBAC_DB`, see "What this does NOT
solve" below) and are off by default.

## Reverse-proxy TLS with Caddy

[Caddy](https://caddyserver.com/) is a reasonable default here: automatic
HTTPS (Let's Encrypt) with a ~10-line config, one static binary, no separate
cert-renewal cron job to maintain.

**Prerequisites:** a DNS A/AAAA record pointing your chosen hostname at this
machine, and port `443` (and `80`, for the ACME HTTP challenge) reachable
from wherever your analysts are — a VPN-only deployment can skip the public
DNS/ACME requirement and use Caddy's `tls internal` directive instead (see
the commented alternative below).

`Caddyfile` (place alongside `infra/docker-compose.yml`, or anywhere Caddy
can read it):

```caddyfile
# Public HTTPS in front of the FENGARDE dashboard. Caddy handles cert
# issuance/renewal automatically via Let's Encrypt -- no separate step.
siem.your-domain.example {
    # Second layer of auth in front of FENGARDE's own opt-in dashboard
    # basic-auth (infra/docker-compose.auth.yml) -- belt and suspenders,
    # since FENGARDE's own auth story is a shared secret, not per-user
    # identity (SECURITY.md sec2). Generate a hash with:
    #   caddy hash-password --plaintext 'your-password-here'
    basicauth /* {
        analyst $2a$14$REPLACE_WITH_A_REAL_BCRYPT_HASH
    }

    reverse_proxy 127.0.0.1:8080
}

# VPN-only alternative (no public DNS/ACME needed): replace the site block
# above with a self-signed cert Caddy manages internally --
#
#   siem.internal {
#       tls internal
#       basicauth /* { analyst $2a$14$... }
#       reverse_proxy 127.0.0.1:8080
#   }
#
# Analysts trust Caddy's local CA once (caddy trust) rather than getting a
# publicly-trusted cert -- appropriate when the dashboard is only ever
# reached over a VPN/private network anyway.
```

Run it (outside the FENGARDE compose stack, on the same host):

```sh
caddy run --config ./Caddyfile
```

Caddy now terminates TLS on `443`/`80` and proxies to the dashboard's
existing `127.0.0.1:8080` — no change to `infra/docker-compose.yml`, no
change to FENGARDE's own containers. The dashboard's own opt-in basic-auth
(`infra/docker-compose.auth.yml`) can still run underneath this as a second
layer if you want both.

## What this does NOT solve

- **Per-user identity/RBAC.** Caddy's `basicauth` here is one shared
  username/password for "an analyst," same class of limitation as
  `FENGARDE_API_KEY` — not real multi-user access control. Real per-user
  RBAC now exists at the application layer (`FENGARDE_RBAC_DB`, see
  SSOT.md §1's MSP-grade row) — this doc is about the reverse-proxy
  layer specifically, which is unaffected.
- **TLS between FENGARDE's own containers**, or for OpenSearch/Redis/
  Dashboards directly — in the default stack those stay loopback-bound and reached only by other
  containers on the compose network, per SECURITY.md §1/§2's existing
  network-boundary mitigation. This doc is specifically about the one port
  (`8080`) a human needs to reach from outside the host.
- **The syslog UDP listener (`5514`)** — published on every host interface,
  not only loopback. Log sources reaching in over UDP
  aren't a TLS/reverse-proxy concern in the way an HTTP dashboard is;
  securing that ingestion path (if your log sources traverse an untrusted
  network) is a network-level decision (VPN, firewall rules, or an
  IPsec/WireGuard tunnel to the sources), out of scope for this doc. Senders
  that can do syslog over TLS have an opt-in listener (`make up-hardened
  MTLS=1`, [hardened-profile.md](hardened-profile.md)).

## Optional: self-hosted visit counter (GoatCounter)

The project page (`docs/index.html`) claims "no third-party trackers" and
that stays true on GitHub Pages. If you serve your own copy of the page and
want to know how many people visit it, the stack ships an optional,
cookie-free, EU-DSGVO-friendly counter (GoatCounter) in the `observability`
compose profile — loopback-bound like every other opt-in service, and
nothing about it leaves your network. Cookie-free means the visitors of your
page: the counter's own dashboard sets a cookie when you sign in. Both were
recorded with the pinned image and these settings on 2026-12-25
([report](../reports/live-claims-2026-12-25-cloud.md), section 2).

```sh
docker compose -f infra/docker-compose.yml --profile observability up -d goatcounter
# first run only: create the database and your admin account
# (interactive; or pass -user.password=... to skip the prompt)
docker exec -it siem-goatcounter goatcounter db create site \
  -vhost=counter.example.local -user.email=you@example.com
```

Then open `http://127.0.0.1:8081` (with the `Host:` header set to your
`-vhost` if you are accessing it locally), sign in, and add the GoatCounter
`<script>` snippet to **your own served copy** of `docs/index.html`; the copy
in this repository stays free of it. The counter is a separate, documented
option — it is never enabled by `make up`.
