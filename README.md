# ChosenBBH

ChosenBBH is a self-hosted security workspace for systems you own and bug-bounty
targets for which you have explicit, current permission. It combines scope,
isolated workers, independent rechecks, evidence, monitoring, reports, team
access, and notifications in one browser dashboard.

ChosenBBH is under active development. A scanner signal is not automatically a
verified vulnerability, and the application never turns a saved connection or
historical program record into permission to test a target.

## What works now

| Capability | Current product state |
| --- | --- |
| Browser dashboard and owner login | Working and installed-app tested |
| Team invitations, reviewer workspace, and in-app notifications | Working; execution remains owner-only |
| Exact private owned-target web checks | Working with a bounded same-origin request budget |
| Same-origin page, asset, and JSON API inventory | Working as part of the bounded owned-target check |
| Exact registered web-service inspection | Working for the target's single HTTP/HTTPS TCP port, with an independent recheck |
| Independent web-signal recheck | Working in a separate worker |
| Read-only source-folder checks | Working for selected source, dependency, secret, configuration, cloud, and container patterns |
| Independent source-signal recheck | Working in a separate network-isolated worker |
| Monitoring schedules | Working for registered private targets |
| Evidence-bound JSON and Markdown reports | Working for web and source jobs |
| PostgreSQL persistence and HTTPS proxy | Included in the standalone stack |

The dashboard lists HackerOne, Bugcrowd, Intigriti, and YesWeHack setup state,
but public-program scope import and authenticated platform activation are not yet
complete product paths. Starting setup does not start testing.

## Install on a Linux server

You need:

- a Linux server with Git, Docker, and Docker Compose;
- a DNS name pointing to the server;
- inbound TCP ports 80 and 443 available; and
- permission to run Docker.

Install ChosenBBH from a reviewed immutable release commit. The exact command is
published after each release together with the bootstrap SHA-256. Do not pipe a
mutable branch directly into a shell.

```bash
release_commit='0dd9f8e669f84971308c46e47429ed102c20307b'
bootstrap_sha256='1348a37f71659dcf655bbf8eb28b6947895a15346144c37915691463e57cb895'
umask 077
install_dir="$(mktemp -d /tmp/chosenbbh-install.XXXXXXXX)" || exit 1
trap 'rm -rf -- "$install_dir"' EXIT HUP INT TERM
bootstrap_path="$install_dir/bootstrap.sh"
curl -fsSLo "$bootstrap_path" "https://raw.githubusercontent.com/Chosenbrain-BBH/chosenbbh/${release_commit}/bootstrap.sh" && \
  printf '%s  %s\n' "$bootstrap_sha256" "$bootstrap_path" | sha256sum -c - && \
  bash "$bootstrap_path" --ref "$release_commit" --domain chosenbbh.example.com --email owner@example.com
```

The installer asks for the first owner password without displaying it. It then
checks out the selected source, generates private database credentials, builds
the application image, initializes PostgreSQL once, and starts HTTPS, the API,
scheduler, and isolated workers. Production requires multi-factor
authentication; the first password login opens a short-lived enrollment
session so the owner can register an authenticator before receiving full
control access. The production image installs every direct and transitive
Python package from a reviewed, hash-locked manifest. A new custom `--home`
must be absent or empty; updates must use the same OS account and the existing
installation marker. Symlinked, hard-linked, or foreign-owned private paths are
rejected before any secret is written. Open:

```text
https://chosenbbh.example.com/app
```

Private state is stored under `~/.chosenbbh` by default. Source checkouts are
stored under `~/.local/share/chosenbbh`; each checkout is retained by commit so
an update does not overwrite the previously installed source. Run the same
command again with a newly published release commit and digest to rebuild while preserving the
database, accounts, targets, schedules, reports, and evidence.

`install.sh` intentionally refuses direct execution from an unverified checkout.
Use the bootstrap command above so the requested immutable commit is fetched,
checked, and bound to the installer before Docker receives build authority.

## First use

### Check a private owned website

1. Sign in as the owner.
2. Open **Authorized targets**.
3. Save the exact HTTP or HTTPS origin and an authorization reference.
4. Choose **Run private test**.
5. Review the scanner signals and the separate proof-worker result.
6. Download the report or enable monitoring.

The current route accepts loopback, RFC1918 private addresses, and IPv6 ULA
addresses. It rejects public, link-local, cloud-metadata, documentation, and
special-use addresses. Public bug-bounty targets require a future verified
program-scope path; they cannot be smuggled through the private-target route.

### Check source code

1. Create a folder for an authorized project below `~/.chosenbbh/research` on
   the server, or below the custom `--home` directory you selected. Keep the
   parent ChosenBBH state directory private, and make only the imported copy
   readable by the isolated worker:

   ```bash
   install -d -m 755 ~/.chosenbbh/research/my-project
   cp -R /path/to/authorized-project/. ~/.chosenbbh/research/my-project/
   chmod -R u=rwX,go=rX ~/.chosenbbh/research/my-project
   ```
2. In **Source projects**, register only its relative folder name.
3. Start the source check.
4. Review coverage, redacted signals, the separate rerun, and the report.

The ChosenBBH state directory remains accessible only to its server account;
the imported copy is readable through the workers' direct read-only mount.
Source workers have no Internet network. Generated folders, links, binaries,
oversized files, and unsupported formats are reported as coverage limits.
Secret values are not returned in the saved result.

### Add teammates

The owner can invite a researcher or reviewer. Teammates can see the shared
authorized workspace, results, reports, schedules, connection state, and
notifications. Only the owner can change scope, run jobs, alter monitoring, or
manage connections.

## Architecture

```text
Browser -> Caddy HTTPS -> API -> PostgreSQL
                           |-> scheduler
                           |-> owned web scan worker -> scanner-egress network
                           |-> owned web proof worker -> scanner-egress network
                           |-> source scan worker -> read-only source, no Internet
                           `-> source proof worker -> read-only source, no Internet
```

Containers run with read-only root filesystems, dropped capabilities, process
limits, and `no-new-privileges`. The database and source workers remain on an
internal network; only the bounded owned-web workers have scanner egress.

## Verified acceptance

A fresh disposable Docker installation has passed the real HTTPS owner workflow:

- dashboard rendering and owner authentication;
- target registration and persisted monitoring schedule;
- bounded owned-site scan with six inventoried pages/assets, one JSON API
  endpoint, and six saved signals across five test problem types;
- separate proof worker reproducing every saved signal;
- read-only source scan with twelve redacted signals across all six current
  source categories;
- separate source proof worker reproducing the saved signals;
- downloadable evidence-bound reports;
- team notifications; and
- persistence across an application rebuild.

The same release was then upgraded in place in an isolated staging stack on an
existing Linux VPS. The HTTPS dashboard returned successfully; the preserved
owned-web job still exposed JSON and Markdown reports for five findings after
its independent recheck; a fresh read-only source job and its independent proof
both succeeded with one redacted finding; a monitoring schedule could be
created, listed, and disabled; and a disposable reviewer invitation could be
created, listed, and revoked. The release also passes all 92 automated backend
checks. This VPS exercise was isolated staging acceptance, not a switch of the
existing production deployment.

The fixtures were local and owned. This acceptance does not claim a third-party
vulnerability, public target authorization, report submission, or bounty income.

## Not yet supported or not yet product-verified

- live public bug-bounty scope import and enforcement;
- general API-schema testing beyond same-origin JSON endpoint inventory;
- subdomain discovery and asset discovery beyond the exact connected origin;
- general network and multi-port service scanning beyond the exact registered web endpoint;
- current online dependency-advisory feeds;
- cloud-account API auditing;
- container-image scanning;
- email, chat, or mobile push notifications from the standalone stack;
- automatic platform report submission; and
- production Linux acceptance on an independently provisioned public server.

The tool inventory distinguishes product execution from offline report import.
An installed binary or importer is not advertised as a runnable product feature.

## Development

The backend uses Python 3.12. Useful entry points:

```text
chosenbbh/                         application and workers
deployment/compose.standalone.yml standalone service stack
install.sh                        installation and update logic
bootstrap.sh                      one-command repository bootstrap
tests/                            backend verification
mobile/                           existing private mobile client
docs/history/                     superseded development records
```

Run backend tests with the project environment:

```bash
PYTHONPYCACHEPREFIX=/tmp/chosenbbh-pycache \
  .venv/bin/python -m pytest -q -p no:cacheprovider
```

Keep credentials, source captures, reports, and private evidence outside Git.
Never test a target without exact current authorization and scope.

## License

See [LICENSE.md](LICENSE.md). Third-party tools and container images keep their
own licenses and are not relicensed by ChosenBBH.
