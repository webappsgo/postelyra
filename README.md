# Postelyra

Postelyra is a self-hosted mail platform for administering an existing mail stack. Server Admins manage infrastructure, while Organizations manage mail domains, mailboxes, aliases, transactional sending, and delivery webhooks. Mailbox owners can create privacy aliases, receive forwarded messages, and reply from their regular mail client without exposing their mailbox address. Postelyra does not provide webmail or bulk marketing campaigns.

[![Build](https://img.shields.io/github/actions/workflow/status/webappsgo/postelyra/ci.yml?branch=main)](https://github.com/webappsgo/postelyra/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/webappsgo/postelyra)](https://github.com/webappsgo/postelyra/releases)
[![Documentation](https://readthedocs.org/projects/webappsgo-postelyra/badge/?version=latest)](https://webappsgo-postelyra.readthedocs.io/en/latest/)
[![License](https://img.shields.io/github/license/webappsgo/postelyra)](LICENSE.md)

## Install

Download the server release for the host platform from
[GitHub Releases](https://github.com/webappsgo/postelyra/releases/latest).

| Platform | Architecture | Binary |
|----------|--------------|--------|
| Linux | amd64 | `postelyra-linux-amd64` |
| Linux | arm64 | `postelyra-linux-arm64` |
| FreeBSD | amd64 | `postelyra-freebsd-amd64` |
| FreeBSD | arm64 | `postelyra-freebsd-arm64` |

For Linux, install the matching binary as `postelyra`:

```sh
ARCH=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
curl -q -LSsf "https://github.com/webappsgo/postelyra/releases/latest/download/postelyra-linux-${ARCH}" \
  -o /usr/local/bin/postelyra && chmod +x /usr/local/bin/postelyra
```

For FreeBSD, replace `postelyra-linux` in the download URL with `postelyra-freebsd`.
The [installation guide](https://webappsgo-postelyra.readthedocs.io/en/latest/installation/)
covers service setup, first-run configuration, and the one-time setup token.

## Docker

The Compose configuration uses `ghcr.io/webappsgo/postelyra:latest`, binds the
panel to `172.17.0.1:64580`, and persists configuration and data under
`docker/volumes/`.

```sh
docker compose -f docker/docker-compose.yml up -d
```

`TZ` sets the server timezone. Place a TLS reverse proxy in front of the panel
before exposing it outside a trusted network. To rotate a pending first-run
setup token, run the root-only command from an interactive container TTY:

```sh
docker exec -it --user root postelyra-app /usr/local/bin/postelyra --maintenance setup-token
```

## Client CLI

The `postelyra-cli` client provides API commands, administrative operations, an
interactive TUI, and built-in shell completion support.
CLI release binaries are also available for Linux, macOS, Windows, and FreeBSD
on amd64 and arm64. See the
[CLI guide](https://webappsgo-postelyra.readthedocs.io/en/latest/cli/).

```sh
postelyra-cli --server https://YOUR_SERVER status
postelyra-cli login
```

See the [CLI and TUI guide](https://webappsgo-postelyra.readthedocs.io/en/latest/cli/)
for authentication, commands, shell integration, output formats, and cluster
failover. Screen-reader users should use CLI commands; the full-screen TUI
redraws the screen and is not the screen-reader path.

## Server

The server provides Server Admin, regular-user, and Organization workflows.
It manages Postfix, Dovecot, spam filtering, virus scanning, mail domains,
DKIM, mailboxes, aliases, forwarding, queues, logs, delivery statistics,
security, TLS, backups, notifications, and cluster operations. The panel is
server-rendered and supports no-JavaScript form workflows. The public
homepage links to sign-in, the about page, and service health; product
features and benefits are described on the about page.

## Configuration

The server reads `server.yml`, ordered `server.d/*.yml` and `server.d/*.yaml`
drop-ins, and `secrets.yml`. YAML values support `${VARIABLE}` environment
expansion. See the
[configuration reference](https://webappsgo-postelyra.readthedocs.io/en/latest/configuration/)
for defaults, merge order, file permissions, and secret handling.

Server terminal presentation uses `server.output.color` and
`server.output.emoji`; `POSTELYRA_OUTPUT_COLOR` and
`POSTELYRA_OUTPUT_EMOJI` override those preferences. ANSI colors and emojis
are emitted only to a TTY, and `NO_COLOR` disables automatic decoration.

## API and integrations

The versioned API provides machine-readable operations, including transactional
message submission, scoped delivery status and event history, privacy alias
management, and organization delivery webhooks. Events include acceptance,
delivery, deferral, bounce, rejection, and complaints. OpenAPI and GraphQL
explorers are available at `/server/docs/swagger` and
`/server/docs/graphql`.

Public discovery includes `/api/autodiscover`, `/robots.txt`, `/sitemap.xml`,
`/feed.xml` (Atom 1.0), and `/rss.xml` (RSS 2.0). The feeds are valid and empty
because this project has no public content resource. Supported `/.well-known/`
resources are `security.txt`, `llms.txt`, and `pgp-key.asc` when a project key
is active; unknown paths return 404 without exposing directory contents.

See the [admin guide](https://webappsgo-postelyra.readthedocs.io/en/latest/admin/),
[API reference](https://webappsgo-postelyra.readthedocs.io/en/latest/api/),
[security guide](https://webappsgo-postelyra.readthedocs.io/en/latest/security/),
and [documentation site](https://webappsgo-postelyra.readthedocs.io/en/latest/)
for operator guidance.

### Disclaimer

This software is provided "as is" without warranty. Evaluate it thoroughly
before production use. Third-party service terms apply when postelyra connects
to external APIs or services.

## Development

Go builds and checks run through Docker with `CGO_ENABLED=0`. `make build`
produces server binaries for Linux and FreeBSD on amd64 and arm64, plus CLI
binaries for Linux, macOS, Windows, and FreeBSD on amd64 and arm64. `make test`
runs lint, vulnerability, test, coverage, and binary checks. Run `./tests/e2e.sh`
for the browser suite and `./tests/incus.sh` for systemd and OpenRC service
lifecycles. `make release` creates production artifacts without tagging or
publishing.

| Target | Purpose |
|--------|---------|
| `make build` | Build debug binaries for supported platforms |
| `make test` | Run lint, vulnerability, test, coverage, and binary checks |
| `make release` | Build production binaries, source archive, and checksums |
| `make docker` | Build the container image locally without pushing |
| `make clean` | Remove generated build artifacts |
| `make help` | List available targets |

### Docker build

Build the image for the current host architecture without pushing it:

```sh
docker buildx build --load -t ghcr.io/webappsgo/postelyra:local -f docker/Dockerfile .
```

The `make docker` target builds with the project version and `latest` tags.

The [development guide](https://webappsgo-postelyra.readthedocs.io/en/latest/development/)
covers Docker, SSR, no-JavaScript, accessibility, browser, and service tests.

## Translations

The interface includes six locales: English, Spanish, French, Arabic, German,
and Italian. See the [translation guide](https://webappsgo-postelyra.readthedocs.io/en/latest/translating/)
for contribution and translator-credit details.

## License

MIT — see [LICENSE.md](LICENSE.md).
