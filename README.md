# Postelyra

[![Build](https://img.shields.io/github/actions/workflow/status/webappsgo/postelyra/ci.yml?branch=main)](https://github.com/webappsgo/postelyra/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/webappsgo/postelyra)](https://github.com/webappsgo/postelyra/releases)
[![License](https://img.shields.io/badge/license-MIT%20source%20%7C%20GPL--3.0%20binaries-blue.svg)](LICENSE.md)
[![Docs](https://img.shields.io/badge/docs-repository-blue)](https://github.com/webappsgo/postelyra/tree/main/docs)

## About

Postelyra is a self-hosted mail platform. The current runtime administers an existing mail stack; the product goal is a first-party mail application that replaces it, provides enterprise and groupware features, and supports full migration of configuration, accounts, keys, mailbox data, training data, and service state. Standards coverage and migration research are tracked in the [native mail platform research plan](https://github.com/webappsgo/postelyra/blob/main/docs/native-mail-standards.md). Server Admins manage infrastructure, while Organizations manage mail domains, mailboxes, aliases, transactional sending, and delivery webhooks.

## Features

- Manage Postfix, Dovecot, spam filtering, virus scanning, mail domains, DKIM, mailboxes, aliases, forwarding, queues, delivery statistics, and logs.
- Separate Server Admin identities from mailbox accounts and scope Organization data to its tenant.
- Submit transactional email through authenticated API tokens and receive delivery events through signed Organization webhooks.
- Create privacy aliases that forward to a mailbox and support private replies through an existing mail client.
- Configure outbound SMTP relay trust using verified source IPs, with SMTP authentication as an alternate.
- The native headless Agent provides `backup` and `satellite` ingress modes (Satellite by default), has no WebUI, and builds for all eight platforms. It accepts mail for assigned verified domains, encrypts its durable spool, and forwards to the active server/cluster. Its current forwarding uses a scoped HTTPS handoff; IDEA.md requires SMTP forwarding with trusted-IP or per-Agent SMTP authentication, so the Agent is not yet contract-complete. Mode is configurable in `agent.yml` or the server WebUI; after enrollment, signed server policy wins.
- Operate the server through a server-rendered browser panel, companion CLI, interactive TUI, REST API, and read-only GraphQL queries.
- Use OIDC, SAML, and LDAP identity providers, plus optional Tor and I2P listeners.
- The native mail replacement is incomplete. Durable transactional intake and queue controls, system-alias management/import, mail graphs, daily report pages, and basic diagnostics exist, but inbound and outbound delivery, mailbox protocols/storage, spam and malware processing, groupware, full-stack migration, native event collectors, and `sendmail`/`mailx` compatibility remain unfinished. See the [native mail platform research plan](https://github.com/webappsgo/postelyra/blob/main/docs/native-mail-standards.md) and `TODO.md` / `TODO.AI.md` for the open native-platform and AI.md alignment work.

## Production

### Docker Compose

The Compose configuration uses `ghcr.io/webappsgo/postelyra:latest`, binds the panel to `172.17.0.1:64580`, and persists configuration and data under `docker/volumes/`.

```sh
docker compose -f docker/docker-compose.yml up -d
```

`TZ` sets the server timezone. Place a TLS reverse proxy in front of the panel before exposing it outside a trusted network. To rotate a pending first-run setup token, use an interactive root terminal:

```sh
docker exec -it --user root postelyra-app /usr/local/bin/postelyra --maintenance setup-token
```

### Binary

Download the server release for the host platform from [GitHub Releases](https://github.com/webappsgo/postelyra/releases/latest).

| Platform | Architecture | Binary |
|----------|--------------|--------|
| Linux | amd64 | `postelyra-linux-amd64` |
| Linux | arm64 | `postelyra-linux-arm64` |
| Darwin | amd64 | `postelyra-darwin-amd64` |
| Darwin | arm64 | `postelyra-darwin-arm64` |
| Windows | amd64 | `postelyra-windows-amd64.exe` |
| Windows | arm64 | `postelyra-windows-arm64.exe` |
| FreeBSD | amd64 | `postelyra-freebsd-amd64` |
| FreeBSD | arm64 | `postelyra-freebsd-arm64` |

For Linux, install the matching binary as `postelyra`:

```sh
ARCH=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
curl -q -LSsf "https://github.com/webappsgo/postelyra/releases/latest/download/postelyra-linux-${ARCH}" \
  -o /usr/local/bin/postelyra && chmod +x /usr/local/bin/postelyra
```

For FreeBSD, replace `postelyra-linux` in the download URL with `postelyra-freebsd`. The [installation guide](https://github.com/webappsgo/postelyra/blob/main/docs/installation.md) covers service setup, first-run configuration, and setup-token handling.

### systemd

On a native Linux host using systemd, install the service from the location of the downloaded binary:

```sh
sudo /usr/local/bin/postelyra --service --install
sudo systemctl status postelyra.service
```

The installer creates a dedicated service account and directories, then starts the service. It drops privileges before serving requests. OpenRC and other supported service managers use the same `postelyra --service` command family; see the [installation guide](https://github.com/webappsgo/postelyra/blob/main/docs/installation.md).

On first start, the generated Admin token is printed once. The separate single-use setup token is displayed only with an interactive operator terminal; use `postelyra --maintenance setup-token` from an interactive root terminal to rotate and display a pending token.

## Client

The `postelyra-cli` client provides API commands, administrative operations, an interactive TUI, and shell completion. Release binaries are available for Linux, macOS, Windows, and FreeBSD on amd64 and arm64. Windows binaries use the `.exe` suffix.

```sh
postelyra-cli --server https://YOUR_SERVER status
postelyra-cli login
```

See the [CLI and TUI guide](https://github.com/webappsgo/postelyra/blob/main/docs/cli.md) for authentication, commands, shell integration, output formats, and cluster failover. Screen-reader users should use CLI commands; the full-screen TUI redraws the screen and is not the screen-reader path.

## Configuration

The server reads `server.yml`, ordered `server.d/*.yml` and `server.d/*.yaml` drop-ins, and `secrets.yml`. YAML values support `${VARIABLE}` environment expansion. Defaults are generated on first run. See the [configuration reference](https://github.com/webappsgo/postelyra/blob/main/docs/configuration.md) for file precedence, permissions, secret handling, and all settings.

Rate limits are always enabled. The admin form uses canonical `limit.*` keys, including `limit.read.requests`, `limit.auth_failures.prefix_requests`, `limit.file_upload.window`, and `limit.global_burst`; these are stored beneath `limit` in `server.d/security.yml`. Server terminal output uses `server.output.color` and `server.output.emoji`, with `POSTELYRA_OUTPUT_COLOR` and `POSTELYRA_OUTPUT_EMOJI` overrides. ANSI colors and emojis are emitted only to a TTY; a non-empty `NO_COLOR` disables automatic decoration. Audit logging is enabled by default and writes a hash-chained JSON Lines file; its filename, rotation, and retention use `log.audit.*` settings.

## API

The versioned API uses `/api/{api_version}` (default `v1`). Public API discovery is available at `/api/autodiscover`; the API root also returns the discovery document. Examples use endpoint paths. Replace `YOUR_SERVER` with the server URL supplied by its operator:

| Endpoint | Description |
|----------|-------------|
| `GET /server/healthz` | Public service and feature health |
| `GET /server/dpo` | Configured data protection contact and privacy link |
| `GET /api/{api_version}/server/dpo` | Machine-readable data protection contact and privacy URL |
| `GET /api/{api_version}/...` | Versioned API operations |
| `GET /server/docs/swagger` | Interactive OpenAPI reference |
| `GET /server/docs/graphql` | Read-only GraphQL workbench |

```sh
curl -q -LSsf https://YOUR_SERVER/server/healthz
curl -q -LSsf -H "Authorization: Bearer TOKEN" \
  https://YOUR_SERVER/api/{api_version}/resource
```

The OpenAPI and GraphQL pages load bundled local assets and their CSP permits same-origin scripts and styles; the browser pages do not fetch a third-party CDN. GraphQL is query-only. Public discovery and protocol integrations, including privacy aliases, webhooks, identity providers, and supported `/.well-known/` resources, are described in the [API](https://github.com/webappsgo/postelyra/blob/main/docs/api.md) and [integrations](https://github.com/webappsgo/postelyra/blob/main/docs/integrations.md) guides.

## Other

- `/server` permanently redirects to `/server/about`.
- The public home page links to sign-in, About, and service health. Product features and benefits are described on the About page.
- `/robots.txt`, `/sitemap.xml`, `/feed.xml` (Atom 1.0), and `/rss.xml` (RSS 2.0) are public. The feeds are valid and empty because the project has no public content resource.
- Supported `/.well-known/` resources are `security.txt`, `llms.txt`, and `pgp-key.asc` when a project key is active. Unknown paths return 404 without exposing directory contents.
- See the [admin guide](https://github.com/webappsgo/postelyra/blob/main/docs/admin.md) and [security guide](https://github.com/webappsgo/postelyra/blob/main/docs/security.md) for operator workflows and security behavior.

## Development

**Development instructions are for contributors only.** Go builds and checks run through Docker with `CGO_ENABLED=0`.

| Target | Purpose |
|--------|---------|
| `make build` | Build server, CLI, and Agent binaries for Linux, macOS, Windows, and FreeBSD on amd64 and arm64 |
| `make test` | Run lint, vulnerability, test, coverage, and binary checks |
| `make release` | Build production binaries, source archive, and checksums without tagging or publishing |
| `make docker` | Build the container image locally without pushing |
| `make clean` | Remove generated build artifacts |
| `make help` | List available targets |

Run `./tests/e2e.sh` for browser coverage and `./tests/incus.sh` for systemd and OpenRC service lifecycle coverage. The [development guide](https://github.com/webappsgo/postelyra/blob/main/docs/development.md) describes the build environment, SSR, no-JavaScript, accessibility, browser, and service suites.

## Disclaimer

This software is provided "as is" without warranty of any kind. Use it at your own risk and evaluate it thoroughly before production deployment.

- **No Warranty:** The authors are not responsible for damages, data loss, or issues arising from use of this software.
- **Not Professional Advice:** The software does not provide legal, financial, medical, or other professional advice.
- **Third-Party Services:** External APIs and services are subject to their own terms of service.
- **Security:** The project follows security practices, but no software is guaranteed to be free of vulnerabilities.

By using this software, you acknowledge that you have read and understood this disclaimer.

## License

Source: MIT. Binaries: GPL-3.0-or-later. See [LICENSE.md](LICENSE.md).
