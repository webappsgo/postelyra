# postelyra documentation

postelyra is a self-hosted mail platform. Its current runtime administers an existing mail stack; the planned native mail platform will replace that stack after standards research and full migration support are complete. It separates Server Admin credentials from mailbox accounts and scopes organization data to each tenant. The server-rendered browser panel, versioned API, companion CLI, and integrations support mail operators, Organizations, mailbox owners, and application developers.

## Quick Start

From a checkout, start the Docker Compose service:

```sh
cd docker
docker compose up -d
```

For the first sign-in, token handling, and network binding details, follow the [installation guide](installation.md).

## Features

- Manage mail services, domains, mailboxes, aliases, and forwarding.
- Configure mail security, DKIM, TLS, filtering, and delivery controls.
- Review mail queues, service health, delivery statistics, and logs.
- Give organizations and their members access to their own mail resources.
- Use the server-rendered administration panel, CLI, TUI, and documented APIs.
- Manage privacy aliases, privacy requests, and delivery webhooks with tenant-scoped message metadata.
- Configure outbound SMTP relay using verified trusted source IPs or SMTP authentication.
- The planned headless Agent has `backup` and `satellite` ingress modes (Satellite by default), forwards accepted mail to the active server/cluster, has no WebUI, and targets all eight platforms. Backup accepts public mail for assigned verified domains; Satellite defaults to private IPv4/IPv6 sources with explicit trusted IP/CIDR exceptions. Mode is configurable in `agent.yml` or the server WebUI; after enrollment, server policy wins.
- The native replacement goal includes RFC-based mail services, deterministic spam learning, malware scanning, enterprise groupware, full-stack imports, native system aliases, historical mail graphs, scheduled daily reports, built-in connectivity diagnostics, and `sendmail`/`mailx` compatibility commands. Admin pages for aliases, graphs, reports, and basic DNS diagnostics are implemented. Native transactional events now populate sent, delivered, rejected, bounced, and deferred rollups plus accepted message bytes; inbound mail, filtering, queue-depth and health metrics, the first-party mail services, and compatibility commands remain incomplete.
- [Native mail platform standards and full migration research](native-mail-standards.md).

## Start here

- [Install postelyra](installation.md)
- [Configure the server](configuration.md)
- [Use the browser panel](admin.md)
- [Use the CLI and TUI](cli.md)
- [API reference](api.md)
- [Security model](security.md)
- [Integrations](integrations.md)
- [Translation guide](translating.md)
- [Contribute](development.md)

The server, companion CLI, and headless Agent target Linux, macOS, Windows,
and FreeBSD on amd64 and arm64. The current runtime does not yet provide
webmail or replace Postfix, Dovecot, or other mail services; the native
platform plan and migration scope are tracked in the research document above.

## Links

- [Source repository](https://github.com/webappsgo/postelyra)
- Public About page: `/server/about`; `/server` permanently redirects there.
- Data protection contact: `/server/dpo` and `GET /api/{api_version}/server/dpo`.
- API documentation route: `/server/docs/swagger` (available on a deployed server)
- GraphQL explorer route: `/server/docs/graphql` (available on a deployed server)

The documentation site is hosted separately from the running server, so these runtime routes are shown as paths rather than links.

## License

MIT. See the [license](https://github.com/webappsgo/postelyra/blob/main/LICENSE.md).
