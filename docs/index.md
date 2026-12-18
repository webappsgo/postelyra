# postelyra documentation

postelyra is a self-hosted mail platform. Its current runtime administers an existing mail stack while the first-party native replacement and migration support are developed. Durable transactional intake and several native administration features are implemented, but the full delivery and mailbox platform is incomplete. It separates Server Admin credentials from mailbox accounts and scopes organization data to each tenant. The server-rendered browser panel, versioned API, companion CLI, and integrations support mail operators, Organizations, mailbox owners, and application developers.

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
- The headless Agent has `backup` and `satellite` ingress modes (Satellite by default), accepts mail for assigned verified domains, encrypts its durable spool, and forwards to the active server/cluster. It has no WebUI and builds for all eight platforms. Its current scoped HTTPS handoff is transitional; IDEA.md requires SMTP forwarding with verified trusted-IP or per-Agent SMTP authentication. Mode is configurable in `agent.yml` or the server WebUI; after enrollment, signed server policy wins.
- The native replacement remains incomplete. Admin pages for system aliases, graphs, reports, and basic DNS diagnostics are implemented. Transactional intake and queue controls persist native queue state, and transactional events populate sent, delivered, rejected, bounced, and deferred rollups plus accepted message bytes. Inbound and outbound mail delivery, mailbox protocols/storage, filtering, malware scanning, queue-depth and service-health metrics, groupware, full-stack migration, and `sendmail`/`mailx` compatibility remain unfinished.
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
