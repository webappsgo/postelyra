# postelyra documentation

postelyra is a server-rendered administration panel for configuring and monitoring an existing mail stack. It separates Server Admin credentials from mailbox accounts and scopes organization data to each tenant.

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

## Start here

- [Install postelyra](installation.md)
- [Configure the server](configuration.md)
- [Use the browser panel](admin.md)
- [Use the CLI and TUI](cli.md)
- [API reference](api.md)
- [Security model](security.md)
- [Integrations](integrations.md)
- [Contribute](development.md)

The server builds for Linux and FreeBSD on amd64 and arm64. The companion
CLI builds for Linux, macOS, Windows, and FreeBSD on amd64 and arm64. postelyra
is not a webmail client and does not replace Postfix, Dovecot, or other mail
services.

## Links

- [Source repository](https://github.com/webappsgo/postelyra)
- API documentation route: `/server/docs/swagger` (available on a deployed server)
- GraphQL explorer route: `/server/docs/graphql` (available on a deployed server)

The documentation site is hosted separately from the running server, so these runtime routes are shown as paths rather than links.

## License

MIT. See the [license](https://github.com/webappsgo/postelyra/blob/main/LICENSE.md).
