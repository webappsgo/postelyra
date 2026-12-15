# Installation

## Docker Compose

The repository's `docker/docker-compose.yml` publishes the panel at `172.17.0.1:64580` and mounts `docker/volumes/config` and `docker/volumes/data` into the container. Review those host paths and the bind address before starting it.

```sh
cd docker
docker compose up -d
```

The container health check invokes `postelyra --status`. Place a TLS reverse proxy in front of the panel before exposing it outside a trusted network.

## Binary releases

Download the server binary matching one of these supported targets from [GitHub Releases](https://github.com/webappsgo/postelyra/releases):

| Operating system | Architectures |
|---|---|
| Linux | amd64, arm64 |
| FreeBSD | amd64, arm64 |

The companion CLI is also published for Linux, macOS, Windows, and FreeBSD on
amd64 and arm64. Its release asset names use the form
`postelyra-cli-{os}-{arch}`; Windows assets end in `.exe`.

### Managed-node Agent

The Agent is a small, headless server process controlled by the Postelyra
server or cluster. It has no WebUI and targets Linux, Darwin, Windows, and
FreeBSD on amd64 and arm64. It applies only signed, typed, bounded node
instructions and reports operational health to its control plane. It accepts
inbound mail for assigned verified domains and forwards it to the active
server/cluster. It has two modes: `satellite` (the default) and `backup`.
Satellite accepts RFC1918 IPv4 and IPv6 ULA sources by default, with
operator-configured trusted IP/CIDR exceptions; Backup accepts public SMTP
only for assigned verified domains. Set `mail.mode` to `satellite` or `backup`
in `agent.yml` or the server WebUI; it defaults to `satellite`. After
enrollment, signed server/cluster desired state wins; the local setting is a
fallback when older policy omits a mode. The
server/cluster performs content validation, scanning, header handling,
signing, and final delivery; the Agent does not. It follows server-cluster
failover but does not join that cluster. Queue durability, promotion,
replication, fencing, recovery, and failback must be defined and verified
before HA guarantees are claimed. The configuration key and encrypted durable
local spool primitives are implemented, but the current compatibility Agent
still configures Postfix and has no native SMTP listener or forwarding worker.
A standalone release Agent binary is not yet published. Do not treat the CLI or
server binary as an Agent.

The server does not build or download Agent binaries. The operator, image, or
package provisions `{project_name}-agent-{os}-{arch}` files, one shared
`version.txt`, and a standard `sha256.txt` manifest under `{data_dir}/agent/`.
The server validates each binary against the version and manifest, then serves
only valid assets through the authenticated scoped Agent binary route. The
Agent target matrix is Linux, Darwin, Windows, and FreeBSD on amd64 and arm64;
no standalone Agent release binary is currently published.

## Systemd Service

On a native Linux host using systemd, install the service from the location of the downloaded `postelyra` binary. The installer creates the dedicated service account and directories, then writes, enables, and starts `postelyra.service`:

```sh
sudo /usr/local/bin/postelyra --service --install
sudo systemctl status postelyra.service
```

The service runs as its dedicated account and drops privileges before serving requests. On hosts using OpenRC or another supported service manager, the same `postelyra --service` commands use the detected manager; see the CLI reference for service actions. The generated OpenRC service allows up to 90 seconds for graceful shutdown before it sends `SIGKILL`, covering the server's scheduler and child-process shutdown budgets.

Keep the configuration and database directories persistent and accessible only to the service account. A root-started system service creates a dedicated account in the safe UID/GID range, transfers the application directories to it, binds configured listeners, and then drops privileges before serving requests. A user-mode start stays under the invoking account. If the stable internal account name already belongs to an incompatible system identity, the installer uses the project-name account when that name is available and leaves the existing identity untouched.

Native Linux installs, including Incus/LXC system containers running systemd or OpenRC, use the host paths under `/etc`, `/var/lib`, `/var/log`, and `/var/run`. OCI application containers such as Docker use the configured container paths and do not create a server PID file. OpenRC keeps its supervisor PID at `/var/run/webappsgo-postelyra.pid`, separate from the server PID at `/var/run/webappsgo/postelyra/postelyra.pid` on native installs.

On a privileged native Linux startup, Postelyra moves legacy SQLite files from
`/var/lib/mail/db/` and the former top-level `/var/lib/mail/server.db` and
`users.db` locations into `/var/lib/webappsgo/postelyra/db/`. The migration
preserves existing files and stops with an error if a symlink or destination
conflict needs operator review. It does not modify unrelated files under
`/var/lib/mail/`.

For manual updates, `--update check` and `--update branch` run as the service
account when started as root. `--update yes` and the binary-install step of
`--maintenance update` remain root-owned so they can replace the installed
executable; that step writes only the executable and its temporary sibling.

## First start

The application starts with generated defaults. When it creates `server.token`, it prints the raw Admin token once, immediately after the startup banner, as `Admin token (shown once): …`. Store it securely; later starts do not print it again. This token is separate from the setup token. The setup token is displayed only on an interactive operator terminal. For a Docker Compose deployment, rotate and display the pending setup token from an interactive root terminal with `docker exec -it postelyra-app /usr/local/bin/postelyra --maintenance setup-token`. For a native install, use the installed binary with `--maintenance setup-token`. Use the setup URL shown after the banner to create the initial Server Admin. The setup token is single-use and cannot be recovered after setup completes.
