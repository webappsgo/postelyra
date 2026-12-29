# Configuration

## Files

| File | Purpose |
|---|---|
| `{config_dir}/server.yml` | Base configuration, created on first run |
| `{config_dir}/server.d/*.yml` and `*.yaml` | Optional overrides in byte-wise filename order |
| `{config_dir}/secrets.yml` | Credentials and generated secrets |

The server merges `server.yml`, ordered drop-ins, and `secrets.yml`; later
layers override earlier values. Nested maps merge, ordinary lists replace,
and LDAP/OIDC/SAML provider entries merge by `name`. Hidden files, backups
(`*.bak`, `*~`, `*.orig`), other extensions, and subdirectories are ignored.
Environment-variable references are expanded after files are merged. Config
files and drop-ins use mode `0600`; `server.d/` uses `0700`.

## Precedence

Lowest to highest: built-in defaults, `server.yml`, ordered `server.d/`
drop-ins, generated `server.d/cluster.yml` in Cluster Mode, `secrets.yml`,
every-start environment variables, and command-line flags. A drop-in overrides
the same key in `server.yml`; a credential in `secrets.yml` overrides copies
in other files.

Missing, null, empty, or invalid values fall through to the next lower layer,
unless the setting explicitly defines empty as meaningful. Invalid values
produce one warning identifying the file, key, and line when available.
Unparseable files contribute no values; their last good copy stays active.
If `server.yml` is unreadable after its mode is repaired, startup continues
with its last good copy or built-in defaults and leaves the file untouched.
Unreadable or malformed drop-ins are skipped or use their last good copy.
An invalid database URL is a special case: it enters database connection
maintenance and never selects a different backend.

`secrets.yml` is preserved when it is unreadable, malformed, a symlink, or not
a regular file. The loader uses its last good copy when one is available;
otherwise it exposes no secrets and reports degraded health without generating
credentials over the file. It repairs the file's private mode before reading
when possible.

## Where changes are saved

The admin panel, CLI, setup flow, and API write a setting to the file that
currently supplies it. If only its built-in default applies, the setting is
written to `server.yml`; credentials go to `secrets.yml`; shared settings in
Cluster Mode go to the database and are mirrored to `server.d/cluster.yml`.
Writes preserve the rest of the file and its comments. A read-only source file
causes the change to be refused. Values supplied by every-start environment
variables or flags are read-only in the admin panel and identify their source.

## Upgrading

On startup, if `server.d/` is absent and `yaml.d/` exists, the server renames
`yaml.d/` to `server.d/`. If both exist, `server.d/` is used and a warning is
logged. On a read-only configuration directory, the legacy directory remains
in place and is read as `server.d/` with a warning. Legacy key renames are
performed in place with byte-for-byte `.bak` copies beside changed files.

The current overlay keys are top-level `tor.*` and `i2p.*`. Older
`server.tor.*` and `server.i2p.*` sections migrate in place on startup; the
canonical key wins when both are present, while legacy-only values are kept.
The original source file is preserved in its adjacent `.bak` file. Tor's
`expose` setting publishes the generated onion address through health and
autodiscovery responses. I2P's `enabled` and `expose` settings control eepsite
startup and publication of its b32 address. Both services remain optional and
can report unavailable when their provider daemon is absent.

Branding settings are stored in `server.d/branding.yml`; image files are in
`{data_dir}/assets/`.

The loader accepts legacy settings in `server.yml` while area-file migration is supported. Prefer the owner file listed in the table below for new configuration. `server.yml` keeps node-specific listener, identity, database, cache, TLS, proxy, and cluster settings. `secrets.yml` keeps credentials and secret keys.

Invalid configuration values use their setting defaults and produce a
warning that identifies the source file, key, and line when available. A file
that cannot be parsed uses its last known good copy, or built-in defaults if
there is no prior valid copy. A rejected database connection URL is an
explicit exception in the connection-string rules: it is reported as a
database connection failure and is not replaced with another backend.

Server console output preferences are `server.output.color` and
`server.output.emoji`. Color accepts `auto` or any truthy/falsey boolean value;
help uses the canonical values `auto`, `on`, and `off`. `POSTELYRA_OUTPUT_COLOR`
and `POSTELYRA_OUTPUT_EMOJI` override their config values. Color and emoji
output require a TTY. A non-empty `NO_COLOR` disables both with no override;
`TERM=dumb` blocks configured decoration, and only CLI `--color=on` can restore
ANSI color on a TTY.

The CLI also reads `output.color` and `output.emoji` from `cli.yml`. The
`POSTELYRA_OUTPUT_COLOR` and `POSTELYRA_OUTPUT_EMOJI` process variables
override those preferences. Its process-local server variable is
`POSTELYRA_SERVER_PRIMARY`; `DOMAIN` and `PORT` are also accepted. The CLI
also reads `POSTELYRA_SERVER_TIMEOUT`, `POSTELYRA_OUTPUT_FORMAT`,
`POSTELYRA_TOKEN` (with `TOKEN` as fallback), and `POSTELYRA_DEBUG` from its
environment. These variables override the corresponding `cli.yml` settings;
environment-provided tokens are never saved to the configuration file.

| Area file | Configuration sections |
|---|---|
| `server.d/branding.yml` | `server.branding`, `server.seo`, `web.ui` |
| `server.d/notifications.yml` | `server.notifications`, including outbound SMTP settings |
| `server.d/web.yml` | `web.*` except `web.ui`, plus CORS, CSRF, compression, health and i18n settings |
| `server.yml` or an ordered `server.d/*.yml` drop-in | `page.help.content` and `page.help.mcp`; the MCP project section is editable independently and applies on config reload |
| `server.d/url.yml` | `server.public_origin` and `server.url_detection.*` |
| `server.d/pages.yml` | `server.pages` |
| `server.d/security.yml` | Security, rate limits, GeoIP, limits, token policy, and data settings |
| `server.d/accounts.yml` | Authentication, users, organizations, sessions, admin settings and admin path |
| `server.d/maintenance.yml` | Maintenance, scheduler, update, backup, restore and CLI settings |
| `server.d/logs.yml` | `server.logs`, including local rotation and optional remote sinks |
| `server.d/metrics.yml` | `server.metrics` |
| `server.d/app.yml` | Product-specific settings |

OIDC, LDAP, and SAML provider names must start with a lowercase letter or
number and contain only lowercase letters, numbers, `_`, or `-` (up to 63
characters). The name `new` is reserved for the provider creation page route.
Each provider's `role_mapping` uses role names (`admin`, `moderator`, `user`)
as keys and lists external group names as values. The separate `admin_groups`
list grants Server Admin access; a regular-user `admin` role mapping never
grants Server Admin access. The provider pages offer unsaved starter presets
that operators should review against their identity provider's actual groups.
SAML single logout is controlled by each provider's `slo_enabled` setting and
`idp_slo_url`. The URL must use HTTPS except for loopback development hosts;
SP-initiated and IdP-initiated logout messages must be signed. Generated SP
signing certificates are encrypted at rest and rotate before expiry.

Organization invitations use `server.orgs.invite_expiration` in `server.d/accounts.yml`. The default is `7d`; configured values are `1d`, `7d`, `14d`, and `30d`. Invitation email delivery requires working SMTP and a generated-link origin from `server.public_origin` or `DOMAIN`.

Organization API tokens always expire. `server.orgs.tokens.expiration_days` defaults to `90`; `server.orgs.tokens.max_expiry_days` defaults to `365` and accepts `1`–`3650`. The configured default cannot exceed the maximum. Custom and preset token lifetimes beyond the maximum are rejected with `422`.

`security.tokens.default_expiry` defaults to `0` (never) and accepts `0` or a duration. `security.tokens.max_expiry` defaults to `365d`; no expiring token may exceed it. `security.tokens.rotation_reminder` defaults to `90d`. User token settings live under `server.users.tokens`: `expiration_days` defaults to `0` (never), `max_per_user` defaults to `5`, and `enabled` defaults to `true`. Custom and preset lifetimes beyond the maximum are rejected with `422 VALIDATION_FAILED`.

Organization creation uses `server.orgs.creation.mode` in `server.d/accounts.yml`. The default `open` mode allows authenticated regular users to create organizations. `admin_only` allows Server Admins to assign an active regular user as the initial owner; `disabled` prevents creation. In `invite` mode, Server Admins issue one-time creation codes from the organization administration page; each code is stored as a SHA-256 hash, can be revoked before use, and is consumed atomically when a user creates an organization.

## Common server settings

| Key | Purpose | Default behavior |
|---|---|---|
| `server.app_name` | Display name | `postelyra` |
| `server.mode` | Runtime mode | `production` |
| `server.timezone` | Server fallback time zone for date/time rendering | `America/New_York` |
| `server.scheduler.timezone` | Cron schedule time zone | `America/New_York` |
| `server.scheduler.catch_up_window` | Maximum age of a missed task that runs after startup | `1h` |
| `server.port` | One port, or quoted `HTTP,HTTPS` ports such as `"80,443"` | Random available port when omitted/invalid |
| `server.address` | Listen address | `[::]` |
| `server.fqdn` | Host name used in security reporting endpoints; public application URLs use `server.public_origin` and trusted proxy resolution | Empty until configured |
| `server.public_origin` | Fixed origin for activation links; an empty value uses `DOMAIN` and the resolved scheme | Empty |
| `server.url_detection.learning` | Learn hosts from trusted-proxy requests | `true` |
| `server.url_detection.min_samples` | Trusted-proxy samples required before a learned host counts | `3` |
| `server.url_detection.sample_window` | Time window for host samples | `5m` |
| `server.url_detection.log_changes` | Log when a host reaches the learning threshold | `true` |
| `server.url_detection.live_reload` | Refresh the URL resolver as learned hosts change | `true` |
| `server.admin_path` | Server Admin URL segment | `administration` |
| `server.api_version` | Version segment for canonical API routes | `v1` |
| `server.healthz.root.enabled` | Mount the `/healthz` compatibility alias | `false` |
| `server.output.color` | Server terminal color preference | `auto` |
| `server.output.emoji` | Server terminal emoji preference | Automatic when unset |
| `server.pidfile` | PID file behavior | Enabled |
| `server.daemonize` | Detach on manual startup | Disabled |
| `db.driver` | Database backend | `sqlite` |

Public contact values are configured under `server.contact`: `dpo.name` and
`dpo.email` supply the data protection officer details, while `general.email`
is the email fallback when `dpo.email` is empty. The DPO page is
`/server/dpo`; the API equivalent is `GET
/api/{api_version}/server/dpo`. If neither email is configured, the HTML page
links to `/server/security` and the API returns an empty `email` value. The API
includes an absolute `privacy_url` only when the request's resolved origin is
valid.

### Browser data clearing

| Key | Purpose | Default behavior |
|---|---|---|
| `web.headers.clear_site_data_on_logout` | Send `Clear-Site-Data: "cache", "storage"` on successful logout | `true` |
| `web.headers.clear_site_data_on_account_delete` | Send the same header when an administrator account is deleted | `true` |
| `web.headers.clear_site_data_on_consent_withdrawal` | Send the same header when optional consent is withdrawn | `true` |

Password changes and session revocations also send the header. The `cookies`
directive is never used, so the consent choice and remaining session cookies
are preserved.

### HSTS and Network Error Logging

| Key | Purpose | Default behavior |
|---|---|---|
| `web.hsts.include_subdomains` | Add `includeSubDomains` to HSTS | `true` |
| `web.hsts.preload` | Add `preload` when subdomains are included and max age is at least one year | `true` |
| `web.headers.nel_enabled` | Emit the Network Error Logging policy | `true` |
| `web.headers.nel_max_age_seconds` | NEL policy lifetime in seconds | `2592000` |
| `web.headers.nel_include_subdomains` | Apply NEL to subdomains | `true` |
| `web.headers.nel_sample_rate` | Fraction of failed requests reported, from `0.0` through `1.0` | `1.0` |

HSTS is sent only on TLS responses. Security reporting endpoint headers are
emitted on all responses and use `server.fqdn` with the configured API version.

Scheduler task overrides live under `server.scheduler.tasks.<task_id>`. Each
task accepts `enabled`, `schedule`, `retry_on_fail`, `retry_delay`, and
`timeout`; task timeouts default to `1h`. Cron schedules use the scheduler
timezone and embedded tzdata. The scheduler remains active even when individual
tasks are disabled. `@every` schedules use elapsed time and are independent of
timezone and daylight-saving changes.

The current server configuration model is defined in `src/config/config.go`. Database settings use the top-level `db.*` keys for driver, host, port, database name, username, URL, TLS, and connection-pool options. Passwords and tokens are stored under top-level `db.password` and `db.token` in `secrets.yml`; a credential-bearing URL is stored as `db.url` there. A rejected or unreachable database URL does not fall back to SQLite or stop startup: the server enters database-connection maintenance mode and serves its health endpoint and read-only maintenance page. Correcting the URL requires a service restart; the running process never swaps its active database. Session settings separately define admin and user cookie names, maximum age, idle timeout, extension behavior, secure-cookie mode, HTTP-only, and SameSite policy.

libSQL/Turso is a remote-only database for a single server instance; it does not support an embedded database or cluster sharing. Configure `db.driver: libsql` (or `turso`) with a `libsql://`, `https://`, or restricted `http://` URL and set `db.token` in `secrets.yml`. A legacy URL query token (`authToken`, `auth_token`, or `jwt`) moves to that secret setting during config loading and is removed from the saved URL. Plain HTTP is accepted only for loopback or private-network hosts, and DNS names must resolve exclusively to private addresses. HTTPS certificates use the system trust store; `db.ssl_ca` does not configure libSQL TLS. SQLite cache, when enabled, is a separate local cache and does not replace the remote source of truth.

| Driver | Storage | Cluster sharing |
|--------|---------|-----------------|
| SQLite | Local `server.db` and `users.db` files | No |
| libSQL/Turso | Remote server | No; single instance only |
| PostgreSQL | Remote server | Yes |
| MySQL/MariaDB | Remote server | Yes |
| SQL Server | Remote server | Yes |

Update policy is configured under `server.update` and can also be changed at `/server/{admin_path}/updates`. `branch` accepts `stable`, `beta`, or `devel` (default `stable`); `auto_install` defaults to `false`; and `defer_days` defaults to `0` with a range of 0–365. Deferral applies only to scheduled stable and beta checks. `cli_min_version` and `agent_min_version` are optional values and must match the active channel's version format. `/api/autodiscover` publishes both minimum-version settings and CLI and Agent release maps. Agent entries are keyed by platform and contain a version plus SHA-256 checksum. The server validates binaries provisioned under `{data_dir}/agent/` against `version.txt` and `sha256.txt`; it does not build or download Agent releases. Automatic installation applies only to eligible scheduled server updates and requires the server to have started with the necessary privileges.

## Mail-ingress Agent mode

The headless mail-ingress Agent reads `mail.mode` from its own `agent.yml`:
`satellite` is the default and `backup` is the alternate. Satellite accepts
SMTP only from RFC1918 IPv4 and IPv6 ULA sources by default; add explicit
trusted IP addresses or CIDR ranges with `mail.trusted_sources`. Backup accepts
public SMTP only for assigned verified domains. The native Agent runtime
forwards mail to the active Postelyra server/cluster for validation, scanning,
signing, and final delivery. Its current forwarding uses a scoped HTTPS
handoff; IDEA.md requires SMTP forwarding with verified trusted-IP or per-Agent
SMTP authentication, so this remains transitional. The server WebUI exposes
the same settings. After
enrollment, signed server/cluster desired state takes precedence over local
configuration.

```yaml
mail:
  mode: satellite
  trusted_sources: []
  spool_max_bytes: 1073741824
  retry_interval: 30m
  retry_max_interval: 24h
  retry_jitter_percent: 20
smtp:
  enabled: true
  address: "[::]"
  port: 25
  tls:
    cert_file: ""
    key_file: ""
```

`smtp.enabled`, `smtp.address`, and `smtp.port` define the inbound listener.
The standard SMTP port is 25 and the listener is enabled by default because
ingress is the Agent's core function. CLI `--address` and `--port` flags
override their file values, and `SMTP_PORT` overrides the configured port.
Local certificate and key paths enable
STARTTLS; their private-key bytes are never
sent in signed control-plane instructions. The listener does not offer SMTP
AUTH for server-to-server delivery. The listener is required for Agent
operation; legacy configuration with `smtp.enabled: false` is rejected instead
of switching to host Postfix management. The Agent forwards accepted messages
to the active server or cluster over SMTP. Trusted-IP mode uses the enrolled
Agent's verified source address; SMTP-auth mode requires per-Agent credentials
and STARTTLS.

`mail.spool_max_bytes` sets the encrypted durable queue limit and defaults to
1 GiB. Exhaustion rejects new SMTP messages before `250`; accepted entries
are never expired to free space. `mail.retry_interval` defaults to 30 minutes
and rejects smaller values, `mail.retry_max_interval` defaults to 24 hours,
and `mail.retry_jitter_percent` defaults to 20 with a range of 0–50. Retry
intervals use bounded exponential backoff with positive jitter, so jitter
never shortens the minimum interval. The Agent retains entries after transient
handoff failures.

The Agent itself has no WebUI. Its `agent.yml` also contains the AI.md-defined
server connection, identity, health, logging, update, output, and debug
settings. `make build` and `make release` build its eight target binaries;
standalone release assets are not currently published.

## SMTP relay trust

An Organization owner or admin can authorize an outbound relay source IP at
`/orgs/{slug}/mail/relay-ips`. The IP must exactly match the A or AAAA address
resolved for one of that Organization's verified mail domains. The API uses
`GET/POST /api/{api_version}/orgs/{slug}/mail/relay-ips` and
`GET/DELETE /api/{api_version}/orgs/{slug}/mail/relay-ips/{id}`. This verified
trusted-IP path avoids SMTP credentials; SMTP authentication remains an
alternate relay method. A source IP must not be trusted by merely adding a
configuration entry without the required verified-domain check.
Native Agent forwarding uses the same verified Organization source-IP
authorization by default. If the Agent's observed IP cannot be verified against
the assigned Organization domain's current A/AAAA records, it uses an
individual SMTP credential over TLS. This SMTP credential is separate from
the Agent's control-plane Bearer token and from `mail.trusted_sources`, which
controls inbound connections in Satellite mode.

Organization owners and admins issue a 24-hour ownership challenge at
`/orgs/{slug}/mail/domains/{id}/verification` or
`POST /api/{api_version}/orgs/{slug}/mail/domains/{id}/verification`. Publish
the returned TXT value at `_verify.{domain}`, then check it at the matching
`/verify` page or API route. The challenge is stored as a SHA-256 hash and
shown only when issued; rotating it invalidates the previous value. The
challenge hash and expiry are cleared after successful verification. Verified
mail domains are required for trusted relay IP registration and Organization
mail-ingress Agent assignments.

Monitoring settings live in `server.d/metrics.yml`. Metrics are enabled by default, including the `/metrics` root aliases. Prometheus, Grafana, and Loki each use a separate bearer token generated into `secrets.yml`; send it only in the `Authorization: Bearer …` header. The Server Admin metrics page at `/server/{admin_path}/metrics` displays the Prometheus and Grafana tokens as `xxxxx`; submitting a blank token rotates it. Set `server.metrics.auth.allow_unauthenticated: true` only on a firewalled internal network. System and Go runtime metrics are included by default; request duration and size histograms use the configurable `duration_buckets` and `size_buckets` lists.

Log settings belong in `server.d/logs.yml`. Remote delivery is disabled by default and runs asynchronously through bounded queues; local files remain the canonical record. Audit logging is enabled by default; setting `log.audit.enabled` to `false` disables audit writes. The root `log.audit.file` setting selects a simple filename inside `log.dir` (default `audit.log`); `log.audit.group` is honored only in system mode and grants that existing group read access. With a valid system group, `log.dir` is mode `2750` and the audit file is `0640`; otherwise they are `0755` and `0600`. User mode keeps `log.dir` at `0700` and the audit file at `0600`. The audit file is JSON Lines and hash-chained; its mode-`0600` anchor remains in `log.dir` across rotation. `log.audit.rotate` defaults to `daily` and also accepts `weekly`, `monthly`, `yearly`, a size such as `50MB`, or a time and size such as `daily,50MB`. `log.audit.keep` defaults to `none` and accepts an archive count (`N`), a duration (`Nd`, `Nw`, `Nm`), or `forever`; `log.audit.compress` defaults to `false`. Retained archives use the UTC rotation date in their filename, with a numeric suffix when more than one rotation occurs that day. Loki requires a push URL ending in `/loki/api/v1/push`; choose `auth.type` as `none`, `bearer`, or `basic`. Loki credentials are moved to `secrets.yml`. Debug events are forwarded only when `server.logs.debug.enabled` is explicitly set to `true`. TLS transport files for syslog must be placed under `config_dir/ssl/` (the client key is secured with mode `0600`). Syslog supports UDP, TCP, or TLS; omitted ports default to 514 for UDP/TCP and 6514 for TLS. The protected Loki status endpoint reports only local delivery state and never probes the remote sink.

Account recovery settings live under `server.auth` in `server.d/accounts.yml`. `password_reset_ttl` defaults to `1h`; `email_verify_ttl` defaults to `48h` and controls one-time email-verification links; `partial_session_ttl` defaults to `5m` for the single-use continuation between password verification and MFA completion. Regular-user registration settings live under `server.users`: `enabled` defaults to `false`, `registration.mode` defaults to `open`, `registration.require_email_verification` defaults to `true`, and `registration.allowed_domains` / `blocked_domains` restrict signup email domains. Public signup is available only when users are enabled and mode is `open`; when verification mail cannot be delivered, the account is auto-verified and activated. The token page and API are available only while multi-user mode is enabled. Users manage tokens at `/users/tokens`; each token is shown once, stored as a SHA-256 hash, and can be scoped to `global`, `read-write`, or `read`.

Password policy settings live under `security.password` in `server.d/security.yml`: `min_length` defaults to `8`; uppercase, lowercase, number, and special-character requirements default to `false`; `max_age_days` and `history_count` default to `0` (disabled). HIPAA, SOC 2, or PCI-DSS compliance raises the minimum length to 12, enables uppercase/number/special requirements, sets expiry to at least 90 days, and retains 12 password hashes. These are minimums; stricter values remain valid. `/server/{admin_path}/security/auth` provides a CSRF-protected password-policy editor, with the matching bearer API at `/api/{api_version}/server/{admin_path}/security/auth`. `/server/{admin_path}/security/settings` edits account lockout thresholds, automatic IP-block behavior and closed-report retention; its bearer API is `/api/{api_version}/server/{admin_path}/security/settings`. Passwords set by an invite or reset are temporary and require a change at next sign-in. Expired and temporary credentials receive a restricted session; only the required-change page/API and logout are allowed until a policy-compliant password is saved. Password history is stored as Argon2id hashes, keyed by account type and ID. Password changes revoke other browser sessions while preserving the current session. The additive database migrations add `password_changed_at`, temporary-password markers, restricted-session markers, and the password-history table.

Branding and search metadata are configured under `server.branding` and `server.seo`; theme and accent are under `web.ui`. The Server Admin editor is `/server/{admin_path}/branding`. Images accept HTTPS URLs, data URIs up to 256 KiB decoded, or filenames in `{data_dir}/assets/`. Admin uploads support PNG, JPEG, WebP, ICO and safe SVG up to 256 KiB per file. Remote images use validated HTTPS fetches, public-address checks, redirect revalidation, a 256 KiB cap and a 30-second timeout; cached copies refresh every 24 hours. Older `{config_dir}/assets/` files migrate to `{data_dir}/assets/` at startup.

Outbound email is configured at `/server/{admin_path}/email`. SMTP host, port, username, TLS mode, and sender identity are stored in `server.d/notifications.yml`; the SMTP password is stored separately in `secrets.yml`. TLS modes are `auto`, `starttls`, `tls`, or `none`. Startup performs an SMTP greeting and EHLO readiness check; email is available when an SMTP endpoint passes the handshake, independent of `server.fqdn`. The password is never included in API responses. WebUI toast settings are in `server.notifications.webui`: position accepts `top-right`, `top-left`, `bottom-right`, or `bottom-left`; `duration` defaults to 3 seconds for success/info toasts, and `warning_duration` defaults to 5 seconds. Set either duration to `0` for manual dismissal; error toasts are always manual.

Per-event email settings use `server.notifications.email.events.<event>` for `startup`, `shutdown`, `backup_complete`, `backup_failed`, `ssl_expiring`, `ssl_renewed`, `ssl_renewal_failed`, `login_alert`, `security_alert`, `scheduler_error`, `password_changed`, `token_regenerated`, `update_available`, `update_installed`, `update_failed`, and `update_staged`. Defaults follow AI.md; for example, `scheduler_error` and `backup_failed` default to `true`, while `startup`, `shutdown`, and `backup_complete` default to `false`. An omitted setting uses the event's built-in default. Each Server Admin can override applicable email defaults per event under their account's notifications page. Event preference support does not imply a sender exists yet; current dispatchers cover backup success/failure, SSL renewal failure, generic scheduled-task failure, startup, and shutdown.

Backup scheduling and retention are managed at `/server/{admin_path}/backup/retention` and through the backup settings API. The page stores `server.backup.enabled`, `server.backup.schedule`, `server.backup.hourly_enabled`, and `server.backup.retention.*` in the main YAML configuration, then updates the `backup_daily` and `backup_hourly` task states in the scheduler database so changes take effect immediately.

Maintenance recovery settings use the `server.maintenance` object. `self_healing.retry_interval` defaults to `30s`, `self_healing.max_attempts` defaults to `0` (unlimited), `cleanup.disk_threshold` defaults to `90`, and `cleanup.log_retention_days` defaults to `7`. `notify.on_enter` and `notify.on_exit` default to `true`. The monitor checks database connectivity and write transactions, required log/temp directory reads and writes, and disk pressure. Above the disk threshold, it removes expired non-active log files and app-scoped temporary files older than 24 hours, then applies `server.backup.retention` to the startup-resolved backup directory. Cleanup preserves encrypted archives when their password cannot be read and reports freed space and failures in the audit log. Entry and recovery notifications honor their settings. A positive `max_attempts` stops health retries until restart; exhaustion records an audit event and attempts one operator email when SMTP is ready. Read requests can continue while a database remains usable. When database initialization failed at startup, the maintenance monitor retries initialization; on recovery it requests a supervised restart so the application starts with the recovered database.

Security-report retention is configured with `security.reports.retention_days` in `server.d/security.yml`. It defaults to `365` days; values below one use the default. The daily `security_cleanup` scheduler task deletes only closed reports older than the configured retention period. Open reports and public acknowledgment entries are retained.

The `web.security` settings in `server.d/web.yml` define `report_url` (default `https://github.com/webappsgo/postelyra/security/advisories/new`), `expires` (a configured ISO date/RFC3339 timestamp or a rolling one-year expiry), and `keyservers` (bare hostnames only; default `keys.openpgp.org`). Invalid keyserver hosts are ignored. An empty keyserver list disables publication. The active OpenPGP key is served at `/.well-known/pgp-key.asc`; configured keyservers are retried by the `keyserver_retry` scheduler task. The Server Admin keypair page is `/server/{admin_path}/security/keypair`.

A single `server.port` starts one listener; port `443` or `server.ssl.enabled: true` makes that listener HTTPS. A quoted pair such as `server.port: "8090,8443"` starts HTTP on the first port and HTTPS on the second. The HTTPS listener requires a configured certificate file or a working ACME configuration. HTTP-01 challenges use the HTTP listener, while TLS-ALPN-01 challenges use the HTTPS listener. Invalid port values fall back to a random port in the 64000–64999 range.

Rate limiting is always enabled and is configured in `server.d/security.yml` beneath the top-level `limit` mapping. The canonical keys use the `limit.*` form, for example `limit.read.requests` and `limit.read.window`; do not put these settings under `server.rate_limit`. `limit.read`, `limit.write`, `limit.health`, `limit.strict`, `limit.auth_failures`, and `limit.file_upload` each have `requests` and `window` values in requests and seconds. `limit.auth_failures` also accepts `prefix_requests` and `global_requests`; `limit.global_burst` sets the shared per-minute ceiling. Authentication-specific settings are `limit.auth.login`, `limit.auth.password_reset`, and `limit.auth.registration`, each with `requests` and `window`. Defaults are 120/60 for read and health, 10/60 for write, 10/900 for strict, 5/900 for authentication failures, 10/3600 for uploads, 240 for global burst, 20 failed comparisons per token prefix, 1000 failed comparisons server-wide, 5/900 for login, 3/3600 for password reset, and 5/3600 for registration. Values outside the accepted range fall back to defaults. Persistent counters live in the server database; the server uses process-local counters with one warning if the counter store is unavailable, and this fallback resets on restart. The Server Admin page `/server/{admin_path}/security/ratelimit` presents these controls as `limit.*` form fields and applies validated changes without a restart. Its Bearer API is `GET/PATCH /api/{api_version}/server/{admin_path}/security/ratelimit` and returns the thresholds under a `limit` object.

| Policy | Default requests | Default window |
|---|---:|---:|
| `limit.read` | 120 | 60 seconds |
| `limit.write` | 10 | 60 seconds |
| `limit.health` | 120 | 60 seconds |
| `limit.strict` | 10 | 900 seconds |
| `limit.auth_failures` | 5 | 900 seconds |
| `limit.file_upload` | 10 | 3,600 seconds |
| `limit.global_burst` | 240 | 60 seconds |
| `limit.auth.login` | 5 | 900 seconds |
| `limit.auth.password_reset` | 3 | 3,600 seconds |
| `limit.auth.registration` | 5 | 3,600 seconds |

TLS settings are under `server.ssl`; global Let's Encrypt settings use `server.ssl.letsencrypt.enabled`, `email`, `challenge`, `staging`, `domains`, `dns_provider`, and a flat `dns_credentials` map. The legacy flat `lets_encrypt`, `email`, and `staging` settings remain readable. Panel-host ACME issuance requires at least one certificate domain (the `domains` list, defaulting to the resolved FQDN plus every `DOMAIN` value), a contact email, and `security.encryption_key`; `server.fqdn` is retained for operator reference and does not select public URLs or certificate domains. Autocert cache, DNS account state, and certificate material are encrypted in `server.db`. HTTP-01 requires the configured listener or reverse proxy to accept HTTP on port 80; TLS-ALPN-01 requires HTTPS on port 443; DNS-01 supports wildcard certificates through any lego DNS provider. Plaintext DNS credentials in `server.yml` are atomically rewritten as `enc:v1:` values with mode `0600`; DNS secrets are stored in `secrets.yml` and API responses expose variable names/status only, never credential values. The Server Admin page and APIs are `/server/{admin_path}/ssl`, `/api/{api_version}/server/{admin_path}/ssl`, and the password-confirmed write-only credential resource `/api/{api_version}/server/{admin_path}/ssl/dns-credentials`; listener changes require a restart. The loader keeps the server encryption key and backup encryption password in `secrets.yml`, repairs that file to mode `0600`, and migrates those values out of `server.yml`. The backup password is stored with AES-256-GCM using the generated 32-byte server encryption key. Do not put credentials in source control.

Custom panel domains are configured under `server.features.custom_domains` and are available whenever the application database is configured. The legacy `enabled` value does not gate this activated feature. Defaults allow apex and subdomains, disallow wildcards, set limits of five domains per user and twenty per Org, require SSL, and set a 24-hour verification-token lifetime. Reserved suffixes and blocked patterns are rejected. `max_domains_per_user: 0` and `max_domains_per_org: 0` remove the corresponding limits. Pending ownership checks retry every 15 minutes, and unverified enrollments older than the verification TTL are cleaned up daily. Ownership TXT proof is checked again before certificate issuance or renewal; a missing or changed proof prevents renewal and returns the domain to a pending verification state. Verified non-wildcard domains can obtain certificates through HTTP-01 on an HTTP listener or TLS-ALPN-01 on a TLS listener; the selected challenge port must be reachable by Let's Encrypt. The custom-domain SSL form or API accepts a lego provider name and flat map of provider environment variables for DNS-01. Credentials and certificate material are encrypted with `security.encryption_key`. Wildcard domains require DNS-01 and a matching wildcard certificate. With `require_ssl: true`, the domain stays pending until a certificate is active; disabling the requirement allows verified domains to activate without enabling TLS.

The application also discovers its public IPv4 address through an external lookup and its first eligible global IPv6 interface address at startup, then refreshes both every 12 hours. The latest values and check time appear in `/server/healthz` and provide DNS routing targets; DNS TXT ownership verification remains independent of these addresses.

## Security data updates

Security databases are stored outside the binary under the resolved application
security directory. The built-in `cve_update` scheduler task refreshes the NVD
database daily at 05:00 and runs once during startup when no valid dataset is
present. NVD requests use 2,000-record pages, incremental modification windows
of at most 120 days, and the documented unauthenticated or API-key rate limits.
The complete merged dataset replaces `cve/nvd.json` atomically; a failed or
incomplete update keeps the last valid file and freshness marker. The optional
NVD key is read from `data.cve.api_key` in `secrets.yml`.

| Key | Default | Behavior |
|---|---|---|
| `data.cve.source` | `https://services.nvd.nist.gov/rest/json/cves/2.0` | NVD CVE API endpoint |
| `data.cve.filter_by_cpe` | `false` | `true` is rejected until reliable dependency-to-CPE mappings exist |
| `data.cve.api_key` | Empty | Optional NVD rate-limit key; store it in `secrets.yml` |
| `data.trivy.enabled` | `false` | Enables the Trivy OCI database pull during `cve_update` |
| `data.trivy.source` | `ghcr.io/aquasecurity/trivy-db:2` | OCI reference for Trivy's database artifact |

The NVD and enabled Trivy freshness checks appear as `cve_nvd` and `trivy_db`
in `/server/healthz`. A missing or invalid dataset reports `error`; a dataset
older than 72 hours reports `degraded`. These noncritical checks degrade overall
health without preventing startup or entering maintenance mode. Trivy updates
are skipped while the stored metadata's `NextUpdate` is still in the future.

## Environment values

### Every-start variables

These values are never saved to configuration and override file values.

| Variable | Effect |
|---|---|
| `PORT` | Listener port; the `--port` flag takes precedence |
| `LISTEN` | Listener address; the `--address` flag takes precedence |
| `DOMAIN` | Hostname resolution override |
| `HOSTNAME` | Fallback hostname after `os.Hostname()`; supplied by the OS or container runtime |
| `MODE` | Runtime mode |
| `DEBUG` | Enables the debug flag when truthy |
| `PID_FILE` | PID file path |
| `TZ` | Server timezone |
| `CONFIG_DIR`, `DATA_DIR`, `LOG_DIR` | Application directories; matching CLI flags take precedence |
| `DATABASE_DIR`, `BACKUP_DIR`, `CACHE_DIR` | Database, backup, and cache directories |
| `POSTELYRA_OUTPUT_COLOR`, `POSTELYRA_OUTPUT_EMOJI` | Server terminal color and emoji preferences |
| `NO_COLOR`, `TERM` | Terminal presentation behavior |

### Init-only variables

These seed configuration on the first run only. Later changes have no effect;
change the saved setting in the files or admin panel.

| Variable | Seeded setting |
|---|---|
| `APPLICATION_NAME` | `server.branding.title` |
| `APPLICATION_TAGLINE` | `server.branding.tagline` |
| `DB_TYPE`, `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD`, `DB_TOKEN` | Separate database settings when `DATABASE_URL` is unset; credentials are stored in `secrets.yml`. `DB_TOKEN` is the libSQL auth token. `DATABASE_DRIVER` is a deprecated alias for `DB_TYPE`. |
| `DATABASE_URL` | `db.url`; credentials are stored in `secrets.yml` |
| `CACHE_URL` | `server.cache.url`; credentials are stored in `secrets.yml` |
| `CACHE_TYPE`, `CACHE_HOST`, `CACHE_PORT`, `CACHE_DB`, `CACHE_USER`, `CACHE_PASSWORD` | Separate cache settings when `CACHE_URL` is unset; `CACHE_PASSWORD` is stored in `secrets.yml`. A host without a type defaults to Valkey. |
| `I2P_ENABLED` | `i2p.enabled` (first run only; use `--i2p` to override at later starts) |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_TLS` | SMTP connection settings |
| `SMTP_PASSWORD` | SMTP password in `secrets.yml` |
| `SMTP_FROM_NAME`, `SMTP_FROM_EMAIL` | Sender identity settings |

YAML values support environment expansion, for example
`password: ${DB_PASSWORD}`. Secret values must not be placed in source control.

The database and cache variables are read only while creating the initial
configuration. A configured URL takes precedence over its separate settings.
`CACHE_HOST=unix:///run/valkey/valkey.sock` is saved as
`server.cache.host`, so `CACHE_USER`, `CACHE_PASSWORD`, and `CACHE_DB` remain
separate connection settings; `CACHE_PORT` is ignored for a Unix socket.

Remote database schemas use 64-bit `BIGINT` columns for integer and Unix-second
values. Timestamp columns use `TIMESTAMPTZ` on PostgreSQL, `DATETIME` on
MySQL/MariaDB, and `DATETIME2` on SQL Server. SQLite and libSQL keep their
64-bit `INTEGER` representation.

## Cluster node pruning

Cluster members heartbeat every 30 seconds. The elected primary checks every
minute and removes a member after its last heartbeat is older than
`server.cluster.prune_after`, which defaults to `1h`. Values accept minutes
(`60m`), hours (`2h`), days (`2d`), or a bare number of hours (`2`). Values
below one minute and invalid values fall back to one hour. Set the value to
`0` to disable automatic pruning. Manual node removal remains self-only;
pruning records the node's secret versions and an audit event before deleting
its membership row.

## Cluster secrets

In Cluster Mode, secret values are encrypted in the `srv_secrets` table; the
encryption key itself is never stored there and is sent through the
token-protected join bootstrap. A joining node receives only that key, its
database/cache connection credentials, and connection TLS files; it reads
other server secrets from `srv_secrets` and application secrets from the
shared database after connecting. Encryption-key rotation currently fails
closed until the full re-encryption and cluster-propagation contract is
implemented. When the table is empty, the first
initializing node seeds it from its `secrets.yml`; existing table rows are
authoritative. Each node polls the shared version every five seconds and
atomically mirrors database values to its own `secrets.yml`, preserving the
local encryption key and comments and using mode `0600`. A local file edit is
detected by the configuration watcher and written to the shared store only
when each changed row still has the version that node read. A conflict reloads
the current shared snapshot and discards the losing edit for that key; edits to
independent keys in the same file are still propagated. If applying a shared
snapshot causes configuration reload to fail, the previous secrets file is
restored and the node retains its last successfully loaded settings. Invalid
or unreadable secret files are preserved and the sync failure is logged without
including secret values. Secret changes made through Admin, CLI, or API paths
are not currently guaranteed to synchronize through this mechanism. The
`server.d/cluster.yml` shared-settings mirror does not contain secrets.
