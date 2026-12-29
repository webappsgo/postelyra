# API reference

Canonical API paths use `/api/{api_version}`. The default `server.api_version` is `v1`; the configured value is mounted as the sole canonical version. API responses default to JSON for browsers and the `postelyra-cli` client. Use `Accept: text/plain`, an HTTP-tool user agent, or a `.txt` suffix on a text-serializable API path for plain text. `Accept: application/json` explicitly requests JSON; a `.txt` suffix takes precedence. Binary endpoints do not have `.txt` representations.

Browser sign-in at `/server/auth/login` is a separate CSRF-protected form flow that accepts account credentials or the operator token and establishes a persistent admin session. `POST /api/{api_version}/server/auth/login` remains the native-client flow and issues a short-lived Bearer token.

## API explorers

- OpenAPI explorer: `/server/docs/swagger`; generated JSON: `/api/{api_version}/server/swagger` and the direct alias `/api/swagger`.
- GraphQL workbench: `/server/docs/graphql`; query-only endpoint: `/api/{api_version}/server/graphql` and the direct alias `/api/graphql`.
- Both explorer pages render server-side, load their pinned JavaScript and CSS from local `/static/vendor/` assets, and use a same-origin Content Security Policy. They do not load explorer code from a third-party CDN. Swagger's “Try it out” sends requests to the server's own API origin; GraphQL is read-only and accepts queries over GET or POST.
- GraphQL exposes `apiRoot`, `serverAbout`, `serverVersion`, the public `health` query, and generated fields for listed public REST `GET` operations. Owner-, operator-, token-, and service-authenticated reads remain REST-only. Health checks and statistics are lists of named entries so their keys can vary without changing the GraphQL schema. GraphQL accepts queries over GET and POST and does not expose mutations.

## Model Context Protocol

The always-on Streamable HTTP JSON-RPC endpoint is `POST /api/{api_version}/server/mcp`; `/api/mcp` and `/mcp` are direct aliases. Every request requires an existing API Bearer token. Send `MCP-Protocol-Version: 2026-07-28` and a matching `_meta["io.modelcontextprotocol/protocolVersion"]` for `tools/list` and `tools/call`, plus `Mcp-Method` matching the JSON-RPC method. Tool calls also send `Mcp-Name` matching `params.name`. The endpoint has no initialize handshake, sessions, or cookie authentication. The live public tool list and connection details are available at `/server/help/mcp` and `/api/{api_version}/server/help/mcp`.

## Guest preferences

Guest preferences use browser cookies and require no account. Preference writes
are accepted only after the browser has consented to the Preferences cookie
category. The API does not require a bearer token or CSRF token because it only
sets these non-credential cookies.

| Method | Path | Behavior |
|---|---|---|
| GET | `/api/{api_version}/server/preferences` | Return the effective `theme`, `lang`, and app preference map. |
| GET | `/api/{api_version}/server/preferences/sync` | Return the effective preferences plus a portable `url` and unpadded base64url `code`. |
| GET | `/api/{api_version}/server/preferences/sync/import` | Validate and apply exportable values from query parameters and optional `code`; never writes consent or credential cookies. |
| POST | `/api/{api_version}/server/preferences` | Partially save valid preference fields from JSON or form data. Returns `400 VALIDATION_FAILED` only when no supplied value is valid. |

The web page and its API mirror share the stateless import/export encoding.
Imports are additive, reject unsafe redirects, and return `303` from web routes.
The `cookie_consent`, `ccpa_opt_out`, and build stamp cookies are never exported.

The committed OpenAPI and GraphQL schema snapshots are generated from the registered API routes. `src/swagger/openapi.json` and `src/graphql/schema.graphql` are generated source assets: do not edit them by hand. Build, test, and CI checks generate candidates under the project temporary directory and compare them with these snapshots; update the snapshots only after an intentional API contract change.

## Implemented endpoints

### Blocklist administration

Blocklist source identifiers are immutable `id` values. Create requests require
`id`, `type`, and an HTTPS `url`; update and delete operations use the same ID
in the path. A PATCH body containing `id` is rejected with `422`.

| Method | Path | Behavior |
|---|---|---|
| GET | `/api/{api_version}/server/{admin_path}/network/blocklists` | Read blocklist settings, source IDs, and statistics. |
| POST | `/api/{api_version}/server/{admin_path}/network/blocklists/sources` | Add a source using `id`, `type`, `url`, optional `format`, and optional `enabled`. |
| PATCH | `/api/{api_version}/server/{admin_path}/network/blocklists/sources/{id}` | Update source settings; the ID cannot change. |
| DELETE | `/api/{api_version}/server/{admin_path}/network/blocklists/sources/{id}` | Remove a custom source. |
| POST | `/api/{api_version}/server/{admin_path}/network/blocklists/update/{id}` | Update one source by ID. |

All these endpoints require Server Admin authentication. Cookie-authenticated
mutations also require a valid CSRF token.

| Method | Path | Authentication | Response |
|---|---|---|---|
| GET | `/api/{api_version}` | Public | The same standard-envelope API discovery document as `/api/autodiscover`; `/api/{api_version}/` permanently redirects here |
| GET | `/api/autodiscover` | Public | API version, application name and version, public origins, exposed Tor/I2P addresses, CLI and Agent release versions, and their minimum versions; Agent releases are checksum-verified and keyed by platform. |
| GET | `/api/{api_version}/server/healthz` | Public | Public-safe status, build/runtime details, enabled features, component checks, aggregate request statistics, and the last discovered public IPv4/IPv6 addresses |
| GET | `/api/{api_version}/server/metrics[/{service}]` | Matching Prometheus, Grafana, or Loki bearer token | Prometheus exposition at the base path; Grafana dashboard JSON at `/grafana`; sanitized Loki delivery status at `/loki` |
| GET | `/api/metrics[/{service}]` | Matching per-service bearer token | Unversioned alias for the active API version; same handlers as the versioned metrics paths |
| GET | `/metrics[/{service}]` | Matching per-service bearer token | Root aliases for monitoring scrapers; mounted when `server.metrics.root.enabled` is true |
| GET | `/api/{api_version}/server/help` | Public | Help Markdown source, format, and public help page index |
| GET | `/api/{api_version}/server/about` | Public | Application description and features |
| GET | `/api/{api_version}/server/dpo` | Public | Return the configured DPO name and email plus an absolute privacy-page URL when the request origin resolves. The DPO email falls back to the configured general contact email; email may be empty when neither is configured. |
| GET | `/api/{api_version}/server/auth/check` | Bearer token | Token kind (`operator`, `owner`, or `user`); does not return or persist the token |
| POST | `/api/{api_version}/server/auth/login` | Public | Return a 24-hour `adm_` or `usr_` Bearer token, or a 5-minute MFA partial token; does not set a cookie |
| GET | `/api/{api_version}/server/auth/saml` | Public, when SAML is enabled | List enabled SAML providers |
| GET | `/api/{api_version}/server/auth/saml/{provider}/metadata` | Public, when the provider is enabled | Return SP metadata XML for IdP configuration |
| POST | `/api/{api_version}/server/auth/2fa` | Public partial token | Consume the partial token and authenticator code; return a full Bearer token |
| POST | `/api/{api_version}/server/auth/recovery/use` | Public partial token | Consume a recovery key and partial token; return a Bearer token and remaining key count |
| POST | `/api/{api_version}/server/auth/passkey/challenge` | Public; account identifier or partial token | Begin primary passkey sign-in or passkey MFA and return WebAuthn request options with a one-time ceremony ID |
| POST | `/api/{api_version}/server/auth/passkey/verify` | Public; ceremony ID | Verify an assertion; issue a 24-hour Bearer token or complete the partial-token MFA flow |
| GET | `/api/{api_version}/users/security/sessions` | User Bearer token | List only the current user's active sessions |
| DELETE | `/api/{api_version}/users/security/sessions/{session_id}` | User Bearer token with write scope | Revoke one of the current user's sessions |
| POST | `/api/{api_version}/users/security/password` | User Bearer token | Change the account password with current-password verification and the configured password policy/history; revoke active browser sessions |
| GET | `/api/{api_version}/users/settings` | User Bearer token | Read the current user's profile, timezone, date format, and time format. |
| PATCH | `/api/{api_version}/users/settings` | User Bearer token with write scope | Update the current user's profile and display preferences. Date and time formats accept `auto` or the documented explicit choices. |
| POST | `/api/{api_version}/server/auth/password/change-required` | Restricted Bearer token | Complete an expired or temporary password change; success clears the token restriction in place |
| GET | `/api/{api_version}/users/tokens` | User Bearer token | List the authenticated user's API tokens with name, scope, expiry, creation time, last use, and redacted prefix |
| POST | `/api/{api_version}/users/tokens` | User Bearer token with write scope | Create a token using `name`, `scope` (`global`, `read-write`, or `read`), `expires_in` (`never`, `7d`, `1m`, `6m`, `1y`, or `custom`), and RFC 3339 UTC `expires_at` for `custom`; an omitted lifetime uses `user.tokens.expiration_days` when nonzero, otherwise `security.tokens.default_expiry`, bounded by `security.tokens.max_expiry`; returns the raw token once with `201`, or `422 VALIDATION_FAILED` for an invalid or overlong lifetime |
| GET | `/api/{api_version}/users/tokens/{token_id}` | User Bearer token | Read details for one token owned by the authenticated user |
| DELETE | `/api/{api_version}/users/tokens/{token_id}` | User Bearer token with write scope | Revoke one token owned by the authenticated user |
| GET | `/api/{api_version}/users/security/2fa` | User Bearer token | Read authenticator and pending-enrollment status |
| POST | `/api/{api_version}/users/security/2fa/start` | User Bearer token with write scope; body `{ "current_password": "…" }` | Start TOTP enrollment and return the secret, QR payload and base64 PNG QR code |
| POST | `/api/{api_version}/users/security/2fa/verify` | User Bearer token with write scope; body `{ "code": "123456" }` | Verify TOTP and disclose recovery keys once with an `acknowledgement_id`; enrollment remains pending |
| POST | `/api/{api_version}/users/security/recovery-keys/ack` | User Bearer token with write scope; body `{ "acknowledgement_id": "…", "acknowledged": true }` | Consume the one-time acknowledgment and activate only its bound credential |
| POST | `/api/{api_version}/users/security/2fa/disable` | User Bearer token with write scope; body requires `current_password` and exactly one of `totp_code` or `recovery_key` | Disable TOTP after both required factors are verified; a supplied recovery key is consumed |
| GET | `/api/{api_version}/users/security/recovery` | User Bearer token | Read recovery-key count and low-key warning without returning key values |
| POST | `/api/{api_version}/users/security/recovery/regenerate` | User Bearer token with write scope | Replace recovery keys after authenticator verification; invalid or disabled TOTP returns `400`, and recovery storage failures return `503` |
| GET | `/api/{api_version}/users/security/passkeys` | User Bearer token | List only the current user's active passkeys |
| POST | `/api/{api_version}/users/security/passkeys/registration/start` | User Bearer token with write scope; body `{ "current_password": "…" }` | Start a session-bound passkey registration ceremony |
| POST | `/api/{api_version}/users/security/passkeys/registration/complete` | User Bearer token with write scope | Complete the one-time ceremony and disclose recovery keys once; the new passkey remains pending until acknowledgment |
| PATCH | `/api/{api_version}/users/security/passkeys/{passkey_id}` | User Bearer token with write scope | Rename one passkey owned by the current user |
| DELETE | `/api/{api_version}/users/security/passkeys/{passkey_id}` | User Bearer token with write scope | Revoke one passkey owned by the current user |
| GET | `/api/{api_version}/users/settings/email` | User Bearer token | Read account and notification email values and verification state |
| PATCH | `/api/{api_version}/users/settings/email` | User Bearer token with write scope | Change the notification email with `operation: "notification"`, `notification_email`, and `current_password`, or request an account email change with `operation: "account"`, `email`, `current_password`, and an enrolled MFA proof when required. The prior address remains active until its verification token is consumed. |
| POST | `/api/{api_version}/users/settings/email/passkey/challenge` | User Bearer token with write scope | Begin passkey reauthentication for an account email change |
| POST | `/api/{api_version}/server/auth/register` | Public, when multi-user open registration is enabled | Create a regular user account and send email verification when SMTP delivery is available |
| POST | `/api/{api_version}/server/auth/verify` | Public verification token | Verify and activate a regular user account; token is single-use |
| GET | `/api/{api_version}/server/auth/activate/{token}` | Public activation token | Validate a direct-user activation token without consuming it; invalid, expired, and used tokens return `404 INVALID_ACTIVATION` |
| POST | `/api/{api_version}/server/auth/activate/{token}` | Public activation token | Set the user password and consume the token atomically; answers `{ "activated": true }` |
| GET | `/api/{api_version}/server/{admin_path}/users` | Server Admin Bearer token | List regular-user accounts with masked email addresses and derived statuses |
| POST | `/api/{api_version}/server/{admin_path}/users` | Server Admin Bearer token | Create a pending-activation account from `username`, `email`, and optional `role`; returns a masked email and one-time activation URL only when transport is unavailable or delivery fails, plus delivery status |
| GET | `/api/{api_version}/server/{admin_path}/users/invites` | Server Admin Bearer token | List regular-user invites with assigned role, expiry, use count, and status; raw codes are never returned |
| POST | `/api/{api_version}/server/{admin_path}/users/invites` | Server Admin Bearer token | Create a one-use invite from `username`, optional RFC 3339 `expires_at` (default seven days), and optional regular-user `role` (default `user`); returns the raw `code` once and stores only its SHA-256 hash |
| GET | `/api/{api_version}/server/{admin_path}/users/invites/{id}` | Server Admin Bearer token | Read safe invite details, including its assigned role and status; never returns the code |
| DELETE | `/api/{api_version}/server/{admin_path}/users/invites/{id}` | Server Admin Bearer token | Revoke a pending invite; returns `404` when it is unavailable, expired, used, or already revoked |
| GET | `/api/{api_version}/server/version` | Public | Version, commit, build date, Go version, platform |
| POST | `/api/{api_version}/server/auth/password/forgot` | Public | Generic response; sends a one-time reset link when an account matches |
| POST | `/api/{api_version}/server/auth/username/forgot` | Public | Generic response; sends a username reminder to a verified account email when it matches |
| GET | `/api/{api_version}/server/security` | Public | Security reporting channels, current expiration, policy and acknowledgments URLs |
| GET | `/api/{api_version}/server/security/policy` | Public | Coordinated disclosure policy Markdown |
| GET | `/api/{api_version}/server/security/thanks` | Public | Visible acknowledgment entries with credit, optional handle, disclosure year, and severity |
| GET | `/api/{api_version}/server/{admin_path}/security/reports` | Server Admin Bearer token | Paginated report metadata (`page`, default `1`; `limit`, default `250`, maximum `250`; optional `status` filter). Out-of-range pages return `422`; report content is never included. |
| GET | `/api/{api_version}/server/{admin_path}/security/reports/{tracking_id}` | Server Admin Bearer token | Read one decrypted report and audit the view. |
| PATCH | `/api/{api_version}/server/{admin_path}/security/reports/{tracking_id}` | Server Admin Bearer token with write scope | Update `status`, `severity`, `researcher_comment`, `disclosure_date`, or `cve_id`; applies the same transition, audit, acknowledgment, and email behavior as the admin form. |
| GET | `/api/{api_version}/server/contact` | Public | Return the selected report type's field descriptors, simple challenge, signed form token, available types, security URL, and public abuse email |
| POST | `/api/{api_version}/server/contact` | Public | Submit an abuse, DMCA, or privacy report using the two-step review and confirmation flow |
| POST | `/api/{api_version}/server/auth/password/reset` | Public reset token | Reset password and invalidate existing sessions |
| POST | `/api/{api_version}/server/{admin_path}/setup/verify` | `Authorization: Bearer <setup-token>` | Token validity; the token is never sent in a body, cookie, or query string |
| GET | `/api/{api_version}/server/{admin_path}/{admin_username}/profile` | Admin Bearer token, matching username | Admin username and email |
| PATCH | `/api/{api_version}/server/{admin_path}/{admin_username}/profile` | Admin Bearer token, matching username | Update the admin username |
| POST | `/api/{api_version}/server/{admin_path}/{admin_username}/profile/password` | Admin Bearer token, matching username | Change password after current-password verification; applies password policy and history, revokes other admin sessions, audits the change, sends a notification, and returns `204 No Content` |
| GET | `/api/{api_version}/server/{admin_path}/{admin_username}/profile/token` | Admin Bearer token, matching username | Masked metadata for the dedicated `profile` token; `404` when it does not exist |
| POST | `/api/{api_version}/server/{admin_path}/{admin_username}/profile/token` | Admin Bearer token, matching username | Create (`201`) or regenerate (`200`) only the dedicated `profile` token; requires current password and, when enabled, TOTP or a passkey reauthentication assertion; returns the new value once |
| POST | `/api/{api_version}/server/{admin_path}/{admin_username}/profile/security/reauthenticate/passkey/challenge` | Admin Bearer token, matching username | Begin a five-minute, single-use, session or token bound passkey reauthentication ceremony |
| GET | `/api/{api_version}/server/{admin_path}/{admin_username}/preferences` | Admin Bearer token, matching username | Admin preferences |
| PATCH | `/api/{api_version}/server/{admin_path}/{admin_username}/preferences` | Admin Bearer token, matching username | Update admin preferences |
| GET | `/api/{api_version}/server/{admin_path}/{admin_username}/profile/email` | Admin Bearer token, matching username | Read account and notification email values and verification state |
| PATCH | `/api/{api_version}/server/{admin_path}/{admin_username}/profile/email` | Admin Bearer token, matching username, write scope | Update the notification email, or request an account email change with `operation`, `email`, `current_password`, and an enrolled MFA proof when required |
| POST | `/api/{api_version}/server/{admin_path}/{admin_username}/profile/email/passkey/challenge` | Admin Bearer token, matching username, write scope | Begin passkey reauthentication for an account email change |
| GET | `/api/{api_version}/server/{admin_path}/{admin_username}/notifications` | Admin Bearer token, matching username | Per-event WebUI and email preferences (`data.webui` and `data.email` maps) |
| PATCH | `/api/{api_version}/server/{admin_path}/{admin_username}/notifications` | Admin Bearer token, matching username | Replace event preference maps; required security events remain enabled |
| GET | `/api/{api_version}/server/{admin_path}/{admin_username}/profile/security` | Admin Bearer token, matching username | TOTP and passkey status |
| POST | `/api/{api_version}/server/{admin_path}/{admin_username}/profile/security/totp/setup` | Admin Bearer token, matching username; body `{ "password": "…" }` | Begin TOTP enrollment and return the secret, QR payload, and base64 PNG QR code |
| POST | `/api/{api_version}/server/{admin_path}/{admin_username}/profile/security/totp/verify` | Admin Bearer token, matching username; body `{ "code": "123456" }` | Verify TOTP and return one-time recovery keys with an `acknowledgement_id`; enrollment remains pending |
| POST | `/api/{api_version}/server/{admin_path}/{admin_username}/profile/security/totp/disable` | Admin Bearer token, matching username; body requires `current_password` and exactly one of `code` or `recovery_key` | Disable TOTP after password and factor verification; a supplied recovery key is consumed |
| POST | `/api/{api_version}/server/{admin_path}/{admin_username}/profile/security/totp/recovery-keys` | Admin Bearer token, matching username; body requires `current_password` and, when enabled, TOTP `totp_code`; passkey-only accounts use `challenge_id` and `credential` from the reauthentication challenge; accounts with neither factor use the password alone | Replace recovery keys after the account's available reauthentication; values are returned once |
| POST | `/api/{api_version}/server/{admin_path}/{admin_username}/profile/security/passkey/setup` | Admin Bearer token, matching username | Reauthenticate with the current password and return WebAuthn registration options |
| POST | `/api/{api_version}/server/{admin_path}/{admin_username}/profile/security/passkey/register` | Admin Bearer token, matching username | Verify attestation; return one-time recovery keys for the first passkey |
| GET | `/api/{api_version}/server/{admin_path}/{admin_username}/profile/security/passkeys` | Admin Bearer token, matching username | List the authenticated admin's active passkeys |
| PATCH | `/api/{api_version}/server/{admin_path}/{admin_username}/profile/security/passkey/{passkey_id}` | Admin Bearer token, matching username, write scope; body `{ "name": "…" }` | Rename one owned passkey; name is trimmed, 1–64 characters, and rejects control characters; returns `id`, `name`, `created_at`, and `last_used_at` |
| DELETE | `/api/{api_version}/server/{admin_path}/{admin_username}/profile/security/passkey/{passkey_id}` | Admin Bearer token, matching username | Revoke one owned passkey |
| POST | `/api/{api_version}/server/{admin_path}/{admin_username}/profile/security/recovery-keys/ack` | Admin Bearer token, matching username; body `{ "acknowledgement_id": "…", "acknowledged": true }` | Consume the one-time acknowledgment and activate only its bound credential |
| GET | `/api/{api_version}/server/{admin_path}/settings` | Admin Bearer token | Read general server settings and pending-restart status |
| GET | `/api/{api_version}/server/{admin_path}/updates` | Admin Bearer token | Read update policy, running version, staged version, and pending-update state |
| PATCH | `/api/{api_version}/server/{admin_path}/updates` | Admin Bearer token | Update the channel, automatic installation, defer days, and minimum CLI/Agent versions; autodiscover publishes the available CLI and checksum-verified Agent release versions |
| POST | `/api/{api_version}/server/{admin_path}/updates/check` | Admin Bearer token | Check the configured release channel, persist the successful result, and return `current`, `latest`, `channel`, and `update_available` |
| POST | `/api/{api_version}/server/{admin_path}/updates/apply` | Admin Bearer token | Stage the verified update after receiving `{"confirm":"UPDATE"}`; returns `409 NOT_ELEVATED` with a manual command when startup privileges are insufficient |
| POST | `/api/{api_version}/server/{admin_path}/updates/dismiss` | Admin Bearer token | Dismiss the currently available version for this admin using `{"version":"x.y.z"}` |
| POST | `/api/{api_version}/server/{admin_path}/restart` | Admin Bearer token | Request a supervised restart after receiving `{"confirm":"RESTART"}` |
| GET | `/api/{api_version}/server/{admin_path}/branding` | Admin Bearer token | Read branding, SEO, and UI theme settings |
| PATCH | `/api/{api_version}/server/{admin_path}/branding` | Admin Bearer token | Update supported branding, SEO, and UI theme settings in `server.d/branding.yml` |
| GET | `/api/{api_version}/server/{admin_path}/email` | Admin Bearer token | Read SMTP readiness, host, port, username, TLS mode, sender, and whether a password is configured |
| PATCH | `/api/{api_version}/server/{admin_path}/email` | Admin Bearer token | Update SMTP settings and any of the 16 AI.md email event preferences; an omitted password preserves the saved secret and an empty password clears it |
| POST | `/api/{api_version}/server/{admin_path}/email/test` | Admin Bearer token | Send a test message to the address supplied in the `to` field, using the saved SMTP settings |
| GET | `/api/{api_version}/server/{admin_path}/email/templates` | Admin Bearer token | List embedded defaults and active customized email templates |
| GET | `/api/{api_version}/server/{admin_path}/email/templates/{name}` | Admin Bearer token | Read one email template |
| PUT | `/api/{api_version}/server/{admin_path}/email/templates/{name}` | Admin Bearer token | Save a template using `{"subject":"...","body":"..."}`; variables use `{variable}` syntax |
| POST | `/api/{api_version}/server/{admin_path}/email/templates/{name}/preview` | Admin Bearer token | Render a candidate template using optional `values` overrides without saving |
| POST | `/api/{api_version}/server/{admin_path}/email/templates/{name}/reset` | Admin Bearer token | Delete the custom template and restore the embedded default |
| GET | `/api/{api_version}/server/{admin_path}/security/ratelimit` | Admin Bearer token | Read the active request thresholds and windows |
| PATCH | `/api/{api_version}/server/{admin_path}/security/ratelimit` | Admin Bearer token | Partially update validated request thresholds and windows; rate limiting remains enabled |
| GET | `/api/{api_version}/server/{admin_path}/security/settings` | Admin Bearer token | Read the password policy, account lockout, IP blocking, and security report retention settings |
| PATCH | `/api/{api_version}/server/{admin_path}/security/settings` | Admin Bearer token | Replace validated lockout, IP-block, and report-retention settings |
| GET | `/api/{api_version}/server/{admin_path}/security/allowlist` | Admin Bearer token | List configured and administrator-added IP/CIDR entries with pagination (`page`, `limit`) |
| POST | `/api/{api_version}/server/{admin_path}/security/allowlist` | Admin Bearer token | Add an IP or CIDR with optional `description`; entries record the authenticated administrator |
| DELETE | `/api/{api_version}/server/{admin_path}/security/allowlist/{id}` | Admin Bearer token | Remove a configured or administrator-added entry by its returned ID |

The rate-limit API reads and writes a `limit` object containing `read`,
`write`, `health`, `strict`, `auth_failures`, and `file_upload` request/window
pairs plus `global_burst`. `auth_failures` also has `prefix_requests` and
`global_requests`. Its PATCH body may contain a partial `limit` object; values
are validated before saving and the server does not allow rate limiting to be
disabled. The browser form uses corresponding dotted names such as
`limit.read.requests` and `limit.auth_failures.prefix_requests`.
| GET | `/api/{api_version}/server/{admin_path}/security/allowlist/check/{ip}` | Admin Bearer token | Check whether an IP matches an allowlist entry and return the matching entry when present |
| GET | `/api/{api_version}/server/{admin_path}/security/blocked-ips?page=1&limit=50` | Admin Bearer token | List active temporary, extended, and permanent IP/CIDR blocks with pagination |
| POST | `/api/{api_version}/server/{admin_path}/security/blocked-ips` | Admin Bearer token with write scope | Manually block an IP or CIDR using `cidr`, `type` (`temporary`, `extended`, or `permanent`), and optional `reason`; temporary defaults to the configured first duration, extended lasts 24 hours, and permanent blocks have no expiry |
| POST | `/api/{api_version}/server/{admin_path}/security/blocked-ips/bulk` | Admin Bearer token with write scope | Unblock 1–500 IP addresses or CIDRs with `{"action":"unblock","ips":["…"]}`; returns the number removed and normalized entries not found, and audits each removed block |
| GET | `/api/{api_version}/server/{admin_path}/security/blocked-ips/{ip}` | Admin Bearer token | Get one block; encode `/` in a CIDR as `_`, for example `192.0.2.0_24` |
| DELETE | `/api/{api_version}/server/{admin_path}/security/blocked-ips/{ip}` | Admin Bearer token with write scope | Unblock one IP or CIDR, encoding `/` as `_` |
| GET | `/api/{api_version}/server/{admin_path}/security/blocked-ips/expired` | Admin Bearer token | List expired blocks retained for cleanup |
| DELETE | `/api/{api_version}/server/{admin_path}/security/blocked-ips/expired` | Admin Bearer token with write scope | Purge expired block records |
| GET | `/api/{api_version}/server/{admin_path}/security/locked-accounts` | Admin Bearer token | List locked user and admin accounts with `kind`, numeric `id`, and `locked_until` |
| DELETE | `/api/{api_version}/server/{admin_path}/security/locked-accounts/{kind}/{id}` | Admin Bearer token with write scope | Unlock a `user` or `admin` account by its positive numeric database ID |
| GET | `/api/{api_version}/server/{admin_path}/security/tokens?page=1&limit=250` | Admin Bearer token | List paginated token metadata for all owners; raw tokens and hashes are never returned |
| DELETE | `/api/{api_version}/server/{admin_path}/security/tokens/{id}` | Admin Bearer token with write scope | Revoke one API token by numeric database ID |
| POST | `/api/{api_version}/server/{admin_path}/security/tokens/{id}/rotate` | Admin Bearer token with write scope | Rotate one token and return the replacement secret once; only its SHA-256 hash is stored |
| GET, PATCH | `/api/{api_version}/server/{admin_path}/security/auth` | Admin Bearer token | Read password policy and provider summaries; PATCH accepts the policy fields or `{ "providers": { "oidc": { "enabled": true } } }` to update provider-family settings |
| GET, POST | `/api/{api_version}/server/{admin_path}/security/auth/oidc/providers` | Admin Bearer token | List safe OIDC configuration or save one provider from JSON; client secrets are write-only and stored in `secrets.yml` |
| GET, PATCH, DELETE | `/api/{api_version}/server/{admin_path}/security/auth/oidc/providers/{provider}` | Admin Bearer token | Read safe configuration, replace, or delete one OIDC provider; secrets are never returned |
| POST | `/api/{api_version}/server/{admin_path}/security/auth/oidc/providers/{provider}/test` | Admin Bearer token | Fetch and validate the OIDC discovery document and required endpoints |
| GET, POST | `/api/{api_version}/server/{admin_path}/security/auth/ldap/providers` | Admin Bearer token | List safe LDAP configuration or save one provider from JSON; bind passwords are write-only and stored in `secrets.yml` |
| GET, PATCH, DELETE | `/api/{api_version}/server/{admin_path}/security/auth/ldap/providers/{provider}` | Admin Bearer token | Read safe configuration, replace, or delete one LDAP provider; bind passwords are never returned |
| POST | `/api/{api_version}/server/{admin_path}/security/auth/ldap/providers/{provider}/test` | Admin Bearer token | Bind the service account and search a sample user; accepts a sample `username` |
| GET, POST | `/api/{api_version}/server/{admin_path}/security/auth/saml/providers` | Admin Bearer token | List safe SAML configuration or save one provider from JSON |
| GET, PATCH, DELETE | `/api/{api_version}/server/{admin_path}/security/auth/saml/providers/{provider}` | Admin Bearer token | Read safe configuration, replace, or delete one SAML provider |
| POST | `/api/{api_version}/server/{admin_path}/security/auth/saml/providers/{provider}/test` | Admin Bearer token | Fetch and validate IdP metadata XML |
| POST | `/api/{api_version}/server/{admin_path}/security/auth/saml/providers/{provider}/certificate` | Admin Bearer token | Generate a self-signed SP certificate with `{"mode":"generate"}`, or upload multipart `certificate` and `private_key` fields with `mode=upload`; private key material is encrypted at rest and never returned |
| GET | `/api/{api_version}/server/{admin_path}/stats` | Admin Bearer token | Read aggregate request totals, rolling 24-hour requests, and active connections |
| GET | `/api/{api_version}/server/{admin_path}/pages/help` | Admin Bearer token | Read the editable public help Markdown |
| PATCH | `/api/{api_version}/server/{admin_path}/pages/help` | Admin Bearer token | Update the public help Markdown |
| GET | `/api/{api_version}/server/{admin_path}/logs?log=access.log&limit=100&offset=0&search=` | Admin Bearer token | Read a bounded, newest-first page from one of the six supported operator logs; sensitive assignments are masked |
| PATCH | `/api/{api_version}/server/{admin_path}/settings` | Admin Bearer token | Update validated general settings, including single or dual listener ports; reports when a restart is required |
| GET | `/api/{api_version}/server/{admin_path}/url/settings` | Admin Bearer token | Read URL detection settings, learned domains, and the inferred wildcard |
| PATCH | `/api/{api_version}/server/{admin_path}/url/settings` | Admin Bearer token | Partially update URL detection settings or `server.public_origin`; readonly fields are rejected and invalid values return `422` |
| GET | `/api/{api_version}/server/{admin_path}/ssl` | Admin Bearer token | Read panel TLS and ACME settings; DNS credential values are excluded |
| PATCH | `/api/{api_version}/server/{admin_path}/ssl` | Admin Bearer token | Update panel ACME settings without writing DNS credential values |
| GET | `/api/{api_version}/server/{admin_path}/ssl/dns-credentials` | Admin Bearer token | Read the DNS provider and configured variable names/status, never values |
| PATCH | `/api/{api_version}/server/{admin_path}/ssl/dns-credentials` | Admin Bearer token and current password | Write or clear DNS credentials; values are write-only and encrypted in `secrets.yml` |
| POST | `/api/{api_version}/server/{admin_path}/ssl/renew` | Admin Bearer token | Request certificate renewal for the primary configured certificate domain |
| GET | `/api/{api_version}/server/{admin_path}/scheduler` | Admin Bearer token | List scheduled task state without exposing task handlers or internal errors |
| GET | `/api/{api_version}/server/{admin_path}/scheduler/{id}` | Admin Bearer token | Read one scheduled task |
| PATCH | `/api/{api_version}/server/{admin_path}/scheduler/{id}` | Admin Bearer token | Update a task's cron/interval schedule and enabled state |
| POST | `/api/{api_version}/server/{admin_path}/scheduler/{id}/run` | Admin Bearer token | Queue an immediate task run |
| POST | `/api/{api_version}/server/{admin_path}/scheduler/{id}/enable` | Admin Bearer token | Enable a scheduled task |
| POST | `/api/{api_version}/server/{admin_path}/scheduler/{id}/disable` | Admin Bearer token | Disable a scheduled task |
| GET | `/api/{api_version}/server/{admin_path}/backup?limit={limit}&offset={offset}` | Admin Bearer token | List backup metadata with pagination (limit defaults to 50; maximum 100) |
| POST | `/api/{api_version}/server/{admin_path}/backup` | Admin Bearer token | Create and verify a backup; optional JSON fields are `password`, `filename`, `include_ssl`, and `include_data` |
| GET | `/api/{api_version}/server/{admin_path}/backup/{id}` | Admin Bearer token | Read metadata for one backup |
| DELETE | `/api/{api_version}/server/{admin_path}/backup/{id}` | Admin Bearer token | Delete a backup; a full backup referenced by an incremental cannot be deleted |
| GET | `/api/{api_version}/server/{admin_path}/backup/{id}/download` | Admin Bearer token | Download an archive as a private, no-store response |
| POST | `/api/{api_version}/server/{admin_path}/backup/test` | Admin Bearer token | Verify and extract backups into temporary storage without restoring them; optional `backup_file` selects exactly one archive (and its base when incremental), while omission selects the newest full backup by UTC filename date plus available daily and hourly incrementals. One `password` is used for the selected set; failures are reported per archive and the backed-up OpenPGP keypair is checked |
| POST | `/api/{api_version}/server/{admin_path}/backup/restore` | Admin Bearer token | Start verified restore; requires `backup_file`, `confirm: "RESTORE"`, and, for encrypted archives, both `password` and a separate `scheduled_backup_password` for future backups |
| GET | `/api/{api_version}/server/{admin_path}/backup/settings` | Admin Bearer token | Read daily schedule, enabled state, hourly backup toggle, and retention settings |
| PATCH | `/api/{api_version}/server/{admin_path}/backup/settings` | Admin Bearer token | Update one or more backup schedule, enabled, hourly, and retention settings |
| GET | `/api/{api_version}/mail/users?org_id={id}` | Admin, user, or organization Bearer token | List safe mailbox metadata in the authorized organization |
| POST | `/api/{api_version}/mail/users/import` | Operator Bearer token | Import `text/csv` with `org_id,domain_id,email,password,name,quota_mb,enabled` columns; returns per-row success or error codes and aggregate counts. The upload is limited to 1 MiB and 5,000 rows; passwords are never echoed. |
| GET | `/api/{api_version}/mail/users/export` | Operator Bearer token | Download credential-free mailbox metadata as CSV; spreadsheet formula-leading values are neutralized. |
| GET, POST | `/api/{api_version}/mail/domains` | Admin, user, or organization Bearer token | List mail domains in scope with `page` (default 1), `limit` (1–100, default 50), `sort` (`id` or `domain`), and `order` (`asc` or `desc`) pagination, or create one with `org_id`, `domain`, and optional `description`; list responses include `page`, `limit`, `total`, and `pages`, and user tokens must choose an organization |
| GET, PUT, DELETE | `/api/{api_version}/mail/domains/{id}` | Admin, user, or organization Bearer token | Read, update, or delete a mail domain in the selected organization; GET and DELETE use the `org_id` query parameter, while PUT accepts `org_id`, `domain`, and `description` in JSON. DELETE returns `409 CONFLICT` while mailboxes, aliases, DKIM, SPF, DMARC, or transport rows depend on the domain |
| POST | `/api/{api_version}/mail/domains/{id}/dkim/keys` | Operator Bearer token | Generate a 2048-bit DKIM signing key for the domain selected by `org_id`; the private key is encrypted at rest and never returned. Accepts a selector and returns the public key and DNS name |
| GET | `/api/{api_version}/mail/domains/{id}/dkim/dns` | Admin, user, or organization Bearer token | Return the active DKIM TXT record for the domain selected by `org_id`; an unconfigured key is reported as `null` |
| GET | `/api/{api_version}/mail/domains/{id}/dns` | Admin, user, or organization Bearer token | Return MX (when the server FQDN is configured), SPF and DMARC guidance including stored policies, and the active DKIM TXT record when configured |
| PATCH | `/api/{api_version}/mail/domains/{id}/dns` | Admin, user, or organization Bearer token | Update `spf`, `dmarc_policy`, `subdomain_policy`, `percentage`, and `aggregate_address` in JSON; returns the refreshed records. Policy values are `none`, `quarantine`, or `reject`, with an empty subdomain policy inheriting the domain policy |
| GET | `/api/{api_version}/orgs` | User or administrator Bearer token | List organizations available to the authenticated user; administrators receive the complete list |
| POST | `/api/{api_version}/orgs` | User Bearer token in `open` or `invite` mode, or administrator token under `admin_only` | Organization creation is a route-specific exception to the default user's read-only role and does not require `write`; create using `name` and `slug`, include the one-time `invite_code` in `invite` mode, or provide an active regular user's `owner_id` as an administrator in `admin_only` mode |
| GET | `/api/{api_version}/orgs/{slug}` | Public; membership for private organizations | Read a public profile; private organizations return 404 unless the caller is an organization member |
| PATCH | `/api/{api_version}/orgs/{slug}` | Organization owner or admin Bearer token | Update one or more of `name`, `description`, `website`, `location`, and `visibility` |
| DELETE | `/api/{api_version}/orgs/{slug}` | Organization owner Bearer token | Permanently delete after submitting `{ "confirm": "{slug}", "password": "…" }`; returns `204` |
| GET, POST | `/api/{api_version}/orgs/{slug}/tokens` | Organization owner or admin Bearer token | List token metadata or create an always-expiring token with `name`, `scope`, optional `expires_in` (`7d`, `1m`, `6m`, `1y`, or `custom`), and RFC3339 UTC `expires_at` for `custom`; omitting `expires_in` uses `server.orgs.tokens.expiration_days`, bounded by `server.orgs.tokens.max_expiry_days`; plaintext is returned only on creation |
| GET, DELETE | `/api/{api_version}/orgs/{slug}/tokens/{token_id}` | Organization owner or admin Bearer token | Read token metadata or revoke it; token material is never returned |
| GET, PUT | `/api/{api_version}/orgs/{slug}/email` | Organization owner or admin Bearer token | GET returns only `email`, `verified`, and `pending_email`; PUT accepts only `{ "email": "…" }` and returns `202 pending_verification`, or `{ "email": null }` to remove the address and return `200` |
| GET, PUT | `/api/{api_version}/orgs/{slug}/email/preferences` | Organization owner or admin Bearer token | Read or replace all six boolean preferences: `use_owner_email`, `notify_new_member`, `notify_member_leave`, `notify_role_change`, `notify_token_activity`, and `notify_activity_summary`. PUT requires every field and rejects unknown fields; security alerts remain enabled and are not stored as a preference. |
| GET | `/api/{api_version}/orgs/{slug}/security/audit` | Organization owner or admin Bearer token; Server Admins may review by slug snapshot | List append-only audit events with `limit` (1–100), opaque `cursor`, `from`, `to`, `event_type`, `actor`, `target`, and `q` filters |
| POST | `/api/{api_version}/orgs/{slug}/security/audit/export` | Organization owner or admin Bearer token | Synchronously create a durable export using `{ "format": "json|csv|pdf", "from": "YYYY-MM-DD or RFC3339", "to": "YYYY-MM-DD or RFC3339", "event_type": "…", "actor": "…", "target": "…", "q": "…" }`; date and other filter fields are optional; returns `201` with export ID, SHA-256, and download URL; maximum 10000 events and 8 MiB |
| GET | `/api/{api_version}/orgs/{slug}/security/audit/export/{export_id}` | Organization owner or admin Bearer token | Download a previously created org-scoped export with integrity checked against its SHA-256; JSON, CSV, or PDF content type follows the requested format |
| GET | `/api/{api_version}/orgs/{slug}/security/audit/retention` | Organization owner or admin Bearer token; Server Admins may review by slug snapshot | Read the per-org retention period, default 730 days and minimum 90 days |
| PATCH | `/api/{api_version}/orgs/{slug}/security/audit/retention` | Organization owner Bearer token | Set `{ "retention_days": 90..36500 }`; daily security cleanup removes older audit rows and their stored export artifacts |
| GET | `/api/{api_version}/orgs/{slug}/security/sessions` | Organization owner or admin Bearer token | Paginated list with short opaque session IDs, user IDs, usernames, creation/last-seen timestamps, IP addresses, user agents, and pagination metadata |
| DELETE | `/api/{api_version}/orgs/{slug}/security/sessions/{session_id}` | Organization owner or admin Bearer token | End one member session; org admins cannot end an owner's session |
| GET | `/api/{api_version}/orgs/{slug}/settings` | Organization owner, admin, member, or scoped organization token | Read general settings, member defaults/count, and the caller's permissions |
| PATCH | `/api/{api_version}/orgs/{slug}/settings` | Organization owner, admin, or scoped organization token | Update the organization name, description, website, location, visibility, member default role, and 2FA requirement |
| GET | `/api/{api_version}/orgs/{slug}/members` | Public | List public profiles for a public organization; members of private organizations see all members and visibility-filtered profile fields |
| POST | `/api/{api_version}/orgs/{slug}/members` | Organization owner, admin, or scoped organization token | Add an existing active regular user by numeric `user_id`; admins may add only members, while owners may also add admins |
| GET, PATCH, DELETE | `/api/{api_version}/orgs/{slug}/members/{member_id}` | Organization member for reads; owner/admin for changes | Read a visibility-filtered profile, change a member role, or remove a member. The owner cannot be demoted or removed; only the owner can grant admin |
| GET, POST | `/api/{api_version}/orgs/{slug}/invites` | Organization owner, admin, or scoped organization token | List pending invitations or send a verified-email invitation; an owner may invite admins, while an org admin may invite members only |
| DELETE | `/api/{api_version}/orgs/{slug}/invites/{invite_id}` | Organization owner, admin, or scoped organization token | Revoke a pending invitation |

Server Admin organization moderation is separate from organization membership management. List responses contain aggregate member counts and never include member email addresses or private profiles.

Regular-user moderation actions require a Server Admin Bearer token:

| Method | Endpoint | Request | Behavior |
|--------|----------|---------|----------|
| POST | `/api/{api_version}/server/{admin_path}/moderation/users/{id}/password-reset` | `{ "reason": "10 to 500 characters" }` | Send the single-use, one-hour-by-default password reset link to the verified account email; returns `202` with `{ "sent": true }`; returns `409 EMAIL_NOT_VERIFIED` when the account email is unverified; audits `user.password_reset_sent` |
| POST | `/api/{api_version}/server/{admin_path}/moderation/users/{id}/2fa/disable` | `{ "confirm": true, "username": "exact username", "reason": "verification channel and ticket/reference" }` | After manual identity verification, remove TOTP and recovery keys, retain passkeys, revoke all user sessions, notify the verified account email, and audit `user.mfa_disabled`; returns current passkey count and MFA state, or `409 MFA_NOT_ENABLED` |

| Method | Endpoint | Access | Behavior |
|--------|----------|--------|----------|
| GET | `/api/{api_version}/server/{admin_path}/moderation/orgs?cursor={cursor}&limit=50&status={status}&q={prefix}` | Server Admin Bearer token | List organizations with opaque cursor pagination; `limit` is 1–100 and `status` is `active`, `disabled`, or `deleted` |
| GET | `/api/{api_version}/server/{admin_path}/moderation/orgs/{slug}` | Server Admin Bearer token | Read organization metadata, owner ID, update time, and aggregate member count |
| POST | `/api/{api_version}/server/{admin_path}/moderation/orgs/{slug}/disable` | Server Admin Bearer token | Disable member access and writes; idempotent |
| POST | `/api/{api_version}/server/{admin_path}/moderation/orgs/{slug}/enable` | Server Admin Bearer token | Re-enable a disabled organization; idempotent |
| DELETE | `/api/{api_version}/server/{admin_path}/moderation/orgs/{slug}` | Server Admin Bearer token | Schedule permanent removal with `{ "confirm": true, "reason": "10 to 500 characters" }`; returns `202` and a purge time 30 days later while preserving audit snapshots |

| GET, POST | `/api/{api_version}/orgs/{slug}/mail/domains` | Organization member or operator Bearer token | List mail domains with `page` (default 1), `limit` (1–100, default 50), `sort` (`id` or `domain`), and `order` (`asc` or `desc`), or create one for the organization in the path; the path supplies the tenant scope |
| GET, PUT, DELETE | `/api/{api_version}/orgs/{slug}/mail/domains/{id}` | Organization member or operator Bearer token | Read, update, or delete one mail domain in the organization; conflicting dependencies prevent deletion |
| GET, POST | `/api/{api_version}/users/aliases` | User Bearer token | List caller-owned privacy aliases or create one with `label` and a verified `relay_domain_id`; creation returns the generated address |
| GET, PATCH, DELETE | `/api/{api_version}/users/aliases/{id}` | User Bearer token | Read, relabel, enable/disable, or delete a caller-owned privacy alias |
| POST | `/api/{api_version}/mail/send` | User or organization Bearer token with `mail:send` scope | Submit one message with `from`, `to`, `subject`, and `text` or `html`; optional `Idempotency-Key` prevents duplicate submission; success follows encrypted native-queue and acceptance-event commit |
| GET | `/api/{api_version}/mail/messages/{id}` | Message-owning user or organization token | Read message state and envelope metadata; the response never includes message content |
| GET | `/api/{api_version}/mail/messages/{id}/events` | Message-owning user or organization token | Read accepted, delivered, deferred, bounced, rejected, or complaint events with envelope sender and recipient, response, byte count, and timestamp; message content is excluded |
| POST | `/api/{api_version}/mail/messages/{id}/complaints` | Message-owning user or organization token with `mail:send` scope | Report a complaint for the message's recipient; the complaint is idempotent and suppresses future sends to that recipient within the Organization |
| GET, POST | `/api/{api_version}/orgs/{slug}/mail/webhooks` | Organization Bearer token | List or create HTTPS event destinations with `url` and `event_types`; creation returns the signing secret once |
| GET, PATCH, DELETE | `/api/{api_version}/orgs/{slug}/mail/webhooks/{id}` | Organization Bearer token | Read, update, delete, or rotate an organization-owned webhook signing secret; rotation returns the new secret once |

### Transactional mail contract

`POST /api/{api_version}/mail/send` accepts one message with a sender, one
recipient, a subject, and either a text or HTML body. The combined message body
is limited to 1 MiB. The token must have the `mail:send` capability, and its
Organization must have the sender domain enabled. An optional
`Idempotency-Key` makes an identical retry return the original message; using
the same key for different content returns a conflict. Postelyra encrypts and
stores the complete message in `mail_native_queue`; queue insertion, the
message's `queued` state, and its `accepted` event commit in one transaction.
Success returns an opaque message ID only after that commit. A queue or
encryption failure records `rejected`. The native delivery worker claims
recipients independently, sends over SMTP to recipient MX hosts, and records
delivered, deferred, or bounced outcomes. Transient failures use bounded retry
delays; permanent recipient failures are recorded as bounces. Agent ingress
uses a server-owned DSN handoff for permanent recipient failures, with loop
and null-sender suppression.

Message status, event history, and complaint reports are restricted to the
submitting token's scope. A complaint request uses an empty JSON object; the
message record supplies the recipient, so callers cannot report another
recipient. Repeated complaint reports create one complaint event and one
webhook delivery per subscribed destination. Permanent bounces and complaints
suppress subsequent sends to that recipient within the Organization.

Delivery webhooks POST JSON containing `event_id`, `message_id`, `type`,
`recipient`, optional `response`, and `occurred_at` in RFC 3339 UTC. The
`X-Postelyra-Event` header carries the event type,
`X-Postelyra-Delivery` carries the stable event ID, and
`X-Postelyra-Signature` carries `sha256=` plus the lowercase hexadecimal
HMAC-SHA-256 of `event_id + "." + exact_request_body`, keyed by the one-time
displayed signing secret. Subscribers should verify the signature in constant
time and deduplicate using the delivery ID. Any 2xx response completes the
delivery. Network errors, destination rejection, redirects, and non-2xx
responses retry with exponential backoff for at most ten attempts within less
than 24 hours; redirects are never followed. Webhook payloads contain delivery
metadata, never message bodies.
| GET, POST | `/api/{api_version}/orgs/{slug}/aliases` | Organization member or operator Bearer token | List aliases with `page` (default 1) and `limit` (1–100, default 50), or create an alias; list responses include `page`, `limit`, `total`, and `pages` |
| GET, PUT, DELETE | `/api/{api_version}/orgs/{slug}/aliases/{id}` | Organization member or operator Bearer token | Read, update, or delete one alias; writes require an appropriate token scope |
| GET, POST | `/api/{api_version}/orgs/{slug}/mailboxes` | Organization member or operator Bearer token | List mailboxes with `page` (default 1) and `limit` (1–250, default 250), or create a mailbox; responses return credential-free mailbox fields |
| GET, PUT, DELETE | `/api/{api_version}/orgs/{slug}/mailboxes/{id}` | Organization member or operator Bearer token | Read, update, or delete one mailbox; create and update responses never include password material |
| POST | `/api/{api_version}/mail/users` | Admin, user, or organization Bearer token with write scope | Create a mailbox account |
| GET | `/api/{api_version}/mail/users/{id}?org_id={id}` | Admin, user, or organization Bearer token | Read safe metadata for one mailbox |
| PUT | `/api/{api_version}/mail/users/{id}` | Admin, user, or organization Bearer token with write scope | Update mailbox metadata and optionally its password |
| DELETE | `/api/{api_version}/mail/users/{id}?org_id={id}` | Admin, user, or organization Bearer token with global scope | Delete a mailbox |
| GET | `/api/{api_version}/mail/aliases?org_id={id}&domain_id={id}` | Admin, user, or organization Bearer token | List aliases in the authorized organization and optional domain with `page` (default 1) and `limit` (1–100, default 50); pagination metadata is included |
| POST | `/api/{api_version}/mail/aliases` | Admin, user, or organization Bearer token with `read-write` or `global` scope | Create an alias |
| GET, PUT | `/api/{api_version}/mail/aliases/{id}` | Admin, user, or organization Bearer token with `read` or `read-write` scope | Read or update one alias |
| DELETE | `/api/{api_version}/mail/aliases/{id}?org_id={id}` | Admin, user, or organization Bearer token with `global` scope | Delete an alias |
| GET, POST | `/api/{api_version}/mail/forwards` | Admin, user, or organization Bearer token | List forwarding rules with `page` (default 1), `limit` (1–100, default 50), `sort` (`id` or `source`), and `order` (`asc` or `desc`), or create a rule with `org_id`, `mailbox_id`, `destinations`, `keep_local`, and `enabled`; list responses include `page`, `limit`, `total`, and `pages` |
| PUT | `/api/{api_version}/mail/forwards/{id}` | Admin, user, or organization Bearer token with write scope | Update a rule using the same fields |
| DELETE | `/api/{api_version}/mail/forwards/{id}?org_id={id}` | Admin, user, or organization Bearer token with write scope | Delete an organization-scoped forwarding rule |
| GET, POST | `/api/{api_version}/mail/transports` | Server Admin Bearer token | List transport rules or create one with `domain`, `transport`, `next_hop`, optional username/password, and active state; passwords are encrypted at rest and never returned |
| PUT | `/api/{api_version}/mail/transports/{id}` | Server Admin Bearer token | Update a rule; omitting `password` preserves the saved credential, while `clear_password: true` removes it |
| DELETE | `/api/{api_version}/mail/transports/{id}` | Server Admin Bearer token | Delete a transport rule |
| GET | `/api/{api_version}/mail/queue` | Server Admin Bearer token | List native durable queue metadata with `limit`, `offset`, and optional `q` search; message contents are never returned |
| POST | `/api/{api_version}/mail/queue/flushes` | Server Admin Bearer token | Make unheld, deferred native queue messages eligible for immediate delivery; the action is recorded in the audit log and transactional queue history |
| PATCH | `/api/{api_version}/mail/queue/{id}` | Server Admin Bearer token | Hold or release a queue item using `{"held":true}` or `{"held":false}` |
| DELETE | `/api/{api_version}/mail/queue/{id}` | Server Admin Bearer token | Delete one queue item; the action is recorded in the audit log |
| POST | `/api/{api_version}/mail/queue/{id}/retries` | Server Admin Bearer token | Retry one queue item; the action is recorded in the audit log |
| GET | `/api/{api_version}/mail/stats?period={period}` | Server Admin Bearer token | Return `sent_count`, `received_count`, `delivered_count`, `rejected_count`, `bounced_count`, `deferred_count`, `spam_count`, `virus_count`, and `total_size_bytes` from hourly statistics, plus live `queue_size`; accepts `24h`, `7d`, or `30d`, default `24h` |
| GET | `/api/{api_version}/mail/stats/spam?period={period}` | Server Admin Bearer token | Return `spam_count` and `virus_count` from hourly statistics for `24h`, `7d`, or `30d`; default period is `24h` |
| GET, PUT | `/api/{api_version}/server/{admin_path}/mail/aliases` | Server Admin Bearer token | Read or replace application-owned system aliases; `postmaster` must remain enabled, and alias expansion does not create operating-system accounts |
| POST | `/api/{api_version}/server/{admin_path}/mail/migrations/procmail/preview` | Server Admin Bearer token | Accept `{"source":"..."}` with at most 1 MiB of Procmail source; return `can_apply`, a Sieve script only when every recipe is representable, line-numbered unsupported findings, and line-numbered warnings for ignored settings or character classes. The operation never executes, saves, or activates source |
| GET | `/api/{api_version}/server/{admin_path}/mail/reports` | Server Admin Bearer token | List stored daily aggregate totals without message bodies |
| GET | `/api/{api_version}/server/{admin_path}/mail/reports/{date}` | Server Admin Bearer token | Read stored daily aggregate totals for a `YYYY-MM-DD` report date in the configured scheduler timezone |
| GET, PUT | `/api/{api_version}/server/{admin_path}/mail/reports/settings` | Server Admin Bearer token | Read or save the daily report schedule and recipients; reports aggregate the prior local day and pending deliveries retry on later scheduler runs |
| POST | `/api/{api_version}/server/{admin_path}/mail/diagnostics` | Server Admin Bearer token | Run bounded MX and address DNS lookups for a syntactically valid mail domain and return a diagnostic ID |
| GET | `/api/{api_version}/server/{admin_path}/mail/diagnostics/{id}` | Server Admin Bearer token | Read the redacted DNS result while it remains within its 24-hour retention window |
| GET | `/api/{api_version}/mail/services` | Server Admin Bearer token | Return detected mail service state, enabled state, version, and uptime |
| PATCH | `/api/{api_version}/mail/services/{name}` | Server Admin Bearer token | Set `running` or `enabled` to a boolean, or set `reload` to `true`; only supported installed services may be controlled, and control requires operating-system privileges |
| GET | `/api/{api_version}/mail/logs` | Server Admin Bearer token | Read mail delivery log envelope metadata with optional `q` search, `limit` (default 50, max 100), and `offset`; message contents are never returned |
| GET | `/api/{api_version}/users/domains` | User Bearer token | List the caller's custom panel domains |
| POST | `/api/{api_version}/users/domains` | User Bearer token with write scope | Enroll a custom panel domain and return its TXT verification instructions |
| GET | `/api/{api_version}/users/domains/{domain}` | User Bearer token | Read the caller's domain state |
| DELETE | `/api/{api_version}/users/domains/{domain}` | User Bearer token with write scope | Remove the caller's domain enrollment |
| GET | `/api/{api_version}/users/domains/{domain}/dns` | User Bearer token | Read TXT verification instructions |
| GET | `/api/{api_version}/users/domains/{domain}/ssl` | User Bearer token | Read certificate status and expiry |
| POST | `/api/{api_version}/users/domains/{domain}/ssl` | User Bearer token with write scope | Request or renew the domain certificate |
| POST | `/api/{api_version}/users/domains/{domain}/ssl/renew` | User Bearer token with write scope | Request certificate renewal |
| POST | `/api/{api_version}/users/domains/{domain}/verify` | User Bearer token with write scope | Check the ownership TXT record |
| GET | `/api/{api_version}/orgs/{slug}/domains` | Organization owner or admin Bearer token | List domains owned by the organization |
| POST | `/api/{api_version}/orgs/{slug}/domains` | Organization owner or admin Bearer token with write scope | Enroll an organization custom panel domain |
| GET | `/api/{api_version}/orgs/{slug}/domains/{domain}` | Organization owner or admin Bearer token | Read organization domain state |
| DELETE | `/api/{api_version}/orgs/{slug}/domains/{domain}` | Organization owner or admin Bearer token with write scope | Remove the organization's domain enrollment |
| GET | `/api/{api_version}/orgs/{slug}/domains/{domain}/dns` | Organization owner or admin Bearer token | Read TXT verification instructions |
| GET | `/api/{api_version}/orgs/{slug}/domains/{domain}/ssl` | Organization owner or admin Bearer token | Read certificate status and expiry |
| POST | `/api/{api_version}/orgs/{slug}/domains/{domain}/ssl` | Organization owner or admin Bearer token with write scope | Request or renew the domain certificate |
| POST | `/api/{api_version}/orgs/{slug}/domains/{domain}/ssl/renew` | Organization owner or admin Bearer token with write scope | Request certificate renewal |
| POST | `/api/{api_version}/orgs/{slug}/domains/{domain}/verify` | Organization owner or admin Bearer token with write scope | Check the ownership TXT record |
| GET | `/api/{api_version}/server/{admin_path}/domains?page={page}&per_page={count}` | Admin Bearer token | List custom panel domains, with pagination (maximum 100 per page) |
| GET | `/api/{api_version}/server/{admin_path}/domains/{domain}` | Admin Bearer token | Read domain state |
| DELETE | `/api/{api_version}/server/{admin_path}/domains/{domain}` | Admin Bearer token with write scope | Force-delete a domain enrollment |
| POST | `/api/{api_version}/server/{admin_path}/domains/{domain}/suspend` | Admin Bearer token with write scope | Suspend a domain with a required reason |
| POST | `/api/{api_version}/server/{admin_path}/domains/{domain}/unsuspend` | Admin Bearer token with write scope | Restore a verified domain when required SSL is active |
| POST | `/api/{api_version}/server/{admin_path}/domains/{domain}/ssl/renew` | Admin Bearer token with write scope | Force certificate renewal for any verified domain |

`/server/healthz` is the canonical public health page and negotiates HTML, human-readable text, or JSON. `/api/healthz` is the unversioned machine-readable alias; API health returns JSON by default and ordered dotted-key text for `Accept: text/plain`. `/healthz` is mounted only when `server.healthz.root.enabled` is true and uses the same handler as `/server/healthz`. Health status is one of `healthy`, `degraded`, `restart_required`, `unhealthy`, `maintenance`, or `shutting_down`; unhealthy, maintenance, and shutting-down responses use HTTP 503, while the other states use HTTP 200. Public health includes version/build/runtime information, cluster and feature state, component checks, and aggregate request counts. Health probes and `/server/metrics` are excluded from the persisted request totals; the active-connection count includes the health request itself. Setup verification accepts a URL-encoded `token` field and does not complete setup; the browser setup wizard submits completion to its native server-rendered POST route.

The JSON health response includes `public_ips.ipv4`, `public_ips.ipv6`, and `public_ips.last_checked`. IPv4 is discovered through an external address lookup and IPv6 from an active interface with a global unicast address. Discovery runs at startup and every 12 hours; either address is omitted when unavailable.

`features.geoip` is always the string `"active"`; GeoIP dataset availability is reported by the corresponding `checks.geoip_*` entries. Database, cache, disk, and scheduler checks are refreshed by the scheduler every 30 seconds, and the health request returns that cached snapshot without running database probes.

## External provider administration

The Server Admin provider-management API is available at
`/api/{api_version}/server/{admin_path}/security/auth/{oidc,ldap,saml}/providers`.
All operations require an operator Bearer token and are intentionally omitted
from the public OpenAPI document. Each provider family supports `GET` and `POST` on the
collection, `GET`, `PATCH`, and `DELETE` on `/{provider}`, and `POST` on
`/{provider}/test`. Provider secrets are write-only and never appear in
responses. LDAP tests accept a sample `username`. These routes configure and test providers. Enabled OIDC providers also support browser sign-in at `/server/auth/oidc/{provider}` with a callback at `/server/auth/oidc/{provider}/callback`; first-time auto-registered identities must confirm a username at `/server/auth/external/username`. LDAP providers can be listed at `/api/{api_version}/server/auth/ldap`, and credentials can be submitted to `/api/{api_version}/server/auth/ldap/{provider}`. SAML providers are listed at `/api/{api_version}/server/auth/saml`; browser sign-in starts at `/server/auth/saml/{provider}`, posts to `/server/auth/saml/{provider}/acs`, and publishes SP metadata at `/server/auth/saml/{provider}/metadata`. Native OIDC clients start with `GET /api/{api_version}/server/auth/oidc/{provider}` and poll `POST /api/{api_version}/server/auth/oidc/{provider}/callback`; native SAML clients start with `GET /api/{api_version}/server/auth/saml/{provider}` and poll `POST /api/{api_version}/server/auth/saml/{provider}/exchange`. Both return `202` while browser sign-in is pending and `200` with a session token or 2FA challenge when complete. Browser SAML logout starts at `/server/auth/saml/{provider}/slo` and returns through `/server/auth/saml/{provider}/slo/callback`; signed IdP-initiated logout requests are handled at the callback. `POST /api/{api_version}/server/auth/saml/{provider}/slo` revokes the current token and returns `{ "redirect_url" }` for the client to open in a browser. Public OpenAPI omits external-auth operations while their provider family is disabled and marks mounted operations with the matching provider-enabled condition.

Admin profile routes accept only `Authorization: Bearer {token}` and only allow the matching admin username owned by that token. Cookie sessions and CSRF headers are not API credentials. Admin API tokens are SHA-256 hashed at rest and are displayed only when first issued or regenerated.

Alias requests also accept only Bearer tokens. User tokens must provide an `org_id` they belong to; organization tokens are bound to their own organization, and administrators can select any organization. Alias sources must belong to the selected domain, while destinations may be local or external email addresses. `read` tokens can only list aliases, `read-write` tokens can create and update, and `global` tokens can delete. Credentials and password hashes are never returned.

Example:

```sh
curl -H 'Accept: application/json' http://localhost:64580/api/{api_version}/server/healthz
```

Custom-domain endpoints are available when the application database is configured; the legacy `server.features.custom_domains.enabled` value does not gate them. Certificates use encrypted database-backed storage. HTTP-01 uses an HTTP listener and TLS-ALPN-01 uses a TLS listener. Wildcards require DNS-01. POST `{"challenge":"auto"}` to issue with automatic HTTP/TLS challenge selection. For DNS-01, provide `{"challenge":"dns-01","provider":"cloudflare","credentials":{"CF_DNS_API_TOKEN":"..."}}`; provider credentials are encrypted before storage and omitted from responses. Explicit `http-01` or `tls-alpn-01` requests must match the server's configured challenge. The request accepts only the documented fields and is size-limited.

The panel SSL GET returns writable settings plus read-only certificate source, expiry, last attempt time, and sanitized error code. PATCH accepts only writable settings, including `enabled`, `letsencrypt.enabled`, `letsencrypt.email`, `letsencrypt.challenge`, `letsencrypt.dns_provider`, and `letsencrypt.domains`; omitted fields stay unchanged. It does not accept DNS credential values. Unknown, read-only, and secret fields return `400`; invalid domains, providers, or challenges return `422`. The server validates the merged configuration before an atomic save. A listener `enabled` change returns `202` with `restart_required: true`; other successful changes return `200` with `restart_required: false`.

Use `/ssl/dns-credentials` to inspect the configured provider and variable names/status or to write credentials. A write requires `current_password` and a `credentials` map. Omitted variable names remain unchanged, a `null` value removes one variable, and `clear: true` removes every credential. Values are limited to 4096 characters, and names must match `^[A-Z][A-Z0-9_]{0,63}$`; a missing provider or malformed name returns `422`. Saving validates the provider configuration without contacting DNS; warnings identify variable names only. Values are encrypted in `secrets.yml`, never returned or logged, and credential changes clear the validation timestamp.

The public security status page is `/server/security/report/{tracking_id}` and uses a daily-use token in its URL; there is intentionally no API mirror. The security overview and machine-readable `/.well-known/security.txt` expose the rotating one-shot contact ID. Security report bodies and researcher contact details are encrypted in storage.

Public discovery endpoints include `/api/autodiscover`, `/robots.txt`, `/sitemap.xml`, `/feed.xml` (Atom 1.0), and `/rss.xml` (RSS 2.0). The feeds return valid empty documents because this project has no public content resource. Supported `/.well-known/` resources are `security.txt`, `llms.txt`, and `pgp-key.asc` when the project key is active; unknown paths return 404.
# Compliance standards API

`GET /api/{api_version}/server/{admin_path}/compliance/standards` returns the
supported standards and enabled states. `PATCH` accepts exactly
`{"standard":"gdpr","enabled":true}` and atomically updates one standard.
Changes emit a `compliance.standard_enabled` or
`compliance.standard_disabled` audit event; idempotent updates emit none.

`GET /api/{api_version}/server/{admin_path}/compliance` returns the enabled
standards, assessed controls, deterministic scores, and findings. Product
controls without a runtime check are marked `not_assessed`; operator controls
are excluded from scores. `POST .../compliance/report` queues an immutable
snapshot and returns `202` with `report_id`; `GET .../compliance/report/{id}`
returns `202` while queued and `200` with the completed snapshot. Breach records
are created with `POST .../compliance/breaches` and updated with
`PATCH .../compliance/breaches/{breach_id}`. `GET .../compliance/audit` supports
`cursor`, `limit` (1–100), `event`, `after`, and `before` filters.

The privacy administration API is
`GET/PATCH /api/{api_version}/server/{admin_path}/privacy`. The web settings
API is `GET/PATCH /api/{api_version}/server/{admin_path}/web`, with nested
robots and security.txt settings plus read-only well-known metadata and preview routes. The
`/server/tracking.js` endpoint returns provider code only for an opted-in
visitor on a clearnet request; it returns `404` when tracking is disabled,
consent is absent, or the request uses Tor or I2P.

| Method | Path | Authentication | Purpose |
|---|---|---|---|
| GET/PATCH | `/api/{api_version}/server/{admin_path}/privacy` | Server Admin Bearer token | Read or update privacy and consent settings |
| GET/PATCH | `/api/{api_version}/server/{admin_path}/web` | Server Admin Bearer token | Read or update CORS and the root health alias |
| GET/PATCH | `/api/{api_version}/server/{admin_path}/web/robots` | Server Admin Bearer token | Read or update crawler allow/deny paths |
| GET | `/api/{api_version}/server/{admin_path}/web/robots/preview` | Server Admin Bearer token | Preview the generated robots.txt body |
| GET/PATCH | `/api/{api_version}/server/{admin_path}/web/security` | Server Admin Bearer token | Read or update security.txt contacts and expiry |
| GET | `/api/{api_version}/server/{admin_path}/web/security/preview` | Server Admin Bearer token | Preview the generated security.txt body |
| GET | `/api/{api_version}/server/{admin_path}/web/well-known` | Server Admin Bearer token | Read supported well-known entries and their status |
| GET | `/api/{api_version}/server/{admin_path}/web/well-known/preview/{name}` | Server Admin Bearer token | Preview a supported well-known resource |
| GET/PATCH | `/api/{api_version}/server/{admin_path}/compliance/standards` | Server Admin Bearer token | Read or update one standard's enabled state |
| GET | `/api/{api_version}/server/{admin_path}/compliance` | Server Admin Bearer token | Read control assessments, scores, and findings |
| POST | `/api/{api_version}/server/{admin_path}/compliance/report` | Server Admin Bearer token | Queue an immutable assessment snapshot |
| GET | `/api/{api_version}/server/{admin_path}/compliance/report/{report_id}` | Server Admin Bearer token | Read report status or completed snapshot |
| POST/PATCH | `/api/{api_version}/server/{admin_path}/compliance/breaches[/{breach_id}]` | Server Admin Bearer token | Create a breach or update its status and containment |
| GET | `/api/{api_version}/server/{admin_path}/compliance/audit` | Server Admin Bearer token | Read compliance audit events using cursor and time/event filters |

## Regular-user privacy API

These routes require the authenticated regular-user token and are always scoped
to that account. Fresh identity verification is a separate
`POST /api/{api_version}/users/reauthenticate` call with the current password
and, when enrolled, a TOTP code, recovery key, or passkey assertion. The proof
is bound to the exact session or token and can be consumed once by an export,
deletion, or cancellation request. Passkey clients first obtain a five-minute
challenge from `/api/{api_version}/users/reauthenticate/passkey/challenge`.

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/{api_version}/users/data/export` | Queue the caller's export and return `202` with its request ID and status URL |
| GET | `/api/{api_version}/users/data/requests/{request_id}` | Read the caller's request state |
| GET | `/api/{api_version}/users/data/export/{export_id}` | Download the caller's ready export |
| POST | `/api/{api_version}/users/data/delete` | Queue deletion after `{"confirm":true}` and return `202`; organization owners receive `409 ORG_OWNERSHIP_TRANSFER_REQUIRED` |
| POST | `/api/{api_version}/users/data/delete/{request_id}/cancel` | Cancel a queued deletion with fresh identity proof |
| GET | `/api/{api_version}/users/consents` | Read current consent values and append-only history |
| PATCH | `/api/{api_version}/users/consents` | Append `preferences` and/or `analytics` boolean choices; `essential` and unknown fields are rejected |
| POST | `/api/{api_version}/users/consents/import` | Import the current percent-encoded compact cookie snapshot using `cookie_consent` |

Requests move through `queued`, `processing`, then `ready` or `failed` for an
export; deletion ends in `completed`, `cancelled`, or `failed`. Repeated active
requests of the same kind return the existing request. Exports use JSON format
1, are encrypted at rest, and expire seven days after readiness. A deletion
request returns its random status capability only once; only its SHA-256 hash
is stored. Account data removal is transactional, while request metadata is
anonymized and retained for 30 days after its terminal state.


## Server Admin content management

All routes below require an operator bearer token. Markdown page updates are stored in YAML and take effect on subsequent public page requests. Preview routes return sanitized rendered HTML without saving. Custom footer HTML adds a sanitized block above the built-in application footer; empty or whitespace-only content omits the custom block and leaves the built-in footer.

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/{api_version}/server/{admin_path}/announcements` | Read announcement settings |
| PATCH | `/api/{api_version}/server/{admin_path}/announcements` | Replace announcement settings after validation |
| GET | `/api/{api_version}/server/{admin_path}/footer` | Read custom footer HTML and its sanitized preview |
| PATCH | `/api/{api_version}/server/{admin_path}/footer` | Save or reset custom footer HTML |
| GET | `/api/{api_version}/server/{admin_path}/pages` | Read all public content page settings |
| GET, PATCH | `/api/{api_version}/server/{admin_path}/pages/{page}` | Read or update about, privacy, contact, help, or terms settings |
| DELETE | `/api/{api_version}/server/{admin_path}/pages/{page}` | Reset an overridable Markdown page to its built-in content |
| POST | `/api/{api_version}/server/{admin_path}/pages/{page}/preview` | Render sanitized Markdown without saving it |
| GET, POST | `/api/{api_version}/server/{admin_path}/roles` | List or create regular-user roles |
| GET, PATCH, DELETE | `/api/{api_version}/server/{admin_path}/roles/{id}` | Read, update, or delete a custom role; delete requires a replacement role ID |

## Organization trusted relay IPs

Organization owners and admins manage outbound relay source IPs using a
verified mail domain whose A or AAAA records resolve to the exact IP. A
duplicate Organization/IP pair conflicts; deleting the entry revokes that
trusted source.

| Method | Path | Purpose |
|---|---|---|
| GET, POST | `/api/{api_version}/orgs/{slug}/mail/relay-ips` | List trusted relay addresses or register an IP with a verified mail-domain ID. |
| GET, DELETE | `/api/{api_version}/orgs/{slug}/mail/relay-ips/{id}` | Read or revoke one Organization-owned relay address. |

## Organization mail-domain ownership verification

Organization owners and admins can issue a short-lived DNS ownership
challenge for an enabled Organization mail domain. The API returns the
plaintext token only in the challenge issuance response; the database stores
its SHA-256 hash. A successful check consumes the challenge and clears its
hash and expiry. Rotating the challenge replaces the previous one.

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/{api_version}/orgs/{slug}/mail/domains/{id}/verification` | Issue or rotate a 24-hour TXT challenge; returns `domain`, `verification_status`, `expires_at`, and `dns_instructions` (`type: TXT`, `name: _verify.{domain}`, and one-time `value`). |
| POST | `/api/{api_version}/orgs/{slug}/mail/domains/{id}/verify` | Resolve the TXT record and verify ownership; returns verification status and `verified_at`. |

The verify request has no body. A missing, expired, or mismatched TXT record
returns `422 TXT_RECORD_MISSING`; DNS lookup failures return `503`. Only a
verified, enabled mail domain can authorize a trusted relay IP, and its A/AAAA
records must resolve to the exact IP being registered. Organization Agent
domain assignments are likewise restricted to verified domains.

## Managed mail-ingress Agent API contract

IDEA.md declares Admin, user, and Organization scoped Agent APIs for pending
enrollment, agent registration, heartbeat, bounded health reports, token
rotation/revocation, and signed policy polling. The route families are
`/api/{api_version}/server/{admin_path}/agents`,
`/api/{api_version}/users/agents`, and
`/api/{api_version}/orgs/{slug}/agents`. Agent credentials are Bearer tokens
scoped to the owning account; enrollment and rotation disclose a token once.
An Agent must read the token from a mode-restricted token file or standard
input. The token must never be placed in command-line arguments, URLs, logs,
or reports.

The native Agent accepts inbound SMTP mail for assigned verified
domains and forwards it to the active server/cluster for validation, scanning,
application header handling, signing, relay, and final delivery. It prepends
only the RFC-required `Received` trace field. It has `backup` and
`satellite` modes, with Satellite as the default. Backup accepts public SMTP
only for assigned domains; Satellite defaults to RFC1918 IPv4 and IPv6 ULA
sources, with explicit operator-configured trusted IP/CIDR exceptions. The
mode and trusted sources are configurable in `agent.yml`; after enrollment,
server WebUI settings take precedence and are applied through signed, typed
instructions that cannot carry shell commands or arbitrary code. The Agent
forwards to the active server using an Organization-verified source IP by
default, requiring an exact match with the assigned verified mail domain's
current A/AAAA records; an individually scoped SMTP credential over TLS is
required when the source IP cannot be verified. This SMTP credential is
separate from the Agent's control-plane Bearer token. The Agent
commits message and envelope data to its durable queue before SMTP `250` and
retains them until server/cluster acceptance or a server-owned permanent-
failure/DSN handoff. The server/cluster owns downstream delivery and DSNs.
Forwarding is at-least-once with stable Agent and queue IDs; server acceptance
is idempotent and acknowledged only after durable queue or DSN-job commit.
The Agent removes an entry only after that acknowledgement. It forwards
immediately after acceptance and on new-primary discovery; after transient
failure, the normal retry interval is no shorter than RFC 5321's 30-minute
guidance. Configurable bounded exponential backoff and jitter apply, and
accepted mail does not expire. Spool exhaustion rejects new SMTP mail before
`250`. Agent-to-server transport uses SMTP with verified trusted-IP or
per-Agent SMTP authentication. Cluster durability, fencing, promotion,
and failback remain implementation requirements. Deduplication
prevents another ingress record, processing job, or DSN job; it does not claim
exactly-once final SMTP delivery beyond the server queue. The currently mounted Postfix health and
`backup_mx_config` paths apply the mail mode and trusted-source settings through
the compatibility integration; the first-party native mail server remains an
unfinished migration item. Reports exclude message bodies, credentials, and
recipient addresses. `make build` and `make release` build Agent binaries for
all eight targets. The server does not build or download release assets at
runtime; operators, images, or packages provision validated assets under
`{data_dir}/agent/`. The scoped `PATCH /{name}` request accepts `name`, `tags`, and
`mail: { "mode": "backup|satellite", "trusted_sources": ["CIDR", ...] }`;
the server validates the mode and CIDRs, records the desired revision, and
delivers it as signed Agent policy.
`/api/autodiscover` includes `agent_versions` and `agent_min_version` for this
IDEA-enabled Agent. Each release entry contains `version` and `sha256`, keyed
by platform such as `linux-amd64`; the version map is empty until valid assets
are provisioned.

| Method | Path suffix under each scoped `/agents` base | Purpose |
|---|---|---|
| GET, POST | (collection) | List scoped Agents or create a pending mail-ingress Agent with `mail.mode` and `mail.trusted_sources`; creation returns a one-time token. |
| GET, PATCH, DELETE | `/{name}` | Read, update name/tags/mode/trusted sources, or remove an Agent and revoke its token. |
| POST | `/{name}/token` | Rotate the token and return it once. |
| GET | `/{name}/metrics` | Read health and current legacy Postfix reports. |
| POST | `/register`, `/heartbeat`, `/report` | Agent registration, liveness, and bounded health reporting. |
| GET | `/policy?after_seq={n}` | Poll signed instructions newer than the applied sequence. |
| GET | `/agent/binaries/{project_name}-agent-{os}-{arch}` | Fetch an authenticated, published Agent binary. |

The scope bases are `/api/{api_version}/server/{admin_path}/agents`,
`/api/{api_version}/users/agents`, and
`/api/{api_version}/orgs/{slug}/agents`. The current build serves binary
requests only for validated assets provisioned by the operator under
`{data_dir}/agent/`; it does not build or download Agent releases itself.
