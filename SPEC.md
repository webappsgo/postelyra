# SPEC.md — Project-Specific Requirements

`AI.md` is the source of truth for implementation requirements. This file records
project-specific decisions and the optional PARTS activated below; it does not
override AI.md requirements.

## Platform Targets

AI.md PART 1 requires eight OS/architecture targets for project binaries.
Postelyra's native server, CLI, and headless Agent build for all eight targets.
Legacy host-level integration with external mail services applies only on
Linux and FreeBSD and does not limit the native server's platform support.

| Binary | Supported OS | Supported architecture | Targets |
|---|---|---|---:|
| Server | Linux, Darwin, Windows, FreeBSD | amd64, arm64 | 8 |
| CLI | Linux, Darwin, Windows, FreeBSD | amd64, arm64 | 8 |
| Agent | Linux, Darwin, Windows, FreeBSD | amd64, arm64 | 8 |

Server and Agent targets:

```
linux/amd64
linux/arm64
darwin/amd64
darwin/arm64
windows/amd64
windows/arm64
freebsd/amd64
freebsd/arm64
```

CLI targets:

```
linux/amd64
linux/arm64
darwin/amd64
darwin/arm64
windows/amd64
windows/arm64
freebsd/amd64
freebsd/arm64
```

`make build` and `make release` build the server, CLI, and Agent for all eight
targets. Windows binaries use the `.exe` suffix. Server binary names are
`postelyra-{os}-{arch}`; CLI binary names are `postelyra-cli-{os}-{arch}`;
Agent binary names are `postelyra-agent-{os}-{arch}`. CI publishes release
artifacts; local release builds do not publish.

## Optional parts

- PART 34: REQUIRED
- PART 35: REQUIRED
- PART 36: REQUIRED

## Name-Based Reverse Proxy Route Persistence

Proxy routes are project-wide Server Admin configuration stored in `server.db`;
they are included in cluster configuration replication. Local SQLite
`server.db` is included in server backup/restore. When the standard database is
remote, its contents are excluded from Postelyra backups and rely on the
database provider's backup and restore, as required by AI.md's backup contract.
Each record has an opaque route ID, the custom-domain ID and exact hostname,
upstream URL, enabled state, creator identity, and creation/update timestamps.
The custom-domain ID references the authoritative `users.db` custom-domain
record logically; it is not a cross-database foreign key. The current
custom-domain manager remains the authority for ownership, verification,
suspension, deletion, and certificate state. A stale route record never makes
an unavailable domain routable.

The hostname is unique across routes and may identify only one active,
verified custom domain. The upstream URL uses HTTP or HTTPS, contains no user
information, query, fragment, or base path, and must resolve exclusively to
permitted private addresses whenever a connection is dialed. Route writes and
deletes are audited. Cluster replicas apply the same validated desired route
state; a node must not serve a route before it has an active certificate and
the authoritative domain remains active and verified.

## Transactional Mail Webhook Contract

Delivery webhook requests use HTTPS and POST a JSON object containing
`event_id`, `message_id`, `type`, `recipient`, optional `response`, and
`occurred_at` (RFC 3339 UTC). Requests include `X-Postelyra-Event`,
`X-Postelyra-Delivery`, and `X-Postelyra-Signature` headers. The signature is
`sha256=` followed by the lowercase hexadecimal HMAC-SHA-256 of
`event_id + "." + exact_request_body`, keyed by the one-time displayed webhook
secret. Subscribers compare signatures in constant time and deduplicate by
the stable delivery event ID.

Any 2xx response completes delivery. Network errors, rejected destinations,
redirects, and non-2xx responses retry with exponential backoff, at most ten
attempts; the schedule is bounded to less than 24 hours. Redirects are not
followed. Delivery metadata and the encrypted signing secret are retained;
message bodies are not.

## Transactional Mail Event Processing

The transactional submission API accepts one message at a time with a sender,
one recipient, subject, and text or HTML body, capped at 1 MiB. The caller must
use a tenant token with `mail:send`; the sender domain must be enabled for the
caller's Organization. Status and event reads require an authorized token and
are scoped to the submitting principal and Organization. An optional
`Idempotency-Key` makes a repeated identical request return the original
message; reusing the key with different content is a conflict. The native mail
server owns the submitted message in its durable processing queue until
delivery reaches a terminal outcome. Message content is never copied into
delivery-event, webhook, statistics, or report records.

The API returns an opaque message ID only after the native queue has durably
accepted the complete message and envelope. Its Message-ID includes that
identifier for correlation. Queue transitions write a durable, uniquely
identified event through the native event path; delivery events are not
reconstructed from Postfix logs or host log files. Repeated queue notifications
are idempotent by event ID. A queue acceptance records `accepted`; terminal and
retry transitions record `delivered`, `deferred`, `bounced`, or `rejected` as
appropriate. Event persistence must not cause duplicate delivery work or a
false success acknowledgement if durable queue acceptance fails. Event records
contain delivery metadata only. Permanent bounce and complaint events suppress
later sends to the same recipient within the Organization.

An Organization app can report a complaint for a message it owns with
`POST /api/{api_version}/mail/messages/{id}/complaints` using a `mail:send`
token and an empty JSON object. The message ID determines the recipient; the
caller cannot provide another recipient. Repeated reports create one complaint
event and one webhook delivery per subscribed destination.

## Native Mail Events, Graphs, and Daily Reports

The native queue and delivery pipeline is the authoritative source for mail
operational events. A durable queue transition and its event/outbox record must
survive a crash together, or recovery must deterministically recreate the
missing event before the transition is exposed as complete. Event IDs are
stable across retries and duplicate notifications are idempotent. Events
contain identifiers, envelope metadata, outcome, response, byte count, and
timestamps only; they never contain message bodies, credentials, or private
keys. Per-recipient attempts remain distinguishable so retries do not inflate
accepted-message counts or hide repeated delivery failures.

The graph and report rollups derive from these native events and bounded
service-health samples. They include inbound and outbound accepted counts,
delivered, deferred, bounced and rejected outcomes, spam and malware
dispositions, message bytes, queue-depth samples, and queue/delivery delay.
Counters are idempotent under event replay. Queue depth is sampled at a
documented interval so historical depth graphs do not imply that event counts
are instantaneous queue size. Rollups use explicit UTC bucket timestamps;
daily report boundaries use the configured server timezone and its daylight
saving rules. Source events, samples, and aggregates have bounded configurable
retention, and pruning older source data must not delete report history still
within its configured retention.

The default daily report covers the previous complete local calendar day,
persists one stable report per date, and is generated idempotently at 01:00 in
the configured server timezone. It includes the same delivery, queue, spam,
malware, and service-health totals shown in the WebUI. Delivery to the
`administrator` alias is queued durably and retried without generating a
second report. An administrator may change the schedule and recipients; the
default remains 01:00 and the `administrator` alias. Report history and
webhooks contain metadata only.

## Privacy Alias Reply Transport

Only verified, enabled Postelyra-operated relay domains receive native
privacy-alias routing. The native mail pipeline forwards mail addressed to an
enabled privacy alias to its owner and provides a reply address bound to that
alias and the inbound sender. Reply route identifiers are random, expire after
30 days, and are stored only as SHA-256 hashes. The route fixes the sole
allowed reply destination to the original sender.

A reply is accepted only while the alias, mailbox, and relay domain remain
enabled, and only when both the SMTP envelope sender and message `From`
address match the alias owner's mailbox. Postelyra rewrites the outgoing
message to show the privacy alias as sender and delivers only to the original
sender. Disabling or deleting the alias invalidates its reply routes. Forwarded
messages remove known tracking query parameters and remote tracking pixels
without fetching remote content; MIME attachments are preserved. Message
bodies are not retained.
