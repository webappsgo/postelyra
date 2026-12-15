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
message; reusing the key with different content is a conflict. The body is
passed to Postfix and is not retained.

A successful Postfix submission records an `accepted` event and returns an
opaque message ID. The generated Message-ID carries that identifier for queue
correlation. A scheduled worker reads Postfix cleanup and delivery lines from
`/var/log/mail.log` and `/var/log/maillog`, correlating the Postfix queue ID
with the generated Message-ID and the recipient. Postfix `sent`, `deferred`,
and `bounced` statuses map to `delivered`, `deferred`, and `bounced` events.
Repeated log lines are idempotent by SHA-256 event ID. The worker retains
in-memory file offsets, resumes after truncation, and on first read starts no
more than 1 MiB from the end of each log. A rejected local Postfix submission
records `rejected`. Event records contain delivery metadata only. Permanent
bounce and complaint events suppress later sends to the same recipient within
the Organization.

An Organization app can report a complaint for a message it owns with
`POST /api/{api_version}/mail/messages/{id}/complaints` using a `mail:send`
token and an empty JSON object. The message ID determines the recipient; the
caller cannot provide another recipient. Repeated reports create one complaint
event and one webhook delivery per subscribed destination.

## Privacy Alias Reply Transport

Only verified, enabled Postelyra-operated relay domains receive the dedicated
Postfix pipe transport described in `docs/integrations.md`. The pipe forwards
mail addressed to an enabled privacy alias to its owner and provides a reply
address bound to that alias and the inbound sender. Reply route identifiers
are random, expire after 30 days, and are stored only as SHA-256 hashes. The
route fixes the sole allowed reply destination to the original sender.

A reply is accepted only while the alias, mailbox, and relay domain remain
enabled, and only when both the SMTP envelope sender and message `From`
address match the alias owner's mailbox. Postelyra rewrites the outgoing
message to show the privacy alias as sender and delivers only to the original
sender. Disabling or deleting the alias invalidates its reply routes. Forwarded
messages remove known tracking query parameters and remote tracking pixels
without fetching remote content; MIME attachments are preserved. Message
bodies are not retained.
