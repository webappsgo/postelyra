# SPEC.md — Project-Specific Rule Overrides

> **Rule hierarchy:** SPEC.md > AI.md > global CLAUDE.md. Rules here win over AI.md.

## Platform Targets

**Override:** AI.md §PART 1 defines eight OS/architecture targets for project
binaries. Postelyra's server manages host mail services and runs only on Linux
and FreeBSD. The companion CLI runs on all eight AI.md targets.

| Binary | Supported OS | Supported architecture | Targets |
|---|---|---|---:|
| Server | Linux, FreeBSD | amd64, arm64 | 4 |
| CLI | Linux, Darwin, Windows, FreeBSD | amd64, arm64 | 8 |

Server targets:

```
linux/amd64
linux/arm64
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

`make build` and `make release` build the server for the four server targets
and the CLI for all eight targets. Windows CLI binaries use the `.exe` suffix.
Server binary names are `postelyra-{os}-{arch}`; CLI binary names are
`postelyra-cli-{os}-{arch}`. CI publishes release artifacts; local release
builds do not publish.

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
