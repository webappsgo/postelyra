# Integrations

Postelyra provides native SMTP ingress, authenticated submission, durable
encrypted message queues, and outbound MX delivery. During migration, the
Server Admin panel can also inspect and control compatible mail software,
including Postfix, Dovecot, filtering, scanning, and supporting services,
through the host's available service manager and operating-system privileges.

Applications can submit one transactional message at a time using a
`mail:send` token and an Organization-verified sender domain. The API stores
the complete message encrypted in the native database queue and commits its
acceptance event in the same transaction before returning success. A native
worker delivers queued recipients to their MX hosts and records delivered,
deferred, or bounced outcomes. Temporary failures retry with bounded delays.
Required delivery status notifications are queued with loop and null-sender
suppression. The legacy Postfix log reader remains for compatible service
operations; it does not deliver or update messages in the native queue.
Organization webhook endpoints use HTTPS and receive JSON
delivery metadata only. The body contains `event_id`, `message_id`, `type`,
`recipient`, optional `response`, and `occurred_at` in RFC 3339 UTC.
`X-Postelyra-Event` contains the event type, `X-Postelyra-Delivery` the stable
event ID, and `X-Postelyra-Signature` the lowercase hexadecimal HMAC-SHA-256
of `event_id + "." + exact_request_body`, prefixed by `sha256=`. Subscribers
should verify signatures in constant time and deduplicate by delivery ID. Any
2xx response completes delivery. Network errors, rejected destinations,
redirects, and non-2xx responses retry with exponential backoff for at most
ten attempts, scheduled within less than 24 hours. Redirects are not followed.
Delivery metadata and encrypted signing secrets are retained; message bodies
are not.

OIDC and SAML browser sign-in and LDAP browser/API sign-in are available for
enabled providers, including mapped user and Server Admin access and first-
login username confirmation. SAML supports SP-initiated browser sign-in,
public SP metadata, opt-in unsolicited IdP sign-in, and signed SP-initiated
and IdP-initiated single logout. Native clients can use the OIDC/SAML browser
bridges; API-mode SAML logout ends the local token immediately and returns an
IdP logout URL.

## Outbound SMTP relay trust

An Organization owner or admin first proves mail-domain ownership at
`/orgs/{slug}/mail/domains/{id}/verify`: issue the 24-hour challenge at
`/orgs/{slug}/mail/domains/{id}/verification`, publish the one-time token as
TXT at `_verify.{domain}`, then check it. The challenge is stored as a
SHA-256 hash, disclosed only when issued, and cleared after successful
verification; rotating it invalidates the previous value. A trusted relay IP
can be registered only through one of that Organization's verified mail
domains. The domain's current A or AAAA records must resolve to the exact IP
being authorized. Manage entries at
`/orgs/{slug}/mail/relay-ips` or through the relay-IP API documented in the
[API reference](api.md). This gives a fixed source IP permission to relay
outbound mail without SMTP credentials. SMTP authentication remains an
alternate for clients that cannot use a trusted source IP. Neither method
allows unauthenticated open relay, and Tor/I2P SMTP still requires an
authenticated Postelyra account. Organization mail-ingress Agent assignments
also use only that Organization's verified mail domains.

## Headless mail-ingress Agent

The Agent now starts a native SMTP ingress listener, durably encrypts accepted
messages in its local spool, and retries forwarding after transient failures.
The Agent forwards to the active server or cluster over SMTP. The server
authenticates the enrolled Agent either by a verified trusted source IP or by
per-Agent SMTP credentials over STARTTLS. Postfix remains available only
through the explicit legacy compatibility path.

The native Agent is a small, headless SMTP ingress and store-and-forward service,
controlled by the Postelyra server or cluster. It has no WebUI and targets
Linux, Darwin, Windows, and FreeBSD on amd64 and arm64. It accepts mail only
for assigned verified domains and forwards it to the active Postelyra
processing plane. It has two modes: `backup` and `satellite`, defaulting to
`satellite`. Backup accepts public SMTP delivery only for assigned verified
domains. Satellite accepts only RFC1918 IPv4 and IPv6 ULA sources by default;
operators may add explicit trusted IP addresses or CIDR ranges. Configure the
mode in `agent.yml` or through the server WebUI. After enrollment, signed
server/cluster desired state takes precedence over the local file.

The server/cluster validates Agent scope and recipients, durably accepts the
handoff, and processes downstream SMTP delivery. The Agent does not perform
content scanning; it adds only the RFC-required `Received` trace field and
otherwise preserves message content. Native spam and malware scanning are not
yet shipped.
It commits message and envelope data to its durable queue before returning
SMTP `250`. During a processing-plane outage it queues accepted mail and
forwards it after recovery, retaining it until the server/cluster accepts the
message or a server-owned permanent-failure/DSN handoff. The server/cluster
owns final delivery and DSN generation. Queue acknowledgement, retry,
and duplicate handling use at-least-once forwarding with stable Agent and
queue IDs. The server/cluster acknowledges only after durable acceptance into
its processing queue or after a permanent-failure disposition and DSN job are
durably committed. Duplicate submissions return the recorded disposition and
do not create another ingress record, queue job, or DSN job; this does not
claim exactly-once final SMTP delivery beyond the server queue.
Agents remove queue entries only after validating that acknowledgement; they
attempt forwarding immediately after acceptance and on new-primary discovery.
After transient failure, the normal retry interval is no shorter than RFC
5321's 30-minute guidance; `mail.retry_interval` defaults to `30m`,
`mail.retry_max_interval` defaults to `24h`, and `mail.retry_jitter_percent`
defaults to `20` (range 0–50). Bounded exponential backoff and positive jitter
apply, and accepted mail does not expire. Spool exhaustion rejects new mail
before SMTP `250`. Cluster durability,
fencing, promotion, split-brain prevention, and failback must be verified
before HA guarantees are claimed.

Enrollment is scoped to the operator or Organization, and Organization Agents
are restricted to that Organization's verified domains. The server delivers
signed, declarative settings through closed schemas; instructions cannot
contain shell commands or arbitrary code. Health reports contain service and
queue state, last successful forwarding, applied configuration revision, and
errors, without exposing message bodies or credentials. The Agent follows
AI.md server-cluster failover but does not join that cluster or share its
database or application secrets. The existing Postfix-only Backup MX path is
a migration compatibility implementation, not the native Agent contract.
Agent forwarding uses an Organization-verified source IP by default; the
verified mail domain's A/AAAA records must include the exact observed source
IP. When that cannot be verified, an individually scoped SMTP credential over
TLS is required. This SMTP authorization is separate from the Agent's
control-plane token and the Satellite inbound source allowlist.

## Procmail migration preview

Server Admins can preview recipe conversions at
`/server/{admin_path}/mail/migrations/procmail` or through the corresponding
versioned API preview endpoint. The current converter accepts recipes with no
lock file, no flag or the case-sensitive `D` flag, anchored literal header
matches, simple `.*literal` header-substring matches, and simple positive
alphanumeric character classes such as `.*[SPAM]` when the pattern is
otherwise anchored to a header. It also accepts ordered sequences of `.*`
wildcards and literal text in supported header patterns. Character classes
become a Sieve string list with the same literal matching semantics and a
warning because `[SPAM]` matches any one listed character rather than the word
`SPAM`. The importer accepts one literal redirect destination and the exact
`~` action target, which maps to the Sieve mailbox named `~`. Procmail's default
case-insensitive matching maps to Sieve's `i;ascii-casemap`; `D` maps to the
case-sensitive `i;octet` comparator. Static `MAILDIR`, `DEFAULT`, `JUNKDIR`,
and `VIRUSDIR` paths are resolved without shell expansion; `$DEFAULT` maps to
Sieve `keep`, and `$JUNKDIR` or `$VIRUSDIR` maps to `fileinto "Spam"` only
when it resolves to the configured Maildir's `.Junk/new` folder. Recognized
global settings are listed as not imported, while unsupported settings and
rules block all Sieve output. Pipes, shell commands, includes, dynamic
variables, arbitrary file targets, and other unsupported behavior require
manual review. Preview never executes, persists, or activates imported content;
the broader migration, dry-run, resumability, cutover, and rollback workflow
is unfinished.

## Privacy alias Postfix transport

To route an operator-owned relay domain into Postelyra, add a dedicated pipe
transport to Postfix `master.cf`:

```text
postelyra unix - n n - - pipe
  flags=Rq user=postelyra argv=/usr/local/bin/postelyra mailpipe receive ${recipient} ${sender} --config /etc/webappsgo/postelyra
```

Add only Postelyra-operated privacy relay domains to the existing
`transport_maps` source, with each domain mapped to `postelyra:`. Run
`postmap` when the source is a hash map, then reload Postfix. Preserve the
deployment's existing transport maps and service account settings. Do not map
tenant mailbox domains to this pipe. The receiver accepts enabled privacy
alias addresses and unexpired alias reply addresses only; unknown recipients
are rejected. Alias replies require the message `From` header and SMTP
envelope sender to match the linked mailbox, and the stored route fixes the
only permitted destination to the original sender. Forwarding preserves MIME
attachments, removes known tracking query parameters and remote tracking
pixels without fetching remote resources, and sets a private reply address.
Reply-route identifiers are random, expire after 30 days, and are stored only
as SHA-256 hashes. A reply is accepted only while the alias, mailbox, and
relay domain remain enabled, and only when both the SMTP envelope sender and
the message `From` address match the owner's mailbox. Postelyra rewrites the
outgoing sender to the privacy alias. Disabling or deleting the alias
invalidates its reply routes. Message bodies are not retained.

## API documentation and protocols

- `/server` permanently redirects to `/server/about`; `/server/dpo` is the public data-protection contact page. It displays `server.contact.dpo.name` when configured and uses `server.contact.dpo.email`, falling back to `server.contact.general.email`. If neither address is set, the page links to the security contact page instead. It always links to `/server/privacy`.
- `GET /api/{api_version}/server/dpo` returns `name`, `email`, and `privacy_url`. The DPO name and email are trimmed; email uses the same general-contact fallback and is an empty string when neither contact is configured. `privacy_url` is an absolute URL built from the request's resolved origin, or `null` if no valid origin can be built.
- Interactive OpenAPI explorer: `/server/docs/swagger`
- OpenAPI JSON: `/api/{api_version}/server/swagger`; `/api/swagger` is the direct current-version alias.
- GraphQL explorer: `/server/docs/graphql`
- Query-only GraphQL endpoint: `/api/{api_version}/server/graphql` (GET and POST); `/api/graphql` is its direct alias.
- The explorer pages use the bundled Swagger UI 5.17.14 and GraphiQL 0.17.5 assets from `/static/vendor/` (including pinned React 16.14.0 dependencies). They load same-origin CSS and scripts under the server's Content Security Policy, with no CDN dependency. The Swagger page includes a plain HTML operation list when scripts are unavailable; the GraphQL endpoint remains read-only.
- Public discovery and PWA files: `/robots.txt`, `/sitemap.xml`, `/feed.xml` (Atom 1.0), `/rss.xml` (RSS 2.0), `/manifest.json`, and `/sw.js`. The feeds are valid and empty because this project has no public content resource.
- Supported well-known resources are `/.well-known/security.txt`, `/.well-known/llms.txt`, and `/.well-known/pgp-key.asc` when a project key is active. An operator file under `{data_dir}/web/.well-known/` can override the supported text entries. Unknown `/.well-known/*` paths return 404 and never list directory contents.
- `/api/autodiscover` provides public API, CLI, and Agent update discovery. Agent fields are `agent_versions` (checksum-verified platform entries) and `agent_min_version`; versions are populated from operator-provisioned assets under `{data_dir}/agent/`.

GraphQL exposes `serverAbout` and `serverVersion`, plus generated typed query fields for eligible, versioned REST `GET` routes. Object and list results follow the OpenAPI response schemas; dynamic-key maps become ordered `{ key, value }` lists. Fields use the same route handlers, including their Bearer and tenant-ownership checks. The schema contains no JSON scalar and has no mutation root; write operations stay on REST.

OIDC and SAML provider metadata is configured by Server Admins. Enabled SAML providers publish SP metadata at `/server/auth/saml/{provider}/metadata`. OIDC and SAML API clients can use the browser bridges. SAML browser logout uses `/server/auth/saml/{provider}/slo` and returns through `/server/auth/saml/{provider}/slo/callback`; the API route `/api/{api_version}/server/auth/saml/{provider}/slo` returns a redirect URL for the system browser. Signed IdP logout requests terminate matching sessions at the callback.

Postelyra does not publish Apple Universal Link or Android Digital Asset Link
association files, and it has no WebFinger or other federation endpoints.
Native clients use the OIDC/SAML browser bridges described above.

Transactional mail events are POSTed as JSON. `X-Postelyra-Event` contains the event type, `X-Postelyra-Delivery` contains its stable event ID, and `X-Postelyra-Signature` contains `sha256=` plus the lowercase hexadecimal HMAC-SHA-256 of `event_id + "." + exact_request_body`. Any 2xx response completes a delivery. Postelyra does not follow redirects; transient network errors and non-2xx responses are retried with bounded backoff.

Mail-domain DNS guidance and external DNS updates require operator review. postelyra must not assume authority to modify a third-party DNS zone.
