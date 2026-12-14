# Integrations

Postelyra administers mail software installed on its host, including Postfix,
Dovecot, spam filtering, virus scanning, and supporting services. The Server
Admin panel can inspect and control detected services through the host's
available service manager, subject to operating-system privileges.

Applications can submit one transactional message at a time using a
`mail:send` token and an Organization-verified sender domain. Message bodies
are handed to Postfix and are not retained; status and event history contain
delivery metadata. A scheduled worker reads Postfix queue lifecycle lines from
`/var/log/mail.log` or `/var/log/maillog` and correlates them to submitted
messages using their generated Message-ID. Events cover acceptance, delivery,
deferral, bounce, rejection, and reported complaints. File offsets are kept
while the process is running; after restart or log truncation, the worker scans
at most the latest 1 MiB of each log. Stable event IDs make repeated lines safe
to process. Organization webhook endpoints use HTTPS, receive HMAC-SHA-256
signatures, and retry temporary delivery failures.

OIDC and SAML browser sign-in and LDAP browser/API sign-in are available for
enabled providers, including mapped user and Server Admin access and first-
login username confirmation. SAML supports SP-initiated browser sign-in,
public SP metadata, opt-in unsolicited IdP sign-in, and signed SP-initiated
and IdP-initiated single logout. Native clients can use the OIDC/SAML browser
bridges; API-mode SAML logout ends the local token immediately and returns an
IdP logout URL.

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
only permitted destination to the original sender. Forwarding preserves
attachments, removes known tracking query parameters and remote tracking
pixels without fetching remote resources, and sets a private reply address.

## API documentation and protocols

- Interactive OpenAPI explorer: `/server/docs/swagger`
- OpenAPI JSON: `/api/{api_version}/server/swagger`; `/api/swagger` is the direct current-version alias.
- GraphQL explorer: `/server/docs/graphql`
- Query-only GraphQL endpoint: `/api/{api_version}/server/graphql` (GET and POST); `/api/graphql` is its direct alias.
- Public discovery and PWA files: `/robots.txt`, `/sitemap.xml`, `/feed.xml` (Atom 1.0), `/rss.xml` (RSS 2.0), `/manifest.json`, and `/sw.js`. The feeds are valid and empty because this project has no public content resource.
- Supported well-known resources are `/.well-known/security.txt`, `/.well-known/llms.txt`, and `/.well-known/pgp-key.asc` when a project key is active. An operator file under `{data_dir}/web/.well-known/` can override the supported text entries. Unknown `/.well-known/*` paths return 404 and never list directory contents.
- `/api/autodiscover` provides public API and CLI update discovery. Agent discovery fields are omitted because IDEA.md does not activate the Agent feature.

GraphQL exposes `serverAbout` and `serverVersion`, plus generated typed query fields for eligible, versioned REST `GET` routes. Object and list results follow the OpenAPI response schemas; dynamic-key maps become ordered `{ key, value }` lists. Fields use the same route handlers, including their Bearer and tenant-ownership checks. The schema contains no JSON scalar and has no mutation root; write operations stay on REST.

OIDC and SAML provider metadata is configured by Server Admins. Enabled SAML providers publish SP metadata at `/server/auth/saml/{provider}/metadata`. OIDC and SAML API clients can use the browser bridges. SAML browser logout uses `/server/auth/saml/{provider}/slo` and returns through `/server/auth/saml/{provider}/slo/callback`; the API route `/api/{api_version}/server/auth/saml/{provider}/slo` returns a redirect URL for the system browser. Signed IdP logout requests terminate matching sessions at the callback.

Postelyra does not publish Apple Universal Link or Android Digital Asset Link
association files, and it has no WebFinger or other federation endpoints.
Native clients use the OIDC/SAML browser bridges described above.

Transactional mail events are POSTed as JSON. `X-Postelyra-Event` contains the event type, `X-Postelyra-Delivery` contains its stable event ID, and `X-Postelyra-Signature` contains `sha256=` plus the lowercase hexadecimal HMAC-SHA-256 of `event_id + "." + exact_request_body`. Any 2xx response completes a delivery. Postelyra does not follow redirects; transient network errors and non-2xx responses are retried with bounded backoff.

Mail-domain DNS guidance and external DNS updates require operator review. postelyra must not assume authority to modify a third-party DNS zone.
