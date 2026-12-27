## Project description

Postelyra is a self-hosted, first-party email application with webmail and enterprise groupware. Its native mail platform replaces the external Postfix, Dovecot, filtering, and scanning stack, supports all eight AI.md server targets, and includes full migration from existing mail systems. A central server or cluster controls headless Postelyra agents on mail nodes; agents have no WebUI and support the same eight targets. During migration, the current runtime continues to administer compatible external services. Organizations manage their own domains, mailboxes, outbound email, and aliases; mailbox owners use webmail and supported mail clients. The exact protocol and extension coverage, data migration behavior, and platform conformance are defined by the standards research plan before those features are declared complete.

## Project variables

project_name: postelyra
project_org: webappsgo
internal_name: postelyra
internal_org: webappsgo
app_name: Postelyra
port: 64580
admin_path: administration
license: MIT

## Business logic

### Product scope & non-goals

Component: agent

Postelyra's product target is a first-party mail platform that replaces
Postfix, Dovecot, SpamAssassin/Rspamd, ClamAV, and related external services.
It provides SMTP, POP3, IMAP, Sieve, DKIM, SPF, DMARC, antivirus, spam
filtering with deterministic feedback learning, webmail, and enterprise
groupware. The complete protocol and RFC/extension matrix, security behavior,
and service architecture are defined in the standards research plan before
implementation claims are made. Existing Postfix/Dovecot-era installations
must be fully migratable, including configuration, identities, credentials
and keys, mailboxes and messages, aliases and rules, spam training data,
quarantine, and relevant service state. Applications submit transactional
messages through an authenticated API and receive delivery events through
webhooks. Mailbox owners manage privacy aliases through webmail and the API.

Postelyra is a multi-tenant mail hosting platform: Organizations own their
mail domains and users, who self-serve within their Organization's scope.
Server Admins manage the platform and its tenants. A hosted domain accepts
ordinary unauthenticated Internet SMTP delivery only for its verified local
recipients; Postelyra never acts as an open relay. Outbound relay requires
SMTP authentication or an explicitly verified trusted source IP. An
Organization may authorize a source IP only through one of its verified mail
domains, and the domain's A/AAAA records must resolve to that exact IP.

Organization mail domains are separate from custom panel domains. A mail
domain remains pending until an Organization Owner or Admin issues a TXT
challenge and verifies control by publishing its token at `_verify.{domain}`
within 24 hours. The token is stored only as a SHA-256 hash. Mail-domain proof
does not depend on custom panel-domain verification or routing records.
Changing a mail-domain name invalidates its proof and requires a new TXT
challenge. Organization Owners and Admins manage trusted relay IPs; an IP is
authorized only while its domain remains verified and its current A/AAAA
answers still contain that exact IP. Only verified mail domains may receive
unauthenticated SMTP delivery or be assigned to a managed mail node.

Mail submitted through the server's Tor or I2P addresses always requires an
authenticated Postelyra account; the same account credentials work on the
regular and overlay addresses. Anonymous overlay SMTP relay is never allowed.

The headless Agent is an inbound mail ingress and store-and-forward service.
It has two modes, `backup` and `satellite`, with `satellite` as the default.
Both accept mail only for assigned verified domains and forward it to the
active Postelyra server/cluster for validation, spam and virus scanning,
application header handling, signing, relay, and final delivery. The Agent
adds only the RFC-required `Received` trace field and otherwise preserves the
message. In `backup` mode it accepts public SMTP delivery and queues mail
while the processing plane is unavailable. In `satellite` mode it accepts
SMTP only from RFC1918 IPv4 and IPv6 Unique Local Address sources by default;
operators may add trusted IPs or CIDR ranges. The Agent performs no content
validation or mailbox delivery.
Its mode is set in `agent.yml` or the server WebUI; after enrollment, the
server/cluster's signed desired setting takes precedence. Multiple Agents can
provide ingress availability while following the active server-cluster
primary. Queue replication, promotion, and recovery must be specified and
tested before HA guarantees are claimed.

Migration compatibility with Postfix, Sendmail, Dovecot, SpamAssassin,
OpenDMARC, OpenDKIM, Postgrey, ClamAV, and compatible systems is in scope.
Bulk marketing campaigns are outside the transactional email API. The server
and cluster control plane is separate from Organization ownership and mailbox
access.

Postelyra is free and open source under MIT. Product features are not divided
into paid or premium tiers.

### Homepage

- Title: Postelyra mail platform
- Description: Manage mail infrastructure, send transactional email, and protect mailbox addresses with privacy aliases.
- Actions: none
- Sections, in order:
  - `explore` — Get started; description: Choose where you want to go.
    - `sign-in` — Sign in; Open the mail administration panel; `/server/auth/login`
    - `about` — About Postelyra; Learn about the self-hosted mail platform; `/server/about`
    - `health` — Service health; View public service and feature status; `/server/healthz`

The homepage does not list product features or benefits; those are described
on the about page.

### Roles & permissions

- **Server Admin** — manages the Postelyra platform itself (not a privileged OS
  user). Full access to service control, domain/user/alias/transport
  management, spam/virus configuration, TLS/DKIM setup, queue management,
  stats, and logs.
- **Primary Admin** — the first Server Admin; cannot be deleted.
- **Organization** — the tenancy unit (PART 35). Owns one or more mail
  domains and has member users. An Org Owner (the user
  who created the Org, or a promoted member) can invite/remove members and
  manage the Org's domains, aliases, forwards, and DKIM/DNS settings. An Org
  Member manages the domains/mailboxes their Org owns but cannot manage Org
  membership.
- **Virtual/System Mail User (self-service, end user)** — a mailbox owner
  (System or Virtual User) belongs to exactly one Org and may log into a
  self-service view scoped to their own account and their Org's domains:
  change their own password, set/edit their own vacation (auto-reply)
  message, view their own quota usage, create and manage privacy aliases,
  and reply through a privacy alias from their existing mail client. If an
  Org Owner/Member, they can also
  manage mailboxes/aliases/forwards within their Org's own domain(s).
  Self-service users cannot see or modify another Org's domains, users,
  aliases, transports, service state, or system-wide settings.
- Server Admins and mail users are separate identities, even when the same
  person holds both.

Server Admins manage the verified Postelyra-operated relay domains used for
privacy aliases. Mailbox owners manage personal privacy aliases, distinct from
organization-owned mail aliases. Administrators can search management options
and mail logs without exposing configuration values or log contents.

### Data model & sensitivity

- **Credentials:** panel and mailbox authentication credentials, DKIM and TLS
  private keys, mail transport credentials, database credentials, webhook
  signing credentials, backup-MX SMTP credentials, and custom-domain
  verification material are sensitive.
- **Mailbox and tenant data:** email addresses, vacation messages, domain and
  mailbox settings, aliases, forwards, and membership details are sensitive
  and belong to their owner or Organization.
- **Mail content:** Mailbox messages, attachments, drafts, sent items, and
  search indexes are private tenant data managed by the native mail platform.
  Message access follows the authenticated mailbox, Organization, and
  delegated-access boundaries. Delivery webhooks and operational reports
  contain only their explicitly defined metadata and never message bodies.
- **Agent queue:** The durable SMTP spool contains the full message, envelope,
  and retry state for assigned verified domains. It is sensitive private mail
  data stored under the Agent's protected data directory, and never appears in
  Agent management, health, or metrics reports. The Agent commits a message to
  the spool before returning `250` after end-of-data, and retains it until the
  active processing plane durably accepts it or durably accepts a server-owned
  permanent-failure/DSN handoff. Queue exhaustion must reject mail before
  acceptance; accepted messages are never silently expired or dropped.
- **Spam learning data:** User feedback, learned features, model state, and
  quarantine records are sensitive mail data with explicit ownership,
  retention, and poisoning protections.
- **Privacy aliases:** generated addresses, labels, owner mappings, and reply
  relationships are sensitive personal data.
- **Delivery history:** message identifiers, recipients, status events, webhook
  destinations, and delivery outcomes are sensitive and contain no message
  body.
- **Mail infrastructure:** service configuration, status, DNS records, and
  operational logs reveal infrastructure details.
- **Tenancy:** Organizations own their domains, member accounts, and associated
  mail resources. Their data is private to that Organization.

### Security decisions & exceptions

- The native SMTP server accepts unauthenticated clearnet delivery only for
  verified hosted recipients and never acts as an open relay. Outbound relay
  uses authenticated submission or a verified Organization-authorized source
  IP whose mail-domain A/AAAA records match.
- SMTP port 25 is the server-to-server MX listener. It accepts unauthenticated
  delivery only to verified hosted recipients; SMTP AUTH is unavailable on
  cleartext connections. Outbound MX delivery uses port 25, follows MX
  preference and address fallback, and applies authenticated DANE or MTA-STS
  policy without downgrading a failed authenticated policy. Otherwise it uses
  opportunistic STARTTLS when offered. Port 587 is authenticated submission
  and requires STARTTLS before AUTH or message submission. Port 465 is
  authenticated submission over implicit TLS. SMTP authentication is never
  accepted on an unencrypted connection. Tor and I2P SMTP connections require
  account authentication for every message, including delivery to hosted
  domains.
- Agent `satellite` mode (the default) accepts SMTP only from RFC1918 IPv4 and
  IPv6 ULA source ranges by default. Operators may explicitly add trusted IPs
  or CIDR ranges. Agent `backup` mode accepts public SMTP only for assigned
  verified domains and forwards accepted mail to the active processing plane.
- Tor and I2P SMTP submission and mail-account access require the same valid
  Postelyra account credentials used on the regular service addresses.
- Headless node agents run as services controlled by the server or cluster.
  Their instructions are signed, declarative, bounded, and validated against
  closed schemas; agents never accept arbitrary scripts or shell commands.
  The Agent binds its SMTP listener during the privileged start phase, then
  drops to the dedicated service identity; it does not control host mail
  services or require ongoing root privileges.
- Privacy-alias replies may reach only the original inbound sender and must
  present the alias as the sender. The mailbox owner's address is not disclosed
  to the inbound sender.
- Organizations may use webhooks to receive subscribed delivery events. A
  webhook destination is an external recipient of that Organization's event
  metadata; it receives no message body or another Organization's data.
- No other product-level security exceptions are intended. Mandatory security
  requirements in AI.md remain in force.

### Trust boundaries & external services

- **Native processing nodes** run protocol listeners, mailbox storage,
  validation, filtering, signing, and delivery under their declared service
  identities. Headless Agents accept and durably spool inbound SMTP mail,
  prepend the required `Received` trace field, and otherwise preserve and
  forward the complete message and envelope to the active processing node.
  They retain it until durable acceptance or a server-owned permanent-failure
  handoff. Agent health, metrics, and reports never contain message bodies or
  recipient addresses. During migration, compatible external services remain
  an import source and may be administered by the current runtime.
- **DNS** is an external source of mail-domain and certificate-verification
  information. Operators publish mail records through their DNS provider.
- **Certificate authorities** issue certificates for configured mail and
  verified panel domains; issuance and renewal can fail independently of
  Postelyra.
- **Identity providers** authenticate users under organization- or
  operator-configured policies.
- **Webhook destinations** are supplied by Organizations or operators and are
  external recipients of the event data they subscribe to.
- **Inbound mail and reply senders** are untrusted. Privacy aliases must not
  expose their owners' mailbox addresses or become an open relay.
- **Unauthenticated clearnet SMTP senders** may deliver only to verified local
  recipients. A domain match never authorizes onward relay.
- **Trusted relay IPs** are organization-scoped and require a verified mail
  domain whose A/AAAA answer matches the exact IP. They do not grant access to
  another Organization's resources.
- **Mail ingress Agents** accept mail only for assigned verified domains and
  forward it to the active server/cluster for all validation and delivery
  processing. They run in `backup` or `satellite` mode (`satellite` by
  default); signed instructions carry scoped domains, mode, and forwarding
  settings.
- **Other Organizations** and their users and mail resources are outside the
  current Organization's trust boundary.

### Threat model & abuse cases

The protected assets include mailbox and panel accounts, mail credentials,
DKIM/TLS keys, tenant data, privacy-alias mappings, and the integrity and
availability of mail delivery. Abuse may include account takeover, fraudulent
sender identities, cross-tenant access, forged domain ownership, malicious
mail configuration, queue disruption, delivery-webhook disclosure, or attempts
to use privacy aliases to reach arbitrary recipients or uncover an owner's
mailbox address. Inbound messages, submitted content, organization-provided
webhook destinations, external identity providers, and DNS responses are
untrusted inputs or services.

Account and tenant access must remain limited to the authenticated identity's
own account and Organization. Mail submission must use an Organization-enabled
sender domain, and complaint reports must refer to a message owned by the
reporting token. Privacy aliases must not permit arbitrary outbound delivery
or reveal the owner's mailbox address. Webhook events must not include message
bodies or cross-tenant data. Domain and certificate ownership must be verified
before a custom domain is used. Mail-service failures must be visible to
operators and must not silently report a message as delivered.

### Core Features

#### Service Management
- Native Service Control: Start, stop, restart, and inspect Postelyra mail
  services through the server or cluster control plane.
- Command-Line Compatibility: Ship Postelyra's native administrative CLI and
  compatible `sendmail` and `mailx` command interfaces so existing applications
  and scripts can continue submitting mail during migration. These clients
  submit through the native server and work across all eight AI.md targets;
  Unix command names are installed where the target platform supports them.
- Migration Discovery: Detect supported Postfix, Sendmail, Dovecot,
  Procmail, SpamAssassin, Rspamd, OpenDKIM, OpenDMARC, Postgrey, and ClamAV
  installations as import sources; discovery never makes them runtime
  dependencies of the native platform.
- Procmail Migration: Import recipes and supported mail-filtering behavior,
  converting only semantics that can be represented safely in native Sieve
  rules. Report unsupported actions for operator review; never execute imported
  shell commands or recipes.
- Name-Based HTTP(S) Reverse Proxy: Publish internal web services through
  exact, active, verified user- or organization-owned custom FQDNs while keeping
  upstream servers private. Server Admins configure routes; reject conflicts
  with Postelyra's own hosts and distribute route changes through the cluster
  control plane. A route is unavailable if its custom domain is suspended,
  disabled, deleted, or has no usable certificate. Terminate public
  TLS using the existing certificate lifecycle, then proxy HTTP/1.1 to HTTP or
  HTTPS upstreams and HTTP/2 to HTTPS upstreams. Accept only loopback,
  RFC 1918, or IPv6 unique-local upstream addresses; validate and pin resolved
  addresses on every dial, reject public and special-purpose destinations, and
  disable ambient proxy environment variables. Preserve method, path, query,
  request body, end-to-end headers, upstream response status, end-to-end
  headers, and response body. Remove hop-by-hop headers and replace
  client-supplied forwarding headers with values derived from the connection,
  applying AI.md's trusted-proxy rules. Stream requests and responses without
  buffering whole messages; apply bounded timeouts, size limits, health checks,
  authorization, and audit logging. Proxy only configured exact hosts and do
  not expose a caller-controlled URL or destination.
- Configuration Management: Manage validated native service settings and
  provide dry-run import reports, resumable migration, cutover checks, and
  rollback plans for supported source systems.
- Backup/Restore: Save and restore native mail configuration, identities,
  messages, queues, keys, and required learned state under the platform's
  encryption and recovery contracts.

#### User Management
- Mailbox Accounts: Manage native mailbox identities without requiring host
  operating-system accounts.
- Virtual Users: Database-backed virtual mailboxes with no shell access.
- User Mapping: Map imported system or virtual users to native mailbox and
  account identities.
- Bulk Operations: Import/export supported account data with validation and
  resumable migration reports.
- Password Management: Change passwords and enforce password policies for panel and mailbox accounts

#### Enterprise Groupware
- Shared mailboxes, delegated mailbox access, and administrative delegation
  use tenant-scoped principals, explicit grants, revocation, and audit events.
- Calendars and contacts are available through webmail and interoperable
  CalDAV/CardDAV endpoints, with iCalendar and vCard data formats. CalDAV
  scheduling, iTIP/iMIP, WebDAV synchronization, and JMAP Core/Mail/Contacts
  are supported protocol profiles after their RFC and extension requirements
  are fully reviewed and implemented. JSCalendar and JSContact are data models,
  not replacements for the CalDAV/CardDAV transports.
- WebDAV ACL is the canonical resource-sharing model for calendar and contact
  collections. Webmail, native APIs, and protocol adapters enforce the same
  tenant-scoped grants and revocation state.
- Enterprise administration includes retention and legal-hold policy,
  discovery and export, audit history, shared-resource lifecycle, and
  organization policy controls. Retention and discovery operations must not
  bypass authorization or expose another tenant's data.
- Exchange interoperability is a separate, versioned compatibility target
  for EWS, Exchange ActiveSync (including calendar and contact extensions),
  and MAPI/HTTP. Compatibility is not inferred from RFC protocol support and
  requires its own current Microsoft specification review and client tests.
- All groupware services build for the eight server targets in SPEC.md. Their
  protocol and migration conformance suites remain separate from the RFC mail
  suites and must run across the supported targets before compatibility is
  claimed.

#### Domain Management
- Virtual Domains: Host multiple email domains on one server
- Domain Aliases: Mirror one domain to another
- Catchall Addresses: Catch-all inbox for undefined addresses
- Domain DKIM: Per-domain DKIM signing keys (generate, rotate, export DNS records)
- DNS Helper: Show required DNS records (MX, SPF, DKIM, DMARC)

#### Mail Client Protocols
- Provide POP3 and IMAP access alongside webmail. IMAP4rev2 (RFC 9051) is
  the modern baseline, with IMAP4rev1 compatibility for existing clients;
  POP3 follows RFC 1939 and supports the UTF-8 mode in RFC 6856.
- Use the standard POP3/POP3S ports 110/995 and IMAP/IMAPS ports 143/993.
  Offer STARTTLS on the cleartext-assigned ports and implicit TLS on the
  secure ports. Require TLS 1.2 or later before authentication or protected
  mailbox operations; never send credentials over cleartext.
- Publish standards-based service discovery under RFC 6186 and support JMAP
  Core/Mail as a modern API profile. Each protocol advertises only its
  implemented capabilities; the exact extension and legacy-client matrix,
  TLS identity policy, and full RFC conformance evidence are tracked in
  `docs/native-mail-standards.md` before implementation is claimed complete.

#### Alias & Forwarding
- Email Aliases: Create aliases pointing to local or remote addresses
- Forwarding Rules: Forward mail to multiple destinations
- Vacation Messages: Auto-reply configuration
- Sieve Filters: Native Sieve and ManageSieve behavior according to the
  selected RFC and extension matrix; importing existing Dovecot rules is a
  migration feature.
- Privacy Aliases: Mailbox owners can generate unique addresses on a
  Postelyra-operated relay domain, label them, forward incoming mail to their
  mailbox, remove known tracker parameters and remote tracking pixels by
  default, disable or re-enable them, and delete them. Senders see only the
  alias address, not the destination mailbox. Owners manage privacy aliases
  from self-service pages and the authenticated API. Owners can reply to
  forwarded messages through the alias using their normal mail client; replies
  go only to the original sender and do not reveal the owner's mailbox address.
- System Aliases: Provide native aliases with `/etc/aliases`-style import and
  management. The required `administrator` alias points to the email address
  entered for the initial Primary Admin during AI.md's setup flow. `postmaster`
  and `root` point to `administrator` by default; the `postmaster` mailbox is
  accepted for every hosted mail domain. Server Admins can review and change
  system aliases. Importing `/etc/aliases` never creates host OS accounts, and
  alias expansion is handled by the native mail platform.

#### Transactional Email API
- Applications can submit transactional email through an authenticated
  `mail:send` API token for delivery by the native mail platform, using sender
  domains verified for their Organization.
- Each accepted message receives an opaque message ID that authorized callers
  can use to review its delivery status and event history.
- Organizations can receive event notifications for accepted, delivered,
  deferred, bounced, rejected, and complaint outcomes through their subscribed
  webhooks. Permanent bounces and complaints suppress later sends to that
  recipient within the Organization.
- Bulk and marketing campaigns are outside this transactional API.

#### SMTP Relay Trust
- Clearnet SMTP accepts unauthenticated remote delivery only for verified
  hosted recipients; every other relay attempt is rejected.
- Outbound relay uses SMTP authentication or an Organization-authorized
  source IP. Adding an IP requires an already verified Organization mail
  domain whose A/AAAA records resolve to that exact IP.
- Native SMTP receivers implement the required command state machine, EHLO
  and HELO, CRLF framing, dot transparency, post-acceptance responsibility,
  `Received` trace insertion, and the RFC 5321 minimum recipient, message-size,
  path, command, reply, and line limits. They accept `Postmaster` for every
  hosted mail domain and the unqualified `Postmaster` form.
- Public, unauthenticated `VRFY` and `EXPN` do not reveal mailbox existence or
  mailing-list membership and return `252`. Authenticated verification is
  available only for mailboxes and lists within the caller's authorized
  account or Organization scope. The server implements `SIZE` and `8BITMIME`
  extensions and advertises only extensions it actually supports.
- The same account credentials authenticate mail submission and mailbox
  access through Tor and I2P. Anonymous relay over either overlay is denied.

#### Managed-node Agent
- The Agent is a small headless server controlled by the Postelyra server or
  cluster, with no WebUI, targeting Linux, Darwin, Windows, and FreeBSD on
  amd64 and arm64.
- It accepts SMTP mail for assigned verified domains and forwards it to the
  active server/cluster for validation, spam and virus scanning, application
  header handling, signing, relay, and final delivery. It prepends only the
  RFC-required `Received` trace field and otherwise preserves message content.
  It queues mail while that processing plane is unavailable. It does not
  perform those processing or mailbox-delivery functions itself.
- It has exactly two mail modes: `backup` and `satellite`. The default is
  `satellite`. Backup mode accepts public SMTP only for assigned verified
  domains. Satellite mode accepts only RFC1918 IPv4 and IPv6 ULA sources
  unless operators add trusted IPs or CIDRs. Both modes forward mail to the
  active server/cluster primary for processing.
- Operators can set `mail.mode` and `mail.trusted_sources` in `agent.yml` or
  change them in the server WebUI. After enrollment, the signed server/cluster
  desired setting takes precedence over the local file. The initial local
  configuration applies before server policy is received.
- Agent identity is exactly the enrolled `agents.id` UUID defined by AI.md;
  hostname, display name, and source IP are not alternate identities. SMTP
  handoff carries that UUID and the immutable Agent queue ID together in the
  Agent-generated RFC 5321 `Received` `ID` Atom, for example
  `postelyra_<agent-uuid>_<queue-id>`. The receiving server trusts this pair
  only for a recognized Agent and an authorized immediate peer: either the
  authenticated Agent SMTP credential over TLS identifies that UUID, or the
  direct peer IP uniquely matches that Agent's authenticated control-plane
  address and is currently authorized for the recipient's verified mail
  domain. If the peer maps to multiple enrolled Agents, the Agent must use
  SMTP authentication. Trusted-IP SMTP delivery that is not an enrolled
  Agent remains ordinary server-to-server delivery and does not assert an
  Agent identity. Never infer identity from a message-supplied `Received`
  field, an RFC 3461 `ENVID`, hostname, or an ambiguous IP match. Deduplicate
  authenticated Agent handoff by `agents.id` plus queue ID; preserve the
  original peer IP, HELO, and envelope as authenticated handoff metadata for
  server-side SPF and policy evaluation.
- Multiple Agents can provide ingress availability while following the
  active server-cluster primary. The Agent durably spools before SMTP `250`
  and retains each accepted message until the server/cluster durably accepts
  it or accepts a server-owned permanent-failure/DSN handoff. Agent-to-server
  forwarding is at-least-once. Each accepted spool entry has an immutable
  Agent identity and queue ID; retries preserve both IDs and the
  message/envelope bytes. The server deduplicates on that pair and returns an
  acknowledgement only after the message is durably committed to its
  authoritative processing queue, or after a permanent-failure disposition
  and server-owned DSN job are durably committed. Repeated submissions return
  the recorded disposition and cannot create another ingress record,
  processing job, or DSN job. This does not claim exactly-once final SMTP
  delivery beyond the server's queue. The Agent removes an entry only after
  validating that acknowledgement. It attempts forwarding immediately after
  acceptance and when it learns a new active primary is available. After a
  transient failure, retries use bounded exponential backoff and jitter with
  a normal interval no shorter than RFC 5321's 30-minute guidance; retry
  parameters are configurable. Accepted mail has no expiry or give-up limit.
  If local durable capacity is exhausted, SMTP rejects new mail before `250`.
  During cluster failover, forwarding follows the fenced active primary and
  retains the same idempotency IDs. A cluster node may acknowledge only when
  the cluster's configured durable storage guarantee is met; otherwise it
  returns a retryable failure. Queue replication between Agents is not
  required for this contract: SMTP `250` guarantees the accepting Agent's
  durable spool, while multiple Agents provide independent ingress
  availability. Promotion, fencing, and failback details remain subject to
  the server cluster's AI.md contract and interoperability verification.
- It applies signed settings through closed, versioned schemas, never accepts
  shell commands or arbitrary code, and reports queue/service health and the
  applied revision without sending message bodies or credentials to the
  control plane.

#### Spam & Virus Protection
- Native spam detection uses deterministic, explainable scoring and protected
  user feedback learning with tenant boundaries, poisoning controls,
  unlearning, retention, and model-version rules defined before implementation.
- Native malware scanning supports quarantine, signature updates, and explicit
  failure policy; it must never silently discard accepted mail.
- Migration tools import supported SpamAssassin/Rspamd rules, Pyzor/Razor
  state, Procmail recipes, Amavisd-new configuration, ClamAV settings,
  greylisting rules, and block/allow lists where semantics can be preserved
  and validated. Procmail commands are never executed; supported filtering
  semantics are converted to native Sieve rules and unsupported actions are
  reported for review.

#### Security & Authentication
- TLS policies cover every native SMTP, POP3, IMAP, Sieve, and groupware
  listener, including cleartext, STARTTLS, and implicit-TLS behavior.
- Certificate issuance and renewal follow the server's ACME lifecycle.
- Native DKIM, SPF, and DMARC validation/signing follow the selected current
  RFC sets and publishable DNS guidance.
- Native authentication supports mailbox and SMTP submission access; account
  policy is enforced consistently across webmail, clients, and overlays.
- Import supported authentication, key, policy, and rate-limit configuration
  without copying plaintext credentials into reports or logs.

#### Monitoring & Logs
- Mail Queue: View and manage native queued delivery metadata, retry state,
  holds, and deletion under explicit authorization and audit controls.
- Mail Graphs: Provide native, historical graphs for inbound/outbound volume,
  queue depth and delay, delivery outcomes, spam, and malware detections without
  a Postfix log parser or external mailgraph service. Sample queue depth, queued
  bytes, and oldest queued-message age once per UTC minute; record bounded
  database, cache, disk, and scheduler health samples for each configured node
  on the same UTC cadence. Make metrics retention configurable from 30 to 3650
  days, defaulting to 365 days. Retain daily reports independently when older
  source samples are pruned.
- Daily Mail Report: Generate a deterministic summary of the prior day and
  send it to the `administrator` alias at 01:00 in the server's configured
  timezone by default. Include queue and delivery outcomes, spam/malware
  counts, daily average and peak queue depth and bytes, peak oldest-message
  age, and the number of health samples and component error samples; never
  include message bodies. Aggregate source samples over exact local-day
  boundaries, independent of source-sample pruning. Administrators can review
  the same report in the WebUI and configure its schedule and recipients.
- Delivery Stats: Success/failure rates, bounce tracking
- Spam Statistics: Explainable decisions, feedback outcomes, and false-positive
  rates without exposing message content to unauthorized operators.
- Service Status: Real-time health of all components
- Log Viewer: Search and filter mail logs
- Alerts: Email/webhook notifications for issues
- Built-in Diagnostics: Provide on-demand DNS, SMTP, TLS, authentication,
  message-authentication, and client-connectivity checks modeled on
  [Mail-Tester](https://www.mail-tester.com/) and Microsoft's
  [Remote Connectivity Analyzer](https://testconnectivity.microsoft.com/tests).
  Diagnostics run against Postelyra's configured endpoints and public DNS;
  they never submit private messages or credentials to either third party.

### Agent

- **Component:** `agent` (PART 33)
- **Purpose:** A small, headless Postelyra server process on each managed mail
  node. It has no WebUI or admin panel. The Postelyra server or cluster
  control plane enrolls it, sends signed desired-state instructions, and
  receives its health and operational reports. Its purpose is SMTP ingress
  and store-and-forward delivery to the active processing plane. It supports
  `backup` and `satellite` mail modes, with `satellite` as the default; the
  active server-cluster primary is a forwarding target, not an Agent mode.
- **Mail mode configuration:** `mail.mode` in `agent.yml` accepts `backup` or
  `satellite` and defaults to `satellite`. The Agent setup and detail pages
  expose the same setting. After enrollment, the server/cluster WebUI stores
  the desired value and sends it through a signed instruction; that accepted
  server setting overrides the local file. A local file value supplies the
  initial mode before the Agent receives server policy.
- **SMTP listener:** The Agent always listens on standard SMTP port 25 by
  default because SMTP ingress is its core function. `smtp.address` (default
  `[::]`) and `smtp.port` are local `agent.yml` settings; `--address` and
  `--port` override the listener address and port, and `SMTP_PORT` overrides
  the configured port. Legacy `smtp.enabled: false` is invalid and never
  switches the Agent to host mail software. The privileged listener is
  bound before dropping to the Agent service identity. `smtp.tls.cert_file` and
  `smtp.tls.key_file` point to locally provisioned certificate files and are
  never distributed by the control plane. The listener advertises STARTTLS
  only when the configured certificate is valid. It does not offer SMTP AUTH
  for server-to-server MX delivery.
- **Local mail spool:** `mail.spool_max_bytes` bounds encrypted queue storage
  and defaults to 1 GiB. When the limit would be exceeded, the Agent rejects
  new SMTP messages before returning `250`; accepted queue entries never
  expire or get discarded to make room.
- **Forwarding retries:** `mail.retry_interval` defaults to `30m` and cannot
  be lower than 30 minutes. `mail.retry_max_interval` defaults to `24h` and
  bounds exponential backoff. `mail.retry_jitter_percent` defaults to `20`
  and accepts values from 0 through 50; jitter only lengthens the scheduled
  interval, so the 30-minute minimum is preserved. Retry timing never expires
  an accepted spool entry.
- **Forwarding authentication:** Agent-to-server SMTP forwarding uses an
  Organization-verified trusted source IP by default. The verified mail
  domain's current A/AAAA records must include the exact observed source IP;
  a custom panel domain or an unverified CIDR does not authorize relay. That
  trusted-IP path uses ordinary MX delivery on port 25 without SMTP AUTH. When
  the source cannot be verified, the Agent uses its per-Agent SMTP credential
  on the port 587 submission listener, after STARTTLS succeeds; public MX on
  port 25 never accepts AUTH. The control-plane Bearer token remains separate
  and is never used as an SMTP password. The active server still accepts only
  assigned verified hosted recipients, so neither path creates an open relay.
- **`placement`:** `host`.
- **`agent_privileges`:** `service-user`. AI.md's start checklist binds the
  privileged SMTP listener before dropping to `{internal_name}`. The Agent
  does not manage host mail software or need ongoing root/Administrator
  access. It never executes arbitrary commands or code.
- **Communication:** Bidirectional with automatic server-cluster failover.
  Every server instruction is signed, declarative, bounded, and validated
  against the closed schema for its instruction type. Agents report desired
  and applied mail mode, service and queue health, applied configuration
  revision, and protocol status without including message bodies or recipient
  addresses.
  SMTP forwarding sends the full message and envelope to the active processing
  node. The Agent prepends only the RFC-required `Received` trace field and
  otherwise preserves message content.
- **Mail ingress instructions:** Versioned schemas assign verified domains,
  `mail.mode` (`backup` or `satellite`; default `satellite`), active
  server/cluster forwarding targets, forwarding authentication, satellite
  source allowlists, and an epoch value
  that rejects stale settings. `backup` accepts public SMTP for assigned
  domains; `satellite` defaults to RFC1918 IPv4 and IPv6 ULA sources and
  allows operator-configured trusted IPs/CIDRs. The Agent must durably spool
  before SMTP `250`, then retry forwarding until server/cluster acceptance or
  a server-owned permanent-failure/DSN handoff; it never silently drops an
  accepted message. The server/cluster owns final delivery and DSN generation.
  The Agent adds only the required `Received` trace field; it does not validate,
  scan, apply other header changes, sign, or make delivery decisions. Queue
  concurrency, acknowledgements, retries, duplicate handling, replication,
  fencing, and failback semantics must be researched and specified before
  finalizing schemas. `backup_mx_config` remains only for the current Postfix
  migration compatibility path.
- **Built-in signing-key instruction types:** `key_rollover` carries the
  next key's `kid` and base64url-without-padding Ed25519 `public_key`;
  `key_revoke` carries the `kid` to revoke and must be signed by a different
  trusted key. A `kid` is the first 16 lowercase hexadecimal characters of
  the SHA-256 digest of the raw public key.
- **Report data:** Desired and applied mail mode, node and service health,
  queue and storage status, configuration revision, protocol readiness, last
  successful control-plane connection, and errors. Reports contain no message
  bodies, credentials, or recipient addresses; SMTP forwarding carries message
  content only to the active processing node.
- **Scope:** server-admin agents manage operator-assigned domains;
  organization agents manage only that Organization's verified mail domains.
  Regular-user agent records inherit only the user's Organization scope.
- **Platforms:** Linux, Darwin, Windows, and FreeBSD on amd64 and arm64,
  matching the server and CLI target matrix in AI.md.

### Page routes

| Path | Method | Description |
|---|---|---|
| `/server/announcements/dismiss` | POST | Public, CSRF protected: Dismiss an active site announcement and update the browser cookie. |
| `/server/{admin_path}/announcements` | GET, POST | Server Admin: Manage scheduled, dismissible site announcements. |
| `/server/{admin_path}/footer` | GET, POST | Server Admin: Edit, preview, and save sanitized custom footer HTML. |
| `/server/{admin_path}/pages/{page}` | GET, POST | Server Admin: Edit the about, privacy, contact, terms, or help page. |
| `/server/{admin_path}/pages/{page}/preview` | POST | Server Admin: Preview a page edit without saving it. |
| `/server/{admin_path}/pages/{page}/delete` | POST | Server Admin: Reset a resettable page to its built-in content. |
| `/server/{admin_path}/users/roles` | GET, POST | Server Admin: List and create regular-user roles. |
| `/server/{admin_path}/users/roles/{id}` | GET, POST | Server Admin: View and update a custom regular-user role. |
| `/server/{admin_path}/users/roles/{id}/delete` | POST | Server Admin: Delete a role after choosing a replacement role. |
| `/server/{admin_path}/moderation/users/{id}/2fa/disable` | POST | Server Admin: After fresh authentication and manual identity verification, remove the user's TOTP and recovery keys, retain passkeys, revoke sessions, notify the user, and record the verification channel and reference. |
| `/server/{admin_path}/domains` | GET | Server Admin: Review and manage organization-owned custom panel domains. |
| `/server/{admin_path}/domains/audit` | GET | Server Admin: Review custom-domain ownership and lifecycle events. |
| `/server/{admin_path}/domains/{domain}` | GET | Server Admin: Review one custom domain, verification, and certificate status. |
| `/server/{admin_path}/domains/{domain}/suspend` | POST | Server Admin: Suspend a custom domain. |
| `/server/{admin_path}/domains/{domain}/unsuspend` | POST | Server Admin: Restore a suspended custom domain. |
| `/server/{admin_path}/domains/{domain}/delete` | POST | Server Admin: Force-delete a custom domain after typed confirmation. |
| `/server/{admin_path}/proxy/routes` | GET, POST | Server Admin: List name-based reverse-proxy routes or create one for an active verified custom domain and private HTTP(S) upstream. |
| `/server/{admin_path}/proxy/routes/{id}` | GET, POST | Server Admin: Review or update a reverse-proxy route; changes are validated, audited, and distributed through the cluster control plane. |
| `/server/{admin_path}/proxy/routes/{id}/delete` | POST | Server Admin: Disable and remove a reverse-proxy route after confirmation. |
| `/server/{admin_path}/mail/relay-domains` | GET, POST | Server Admin: Manage verified Postelyra-operated domains used for privacy aliases. |
| `/server/{admin_path}/mail/domains` | GET | Server Admin: List and manage mail domains. |
| `/server/{admin_path}/mail/domains` | POST | Server Admin: Create, update, or remove an Organization-owned mail domain with the required confirmation. |
| `/server/{admin_path}/mail/domains/{id}/dkim` | GET | Server Admin: View and manage a domain's DKIM key and DNS record. |
| `/server/{admin_path}/mail/domains/{id}/dkim` | POST | Server Admin: Generate a domain DKIM key and publish its public DNS record. |
| `/server/{admin_path}/mail/domains/aliases` | GET | Server Admin: Manage domain aliases. |
| `/server/{admin_path}/mail/domains/aliases` | POST | Server Admin: Create a mail alias for an Organization-owned mail domain. |
| `/server/{admin_path}/mail/aliases` | GET, POST | Server Admin: Review and update native system aliases, including `administrator`, `postmaster`, and `root`. |
| `/server/{admin_path}/mail/migrations/procmail` | GET, POST | Server Admin: Preview a conservative Procmail-to-Sieve conversion; unsupported rules are reported and no input is executed, saved, or activated. |
| `/server/{admin_path}/mail/transports` | GET | Server Admin: Manage outbound mail transports. |
| `/server/{admin_path}/mail/transports` | POST | Server Admin: Create, update, or remove an outbound mail transport and its credentials. |
| `/server/{admin_path}/mail/queue` | GET | Server Admin: Inspect and manage queued mail. |
| `/server/{admin_path}/mail/queue` | POST | Server Admin: Flush, hold, release, retry, or delete queued mail after confirmation. |
| `/server/{admin_path}/mail/logs` | GET | Server Admin: Review mail delivery logs. |
| `/server/{admin_path}/mail/stats` | GET | Server Admin: Review mail statistics. |
| `/server/{admin_path}/mail/stats` | POST | Server Admin: Apply a supported mail statistics period. |
| `/server/{admin_path}/mail/graphs` | GET | Server Admin: Review historical mail volume, queue, delivery, spam, and malware graphs. |
| `/server/{admin_path}/mail/reports` | GET, POST | Server Admin: Review prior daily reports and configure the 01:00 default schedule and recipients. |
| `/server/{admin_path}/mail/diagnostics` | GET, POST | Server Admin: Run DNS, SMTP, TLS, authentication, and mail-client connectivity checks. |
| `/server/{admin_path}/mail/services` | GET | Server Admin: Inspect and manage mail services. |
| `/server/{admin_path}/mail/services` | POST | Server Admin: Start, stop, enable, disable, or reload a mail service after confirmation. |
| `/server/{admin_path}/agents` | GET | Server Admin: List managed mail-node agents and their status. |
| `/server/{admin_path}/agents/add` | GET, POST | Server Admin: Enroll a mail-ingress Agent, set its initial `mail.mode` (`backup` or `satellite`, default `satellite`) and trusted source IP/CIDRs, and reveal its one-time enrollment token. |
| `/server/{admin_path}/agents/{name}` | GET, POST | Server Admin: Review Agent scope, health, and applied mode; POST updates `mail.mode` (`backup` or `satellite`) and trusted source IP/CIDRs with CSRF protection. |
| `/server/{admin_path}/agents/remove` | POST | Server Admin: Revoke and remove an agent after confirmation. |
| `/server/{admin_path}/users` | GET, POST | Server Admin: List regular-user accounts and create pending accounts with one-time activation links. |
| `/server/{admin_path}/users/invites` | GET, POST | Server Admin: List invitation codes or create a one-use regular-user invitation; the raw code is disclosed once. |
| `/server/{admin_path}/users/invites/{id}/revoke` | POST | Server Admin: Revoke one invitation and retain its audit record. |
| `/server/{admin_path}/logs` | GET, POST | Server Admin: Browse logs; the form POST applies read-only filters and redirects to the filtered view. |
| `/server/{admin_path}/compliance/breaches` | GET, POST | Server Admin: Review breaches or report a breach; creation redirects to its detail page. |
| `/server/{admin_path}/compliance/breaches/{breach_id}` | GET, POST | Server Admin: Review a breach or update its status and notes. |
| `/server/{admin_path}/{admin_username}/profile/security/recovery-keys/ack` | POST | Server Admin: Acknowledge saving one-time recovery keys and activate only the bound pending credential. |
| `/server/{admin_path}/{admin_username}/profile/email/passkey/challenge` | POST | Server Admin: Issue a short-lived passkey reauthentication challenge for email changes. |
| `/server/{admin_path}/{admin_username}/profile/security/reauthenticate/passkey/challenge` | POST | Server Admin: Issue a short-lived passkey reauthentication challenge for profile security actions. |
| `/server/{admin_path}/{admin_username}/notifications` | GET, POST | Server Admin: Review personal notifications or update read state and preferences. |
| `/server/{admin_path}/{admin_username}/notifications/{notification_id}/read` | POST | Server Admin: Mark one caller-owned notification as read. |
| `/server/{admin_path}/search` | GET | Server Admin: Search the server's indexed administrative records and navigate to matching records. |
| `/server/{admin_path}/stats` | GET | Server Admin: Review server request, runtime, and aggregate account statistics. |
| `/server/{admin_path}/{admin_username}/profile/email` | GET, POST | Server Admin: Review and update the signed-in administrator's contact and notification email settings. |
| `/server/{admin_path}/mail/users` | GET, POST | Server Admin: Manage mailboxes across organizations. |
| `/server/auth/activate/{token}` | GET, POST | Public: Review an activation link or set the password and activate the account. |
| `/server/auth/verify/{token}` | GET, POST | Public: Review and confirm a one-time email-verification token. |
| `/server/{admin_path}/orgs` | GET | Server Admin: Review organizations. |
| `/server/{admin_path}/security/auth` | GET, POST | Server Admin: Configure the shared password policy and reach named OIDC, LDAP, and SAML provider management pages. |
| `/server/{admin_path}/security/auth/oidc` | GET, POST | Server Admin: Configure named OIDC providers and provider-family enablement. |
| `/server/{admin_path}/security/auth/oidc/new` | GET, POST | Server Admin: Add a named OIDC provider. |
| `/server/{admin_path}/security/auth/oidc/{provider}` | GET, POST | Server Admin: Review or edit one OIDC provider and run its connection test. |
| `/server/{admin_path}/security/auth/ldap` | GET, POST | Server Admin: Configure named LDAP providers and provider-family enablement. |
| `/server/{admin_path}/security/auth/ldap/new` | GET, POST | Server Admin: Add a named LDAP provider. |
| `/server/{admin_path}/security/auth/ldap/{provider}` | GET, POST | Server Admin: Review or edit one LDAP provider and run its connection test. |
| `/server/{admin_path}/security/auth/saml` | GET, POST | Server Admin: Configure named SAML providers and provider-family enablement. |
| `/server/{admin_path}/security/auth/saml/new` | GET, POST | Server Admin: Add a named SAML provider. |
| `/server/{admin_path}/security/auth/saml/{provider}` | GET, POST | Server Admin: Review or edit one SAML provider and run its connection test. |
| `/server/{admin_path}/security/settings` | GET, POST | Server Admin: Configure account lockout, automatic IP blocking, and security-report retention. |
| `/server/{admin_path}/security/keypair` | GET | Server Admin: Review the project PGP keypair and manage its lifecycle; installation-secret rotation is available here. |
| `/server/{admin_path}/security/encryption` | GET | Server Admin: Review the at-rest encryption key version and rotate the encryption key. |
| `/server/{admin_path}/security/secrets/{name}/rotate` | POST | Server Admin: Reauthenticate, type `ROTATE`, and provide a reason to rotate `installation_secret` or `encryption_key` through the shared rotation service. |
| `/server/auth/password/change-required` | GET, POST | Restricted authenticated account: Complete a required password change and rotate its cookie session. |
| `/users` | GET | auth: User dashboard. |
| `/users/notifications` | GET | auth: View notifications. |
| `/users/settings` | GET | auth: Manage account settings. |
| `/users/settings/privacy` | GET | auth: Manage profile visibility and privacy preferences. |
| `/users/settings/appearance` | GET | auth: Manage theme, display, date, and time preferences. |
| `/users/settings/email` | GET | auth: Manage account email and verification. |
| `/users/settings/email/account` | POST | auth: Change account email with current-password and required MFA proof. |
| `/users/settings/email/notification` | POST | auth: Set or change notification email with current-password verification. |
| `/users/settings/email/notification/remove` | POST | auth: Remove the notification email. |
| `/users/settings/email/use-account` | POST | auth: Use the account email for notifications. |
| `/users/settings/notifications` | GET | auth: Manage notification preferences. |
| `/users/consents` | GET | auth: Review consent history and current privacy preferences. |
| `/users/data/export` | GET | auth: Request or review a personal data export. |
| `/users/data/export/{id}` | GET | auth: Review a personal data export's status or download its completed archive. |
| `/users/data/requests/{request_id}` | GET | auth: Review a personal data request and its status capability. |
| `/users/data/requests/{request_id}/status` | GET | auth: Check a personal data request using its status capability. |
| `/users/security` | GET | auth: View security overview. |
| `/users/security/password` | GET, POST | auth: View the account password form or change the account password with current-password verification, policy, and history checks. |
| `/users/security/2fa` | GET | auth: Enroll or manage two-factor authentication. |
| `/users/security/recovery` | GET | auth: Manage recovery keys. |
| `/users/security/passkeys` | GET | auth: Manage passkeys. |
| `/users/security/sessions` | GET | auth: Review active sessions. |
| `/users/tokens` | GET | auth: Manage API tokens. |
| `/users/aliases` | GET | auth: List and manage the caller's privacy aliases. |
| `/users/aliases/new` | GET, POST | auth: Create a privacy alias or review the creation form. |
| `/users/aliases/{id}` | GET, POST | auth: Review, relabel, disable, restore, or delete one caller-owned privacy alias. |
| `/users/vacation` | GET | auth: Manage vacation responses. |
| `/users/quota` | GET | auth: View mailbox quota. |
| `/users/domains` | GET | auth: List custom panel domains. |
| `/users/domains/add` | GET, POST | auth: View the add form or add a custom panel domain. |
| `/users/domains/{domain}` | GET | auth: View and manage a custom panel domain. |
| `/users/domains/{domain}/dns` | GET | auth: View domain-verification DNS records. |
| `/users/domains/{domain}/ssl` | GET, POST | auth: View certificate status or configure SSL. |
| `/users/domains/{domain}/ssl/renew` | POST | auth: Force certificate renewal with CSRF protection. |
| `/users/domains/{domain}/verify` | POST | auth: Trigger domain ownership verification with CSRF protection. |
| `/users/domains/{domain}/delete` | GET, POST | auth: Confirm or complete typed custom-domain removal. |
| `/orgs` | GET | auth: List the user's organizations. |
| `/orgs/new` | GET | auth: Create an organization. |
| `/orgs/invite/accept/{token}` | GET | auth: Review and accept an organization invitation. |
| `/orgs/{slug}` | GET | organization member: View the organization profile. |
| `/orgs/{slug}/settings` | GET | organization owner: Manage organization settings. |
| `/orgs/{slug}/members` | GET | organization member: Manage organization membership. |
| `/orgs/{slug}/members/invite` | GET | organization owner: Invite an organization member. |
| `/orgs/{slug}/tokens` | GET | organization owner: Manage organization API tokens. |
| `/orgs/{slug}/email` | GET, POST | organization owner or admin: Manage and verify the organization notification address. |
| `/orgs/{slug}/email/verify/{token}` | GET, POST | Recipient: Review and confirm a one-time organization email verification token. |
| `/orgs/{slug}/email/preferences` | POST | organization owner or admin: Save the organization's notification preferences. |
| `/orgs/{slug}/security` | GET | organization member: Review organization security controls. |
| `/orgs/{slug}/security/audit` | GET | organization auditor: Review organization audit events. |
| `/orgs/{slug}/security/audit/export` | GET | organization auditor: Export organization audit events. |
| `/orgs/{slug}/security/sessions` | GET | organization owner: Review organization sessions. |
| `/orgs/{slug}/domains` | GET | organization owner or admin: Manage custom panel domains. |
| `/orgs/{slug}/domains/add` | GET, POST | organization owner or admin: View the add form or add a custom panel domain. |
| `/orgs/{slug}/domains/{domain}` | GET | organization owner or admin: View and manage a custom panel domain. |
| `/orgs/{slug}/domains/{domain}/dns` | GET | organization owner or admin: View domain-verification DNS records. |
| `/orgs/{slug}/domains/{domain}/ssl` | GET, POST | organization owner or admin: View certificate status or configure SSL. |
| `/orgs/{slug}/domains/{domain}/ssl/renew` | POST | organization owner or admin: Force certificate renewal with CSRF protection. |
| `/orgs/{slug}/domains/{domain}/verify` | POST | organization owner or admin: Trigger ownership verification with CSRF protection. |
| `/orgs/{slug}/domains/{domain}/delete` | GET, POST | organization owner or admin: Confirm or complete typed custom-domain removal. |
| `/orgs/{slug}/mail/domains` | GET | organization member: Manage organization mail domains. |
| `/orgs/{slug}/mail/domains` | POST | organization owner or admin: Create, update, or remove an Organization mail domain with confirmation for destructive changes. |
| `/orgs/{slug}/mail/domains/{id}/verification` | POST | organization owner or admin: Issue or rotate a 24-hour mail-domain TXT challenge with CSRF protection. |
| `/orgs/{slug}/mail/domains/{id}/verify` | GET, POST | organization owner or admin: View verification status or check the issued TXT challenge with CSRF protection. |
| `/orgs/{slug}/mail/domains/{id}/dns` | GET | organization member: View mail-domain DNS records. |
| `/orgs/{slug}/mail/domains/{id}/dns` | POST | organization owner or admin: Update the domain's SPF and DMARC policy values. |
| `/orgs/{slug}/mail/messages` | GET | organization member: Review transactional messages and their delivery state. |
| `/orgs/{slug}/mail/messages/{id}` | GET | organization member: Review one message's delivery events without message content. |
| `/orgs/{slug}/mail/webhooks` | GET | organization member: List delivery-event webhook destinations. |
| `/orgs/{slug}/mail/webhooks/new` | GET, POST | organization owner: Review the webhook form or create a delivery-event destination. |
| `/orgs/{slug}/mail/webhooks/{id}` | GET, POST | organization owner: Review or update an event webhook destination and its subscriptions. |
| `/orgs/{slug}/aliases` | GET | organization member: Manage mail aliases. |
| `/orgs/{slug}/forwards` | GET | organization member: Manage mail forwards. |
| `/orgs/{slug}/mailboxes` | GET | organization member: Manage organization mailboxes. |
| `/orgs/{slug}/mail/relay-ips` | GET, POST | organization owner or admin: List or add a trusted relay IP after its verified mail domain resolves to that IP. |
| `/orgs/{slug}/agents` | GET | organization owner or admin: List and manage agents scoped to the Organization's mail nodes. |
| `/orgs/{slug}/agents/add` | GET, POST | organization owner or admin: Enroll an Organization-scoped mail-ingress Agent with its initial mode and trusted source IP/CIDRs, then reveal its one-time token. |
| `/orgs/{slug}/agents/{name}` | GET, POST | organization owner or admin: Review Agent health and applied mode; POST updates `mail.mode` and trusted source IP/CIDRs with CSRF protection. |
| `/orgs/{slug}/agents/remove` | POST | organization owner or admin: Revoke and remove an Organization agent after confirmation. |
| `/users/agents` | GET | auth: List agents scoped to the user's Organization. |
| `/users/agents/add` | GET, POST | auth: Enroll an Organization-scoped mail-ingress Agent with its initial mode and trusted source IP/CIDRs, then reveal its one-time token. |
| `/users/agents/{name}` | GET, POST | auth: Review an Organization-scoped Agent and update its `mail.mode` and trusted source IP/CIDRs with CSRF protection. |

### API routes

Project API routes are versioned under `/api/{api_version}`. Server Admin access
uses an operator Bearer token; tenant operations use a user or organization
Bearer token and are restricted to its tenant. List requests accept `page` and
`limit` pagination, plus `sort`, `order`, and resource-specific filters where
applicable, as defined by AI.md PART 14.
Success responses contain the requested resource or collection; failures use the
standard API error body defined by AI.md PART 14.

| Method | Path | Auth | Purpose; request and response summary |
|---|---|---|---|
| GET, POST | `/api/{api_version}/server/{admin_path}/users` | Server Admin token | List regular-user accounts or create a pending-activation account with username, email, and optional built-in role; create returns the masked address and a one-time activation URL only when email transport is unavailable or delivery fails. |
| GET, POST | `/api/{api_version}/server/{admin_path}/proxy/routes` | Server Admin account token | List routes or create one with `domain_id` and `upstream_url`; creation requires an active, verified custom domain and an allowed private upstream, and returns route status without secrets. |
| GET, PATCH, DELETE | `/api/{api_version}/server/{admin_path}/proxy/routes/{id}` | Server Admin account token | Read, update `upstream_url` or enabled state, or disable and remove one route; updates revalidate the domain, upstream, and certificate, are audited, and are distributed through the cluster control plane. |
| GET, POST | `/api/{api_version}/server/auth/activate/{token}` | Public one-time activation token | Validate without consuming, or set the password and atomically activate the account. |
| GET, POST | `/api/{api_version}/mail/users` | user, org, or operator token | List mailboxes with filters and pagination, or create a mailbox with organization, domain, address, password, name, quota, and enabled state; returns mailbox data without credentials. |
| GET, PUT, DELETE | `/api/{api_version}/mail/users/{id}` | user, org, or operator token | Read, update, or delete one mailbox in the caller's permitted tenant scope; update accepts mailbox fields and returns the credential-free mailbox. |
| POST | `/api/{api_version}/mail/users/import` | operator token | Import mailbox rows from CSV; returns per-row results and counts. |
| GET | `/api/{api_version}/mail/users/export` | operator token | Export credential-free mailbox data as CSV. |
| GET, POST | `/api/{api_version}/mail/domains` | user, org, or operator token | List domains in scope with `page`, `limit`, `sort` (`id` or `domain`), and `order` (`asc` or `desc`) pagination, or create a domain with organization, domain name, and description; list responses include pagination metadata. User tokens select an organization with `org_id`; organization tokens are fixed to their organization. |
| GET, PUT, DELETE | `/api/{api_version}/mail/domains/{id}` | user, org, or operator token | Read, update, or delete a scoped mail domain; requests include `org_id` for user/operator tokens and update accepts domain name and description. Changing its name resets TXT verification and requires a new challenge. Deletion returns a conflict while mailboxes, aliases, DKIM, SPF, DMARC, or transport records still refer to the domain. |
| GET, POST | `/api/{api_version}/orgs/{slug}/mail/relay-ips` | organization owner or admin token | List trusted relay IPs or add one with a verified Organization mail domain; the domain's A/AAAA records must resolve to the exact IP. |
| GET, DELETE | `/api/{api_version}/orgs/{slug}/mail/relay-ips/{id}` | organization owner or admin token | Read or revoke one Organization-scoped trusted relay IP. |
| POST | `/api/{api_version}/mail/domains/{id}/dkim/keys` | operator token | Generate and persist a 2048-bit DKIM key for the domain selected by `org_id`; returns the selector, public key, and DNS name, never the private key. |
| GET | `/api/{api_version}/mail/domains/{id}/dkim/dns` | user, org, or operator token | Return the active DKIM TXT record for the domain selected by `org_id`; an unconfigured key is returned as `null`. |
| GET | `/api/{api_version}/mail/domains/{id}/dns` | user, org, or operator token | Return the domain's MX record when the server FQDN is configured, SPF and DMARC guidance (including stored policies), and the active DKIM TXT record when configured. |
| PATCH | `/api/{api_version}/mail/domains/{id}/dns` | user, org, or operator token | Update the domain's SPF value and DMARC policy, subdomain policy, percentage, and aggregate report address; returns the refreshed DNS record list. |
| GET, POST | `/api/{api_version}/mail/aliases` | user, org, or operator token | List scoped aliases or create an alias with source, destinations, and owning domain; returns aliases without secret material. |
| GET, PUT, DELETE | `/api/{api_version}/mail/aliases/{id}` | user, org, or operator token | Read, update, or delete a scoped alias; update accepts source and destination fields. |
| GET, POST | `/api/{api_version}/users/aliases` | user token | List or create privacy aliases owned by the authenticated mailbox user; creation accepts a label and verified relay-domain ID and returns the generated alias address. |
| GET, PATCH, DELETE | `/api/{api_version}/users/aliases/{id}` | user token | Read, relabel, disable, restore, or delete one caller-owned privacy alias. |
| POST | `/api/{api_version}/mail/send` | user or organization token with `mail:send` capability | Submit a transactional message using an Organization-verified sender domain; accepts one recipient, subject, and text or HTML body, and returns an opaque message ID. |
| GET | `/api/{api_version}/mail/messages/{id}` | user or organization token | Read the delivery status of a message submitted by the caller's token scope. |
| GET, PUT | `/api/{api_version}/orgs/{slug}/email` | organization owner or admin token | Read the organization email state or request a verified address change; `email: null` removes the address. |
| GET, PUT | `/api/{api_version}/orgs/{slug}/email/preferences` | organization owner or admin token | Read or replace all seven organization notification preferences; security alerts are always enabled. |
| GET | `/api/{api_version}/mail/messages/{id}/events` | user or organization token | Read accepted, delivered, deferred, bounced, rejected, and complaint events for a message in the caller's token scope. |
| POST | `/api/{api_version}/mail/messages/{id}/complaints` | message-owning user or organization token with `mail:send` capability | Report a complaint for a caller-owned message; records a complaint event and suppresses later sends to that recipient within the Organization. |
| GET, POST | `/api/{api_version}/orgs/{slug}/mail/webhooks` | organization token | List or create HTTPS webhook destinations and subscribed delivery-event types; creation returns a write-only signing secret. |
| GET, PATCH, DELETE | `/api/{api_version}/orgs/{slug}/mail/webhooks/{id}` | organization token | Read, update, or delete an organization-owned webhook destination; secret rotation is write-only and returns the new secret once. |
| GET, POST | `/api/{api_version}/mail/forwards` | user, org, or operator token | List forwarding rules in the selected organization or create a rule with `org_id`, `mailbox_id`, destination addresses, local-copy preference, and enabled state. |
| PUT, DELETE | `/api/{api_version}/mail/forwards/{id}` | user, org, or operator token | Update or delete an organization-scoped forwarding rule; update accepts the mailbox, destination addresses, local-copy preference, and enabled state. |
| GET | `/api/{api_version}/mail/queue` | operator token | List native mail-platform queue entries with `limit`, `offset`, and `q` filtering; returns envelope metadata, size, arrival time, status, and reason, never message contents. |
| POST | `/api/{api_version}/mail/queue/flushes` | operator token | Flush the mail queue; returns the operation result. |
| PATCH | `/api/{api_version}/mail/queue/{id}` | operator token | Hold or release a queued message; accepts `{"held":true|false}` and returns the resulting hold state. |
| DELETE | `/api/{api_version}/mail/queue/{id}` | operator token | Delete a queued message; returns the operation result. |
| POST | `/api/{api_version}/mail/queue/{id}/retries` | operator token | Retry delivery of a queued message; returns the operation result. |
| GET | `/api/{api_version}/mail/services` | operator token | Return detected mail service states, versions, and uptime. |
| PATCH | `/api/{api_version}/mail/services/{name}` | operator token | Control an allowlisted installed mail service; the body contains exactly one of `{"running":true|false}`, `{"enabled":true|false}`, or `{"reload":true}` and the response returns the resulting service state. Service changes require operating-system privileges and are audited. |
| GET | `/api/{api_version}/mail/stats?period={period}` | operator token | Return sent/received/delivered/rejected/bounced/deferred and byte totals, current native queue size, and spam/virus counts for `24h`, `7d`, or `30d`; the default period is `24h`. |
| GET | `/api/{api_version}/mail/stats/spam?period={period}` | operator token | Return spam and virus counts for `24h`, `7d`, or `30d`; the default period is `24h`. |
| GET, PUT | `/api/{api_version}/server/{admin_path}/mail/aliases` | Server Admin account token | Read or update native system aliases; `administrator` remains bound to the configured primary-admin contact unless explicitly changed, and `postmaster` cannot be disabled. |
| POST | `/api/{api_version}/server/{admin_path}/mail/migrations/procmail/preview` | Server Admin account token | Accept `{"source":"..."}` with at most 1 MiB of Procmail source; preview a conservative Sieve conversion and return `can_apply`, a Sieve script only when every rule is representable, line-numbered unsupported findings, and line-numbered warnings for recognized settings that are not imported and simple character-class conversions whose matching may be broader than an intended text tag. The operation never executes, saves, or activates source. |
| GET | `/api/{api_version}/server/{admin_path}/mail/reports` | Server Admin account token | List stored daily report metadata and summaries by date, without message bodies. |
| GET | `/api/{api_version}/server/{admin_path}/mail/reports/{date}` | Server Admin account token | Read the daily report summary for a date. |
| GET, PUT | `/api/{api_version}/server/{admin_path}/mail/reports/settings` | Server Admin account token | Read or update the local-time schedule and authorized report recipients. |
| POST | `/api/{api_version}/server/{admin_path}/mail/diagnostics` | Server Admin account token | Start a bounded DNS, SMTP, TLS, authentication, or client-connectivity check and return a diagnostic ID. |
| GET | `/api/{api_version}/server/{admin_path}/mail/diagnostics/{id}` | Server Admin account token | Read redacted results for a previously started diagnostic. |
| GET | `/api/{api_version}/mail/logs` | operator token | Return delivery-log envelope metadata (queue ID, sender, recipient, size, status, delay, DSN, and timestamp), filtered by optional `q` and paginated with `limit` (default 50, maximum 100) and `offset`. Message contents are never returned. |
| GET, POST | `/api/{api_version}/mail/transports` | operator token | List transport rules or create one with `domain`, `transport`, `next_hop`, optional username/password, and active state; responses report password presence without exposing the encrypted credential. |
| PUT, DELETE | `/api/{api_version}/mail/transports/{id}` | operator token | Update or delete a transport rule; omitting `password` preserves it and `clear_password` explicitly removes it. |
| GET, POST | `/api/{api_version}/orgs/{slug}/mail/domains` | organization or operator token | List or create mail domains owned by the organization; returns scoped domain data. |
| GET, PUT, DELETE | `/api/{api_version}/orgs/{slug}/mail/domains/{id}` | organization or operator token | Read, update, or delete an owned mail domain; delete returns a conflict while dependent mail records remain. |
| POST | `/api/{api_version}/orgs/{slug}/mail/domains/{id}/verification` | organization owner or admin token | Issue or rotate a 24-hour TXT ownership challenge; return the `_verify.{domain}` record instructions once. |
| POST | `/api/{api_version}/orgs/{slug}/mail/domains/{id}/verify` | organization owner or admin token | Verify the pending TXT challenge and mark the Organization mail domain verified. |
| GET, POST | `/api/{api_version}/orgs/{slug}/aliases` | organization or operator token | List or create organization aliases; returns scoped alias data. |
| GET, PUT, DELETE | `/api/{api_version}/orgs/{slug}/aliases/{id}` | organization or operator token | Read, update, or delete one organization alias; request bodies contain its domain, source, and destination. |
| GET, POST | `/api/{api_version}/orgs/{slug}/mailboxes` | organization or operator token | List or create organization mailboxes; returns mailbox data without credentials. |
| GET, PUT, DELETE | `/api/{api_version}/orgs/{slug}/mailboxes/{id}` | organization or operator token | Read, update, or delete one organization mailbox; updates accept address, name, quota, enabled state, and optional password. |

| GET, POST | `/api/{api_version}/server/{admin_path}/agents` | Server Admin account token | List operator-scoped mail-node agents or create a pending agent and disclose its one-time token once. |
| GET, PATCH, DELETE | `/api/{api_version}/server/{admin_path}/agents/{name}` | Server Admin account token | GET returns scope, desired/applied `mail.mode`, trusted sources, configuration revision, and health; PATCH accepts name/tags plus `mail.mode` and `mail.trusted_sources` and returns the desired revision; DELETE removes the Agent and revokes its token. Mode changes send signed desired state. |
| POST | `/api/{api_version}/server/{admin_path}/agents/{name}/token` | Server Admin account token | Regenerate the agent token and disclose it once. |
| GET | `/api/{api_version}/server/{admin_path}/agents/{name}/metrics` | Server Admin account token | Read the agent's bounded node, protocol, queue, storage, connection, and applied-configuration reports. |
| POST | `/api/{api_version}/server/{admin_path}/agents/register` | Server Admin agent token | Register the agent once with hostname, OS, architecture, version, and tags. |
| POST | `/api/{api_version}/server/{admin_path}/agents/heartbeat` | Server Admin agent token | Report liveness, version, uptime, and signed-policy state. |
| POST | `/api/{api_version}/server/{admin_path}/agents/report` | Server Admin agent token | Submit bounded node and service health; never message content, credentials, or recipient addresses. |
| GET | `/api/{api_version}/server/{admin_path}/agents/policy` | Server Admin agent token | Poll this agent's signed, typed desired-state instructions after `after_seq`. |
| GET | `/api/{api_version}/server/{admin_path}/agents/agent/binaries/{project_name}-agent-{os}-{arch}` | Server Admin agent token | Download a published, checksum-verified agent binary. |
| GET, POST | `/api/{api_version}/users/agents` | User account token | List user-scoped mail-node agents or create a pending agent for the user's Organization. |
| GET, PATCH, DELETE | `/api/{api_version}/users/agents/{name}` | User account token | GET returns scope, desired/applied `mail.mode`, trusted sources, configuration revision, and health; PATCH accepts name/tags plus `mail.mode` and `mail.trusted_sources` and returns the desired revision; DELETE removes the Agent and revokes its token. Mode changes send signed desired state. |
| POST | `/api/{api_version}/users/agents/{name}/token` | User account token | Regenerate the agent token and disclose it once. |
| GET | `/api/{api_version}/users/agents/{name}/metrics` | User account token | Read the agent's scoped node, protocol, queue, storage, and service reports. |
| POST | `/api/{api_version}/users/agents/register` | User agent token | Register the agent once with hostname, OS, architecture, version, and tags. |
| POST | `/api/{api_version}/users/agents/heartbeat` | User agent token | Report liveness, version, uptime, and signed-policy state. |
| POST | `/api/{api_version}/users/agents/report` | User agent token | Submit bounded node and service health; never message content, credentials, or recipient addresses. |
| GET | `/api/{api_version}/users/agents/policy` | User agent token | Poll this agent's signed, typed desired-state instructions after `after_seq`. |
| GET | `/api/{api_version}/users/agents/agent/binaries/{project_name}-agent-{os}-{arch}` | User agent token | Download a published, checksum-verified agent binary. |
| GET, POST | `/api/{api_version}/orgs/{slug}/agents` | Organization account token | List Organization mail-node agents or create a pending agent scoped to that Organization. |
| GET, PATCH, DELETE | `/api/{api_version}/orgs/{slug}/agents/{name}` | Organization account token | GET returns scope, desired/applied `mail.mode`, trusted sources, configuration revision, and health; PATCH accepts name/tags plus `mail.mode` and `mail.trusted_sources` and returns the desired revision; DELETE removes the Agent and revokes its token. Mode changes send signed desired state. |
| POST | `/api/{api_version}/orgs/{slug}/agents/{name}/token` | Organization account token | Regenerate the agent token and disclose it once. |
| GET | `/api/{api_version}/orgs/{slug}/agents/{name}/metrics` | Organization account token | Read the agent's scoped node, protocol, queue, storage, and service reports. |
| POST | `/api/{api_version}/orgs/{slug}/agents/register` | Organization agent token | Register the agent once with hostname, OS, architecture, version, and tags. |
| POST | `/api/{api_version}/orgs/{slug}/agents/heartbeat` | Organization agent token | Report liveness, version, uptime, and signed-policy state. |
| POST | `/api/{api_version}/orgs/{slug}/agents/report` | Organization agent token | Submit bounded node and service health; never message content, credentials, or recipient addresses. |
| GET | `/api/{api_version}/orgs/{slug}/agents/policy` | Organization agent token | Poll this agent's signed, typed desired-state instructions after `after_seq`. |
| GET | `/api/{api_version}/orgs/{slug}/agents/agent/binaries/{project_name}-agent-{os}-{arch}` | Organization agent token | Download a published, checksum-verified agent binary. |

### Guided setup

The AI.md guided setup creates the initial Primary Admin and requires an
administrator email address. The native mail platform uses that address as
the default destination of the `administrator` system alias and daily mail
report. Operators then configure verified mail domains and the native mail
services; spam and malware protection are built-in product behavior, not
optional external components.

### JavaScript features

| File | Page or component | User action | Why HTML, CSS, and the server cannot do it |
|------|------------------|-------------|--------------------------------------------|
| `src/server/static/js/components/webauthn.js` | Login, email settings, privacy, and admin reauthentication controls | Choose a passkey to complete an account login or prove identity for a protected change. | The browser WebAuthn API must create an assertion from the server challenge after the user's gesture. |
| `src/server/static/js/components/passkey-manager.js` | User passkeys page | Register a passkey and acknowledge the one-time recovery-key display. | The browser WebAuthn API must create a credential from the server challenge after the user's gesture. |
| `src/server/static/js/components/setup-token.js` | Initial setup page | Enter a setup token and receive immediate server-verification status. | HTML validation cannot verify a token against the server; the ordinary setup form remains available without JavaScript. |
| `src/server/static/js/components/contact-captcha.js` | Contact form | Load the configured CAPTCHA challenge when the form is displayed. | The configured CAPTCHA provider renders and validates its interactive challenge through its browser API. |
| `src/server/static/js/components/offline-recovery.js` | Shared site shell | Recover after a failed page boot by clearing stale service-worker/cache state and reloading. | HTML and CSS cannot inspect browser cache/service-worker state or unregister stale workers. |
| `src/server/static/js/components/component-gallery.js` | Component gallery | Open and close the gallery's interactive dialog examples. | HTML and CSS alone cannot invoke the native modal dialog API or record the example's close transition. |
| `src/server/static/js/components/notification-channel.js` | Admin notification channel | Receive unread-count changes and new notifications while the admin shell is open. | A live server push requires the browser WebSocket API; the server-rendered notification pages remain available without JavaScript. |
| `src/server/static/js/components/navigation-drawer.js` | Public and admin navigation drawers | Open the drawer and navigate it with keyboard focus kept inside until it closes. | CSS can show the checkbox-controlled drawer but cannot move, trap, and restore browser focus or make the background inert. |
| `src/server/static/js/app.js` | Shared site shell | Retry safe reads during a transient server outage and apply an available service-worker update after protecting dirty forms. | HTML and CSS cannot inspect fetch responses, abort stalled requests, or coordinate the browser service-worker lifecycle. |
