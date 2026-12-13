## Project description

Postelyra is a self-hosted mail platform for administering Postfix, Dovecot, spam filtering, virus scanning, and related mail services. Server operators manage the mail infrastructure, while organizations manage their own domains, mailboxes, outbound email, and aliases. Applications submit transactional messages through an API for delivery by the configured mail stack and receive delivery events through configured webhooks. Mailbox owners create privacy aliases, receive forwarded messages, and reply through those aliases using their existing mail clients. Alias and sending controls are available through the web interface and API. Postelyra is not a webmail client.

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

Postelyra administers an existing mail stack (Postfix, Dovecot,
SpamAssassin/Rspamd, ClamAV, and related components). In scope: service
detection/control, virtual and system user management, domain/DKIM/DNS
management, aliases/forwarding/vacation/sieve, spam and virus filtering
configuration, TLS/DKIM/SPF/DMARC/SASL/Fail2ban configuration, mail queue
management, and delivery/spam statistics and log viewing. Applications can
submit transactional messages through an authenticated API, with Postfix
handling delivery. Organizations can review message outcomes and subscribe
to delivery events through webhooks. Mailbox owners can create privacy aliases
on a Postelyra-operated relay domain, route incoming mail to their mailbox,
reply to forwarded messages through the alias from their normal mail client,
and manage each alias through the web interface and API.

Postelyra is a multi-tenant mail hosting platform: Organizations own their
mail domains and users, who self-serve within their Organization's scope.
Server Admins manage the platform and its tenants.

Non-goals: Postelyra is not a webmail client (no message reading/composing
UI) and not an MTA/IMAP/spam-filter reimplementation (it wraps and
configures Postfix/Dovecot/SpamAssassin/ClamAV rather than replacing them).
Postelyra does not promise to prevent spam or malware beyond the protections
provided by mail filtering components that are installed and configured.
Clustering manages the platform across nodes operating the same mail stack;
it is separate from tenant ownership.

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
  signing credentials, and custom-domain verification material are sensitive.
- **Mailbox and tenant data:** email addresses, vacation messages, domain and
  mailbox settings, aliases, forwards, and membership details are sensitive
  and belong to their owner or Organization.
- **Mail content:** Postelyra does not provide message reading or composing.
  Outbound bodies are handed to the mail service and are not retained; queue
  and delivery history contain message and envelope metadata only.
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

- Postelyra does not retain submitted message bodies after handing them to the
  configured mail service. Delivery history and webhooks contain delivery
  metadata only.
- Privacy-alias replies may reach only the original inbound sender and must
  present the alias as the sender. The mailbox owner's address is not disclosed
  to the inbound sender.
- Organizations may use webhooks to receive subscribed delivery events. A
  webhook destination is an external recipient of that Organization's event
  metadata; it receives no message body or another Organization's data.
- No other product-level security exceptions are intended. Mandatory security
  requirements in AI.md remain in force.

### Trust boundaries & external services

- **Mail services** (Postfix, Dovecot, filtering and scanning components) run
  independently of Postelyra and process mail under their own service
  identities. Postelyra presents their status and management to operators.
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
- Component Detection: Auto-detect installed mail services (Postfix, Dovecot, SpamAssassin, etc.)
- Service Control: Start, stop, restart, and reload available mail services
- Configuration Editor: Web-based config file editing with validation
- Template System: Pre-configured templates for common setups
- Backup/Restore: Save and restore complete mail stack configurations

#### User Management
- System Users: Manage Unix system users with email access
- Virtual Users: Database-backed virtual mailboxes (no shell access)
- User Mapping: Map between system users and email identities
- Bulk Operations: Import/export users from CSV
- Password Management: Change passwords and enforce password policies for panel and mailbox accounts

#### Domain Management
- Virtual Domains: Host multiple email domains on one server
- Domain Aliases: Mirror one domain to another
- Catchall Addresses: Catch-all inbox for undefined addresses
- Domain DKIM: Per-domain DKIM signing keys (generate, rotate, export DNS records)
- DNS Helper: Show required DNS records (MX, SPF, DKIM, DMARC)

#### Alias & Forwarding
- Email Aliases: Create aliases pointing to local or remote addresses
- Forwarding Rules: Forward mail to multiple destinations
- Vacation Messages: Auto-reply configuration
- Sieve Filters: Advanced mail filtering rules (if Dovecot supports)
- Privacy Aliases: Mailbox owners can generate unique addresses on a
  Postelyra-operated relay domain, label them, forward incoming mail to their
  mailbox, remove known tracker parameters and remote tracking pixels by
  default, disable or re-enable them, and delete them. Senders see only the
  alias address, not the destination mailbox. Owners manage privacy aliases
  from self-service pages and the authenticated API. Owners can reply to
  forwarded messages through the alias using their normal mail client; replies
  go only to the original sender and do not reveal the owner's mailbox address.

#### Transactional Email API
- Applications can submit transactional email through an authenticated
  `mail:send` API token for delivery by the configured Postfix service, using
  sender domains verified for their Organization.
- Each accepted message receives an opaque message ID that authorized callers
  can use to review its delivery status and event history.
- Organizations can receive event notifications for accepted, delivered,
  deferred, bounced, rejected, and complaint outcomes through their subscribed
  webhooks. Permanent bounces and complaints suppress later sends to that
  recipient within the Organization.
- Bulk and marketing campaigns are outside this transactional API.

#### Spam & Virus Protection
- SpamAssassin: Configure spam detection rules and scores
- Rspamd: Alternative modern spam filtering
- Pyzor/Razor: Collaborative spam detection networks
- Amavisd-new: Content filter integration
- ClamAV: Virus scanning for attachments
- Greylisting: Temporary rejection for spam reduction
- Blocklists: DNS-based blocklists (RBL/DNSBL)
- Whitelists: Trusted sender lists

#### Security & Authentication
- TLS/SSL: Configure TLS for SMTP, IMAP, POP3
- Let's Encrypt: Automatic certificate generation and renewal
- DKIM: DomainKeys Identified Mail signing
- SPF: Sender Policy Framework validation
- DMARC: Domain-based Message Authentication
- SASL: SMTP authentication configuration
- Fail2ban: Brute force protection (if installed)

#### Monitoring & Logs
- Mail Queue: View and manage Postfix queue (list, hold, delete, flush)
- Delivery Stats: Success/failure rates, bounce tracking
- Spam Statistics: Detection rates, false positives
- Service Status: Real-time health of all components
- Log Viewer: Search and filter mail logs
- Alerts: Email/webhook notifications for issues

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
| `/server/{admin_path}/domains` | GET | Server Admin: Review and manage organization-owned custom panel domains. |
| `/server/{admin_path}/domains/audit` | GET | Server Admin: Review custom-domain ownership and lifecycle events. |
| `/server/{admin_path}/domains/{domain}` | GET | Server Admin: Review one custom domain, verification, and certificate status. |
| `/server/{admin_path}/domains/{domain}/suspend` | POST | Server Admin: Suspend a custom domain. |
| `/server/{admin_path}/domains/{domain}/unsuspend` | POST | Server Admin: Restore a suspended custom domain. |
| `/server/{admin_path}/domains/{domain}/delete` | POST | Server Admin: Force-delete a custom domain after typed confirmation. |
| `/server/{admin_path}/mail/relay-domains` | GET, POST | Server Admin: Manage verified Postelyra-operated domains used for privacy aliases. |
| `/server/{admin_path}/mail/domains` | GET | Server Admin: List and manage mail domains. |
| `/server/{admin_path}/mail/domains/{id}/dkim` | GET | Server Admin: View and manage a domain's DKIM key and DNS record. |
| `/server/{admin_path}/mail/domains/aliases` | GET | Server Admin: Manage domain aliases. |
| `/server/{admin_path}/mail/transports` | GET | Server Admin: Manage outbound mail transports. |
| `/server/{admin_path}/mail/queue` | GET | Server Admin: Inspect and manage queued mail. |
| `/server/{admin_path}/mail/logs` | GET | Server Admin: Review mail delivery logs. |
| `/server/{admin_path}/mail/stats` | GET | Server Admin: Review mail statistics. |
| `/server/{admin_path}/mail/services` | GET | Server Admin: Inspect and manage mail services. |
| `/server/{admin_path}/users` | GET, POST | Server Admin: List regular-user accounts and create pending accounts with one-time activation links. |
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
| `/orgs/{slug}/mail/domains/{id}/dns` | GET | organization member: View mail-domain DNS records. |
| `/orgs/{slug}/mail/messages` | GET | organization member: Review transactional messages and their delivery state. |
| `/orgs/{slug}/mail/messages/{id}` | GET | organization member: Review one message's delivery events without message content. |
| `/orgs/{slug}/mail/webhooks` | GET | organization member: List delivery-event webhook destinations. |
| `/orgs/{slug}/mail/webhooks/new` | GET, POST | organization owner: Review the webhook form or create a delivery-event destination. |
| `/orgs/{slug}/mail/webhooks/{id}` | GET, POST | organization owner: Review or update an event webhook destination and its subscriptions. |
| `/orgs/{slug}/aliases` | GET | organization member: Manage mail aliases. |
| `/orgs/{slug}/forwards` | GET | organization member: Manage mail forwards. |
| `/orgs/{slug}/mailboxes` | GET | organization member: Manage organization mailboxes. |

### API routes

Project API routes are versioned under `/api/{api_version}`. Server Admin access
uses an operator Bearer token; tenant operations use a user or organization
Bearer token and are restricted to its tenant. List requests accept `limit`,
`offset`, `sort`, `order`, and resource-specific filters where applicable.
Success responses contain the requested resource or collection; failures use the
standard API error body defined by AI.md PART 14.

| Method | Path | Auth | Purpose; request and response summary |
|---|---|---|---|
| GET, POST | `/api/{api_version}/server/{admin_path}/users` | Server Admin token | List regular-user accounts or create a pending-activation account with username, email, and optional built-in role; create returns the masked address and a one-time activation URL only when email transport is unavailable or delivery fails. |
| GET, POST | `/api/{api_version}/server/auth/activate/{token}` | Public one-time activation token | Validate without consuming, or set the password and atomically activate the account. |
| GET, POST | `/api/{api_version}/mail/users` | user, org, or operator token | List mailboxes with filters and pagination, or create a mailbox with organization, domain, address, password, name, quota, and enabled state; returns mailbox data without credentials. |
| GET, PUT, DELETE | `/api/{api_version}/mail/users/{id}` | user, org, or operator token | Read, update, or delete one mailbox in the caller's permitted tenant scope; update accepts mailbox fields and returns the credential-free mailbox. |
| POST | `/api/{api_version}/mail/users/import` | operator token | Import mailbox rows from CSV; returns per-row results and counts. |
| GET | `/api/{api_version}/mail/users/export` | operator token | Export credential-free mailbox data as CSV. |
| GET, POST | `/api/{api_version}/mail/domains` | user, org, or operator token | List domains in scope with `limit`, `offset`, `sort` (`id` or `domain`), and `order` (`asc` or `desc`) pagination, or create a domain with organization, domain name, and description; list responses include pagination metadata. User tokens select an organization with `org_id`; organization tokens are fixed to their organization. |
| GET, PUT, DELETE | `/api/{api_version}/mail/domains/{id}` | user, org, or operator token | Read, update, or delete a scoped mail domain; requests include `org_id` for user/operator tokens and update accepts domain name and description. Deletion returns a conflict while mailboxes, aliases, DKIM, SPF, DMARC, or transport records still refer to the domain. |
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
| GET | `/api/{api_version}/mail/queue` | operator token | List Postfix queue entries with `limit`, `offset`, and `q` filtering; returns envelope metadata, size, arrival time, status, and reason, never message contents. |
| POST | `/api/{api_version}/mail/queue/flushes` | operator token | Flush the mail queue; returns the operation result. |
| PATCH | `/api/{api_version}/mail/queue/{id}` | operator token | Hold or release a queued message; accepts `{"held":true|false}` and returns the resulting hold state. |
| DELETE | `/api/{api_version}/mail/queue/{id}` | operator token | Delete a queued message; returns the operation result. |
| POST | `/api/{api_version}/mail/queue/{id}/retries` | operator token | Retry delivery of a queued message; returns the operation result. |
| GET | `/api/{api_version}/mail/services` | operator token | Return detected mail service states, versions, and uptime. |
| PATCH | `/api/{api_version}/mail/services/{name}` | operator token | Control an allowlisted installed mail service; the body contains exactly one of `{"running":true|false}`, `{"enabled":true|false}`, or `{"reload":true}` and the response returns the resulting service state. Service changes require operating-system privileges and are audited. |
| GET | `/api/{api_version}/mail/stats?period={period}` | operator token | Return sent/received/bounced/deferred and byte totals, current Postfix queue size, and spam/virus counts for `24h`, `7d`, or `30d`; the default period is `24h`. |
| GET | `/api/{api_version}/mail/stats/spam?period={period}` | operator token | Return spam and virus counts for `24h`, `7d`, or `30d`; the default period is `24h`. |
| GET | `/api/{api_version}/mail/logs` | operator token | Return delivery-log envelope metadata (queue ID, sender, recipient, size, status, delay, DSN, and timestamp), filtered by optional `q` and paginated with `limit` (default 50, maximum 100) and `offset`. Message contents are never returned. |
| GET, POST | `/api/{api_version}/mail/transports` | operator token | List transport rules or create one with `domain`, `transport`, `next_hop`, optional username/password, and active state; responses report password presence without exposing the encrypted credential. |
| PUT, DELETE | `/api/{api_version}/mail/transports/{id}` | operator token | Update or delete a transport rule; omitting `password` preserves it and `clear_password` explicitly removes it. |
| GET, POST | `/api/{api_version}/orgs/{slug}/mail/domains` | organization or operator token | List or create mail domains owned by the organization; returns scoped domain data. |
| GET, PUT, DELETE | `/api/{api_version}/orgs/{slug}/mail/domains/{id}` | organization or operator token | Read, update, or delete an owned mail domain; delete returns a conflict while dependent mail records remain. |
| GET, POST | `/api/{api_version}/orgs/{slug}/aliases` | organization or operator token | List or create organization aliases; returns scoped alias data. |
| GET, PUT, DELETE | `/api/{api_version}/orgs/{slug}/aliases/{id}` | organization or operator token | Read, update, or delete one organization alias; request bodies contain its domain, source, and destination. |
| GET, POST | `/api/{api_version}/orgs/{slug}/mailboxes` | organization or operator token | List or create organization mailboxes; returns mailbox data without credentials. |
| GET, PUT, DELETE | `/api/{api_version}/orgs/{slug}/mailboxes/{id}` | organization or operator token | Read, update, or delete one organization mailbox; updates accept address, name, quota, enabled state, and optional password. |

### Guided setup

Operators can use a guided setup experience to configure the mail stack,
initial administrator, mail domains, and optional filtering components. The
setup explains unavailable optional components and lets operators proceed
without them.
