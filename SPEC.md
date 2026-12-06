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

## Optional Part Activation

**Activated:** PART 34 (Multi-User), PART 35 (Organizations), PART 36 (Custom Domains).
All three are NON-NEGOTIABLE per AI.md once activated — full compliance with each PART is required.

| PART | Status | Scope for Postelyra |
|------|--------|----------------------|
| 34 — Multi-User | Activated | Regular User accounts (self-service mail users): change own password, set own vacation message, view own quota. Separate from Server Admin (PART 17). |
| 35 — Organizations | Activated | Requires PART 34. Orgs are the tenancy unit — each Org owns one or more mail Domains (`VirtualDomain`) and has member Users who manage only their Org's domains. Server Admin retains full cross-tenant control. |
| 36 — Custom Domains | Activated | Two applications, both in scope: (1) mail domains (`VirtualDomain`) are Org/User-owned per the PART 35 tenancy model; (2) the Postelyra panel UI itself may be served under an Org's own custom domain, with automatic Let's Encrypt (HTTP-01/TLS-ALPN-01/DNS-01) certificate issuance and TXT-record ownership verification, per PART 36's standard pattern. |

**Rationale:** Postelyra is a multi-tenant mail hosting platform — Organizations
sign up, own their mail domains, and manage their own Users, rather than a single Server
Admin manually provisioning every domain and mailbox. See IDEA.md → Business logic for the
full Roles & permissions, Data model, Trust boundaries, and Threat model detail this
activation drives.
