# postelyra — Claude Code Loader

Rule hierarchy: **AI.md is the source of truth; SPEC.md must remain consistent with it; IDEA.md defines product intent.** AI.md is read-only.

| File | Role |
|------|------|
| `AI.md` | HOW — full implementation spec (PART 0-37). Read the relevant PART before implementing. |
| `IDEA.md` | WHAT — project description, variables, business logic. |
| `SPEC.md` | Project-specific decisions and activated parts, consistent with AI.md; all eight OS/architecture targets are required. |

## Non-negotiables

- `CGO_ENABLED=0`; build only via `make build` (Docker, never host Go).
- Dockerfile lives in `docker/Dockerfile`, never the repo root. No `.env` files.
- Passwords: Argon2id. Tokens: SHA-256 hashed. Never plaintext.
- Booleans parse via `config.ParseBool()`, never `strconv.ParseBool()`.
- Singular package directories (`handler/`, `model/`), server-side rendering only.
- No feature gating, no premium tiers, no usage quotas.

For anything else, read the matching PART in `AI.md`.
