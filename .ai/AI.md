# mailadmin project rules

Read `AI.md` as the authoritative implementation requirements and `SPEC.md` as
project-specific decisions that must remain consistent with AI.md. Read the
applicable `.ai/rules/*.md` before editing and keep implementation, tests, and
documentation aligned. Go builds and checks run through Docker with
`CGO_ENABLED=0`; do not edit `AI.md`.
