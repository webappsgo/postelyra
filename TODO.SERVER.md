# AI.md Template Issues

- AI.md lines 138 and 142–147 call AI.md the authoritative source of truth, but then state that SPEC.md overrides AI.md, including mandatory requirements. These hierarchy rules contradict each other. The project instruction is that AI.md remains the source of truth; update the template hierarchy so SPEC.md can record decisions and add feature contracts without overriding AI.md.
- AI.md line 36390 says every setup step uses a CSRF-protected form, while lines 37979–37980 explicitly exempt the initial setup-token POST from CSRF because the visible setup token is its credential. Follow the specific token-entry exception for implementation; clarify the general statement in the template.
