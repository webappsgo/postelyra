# AI.md Template Issues

- `AI.md` line 9917 requires the generated admin API token from
  `POST /api/{api_version}/server/{admin_path}/setup/token` to be shown once
  and replaced rather than repeated when acknowledgement is lost. The submit
  guard at line 27654 requires an identical state-changing POST during its
  five-second retention window to receive the exact original response. These
  requirements conflict for that route because replaying its response repeats
  the one-time token. Clarify which behavior takes precedence or define an
  explicit exception.
- `AI.md` lines 2995 and 70780 say IDEA.md route paths appear only under
  `### API routes`. PART 14 at line 23988 requires a separate `### Page routes`
  inventory for project pages and form actions, and PART 16 at line 33479
  refers to project actions listed there. Clarify whether project page and
  action paths belong in IDEA.md and how the route conformance test should
  distinguish template routes from project-defined routes.
