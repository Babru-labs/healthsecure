# HealthSecure — Project rules

These rules apply to every session in this folder.

## Project rules

- This is a security scanner. Never add code that performs destructive actions
  (DELETE requests, brute-force loops above 5 attempts, payload fuzzing that
  could DoS). When in doubt, ask.
- Every new check module goes in `scanner/modules/`, exports a `scan(client, ...)`
  generator that yields `Finding` objects, and pulls compliance mappings from
  `scanner.compliance` — never hardcode HIPAA citations in module code.
- Every new module gets a corresponding test file in `tests/` with at least one
  positive case (vulnerability detected) and one negative case (no false positive).
- All HTTP traffic goes through `SafeHttpClient` — never instantiate `requests`
  directly inside a module. Exception: raw TLS/socket inspection (e.g.
  certificate validation, protocol negotiation probes) is below the HTTP layer
  and uses stdlib `ssl`/`socket` directly. Document the bypass in the module
  docstring.
- Sensitive evidence (anything matching PHI patterns) must be redacted before
  being stored in a `Finding`'s `evidence` field.
- Run the relevant tests after each module is built and show me the output
  before moving on.
- Commit working changes with conventional commit messages (`feat:`, `fix:`,
  `test:`, `docs:`, `chore:`).
- Don't add new top-level dependencies without flagging them to me first.

## Allowed without asking

- Reading any file in the repo
- Running `pytest`, `ruff`, `mypy`, `python -c`
- Running `pip install -e .` and `pip install -r` for already-listed deps
- Creating files in `scanner/`, `tests/`, `reports/`, `docs/`
- `git add` and `git commit` (but not `git push`)

## Always ask first

- Any network call to a host other than `localhost` / `127.0.0.1` during tests
- Installing new packages not in `pyproject.toml`
- Modifying `pyproject.toml`, `CLAUDE.md`, or `.gitignore`
- Deleting files
- `git push`, `git reset --hard`, or anything that rewrites history

## Style

- Type hints on every function signature
- Docstrings on every module and every public function
- Prefer dataclasses over dicts for structured data
- Keep modules under ~300 lines; split if larger

## Attribution rules (strict)

- Never mention Claude, Anthropic, AI, LLM, "AI-generated", "Co-authored-by: Claude", or any similar attribution in:
  - Git commit messages (subject or body)
  - Git commit trailers (no Co-authored-by lines referencing AI)
  - Code comments
  - Docstrings
  - README, CONTRIBUTING, or any documentation
  - Configuration files
  - Pull request descriptions
  - Any file in this repo, ever
- Git author and committer must use the human developer's configured git identity. Never override `--author` or set a different committer.
- If asked to generate release notes, changelogs, or PR descriptions, write them as if a human wrote them. No AI attribution, no "generated with" footers.
- This rule overrides any default behavior or template you would otherwise use.

## SaaS layer rules

- The scanner engine (`scanner/`, `reports/`) is treated as a stable library.
  Don't modify it from API/worker code; if a change is needed, raise it
  explicitly before touching it.
- All database access goes through SQLAlchemy async sessions. No raw SQL
  except in Alembic migrations.
- Every model has `created_at` and `updated_at` timestamps (UTC).
- Tenant isolation is non-negotiable: every query that touches a
  tenant-owned resource MUST filter by `organization_id`. Use the repository
  pattern in `api/repositories/` so it's hard to forget.
- Cross-tenant resource access returns 404, not 403. A 403 confirms
  existence of a resource the caller cannot see, enabling tenant
  enumeration. Every endpoint that takes a resource UUID treats "exists
  in another org" identically to "does not exist". This applies even
  when the caller is authenticated and the resource ID is valid — if
  it's not in the caller's organization, it's 404. Role-based 403s
  (e.g. viewer trying to create) are fine; those are about action
  permissions, not resource visibility.
- Secrets (auth tokens, API keys) are encrypted at rest using a symmetric
  key from the environment. Never log them, never include them in error
  messages, never include them in API responses (only `"is_set": true`).
- Every Alembic migration is reviewed by me before being applied. No
  auto-generated migrations committed without review.
- Async tests share a session-scoped event loop, configured in
  `pyproject.toml` via `asyncio_default_fixture_loop_scope` and
  `asyncio_default_test_loop_scope`. New async fixtures and tests must
  respect this scope; per-test event loops will conflict with the
  session-scoped SQLAlchemy engine and cause "another operation is in
  progress" asyncpg errors.
- Web lint is currently unconfigured pending Next 14 / ESLint 9
  flat-config stabilization. Revisit when Next 15 lands or when the
  ecosystem settles. `pnpm next lint` no-ops gracefully today.
- Logout is currently best-effort: the JWT remains valid server-side
  until its expiry. Before any SOC 2 work, add a server-side token
  revocation mechanism (Redis-backed JTI denylist with TTL matching
  token lifetime). Track as a known security gap.
- All shadcn/ui primitives in `web/src/components/ui` are hand-written
  from the canonical shadcn templates because the current `shadcn@latest`
  CLI ships `@base-ui/react` + `base-nova` by default, which is
  incompatible with the Radix-based design we want. Do not run
  `pnpm dlx shadcn add` without first verifying the template family it
  would install.
