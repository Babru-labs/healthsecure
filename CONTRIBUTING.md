# Contributing to HealthSecure

## Setup

```bash
git clone <repo>
cd healthsecure
python3.13 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest -v
```

Python 3.10–3.13 supported (declared in `pyproject.toml`). Python 3.14 is
not supported yet (deferred until upstream wheels stabilize).

## Adding a new check module

1. Drop the file in `scanner/modules/your_check.py`.
2. Expose a single public entry point:
   ```python
   def scan(client: SafeHttpClient, ...) -> Iterator[Finding]:
       yield from ...
   ```
   It's a **generator** that yields `Finding` objects. Use `yield`, not
   `return [...]`.
3. Any kwarg whose name matches a `ScanTarget` attribute will be
   auto-forwarded by the orchestrator (e.g. `test_user_ids: list[str]`).
   No plumbing in `core.py` required.
4. Pull all compliance citations from `scanner.compliance.mapping_for(
   Category.X)`. Never hardcode HIPAA / GDPR / HITRUST / DPDP strings in
   module code — if the citation isn't in `scanner/compliance.py`, add it
   there first.
5. All HTTP traffic must go through `SafeHttpClient`. The one exception
   is raw TLS/socket inspection (cert validation, protocol probes) —
   document that bypass in the module docstring.
6. Register the module in `scanner/core.py` by importing it and adding
   one line to `_MODULES`.

## Test policy

- Every module needs a corresponding `tests/test_your_check.py`.
- At least one **positive** case (vulnerability detected) and one
  **negative** case (clean target, no false positive).
- Mock HTTP traffic with a localhost `http.server` (or Flask) running on
  `127.0.0.1`. **Never reach an external network from tests.**
- For HTTPS-dependent checks, factor logic into testable helpers
  (`_check_cert_expiration` etc.) and unit-test those directly with
  synthetic inputs.

## Code style

- Type hints on every function signature.
- Docstrings on every module and every public function. Private helpers
  only get docstrings if the WHY isn't obvious.
- Line length 100.
- `ruff` for formatting and lint:
  ```bash
  ruff check scanner/ reports/ tests/
  ruff format scanner/ reports/ tests/
  ```
- Prefer dataclasses over dicts for structured data.
- Keep modules under ~300 lines; split if larger.

## Commit messages

Conventional Commits:

- `feat:` — new check module, new CLI flag, new functionality
- `fix:` — bug fix
- `test:` — adding or correcting tests only
- `docs:` — README / CONTRIBUTING / inline docs only
- `chore:` — tooling, deps, CI, config; no behavior change

Scope optional: `feat(scanner): ...`, `fix(cli): ...`.

## Releasing

(Internal — placeholder while versioning policy stabilizes.)
