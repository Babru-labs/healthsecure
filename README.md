# HealthSecure

A pen-testing scanner aimed at early-stage health startups. HealthSecure runs
a curated set of application-security checks against your APIs and web
endpoints and maps every finding to the regulations your auditors actually
ask about: **HIPAA Security Rule**, **GDPR**, **HITRUST CSF**, and **India's
DPDP Act**.

It is built for solo founders and small security teams who need a
defensible first scan before their first SOC 2 / HIPAA assessment, and who
do not have the budget for a full enterprise DAST suite.

## What it checks

- PHI/PII leakage (response bodies, error messages, logs)
- IDOR and broken object-level authorization
- Authentication and session weaknesses
- Authorization / privilege-escalation patterns
- Injection (SQLi, NoSQLi, command)
- Cross-site scripting
- Security headers (CSP, HSTS, X-Content-Type-Options, etc.)
- TLS configuration
- Crypto hygiene
- Audit-logging gaps (HIPAA 164.312(b))
- Common misconfigurations
- SSRF
- Open redirects

Every finding includes specific compliance citations (e.g.
`HIPAA 164.312(a)(1)`, `GDPR Art. 32`) so you can hand the report to a
compliance lead without translation.

## Quick start

```bash
# Install
pip install -e ".[dev]"

# Run a scan
healthsecure scan https://api.example-health.com \
    --auth-token "$TOKEN" \
    --scope api.example-health.com \
    --json-out report.json
```

### Important: scope

Pass `--scope` (repeatable) to declare which hosts you are authorized to
test. The built-in `SafeHttpClient` refuses any out-of-scope request — a
guardrail against accidentally hitting partner clinics, third-party SSO
IdPs, or analytics endpoints. If you omit `--scope`, scanning is restricted
to the target host only.

### Rate limiting

Default is 5 requests/second. Health systems are often under-provisioned;
do not raise this for production-adjacent targets.

## Project layout

```
scanner/
  cli.py            # Click CLI
  core.py           # Scan orchestrator
  models.py         # Finding / Severity / Category / ScanTarget / ScanResult
  compliance.py     # Category -> HIPAA/GDPR/HITRUST/DPDP citations
  modules/          # Individual check modules
  utils/
    http_client.py  # SafeHttpClient (scope + rate limit + auth)
reports/            # HTML + JSON report generators
tests/
```

## Legal

Only scan systems you are authorized to test. HealthSecure sends a
tell-tale `User-Agent: HealthSecure-Scanner/0.1` header so operators can
identify the traffic.

## Status

MVP / alpha. Check modules are intentionally unshipped in this scaffold —
they land in subsequent commits.
