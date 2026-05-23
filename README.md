# HealthSecure

A pen-testing scanner aimed at early-stage health startups. HealthSecure
runs a curated set of application-security checks against your APIs and
web endpoints and maps every finding to the regulations your auditors
actually ask about: **HIPAA Security Rule**, **GDPR**, **HITRUST CSF**,
and **India's DPDP Act**.

Built for solo founders and small security teams who need a defensible
first scan before a SOC 2 / HIPAA assessment, without the cost of a full
enterprise DAST suite.

## Quick start

```bash
pip install healthsecure
healthsecure init
healthsecure scan --target https://api.example-health.com --output report.html
```

`healthsecure init` writes a commented `healthsecure.yaml` template you
can version with your repo. Once edited, run:

```bash
healthsecure scan --config healthsecure.yaml
```

CLI flags override values in the config file.

## What's detected

| Category              | Examples                                                          |
| --------------------- | ----------------------------------------------------------------- |
| PHI leakage           | SSN/MRN/DOB in body, headers, error responses                     |
| IDOR                  | Sequential / hex object IDs on patient, appointment, prescription |
| Authentication        | Sensitive endpoints reachable without credentials                 |
| Login brute-force     | Missing rate limiting on `/login`-style endpoints                 |
| Security headers      | CSP, X-Content-Type-Options, X-Frame-Options, Permissions-Policy  |
| Transmission headers  | HSTS, Referrer-Policy (PHI-in-Referer leakage)                    |
| TLS configuration     | HTTPS scheme, cert validity, expiration, weak protocol support    |
| Information disclosure| Server / X-Powered-By / framework-version headers                 |

Every finding includes specific compliance citations (e.g. `HIPAA
164.312(a)(1)`, `GDPR Art. 32`) so a report goes straight to a compliance
lead.

## Configuration

```yaml
# healthsecure.yaml
target: https://api.example-health.com
auth_token: ${HEALTHSECURE_TOKEN}    # env var, required if referenced
rate_limit_rps: 3.0
scope:
  - api.example-health.com
test_user_ids: ["1001", "1002"]
modules: [phi_leakage, idor, auth]   # omit to run all
output:
  format: html
  path: ./reports/{date}-{target_host}.html
```

`${VAR}` references are read from the environment at load time. Missing
variables raise a clear error rather than silently producing an empty
string.

## CI integration

Exit codes are CI-friendly:

| Code | Meaning                                |
| ---- | -------------------------------------- |
| 0    | scan completed, zero findings          |
| 1    | scan failed (network, config, etc.)    |
| 2    | findings present, none critical        |
| 3    | at least one critical finding          |

GitHub Actions example:

```yaml
name: HealthSecure scan
on:
  push:
    branches: [main]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install healthsecure
      - run: healthsecure scan --config healthsecure.yaml
        env:
          HEALTHSECURE_TOKEN: ${{ secrets.SCAN_TOKEN }}
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: healthsecure-report
          path: ./reports/*.html
```

## Self-test

Confirm the install with the bundled vulnerable Flask target:

```bash
healthsecure selftest
```

Exits 0 on PASS (a finding from every module) or 1 on FAIL.

## Important: scope

Pass `--scope` (repeatable) or list hosts under `scope:` in the config to
declare which hosts you are authorized to test. The internal
`SafeHttpClient` refuses any out-of-scope request — a guardrail against
hitting partner clinics, third-party SSO IdPs, or analytics endpoints by
accident. If you omit `--scope`, scanning is restricted to the target
host only.

Default rate limit is 5 requests/second. Lower it for production-adjacent
targets; health systems are often under-provisioned.

## Known limitations

HealthSecure is intentionally narrow. It does **not** do any of the
following, and we'd rather be honest about it than ship false confidence.

- **No mobile app scanning** — iOS/Android binary analysis, static
  reverse engineering, deep-link probing are out of scope.
- **No cloud config auditing** — AWS/GCP/Azure IAM, S3 bucket policies,
  KMS configuration, network ACLs are not inspected.
- **No FHIR / HL7 protocol testing** — we treat REST endpoints as
  generic JSON; FHIR-specific endpoints (R4 SearchParameters, $operations)
  get no special handling.
- **No DICOM endpoint testing** — imaging protocols (C-STORE, WADO-RS)
  are not probed.
- **No continuous scanning** beyond exit-code-driven CI; there is no
  long-running daemon or webhook integration.
- **IDOR detection assumes sequential integer IDs OR a small set of known
  test user IDs.** Pure-UUID systems require authenticated test fixtures
  to find the IDs we should iterate on; we don't enumerate UUIDs blindly.
- **No active SQLi/XSS payload fuzzing.** Deliberate: scanning a live
  customer system must not mutate data. We probe for echoed-input
  patterns and authorization gaps, not for shell pop.
- **English-language PHI patterns only.** Non-English patient name
  detection (Hindi, Spanish, Mandarin, etc.) is not yet implemented.
- **Authenticated scanning uses a single bearer token.** OAuth code flows,
  refresh-token rotation, and per-user role switching are not yet
  supported. Use a long-lived test-user token.

If any of these is a blocker for your scan, open an issue.

## Legal

Only scan systems you are authorized to test. HealthSecure sends a
tell-tale `User-Agent: HealthSecure-Scanner/{version}` so operators can
identify the traffic.

## License

Proprietary; ask for commercial terms. (Placeholder while we work out
licensing.)

## Status

Alpha. APIs and config schema may change before 1.0.
