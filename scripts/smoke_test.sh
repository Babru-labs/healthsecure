#!/usr/bin/env bash
# End-to-end smoke test for the control-plane API + worker pipeline.
#
# Prerequisites (run each in its own terminal):
#   1. `make dev-up`                                      # postgres + redis
#   2. `alembic -c api/alembic.ini upgrade head`          # schema
#   3. `python -m api.main`                               # API on :8000
#                                                          (set API_HOST if other)
#   4. `healthsecure-worker`  (or `python -m worker.main`)# scan worker
#   5. `python -m scanner._demo_target --port 8088`       # vulnerable target
#   6. `bash scripts/smoke_test.sh`                       # this script
#
# Re-running on the same DB will collide on org_slug / email; rotate
# ${SMOKE_SUFFIX} or `make dev-reset` for a clean state.

set -euo pipefail

HOST="${API_HOST:-http://localhost:8000}"
TARGET_URL="${SMOKE_TARGET_URL:-http://127.0.0.1:8088}"
SUFFIX="${SMOKE_SUFFIX:-$(date +%s)}"
EMAIL="smoke-${SUFFIX}@example.com"
SLUG="smoke-${SUFFIX}"

# Maximum seconds to wait for the worker to pick up + complete the scan.
WAIT_TIMEOUT_SECONDS=60
WAIT_INTERVAL_SECONDS=2

echo "==> 1. signup"
SIGNUP_RESP="$(
  curl -fsS -X POST "${HOST}/signup" \
    -H "Content-Type: application/json" \
    -d "{\"email\":\"${EMAIL}\",\"password\":\"testpassword12345\",\"organization_name\":\"Smoke Health\",\"organization_slug\":\"${SLUG}\"}"
)"
echo "${SIGNUP_RESP}"
TOKEN="$(echo "${SIGNUP_RESP}" | python -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')"

echo
echo "==> 2. create target → ${TARGET_URL}"
TARGET_RESP="$(
  curl -fsS -X POST "${HOST}/targets" \
    -H "Authorization: Bearer ${TOKEN}" \
    -H "Content-Type: application/json" \
    -d "{\"name\":\"demo\",\"base_url\":\"${TARGET_URL}\",\"auth_token\":\"super-secret\"}"
)"
echo "${TARGET_RESP}"
TARGET_ID="$(echo "${TARGET_RESP}" | python -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

echo
echo "==> 3. trigger scan"
SCAN_RESP="$(
  curl -fsS -X POST "${HOST}/scans" \
    -H "Authorization: Bearer ${TOKEN}" \
    -H "Content-Type: application/json" \
    -d "{\"target_id\":\"${TARGET_ID}\"}"
)"
echo "${SCAN_RESP}"
SCAN_ID="$(echo "${SCAN_RESP}" | python -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

echo
echo "==> 4. poll until scan status terminal (timeout=${WAIT_TIMEOUT_SECONDS}s)"
elapsed=0
status="queued"
while [ "${elapsed}" -lt "${WAIT_TIMEOUT_SECONDS}" ]; do
  scan_state="$(curl -fsS "${HOST}/scans/${SCAN_ID}" -H "Authorization: Bearer ${TOKEN}")"
  status="$(echo "${scan_state}" | python -c 'import json,sys; print(json.load(sys.stdin)["status"])')"
  printf "  [%3ds] status=%s\n" "${elapsed}" "${status}"
  case "${status}" in
    completed|failed|cancelled) break ;;
  esac
  sleep "${WAIT_INTERVAL_SECONDS}"
  elapsed=$((elapsed + WAIT_INTERVAL_SECONDS))
done

if [ "${status}" != "completed" ]; then
  echo
  echo "ERROR: scan did not complete; final status=${status}" >&2
  echo "${scan_state}" >&2
  exit 1
fi

echo
echo "==> 5. fetch findings, count by severity"
FINDINGS="$(
  curl -fsS "${HOST}/scans/${SCAN_ID}/findings?limit=500" \
    -H "Authorization: Bearer ${TOKEN}"
)"
echo "${FINDINGS}" | python -c '
import collections, json, sys
items = json.load(sys.stdin)
counts = collections.Counter(f["severity"] for f in items)
total = sum(counts.values())
print(f"  total: {total}")
for sev in ("critical", "high", "medium", "low", "info"):
    print(f"  {sev:<8} {counts.get(sev, 0)}")
sys.exit(0 if total > 0 else 1)
'

echo
echo "==> PASS"
