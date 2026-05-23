#!/usr/bin/env bash
# End-to-end smoke test for the control-plane API.
#
# Assumes:
#   * `make dev-up`        has started postgres + redis
#   * `python -m api.main` is running and listening on :8000
#   * `alembic upgrade head` has been run against the dev DB
#
# Re-running on the same DB will hit "organization_slug_taken" /
# "email_taken" on signup; either rotate ${SUFFIX} or `make dev-reset`.

set -euo pipefail

HOST="${API_HOST:-http://localhost:8000}"
SUFFIX="${SMOKE_SUFFIX:-$(date +%s)}"
EMAIL="smoke-${SUFFIX}@example.com"
SLUG="smoke-${SUFFIX}"

echo "==> 1. signup"
SIGNUP_RESP="$(
  curl -sS -X POST "${HOST}/signup" \
    -H "Content-Type: application/json" \
    -d "{\"email\":\"${EMAIL}\",\"password\":\"testpassword12345\",\"organization_name\":\"Smoke Health\",\"organization_slug\":\"${SLUG}\"}"
)"
echo "${SIGNUP_RESP}"
TOKEN="$(echo "${SIGNUP_RESP}" | python -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')"

echo
echo "==> 2. create target"
TARGET_RESP="$(
  curl -sS -X POST "${HOST}/targets" \
    -H "Authorization: Bearer ${TOKEN}" \
    -H "Content-Type: application/json" \
    -d '{"name":"demo","base_url":"http://localhost:8080","auth_token":"super-secret"}'
)"
echo "${TARGET_RESP}"
TARGET_ID="$(echo "${TARGET_RESP}" | python -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

echo
echo "==> 3. list targets"
curl -sS "${HOST}/targets" -H "Authorization: Bearer ${TOKEN}"

echo
echo
echo "==> 4. trigger scan"
curl -sS -X POST "${HOST}/scans" \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  -d "{\"target_id\":\"${TARGET_ID}\"}"
echo
