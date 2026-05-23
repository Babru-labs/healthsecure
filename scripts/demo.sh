#!/usr/bin/env bash
#
# Demo flow: start the bundled vulnerable target, run the scanner against
# it, open the resulting HTML report. Useful for sales walkthroughs.
#
# Assumes a virtual environment is active with HealthSecure installed
# (pip install -e ".[dev]"). Defaults to port 8080; override with $PORT.

set -euo pipefail

PORT="${PORT:-8080}"
REPORT="${REPORT:-/tmp/healthsecure-demo.html}"
APP_PID=""

cleanup() {
  if [ -n "$APP_PID" ]; then
    kill "$APP_PID" 2>/dev/null || true
    wait "$APP_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT

echo "[demo] starting vulnerable target on http://localhost:${PORT}"
python tests/fixtures/vulnerable_app.py --port "$PORT" > /dev/null 2>&1 &
APP_PID=$!

echo "[demo] waiting for target to accept requests"
for _ in $(seq 1 30); do
  if curl -fsS "http://localhost:${PORT}/health" > /dev/null 2>&1; then
    break
  fi
  sleep 0.3
done

echo "[demo] scanning"
set +e
healthsecure scan --target "http://localhost:${PORT}" --output "$REPORT"
SCAN_EXIT=$?
set -e

echo
echo "[demo] scan exit code: ${SCAN_EXIT} (3 = criticals present, expected)"
echo "[demo] report: ${REPORT}"

if [[ "$OSTYPE" == "darwin"* ]]; then
  open "$REPORT"
elif command -v xdg-open > /dev/null 2>&1; then
  xdg-open "$REPORT" > /dev/null 2>&1 || true
fi
