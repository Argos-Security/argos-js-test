#!/usr/bin/env bash
# Reproducible before/after demonstration.
#
#   npm run demo
#
# 1. Starts the app with protection disabled, runs the attacks, asserts the
#    vulnerable behaviour (SQLi returns extra rows, XSS/traversal are stored).
# 2. Starts the same app with the real argos-sdk pointed at a local mock
#    ingestion API, runs the same attacks, and asserts each is blocked with 403.
#
# Nothing here touches the hosted Argos service. See README "What this does
# not demonstrate".

set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

MOCK_PORT="${MOCK_PORT:-3199}"
VULN_PORT="${VULN_PORT:-3201}"
PROT_PORT="${PROT_PORT:-3202}"
ENV_ID="00000000-0000-0000-0000-000000000000"

PIDS=()
cleanup() {
  for pid in "${PIDS[@]:-}"; do
    kill "$pid" 2>/dev/null || true
  done
  wait 2>/dev/null || true
}
trap cleanup EXIT

wait_for_health() {
  local port="$1"
  for _ in $(seq 1 100); do
    if curl -sf "http://127.0.0.1:${port}/health" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.5
  done
  return 1
}

start_mock() {
  node scripts/mock-argos.mjs "$MOCK_PORT" >/tmp/argos-mock.log 2>&1 &
  PIDS+=("$!")
  for _ in $(seq 1 50); do
    if curl -sf "http://127.0.0.1:${MOCK_PORT}/api/v1/me" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.2
  done
  echo "mock gateway failed to start"; cat /tmp/argos-mock.log; exit 1
}

start_app() {
  local port="$1" mode="$2" log="$3"
  if [[ "$mode" == "vulnerable" ]]; then
    PORT="$port" DISABLE_ARGOS=true npx tsx src/index.ts >"$log" 2>&1 &
  else
    PORT="$port" \
      ARGOS_API_KEY="demo-key" \
      ARGOS_BASE_URL="http://127.0.0.1:${MOCK_PORT}" \
      ARGOS_ENVIRONMENT_ID="$ENV_ID" \
      ARGOS_TRUST_PROXY=1 \
      ARGOS_MAX_RETRIES=0 \
      ARGOS_MODE=sync \
      npx tsx src/index.ts >"$log" 2>&1 &
  fi
  PIDS+=("$!")
  if ! wait_for_health "$port"; then
    echo "server on ${port} failed to start"; tail -30 "$log"; exit 1
  fi
}

status_code() {
  curl -s -o /tmp/argos-demo-body -w "%{http_code}" "$@"
}

sqli_count() {
  curl -s "http://127.0.0.1:$1/api/todos/search?q=%27%20OR%201%3D1%20--%20" \
    | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{try{console.log(JSON.parse(s).count)}catch{console.log(-1)}})'
}

post_todo() {
  local port="$1" payload="$2" ip="$3"
  status_code -X POST "http://127.0.0.1:${port}/api/todos" \
    -H 'content-type: application/json' \
    -H "x-forwarded-for: ${ip}" \
    -d "$payload"
}

sqli_get() {
  local port="$1" ip="$2"
  status_code "http://127.0.0.1:${port}/api/todos/search?q=%27%20OR%201%3D1%20--%20" \
    -H "x-forwarded-for: ${ip}"
}

XSS='{"text":"<img src=x onerror=alert(\"XSS\")>"}'
TRAVERSAL='{"text":"../../../etc/passwd"}'

PASS=0
FAIL=0
result() {
  local ok="$1" label="$2" detail="$3"
  if [[ "$ok" == "1" ]]; then
    printf '  PASS  %-46s %s\n' "$label" "$detail"; PASS=$((PASS + 1))
  else
    printf '  FAIL  %-46s %s\n' "$label" "$detail"; FAIL=$((FAIL + 1))
  fi
}

echo "== resetting demo database"
rm -f data/argos-demo.db

echo
echo "== vulnerable mode (DISABLE_ARGOS=true), port ${VULN_PORT}"
start_mock
start_app "$VULN_PORT" vulnerable /tmp/argos-vulnerable.log
S_NORMAL=$(status_code "http://127.0.0.1:${VULN_PORT}/api/todos/search?q=Learn")
S_SQLI_COUNT=$(sqli_count "$VULN_PORT")
S_XSS=$(post_todo "$VULN_PORT" "$XSS" 198.51.100.21)
S_TRAV=$(post_todo "$VULN_PORT" "$TRAVERSAL" 198.51.100.22)

result "$([[ "$S_NORMAL" == "200" ]] && echo 1 || echo 0)" "normal search returns 200" "status=${S_NORMAL}"
result "$([[ "$S_SQLI_COUNT" -ge 2 ]] && echo 1 || echo 0)" "SQLi returns all rows (vulnerable)" "rows=${S_SQLI_COUNT}"
result "$([[ "$S_XSS" == "200" ]] && echo 1 || echo 0)" "stored XSS accepted (vulnerable)" "status=${S_XSS}"
result "$([[ "$S_TRAV" == "200" ]] && echo 1 || echo 0)" "path traversal accepted (vulnerable)" "status=${S_TRAV}"

cleanup
PIDS=()

echo
echo "== protected mode (real argos-sdk → local mock), port ${PROT_PORT}"
start_mock
start_app "$PROT_PORT" protected /tmp/argos-protected.log
P_NORMAL=$(status_code "http://127.0.0.1:${PROT_PORT}/api/todos/search?q=Learn" -H 'x-forwarded-for: 198.51.100.30')
P_SQLI=$(sqli_get "$PROT_PORT" 198.51.100.31)
P_XSS=$(post_todo "$PROT_PORT" "$XSS" 198.51.100.32)
P_TRAV=$(post_todo "$PROT_PORT" "$TRAVERSAL" 198.51.100.33)

result "$([[ "$P_NORMAL" == "200" ]] && echo 1 || echo 0)" "normal search still returns 200" "status=${P_NORMAL}"
result "$([[ "$P_SQLI" == "403" ]] && echo 1 || echo 0)" "SQLi blocked" "status=${P_SQLI}"
result "$([[ "$P_XSS" == "403" ]] && echo 1 || echo 0)" "XSS blocked" "status=${P_XSS}"
result "$([[ "$P_TRAV" == "403" ]] && echo 1 || echo 0)" "path traversal blocked" "status=${P_TRAV}"

echo
echo "== ${PASS} passed, ${FAIL} failed"
echo "   vulnerable log: /tmp/argos-vulnerable.log"
echo "   protected log:  /tmp/argos-protected.log"
echo "   mock log:       /tmp/argos-mock.log"

if [[ "$FAIL" -ne 0 ]]; then
  echo
  echo "---- protected log ----"; tail -40 /tmp/argos-protected.log
  exit 1
fi
