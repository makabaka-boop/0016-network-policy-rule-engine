#!/usr/bin/env bash
set -euo pipefail

# Smoke test: starts the service, checks health, creates a rule, evaluates a
# flow, and asserts the expected decision. Cleans up processes and temp data.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PORT="${SMOKE_PORT:-18080}"
BASE_URL="http://127.0.0.1:${PORT}"
DB_DIR="$(mktemp -d)"
LOG_FILE="$(mktemp)"
SERVER_PID=""
TMP_POSTGRES=""

cleanup() {
  echo "[smoke] cleaning up"
  if [[ -n "${SERVER_PID}" ]] && kill -0 "${SERVER_PID}" 2>/dev/null; then
    kill "${SERVER_PID}" 2>/dev/null || true
    wait "${SERVER_PID}" 2>/dev/null || true
  fi
  if [[ -n "${TMP_POSTGRES}" ]] && [[ -d "${TMP_POSTGRES}" ]]; then
    "${TMP_POSTGRES}/bin/pg_ctl" -D "${TMP_POSTGRES}/data" stop -m immediate >/dev/null 2>&1 || true
  fi
  rm -rf "${DB_DIR}" "${LOG_FILE}"
}
trap cleanup EXIT

find_postgres() {
  for d in /usr/lib/postgresql/*/bin /usr/local/pgsql/bin /opt/homebrew/opt/postgresql*/bin; do
    if [[ -x "${d}/initdb" ]]; then
      echo "${d}"
      return 0
    fi
  done
  if command -v initdb >/dev/null 2>&1; then
    dirname "$(command -v initdb)"
    return 0
  fi
  return 1
}

PG_BIN="$(find_postgres)" || { echo "[smoke] PostgreSQL not found; skipping DB-backed smoke"; exit 0; }
TMP_POSTGRES="${DB_DIR}/pg"
mkdir -p "${TMP_POSTGRES}/data"

"${PG_BIN}/initdb" -D "${TMP_POSTGRES}/data" -U postgres --auth=trust >/dev/null 2>&1
"${PG_BIN}/pg_ctl" -D "${TMP_POSTGRES}/data" -o "-p 15432 -k ${DB_DIR}" -l "${DB_DIR}/postgres.log" start >/dev/null 2>&1

sleep 2
"${PG_BIN}/createdb" -h 127.0.0.1 -p 15432 -U postgres npre_smoke >/dev/null 2>&1

export DATABASE_URL="postgres://postgres@127.0.0.1:15432/npre_smoke?sslmode=disable"
export PORT="${PORT}"

cd "${ROOT_DIR}"
go build -o "${DB_DIR}/server" ./cmd/server
"${DB_DIR}/server" >"${LOG_FILE}" 2>&1 &
SERVER_PID=$!

echo "[smoke] waiting for health check"
for i in $(seq 1 60); do
  if curl -sf "${BASE_URL}/healthz" >/dev/null 2>&1; then
    break
  fi
  sleep 0.5
done

health="$(curl -sf "${BASE_URL}/healthz")"
echo "${health}" | grep -q '"status":"ok"' || { echo "[smoke] health check failed: ${health}"; exit 1; }
echo "[smoke] health check OK"

echo "[smoke] creating rule"
create_status="$(curl -s -o "${DB_DIR}/create.json" -w '%{http_code}' \
  -X POST "${BASE_URL}/v1/rules" \
  -H 'Content-Type: application/json' \
  -d '{"source_cidr":"10.0.0.0/24","dest_cidr":"192.168.1.0/24","protocol":"TCP","port_start":80,"port_end":443,"action":"ALLOW","priority":100}')"
[[ "${create_status}" == "201" ]] || { echo "[smoke] rule creation failed (${create_status}): $(cat "${DB_DIR}/create.json")"; exit 1; }
echo "[smoke] rule created"

echo "[smoke] evaluating flow"
eval_status="$(curl -s -o "${DB_DIR}/eval.json" -w '%{http_code}' \
  -X POST "${BASE_URL}/v1/evaluate" \
  -H 'Content-Type: application/json' \
  -d '{"source_ip":"10.0.0.10","dest_ip":"192.168.1.20","protocol":"TCP","source_port":12345,"dest_port":443}')"
[[ "${eval_status}" == "200" ]] || { echo "[smoke] evaluation failed (${eval_status}): $(cat "${DB_DIR}/eval.json")"; exit 1; }
grep -q '"decision":"ALLOW"' "${DB_DIR}/eval.json" || { echo "[smoke] expected ALLOW decision: $(cat "${DB_DIR}/eval.json")"; exit 1; }
echo "[smoke] evaluation returned ALLOW"

echo "[smoke] batch evaluation"
batch_status="$(curl -s -o "${DB_DIR}/batch.json" -w '%{http_code}' \
  -X POST "${BASE_URL}/v1/evaluate/batch" \
  -H 'Content-Type: application/json' \
  -d '{"flows":[{"source_ip":"10.0.0.10","dest_ip":"192.168.1.20","protocol":"TCP","source_port":1,"dest_port":443},{"source_ip":"8.8.8.8","dest_ip":"1.1.1.1","protocol":"UDP","source_port":1,"dest_port":53}]}')"
[[ "${batch_status}" == "200" ]] || { echo "[smoke] batch evaluation failed (${batch_status})"; exit 1; }
grep -q '"decisions"' "${DB_DIR}/batch.json" || { echo "[smoke] expected decisions in batch result"; exit 1; }
echo "[smoke] batch evaluation OK"

echo "[smoke] import simulation"
import_status="$(curl -s -o "${DB_DIR}/import.json" -w '%{http_code}' \
  -X POST "${BASE_URL}/v1/rules/import" \
  -H 'Content-Type: application/json' \
  -d '{"rules":[{"source_cidr":"10.1.0.0/16","dest_cidr":"0.0.0.0/0","protocol":"TCP","port_start":80,"port_end":443,"action":"ALLOW","priority":200}]}')"
[[ "${import_status}" == "200" ]] || { echo "[smoke] import failed (${import_status})"; exit 1; }
echo "[smoke] import preview OK"

echo "[smoke] statistics"
stats_status="$(curl -s -o "${DB_DIR}/stats.json" -w '%{http_code}' "${BASE_URL}/v1/evaluations/stats")"
[[ "${stats_status}" == "200" ]] || { echo "[smoke] stats failed (${stats_status})"; exit 1; }
grep -q '"total"' "${DB_DIR}/stats.json" || { echo "[smoke] expected total in stats"; exit 1; }
echo "[smoke] stats OK"

echo "[smoke] metrics"
metrics_status="$(curl -s -o "${DB_DIR}/metrics.txt" -w '%{http_code}' "${BASE_URL}/metrics")"
[[ "${metrics_status}" == "200" ]] || { echo "[smoke] metrics failed (${metrics_status})"; exit 1; }
grep -q 'http_requests_total' "${DB_DIR}/metrics.txt" || { echo "[smoke] expected http_requests_total metric"; exit 1; }
echo "[smoke] metrics OK"

echo "[smoke] rule update"
rule_id="$(grep -o '"id":"[^"]*"' "${DB_DIR}/create.json" | head -1 | cut -d'"' -f4)"
update_status="$(curl -s -o "${DB_DIR}/update.json" -w '%{http_code}' \
  -X PUT "${BASE_URL}/v1/rules/${rule_id}" \
  -H 'Content-Type: application/json' \
  -d '{"source_cidr":"10.0.0.0/24","dest_cidr":"192.168.1.0/24","protocol":"TCP","port_start":80,"port_end":443,"action":"DENY","priority":100,"status":"ACTIVE","operator":"smoke"}')"
[[ "${update_status}" == "200" ]] || { echo "[smoke] update failed (${update_status})"; exit 1; }
grep -q '"action":"DENY"' "${DB_DIR}/update.json" || { echo "[smoke] expected DENY after update"; exit 1; }
echo "[smoke] rule update OK"

echo "[smoke] all checks passed"
