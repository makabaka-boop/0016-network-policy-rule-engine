#!/usr/bin/env bash
set -euo pipefail

# Smoke test: starts the service, checks health, creates a rule, evaluates a
# flow, and asserts the expected decision. Cleans up processes and temp data.
#
# PostgreSQL is provisioned from the first available source:
#   1. An existing DATABASE_URL in the environment (used as-is).
#   2. Locally installed PostgreSQL binaries (initdb/pg_ctl/createdb).
#   3. A PostgreSQL installed on demand via the system package manager.
#   4. A throwaway PostgreSQL container started with Docker.
#
# If none of these is possible the script fails loudly instead of skipping,
# so a "smoke skip" can never be mistaken for a successful run.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PORT="${SMOKE_PORT:-18080}"
BASE_URL="http://127.0.0.1:${PORT}"
DB_DIR="$(mktemp -d)"
LOG_FILE="$(mktemp)"
SERVER_PID=""
TMP_POSTGRES=""
DOCKER_CONTAINER=""
EXTERNAL_DB=0

# run_pg runs a PostgreSQL utility either directly (non-root) or as the
# postgres system user (root), which initdb/postgres refuse to run as.
run_pg() {
  if [[ "$(id -u)" == "0" ]] && id postgres >/dev/null 2>&1; then
    if command -v runuser >/dev/null 2>&1; then
      runuser -u postgres -- "$@"
    else
      # busybox su: build a single quoted command string.
      local cmd=""
      local a
      for a in "$@"; do cmd+=" $(printf '%q' "$a")"; done
      su postgres -c "${cmd# }"
    fi
  else
    "$@"
  fi
}

cleanup() {
  echo "[smoke] cleaning up"
  if [[ -n "${SERVER_PID}" ]] && kill -0 "${SERVER_PID}" 2>/dev/null; then
    kill "${SERVER_PID}" 2>/dev/null || true
    wait "${SERVER_PID}" 2>/dev/null || true
  fi
  if [[ -n "${TMP_POSTGRES}" ]] && [[ -d "${TMP_POSTGRES}" ]]; then
    run_pg "${TMP_POSTGRES}/bin/pg_ctl" -D "${TMP_POSTGRES}/data" stop -m immediate >/dev/null 2>&1 || true
  fi
  if [[ -n "${DOCKER_CONTAINER}" ]] && command -v docker >/dev/null 2>&1; then
    docker rm -f "${DOCKER_CONTAINER}" >/dev/null 2>&1 || true
  fi
  rm -rf "${DB_DIR}" "${LOG_FILE}"
}
trap cleanup EXIT

# find_postgres prints the directory containing initdb/pg_ctl/createdb, or
# returns non-zero when PostgreSQL binaries are not on the PATH or in common
# install locations.
find_postgres() {
  local d
  # pg_config --bindir is the most reliable source when a full server install exists.
  if command -v pg_config >/dev/null 2>&1; then
    d="$(pg_config --bindir 2>/dev/null || true)"
    if [[ -n "${d}" && -x "${d}/initdb" ]]; then
      echo "${d}"
      return 0
    fi
  fi
  for d in \
    /usr/lib/postgresql/*/bin \
    /usr/local/pgsql/bin \
    /usr/pgsql-*/bin \
    /usr/local/bin \
    /opt/homebrew/opt/postgresql*/bin \
    /opt/homebrew/opt/postgresql@*/bin \
    /usr/local/opt/postgresql*/bin \
    /usr/local/opt/postgresql@*/bin \
    /opt/local/lib/postgresql*/bin \
    /usr/local/Cellar/postgresql*/*/bin \
    /usr/local/Cellar/postgresql@*/*/bin; do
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

# install_postgres attempts to install PostgreSQL using the available package
# manager. It returns 0 on success (after which find_postgres should work).
install_postgres() {
  echo "[smoke] PostgreSQL binaries not found; attempting in-place install"
  if command -v apt-get >/dev/null 2>&1; then
    if [[ "$(id -u)" == "0" ]]; then
      apt-get update -qq >/dev/null 2>&1
      DEBIAN_FRONTEND=noninteractive apt-get install -y -qq postgresql postgresql-client >/dev/null 2>&1
    else
      sudo -n apt-get update -qq >/dev/null 2>&1
      sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq postgresql postgresql-client >/dev/null 2>&1
    fi
    return 0
  fi
  if command -v apk >/dev/null 2>&1; then
    if [[ "$(id -u)" == "0" ]]; then
      apk add --no-cache postgresql postgresql-client >/dev/null 2>&1
    else
      sudo -n apk add --no-cache postgresql postgresql-client >/dev/null 2>&1
    fi
    return 0
  fi
  if command -v dnf >/dev/null 2>&1; then
    if [[ "$(id -u)" == "0" ]]; then
      dnf install -y -q postgresql-server postgresql >/dev/null 2>&1
    else
      sudo -n dnf install -y -q postgresql-server postgresql >/dev/null 2>&1
    fi
    return 0
  fi
  if command -v yum >/dev/null 2>&1; then
    if [[ "$(id -u)" == "0" ]]; then
      yum install -y -q postgresql-server postgresql >/dev/null 2>&1
    else
      sudo -n yum install -y -q postgresql-server postgresql >/dev/null 2>&1
    fi
    return 0
  fi
  return 1
}

# start_docker_postgres launches a disposable postgres container and exports
# DATABASE_URL. Returns 0 on success.
start_docker_postgres() {
  command -v docker >/dev/null 2>&1 || return 1
  local pg_port="${SMOKE_PG_PORT:-15433}"
  DOCKER_CONTAINER="npre-smoke-pg-$$"
  if ! docker run -d --rm --name "${DOCKER_CONTAINER}" \
      -e POSTGRES_HOST_AUTH_METHOD=trust \
      -e POSTGRES_DB=npre_smoke \
      -p "127.0.0.1:${pg_port}:5432" \
      postgres:16-alpine >/dev/null 2>&1; then
    DOCKER_CONTAINER=""
    return 1
  fi
  # Wait until the database accepts connections.
  local i
  for i in $(seq 1 60); do
    if docker exec "${DOCKER_CONTAINER}" pg_isready -U postgres -d npre_smoke >/dev/null 2>&1; then
      break
    fi
    sleep 0.5
  done
  export DATABASE_URL="postgres://postgres@127.0.0.1:${pg_port}/npre_smoke?sslmode=disable"
  EXTERNAL_DB=1
  return 0
}

# ---- Resolve PostgreSQL -----------------------------------------------------

if [[ -n "${DATABASE_URL:-}" ]]; then
  echo "[smoke] using existing DATABASE_URL"
  EXTERNAL_DB=1
else
  if ! PG_BIN="$(find_postgres)"; then
    install_postgres || true
    PG_BIN="$(find_postgres)" || true
  fi

  if [[ -n "${PG_BIN}" && -x "${PG_BIN}/initdb" ]]; then
    # Start a temporary instance bound to a private port and socket dir.
    TMP_POSTGRES="${DB_DIR}/pg"
    mkdir -p "${TMP_POSTGRES}/data"

    chown -R postgres:postgres "${TMP_POSTGRES}/data" 2>/dev/null || true
    chmod 755 "${DB_DIR}" 2>/dev/null || true

    run_pg "${PG_BIN}/initdb" -D "${TMP_POSTGRES}/data" -U postgres --auth=trust >/dev/null 2>&1
    run_pg "${PG_BIN}/pg_ctl" -D "${TMP_POSTGRES}/data" \
      -o "-p 15432 -k ${DB_DIR} -c listen_addresses=127.0.0.1" \
      -l "${DB_DIR}/postgres.log" start >/dev/null 2>&1
    sleep 2
    run_pg "${PG_BIN}/createdb" -h 127.0.0.1 -p 15432 -U postgres npre_smoke >/dev/null 2>&1
    export DATABASE_URL="postgres://postgres@127.0.0.1:15432/npre_smoke?sslmode=disable"
  elif start_docker_postgres; then
    echo "[smoke] using disposable Docker PostgreSQL"
  else
    echo "[smoke] FATAL: no PostgreSQL available (provide DATABASE_URL, install PostgreSQL, or enable Docker)" >&2
    exit 1
  fi
fi

export PORT="${PORT}"

# ---- Build and start the service -------------------------------------------

cd "${ROOT_DIR}"
go build -o "${DB_DIR}/server" ./cmd/server
"${DB_DIR}/server" >"${LOG_FILE}" 2>&1 &
SERVER_PID=$!

echo "[smoke] waiting for health check"
for i in $(seq 1 60); do
  if curl -sf "${BASE_URL}/healthz" >/dev/null 2>&1; then
    break
  fi
  if ! kill -0 "${SERVER_PID}" 2>/dev/null; then
    echo "[smoke] server exited early:" >&2
    cat "${LOG_FILE}" >&2
    exit 1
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
