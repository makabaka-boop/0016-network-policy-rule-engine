# Network Policy Rule Engine

A pure API backend service for network security and operations engineers. It
ingests access-control rules (source/destination CIDR, port ranges, protocol,
action, priority), evaluates network flows against those rules, and detects
conflicts and shadows.

## Features

- Rule ingestion, querying (with filters + pagination), update, delete and rollback.
- Full validation (CIDR, ports, protocol, priority uniqueness, IP-version consistency).
- Flow evaluation using priority ordering + longest-prefix matching, with default deny.
- Batch flow evaluation (multiple flows per request).
- Rule simulation import (dry-run validation + draft conflict preview).
- Conflict and shadow detection — including joint (union) shadow coverage — persisted as conflict reports.
- Manual full conflict detection via a background task (auto-run and on-demand trigger).
- Decision history aggregation (by protocol, action and hour).
- Full audit trail: every rule change and every evaluation decision is persisted.
- `/healthz` health check reporting database connectivity.
- `/metrics` Prometheus text exposition and structured JSON request logging.

## Requirements

- Go 1.22+
- PostgreSQL 14+ (uses `gen_random_uuid()` from `pgcrypto`)

## Configuration

| Variable | Default | Description |
|---|---|---|
| `DATABASE_URL` | *(required)* | PostgreSQL connection string |
| `PORT` | `8080` | HTTP listen port |

## Running locally

```sh
export DATABASE_URL="postgres://user:pass@localhost:5432/npre?sslmode=disable"
go run ./cmd/server
```

Migrations run automatically on startup.

## Running with Docker

```sh
docker compose up --build
```

The service listens on port `8080` (mapped to host `8080`). The image is
multi-arch (linux/arm64 and linux/amd64).

## API

| Method | Path | Description |
|---|---|---|
| `POST` | `/v1/rules` | Create a rule |
| `GET` | `/v1/rules` | List rules (filters + pagination) |
| `GET` | `/v1/rules/{id}` | Get a rule by ID |
| `PUT` | `/v1/rules/{id}` | Replace a rule |
| `DELETE` | `/v1/rules/{id}` | Delete a rule |
| `GET` | `/v1/rules/{id}/versions` | List rule versions |
| `POST` | `/v1/rules/{id}/rollback` | Restore a rule from a version snapshot |
| `POST` | `/v1/rules/import` | Simulate a batch import (dry-run) |
| `POST` | `/v1/conflicts/check` | Detect conflicts/shadows |
| `POST` | `/v1/conflicts/run` | Trigger full background detection |
| `GET` | `/v1/conflicts` | List conflict reports |
| `POST` | `/v1/evaluate` | Evaluate a network flow |
| `POST` | `/v1/evaluate/batch` | Evaluate multiple flows at once |
| `GET` | `/v1/evaluations` | List evaluation history |
| `GET` | `/v1/evaluations/stats` | Aggregate decision history |
| `GET` | `/healthz` | Health check |
| `GET` | `/metrics` | Prometheus metrics |

### Example

```sh
curl -X POST localhost:8080/v1/rules \
  -H 'Content-Type: application/json' \
  -d '{"source_cidr":"10.0.0.0/24","dest_cidr":"192.168.1.0/24","protocol":"TCP","port_start":80,"port_end":443,"action":"ALLOW","priority":100}'

curl -X POST localhost:8080/v1/evaluate \
  -H 'Content-Type: application/json' \
  -d '{"source_ip":"10.0.0.10","dest_ip":"192.168.1.20","protocol":"TCP","source_port":12345,"dest_port":443}'
```

## Architecture

```
cmd/server/           startup entry point
internal/api/         HTTP handlers
internal/service/     business logic, background tasks
internal/engine/      pure matching engine (CIDR, ports, priority, shadow)
internal/repository/  data access & migrations
internal/model/       entities
internal/config/      environment config
internal/middleware/  request-id, structured logging, metrics, recovery
internal/metrics/     Prometheus-style registry
internal/logging/     structured JSON logger
```

## Testing

```sh
go test -count=1 ./...
```

## Smoke test

```sh
scripts/smoke_test.sh
```
