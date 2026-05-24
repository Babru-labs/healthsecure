COMPOSE := docker compose -f infra/docker-compose.yml

.PHONY: dev-up dev-down dev-logs dev-psql dev-reset dev-seed migrate migrate-revision \
        web-install web-dev web-build web-test

dev-up:
	$(COMPOSE) up -d

dev-down:
	$(COMPOSE) down

dev-logs:
	$(COMPOSE) logs -f

dev-psql:
	$(COMPOSE) exec postgres psql -U postgres -d healthsecure_dev

dev-reset:
	$(COMPOSE) down -v
	$(COMPOSE) up -d

migrate:
	alembic -c api/alembic.ini upgrade head

migrate-revision:
	alembic -c api/alembic.ini revision --autogenerate -m "$(m)"

# Idempotent demo data: org/user/target plus a freshly-queued scan.
# Assumes the API DB is migrated and Redis is up (`make dev-up && make migrate`).
dev-seed:
	.venv/bin/python scripts/seed_dev.py

# --- web/ (Next.js dashboard) ----------------------------------------------
# A separate Node project; full local stack is the 4-terminal flow:
#   1. make dev-up
#   2. python -m api.main
#   3. healthsecure-worker
#   4. make web-dev   (or `cd web && pnpm dev`)

web-install:
	cd web && pnpm install

web-dev:
	cd web && pnpm dev

web-build:
	cd web && pnpm build

web-test:
	cd web && pnpm test
