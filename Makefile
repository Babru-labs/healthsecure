COMPOSE := docker compose -f infra/docker-compose.yml

.PHONY: dev-up dev-down dev-logs dev-psql dev-reset migrate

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
