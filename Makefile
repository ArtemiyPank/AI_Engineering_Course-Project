# Vulnerability Analyzer — Makefile with common development commands.
#
# Every target is a thin wrapper around docker compose and pytest/ruff. It is
# a convenient single interface: instead of the long
# `docker compose -f docker/docker-compose.yml ...` you can just run `make up`.

COMPOSE := docker compose -f docker/docker-compose.yml

.PHONY: help up down build logs ps test test-int lint format demo migrate clean

help:
	@echo "Vulnerability Analyzer — Makefile targets"
	@echo ""
	@echo "  make up          bring up the whole stack (postgres, redis, migrations, services)"
	@echo "  make down        stop and remove containers (volumes are kept)"
	@echo "  make build       rebuild images without starting them"
	@echo "  make logs        tail -f all compose logs"
	@echo "  make ps          docker compose ps"
	@echo "  make migrate     one-shot: alembic upgrade head"
	@echo "  make test        pytest (unit + fast integration with fakeredis)"
	@echo "  make test-int    pytest -m integration (requires docker daemon)"
	@echo "  make lint        ruff check ."
	@echo "  make format      ruff format ."
	@echo "  make demo        bash scripts/demo.sh (sanity demo of the stack)"
	@echo "  make clean       down + remove volumes (pgdata/redisdata/trivy_db/workspace)"

up:
	$(COMPOSE) up --build -d
	@echo ""
	@echo "Stack is up:"
	@echo "  API Gateway : http://localhost:8000/docs"
	@echo "  Dashboard   : http://localhost:8501"

down:
	$(COMPOSE) down

build:
	$(COMPOSE) build

logs:
	$(COMPOSE) logs -f --tail=100

ps:
	$(COMPOSE) ps

migrate:
	$(COMPOSE) run --rm migrate alembic upgrade head

test:
	pytest

test-int:
	pytest -m integration

lint:
	ruff check .

format:
	ruff format .

demo:
	bash scripts/demo.sh

clean:
	$(COMPOSE) down -v
