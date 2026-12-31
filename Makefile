# Common commands for Oktalytics. Run `make help`.
# Docker: real tenant by default (.env + ./keys); `make mock-*` uses the bundled mock Okta.
export PATH := $(HOME)/.docker/bin:$(PATH)
DOCKER := $(or $(shell command -v docker 2>/dev/null),$(HOME)/.docker/bin/docker)

PORT ?= 3000
MOCK = -f docker-compose.yml -f docker-compose.mock.yml

.PHONY: help install dev build start typecheck test migrate worker mock-okta setup-okta setup-okta-dry keys \
        check-prereqs up down restart logs ps health open rebuild clean \
        mock-up mock-down mock-logs mock-clean

help:
	@echo "Usage: make [target]"
	@echo ""
	@echo "Local (Node):"
	@echo "  install         npm install"
	@echo "  dev             run with auto-reload (tsx watch)"
	@echo "  build / start   compile to dist/ and run it"
	@echo "  typecheck       tsc --noEmit"
	@echo "  test            node:test + PGlite (no external services)"
	@echo "  migrate         apply DB migrations"
	@echo "  worker          collector scheduler only"
	@echo "  mock-okta       synthetic Okta API on :4010"
	@echo "  setup-okta      create Okta apps/groups/keys from a temporary API token"
	@echo "  setup-okta-dry  same, dry run"
	@echo "  keys            generate keys only (no Okta call)"
	@echo ""
	@echo "Docker, real tenant (needs .env and ./keys):"
	@echo "  up              check prereqs, build and start in background"
	@echo "  down / restart  stop / restart"
	@echo "  logs / ps       follow logs / list containers"
	@echo "  health / open   curl /healthz / open the browser"
	@echo "  rebuild         rebuild images without cache and start"
	@echo "  clean           stop and remove containers, images and DB volume"
	@echo ""
	@echo "Docker, mock Okta (no tenant needed):"
	@echo "  mock-up / mock-down / mock-logs / mock-clean"

install:
	npm install

dev:
	npm run dev

build:
	npm run build

start: build
	npm start

typecheck:
	npm run typecheck

test:
	npm test

migrate:
	npm run migrate

worker:
	npm run worker

mock-okta:
	npm run mock-okta

setup-okta:
	npm run setup:okta

setup-okta-dry:
	npm run setup:okta -- --dry-run

keys:
	npm run setup:okta -- --keys-only

check-prereqs:
	@command -v docker >/dev/null || (echo "Docker is not installed"; exit 1)
	@test -f .env || (echo "Missing .env: copy .env.sample to .env or run 'make setup-okta'"; exit 1)
	@test -d keys || echo "Warning: ./keys not found (needed for private_key_jwt)"
	@for v in OKTA_ORG_URL OKTA_CLIENT_ID; do \
		grep -qE "^$$v=.+" .env || (echo "$$v missing in .env"; exit 1); \
	done

up: check-prereqs
	$(DOCKER) compose up -d --build
	@echo "Oktalytics on http://localhost:$(PORT)"

down:
	$(DOCKER) compose down

restart: down up

logs:
	$(DOCKER) compose logs -f --tail=200 app

ps:
	$(DOCKER) compose ps

health:
	@curl -fsS http://localhost:$(PORT)/healthz && echo

open:
	@open http://localhost:$(PORT)

rebuild: check-prereqs
	$(DOCKER) compose build --no-cache
	$(DOCKER) compose up -d

clean:
	$(DOCKER) compose down --rmi local --volumes --remove-orphans

mock-up:
	$(DOCKER) compose $(MOCK) up -d --build
	@echo "Mock demo on http://localhost:$(PORT) (demo auth, synthetic data)"

mock-down:
	$(DOCKER) compose $(MOCK) down

mock-logs:
	$(DOCKER) compose $(MOCK) logs -f --tail=200 app

mock-clean:
	$(DOCKER) compose $(MOCK) down --rmi local --volumes --remove-orphans
