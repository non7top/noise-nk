# Every target runs in a disposable container; nothing needs node or npm on the host.
export DOCKER_UID ?= $(shell id -u)
export DOCKER_GID ?= $(shell id -g)

# Pass RUN_FLAGS=-T when there is no terminal (CI, scripts).
RUN_FLAGS ?=
COMPOSE := docker compose
RUN := $(COMPOSE) run --rm $(RUN_FLAGS)

.PHONY: help image install lock npm lint typecheck test check build smoke interop mutate fixtures stop destroy

help: ## Show this help
	@grep -hE '^[a-z][a-z-]*:.*?## ' $(MAKEFILE_LIST) \
		| awk -F':.*?## ' '{printf "  \033[36m%-10s\033[0m %s\n", $$1, $$2}'

image: ## Build the dev image
	$(COMPOSE) build dev

install: ## Install dependencies into the node_modules volume
	$(RUN) dev npm ci

lock: ## Update package-lock.json after changing a package.json
	$(RUN) dev npm install

npm: ## Run npm with ARGS="..." in the container
	$(RUN) dev npm $(ARGS)

lint: ## Run biome
	$(RUN) dev npm run lint

typecheck: ## Run tsc --noEmit in the package
	$(RUN) dev npm run typecheck

test: ## Run vitest
	$(RUN) dev npm test

check: lint typecheck test ## Lint, type-check and test

build: ## Compile to dist/
	$(RUN) dev npm run build

smoke: build ## Install the packed tarball in an empty project and run a handshake
	$(RUN) dev sh scripts/smoke-pack.sh

interop: build ## Run live Noise NK interop tests against Go flynn/noise
	$(COMPOSE) build interop
	$(RUN) interop node scripts/interop.mjs

mutate: ## Replay fault-injection mutations and verify tests fail on each
	$(RUN) dev node scripts/mutate.mjs

fixtures: ## Regenerate test/differential.json with the Python reference implementation
	$(COMPOSE) build ref
	$(RUN) ref python scripts/gen-differential.py test/differential.json

stop: ## Stop and remove the containers
	$(COMPOSE) down

destroy: ## Remove containers, built images and cache volumes
	$(COMPOSE) down -v --rmi local
