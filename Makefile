PYTHON ?= python3
VENV ?= .venv
BIN := $(VENV)/bin
VENV_STAMP := $(VENV)/.installed

.DEFAULT_GOAL := help
.PHONY: help venv install dev test cov lint format typecheck setup config run run-headless replay validate interfaces providers fix-capture \
        docker-build docker-up docker-setup docker-config docker-tui clean

help: ## Show this help.
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'

venv: $(VENV_STAMP) ## Create the virtualenv and install the project with dev dependencies.

$(VENV_STAMP): pyproject.toml requirements.txt
	test -d $(VENV) || $(PYTHON) -m venv $(VENV)
	$(BIN)/python -m pip install --upgrade pip
	$(BIN)/python -m pip install -e ".[dev]"
	touch $(VENV_STAMP)

install: venv ## Alias for venv.

dev: venv ## Alias for venv.

test: venv ## Run the test suite.
	$(BIN)/pytest

cov: venv ## Run tests with coverage.
	$(BIN)/pytest --cov=netsentinel --cov-report=term-missing

lint: venv ## Run Ruff.
	$(BIN)/ruff check src tests

format: venv ## Format with Ruff.
	$(BIN)/ruff format src tests

typecheck: venv ## Run mypy.
	$(BIN)/mypy src/netsentinel

setup: venv ## Run the interactive setup wizard.
	$(BIN)/netsentinel setup

config: venv ## Open the interactive settings menu (LLM, alerts, theme, ...).
	$(BIN)/netsentinel config

run: venv ## Open the full-screen control center (config, run, restart, logs).
	$(BIN)/netsentinel tui

run-headless: venv ## Start the monitor without the TUI.
	$(BIN)/netsentinel run

replay: venv ## Replay the bundled fixture with the mock LLM.
	$(BIN)/netsentinel replay tests/fixtures/sample_packets.json --mock-llm

validate: venv ## Validate config without network calls.
	$(BIN)/netsentinel validate --offline

interfaces: venv ## List interfaces and detected USB adapters.
	$(BIN)/netsentinel interfaces

providers: venv ## Test every configured LLM provider connection.
	$(BIN)/netsentinel providers --check

fix-capture: ## Grant dumpcap capture permissions (asks for sudo).
	sudo ./scripts/install_tshark.sh

docker-build: ## Build the container image.
	docker compose build

docker-up: ## Build and start the container (first run shows the wizard).
	docker compose up --build

docker-setup: ## Run the setup wizard in a one-off container.
	docker compose run --rm netsentinel setup

docker-config: ## Open the settings menu in a one-off container.
	docker compose run --rm netsentinel config

docker-tui: ## Open the full-screen control center in a one-off container.
	docker compose run --rm netsentinel tui

clean: ## Remove caches and generated runtime data.
	rm -rf .pytest_cache .ruff_cache .mypy_cache build dist *.egg-info
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
	rm -f data/*.db data/*.db-wal data/*.db-shm data/*.jsonl data/*.log
