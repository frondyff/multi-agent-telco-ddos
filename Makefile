SHELL := /bin/bash
UV_CACHE_DIR ?= /tmp/uv-cache
UV := env UV_CACHE_DIR=$(UV_CACHE_DIR) uv

.PHONY: sync sync-llm dev reproduce eval-online check verify package

sync:
	$(UV) sync --extra dev

sync-llm:
	$(UV) sync --extra dev --extra llm

dev:
	$(UV) run uvicorn mas_telco_ddos_response.api:app --host 127.0.0.1 --port 8001 --reload

reproduce:
	$(UV) run python scripts/run_showcase.py

eval-online:
	$(UV) run python scripts/run_live.py

check:
	$(UV) run ruff check src tests scripts
	$(UV) run mypy src tests scripts
	$(UV) run pytest

verify:
	$(UV) run python scripts/verify_artifacts.py

package: reproduce check verify
	$(UV) run python scripts/package_submission.py
