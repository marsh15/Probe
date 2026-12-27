.PHONY: check check-cov fixtures-check e2e cov selfval-fast docs-check help

COV_ARGS = --cov=src/probe --cov-report=term-missing --cov-fail-under=85

check:
	uv run ruff check .
	uv run ruff format --check .
	uv run mypy src
	uv run pytest -m "not docker" -q $(PYTEST_ARGS)
	$(MAKE) fixtures-check

# `check` with the tests measured, so CI does not run them twice on one Python.
check-cov:
	$(MAKE) check PYTEST_ARGS="$(COV_ARGS) $(PYTEST_ARGS)"

fixtures-check:
	uv run --project fixtures_runtime --frozen pytest -c fixtures_runtime/pyproject.toml fixtures_runtime/tests -q

e2e:
	uv run pytest -m docker -q $(ARGS)

cov:
	uv run pytest -m "not docker" $(COV_ARGS)

SELFVAL_WORKERS ?= 4

selfval-fast:
	uv run probe selfval --fast --workers $(SELFVAL_WORKERS) --out selfval-out

docs-check:
	uv run probe checks list --format md | diff - docs/checks.md
	uv run python scripts/check_cli_docs.py

help:
	@echo "Available targets:"
	@echo "  check         - Run linting (ruff), type checking (mypy), and unit tests"
	@echo "  check-cov     - check, with the coverage report and minimum of cov"
	@echo "  fixtures-check - Run standalone fixture service tests with their frozen lockfile"
	@echo "  e2e           - Run Docker-based e2e tests"
	@echo "  cov           - Run tests with coverage report (minimum 85%)"
	@echo "  selfval-fast  - Run fast self-validation tests"
	@echo "  docs-check    - Validate documentation"
