.PHONY: lint test test-live

lint:
	uv run --locked ruff check .
	uv run --locked ruff format --check .
	uv run --locked mypy

test:
	uv run --locked pytest -q

test-live:
	uv run --locked pytest -q -m live
