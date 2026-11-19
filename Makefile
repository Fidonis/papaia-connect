.PHONY: lint test test-live

lint:
	uv run --locked ruff check .
	uv run --locked ruff format --check .
	uv run --locked mypy

test:
	uv run --locked pytest -q

test-live:
	uv run --locked pytest -q -m live

sbom: ## software bill of materials of the runtime packages (CycloneDX 1.5)
	uv export --locked --no-dev --format cyclonedx1.5 --output-file sbom.cdx.json
