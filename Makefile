.PHONY: lint test test-live test-hsm test-s3

lint:
	uv run --locked ruff check .
	uv run --locked ruff format --check .
	uv run --locked mypy

test:
	uv run --locked pytest -q

test-live:
	uv run --locked pytest -q -m live

# PKCS#11 against SoftHSM2 in a container; the source is mounted read-only.
test-hsm:
	docker build --quiet --tag papaia-connections-softhsm-test --file deploy/dev/softhsm/Dockerfile .
	docker run --rm --network none --read-only --tmpfs /tmp \
		--volume "$(CURDIR):/src:ro" papaia-connections-softhsm-test tests/test_hsm_live.py

test-s3:
	deploy/dev/seaweedfs/test-s3.sh

sbom: ## software bill of materials of the runtime packages (CycloneDX 1.5)
	uv export --locked --no-dev --format cyclonedx1.5 --output-file sbom.cdx.json
