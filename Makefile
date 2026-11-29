# Entry points of development and CI. The jobs of .github/workflows/ci.yml
# run exactly these targets; without a hosted runner `make ci-local` runs the
# same jobs here and writes a protocol (ci/ci_local.py).

SHELL := bash
.SHELLFLAGS := -euo pipefail -c
# make 3.81 (macOS) ignores .SHELLFLAGS: recipes with several commands start with $(STRICT).
STRICT := set -euo pipefail;
.DEFAULT_GOAL := help

UV_RUN ?= uv run --locked
KIT := $(UV_RUN) papaia-kit

# Tools of the CI run in containers, pinned by tag and digest.
HADOLINT_IMAGE := hadolint/hadolint:v2.15.1@sha256:32dac94127fd60b7b7e3fbfc65e1383b9b5e25c9bfd7b8536de7a539fe68a12d
SHELLCHECK_IMAGE := koalaman/shellcheck:v0.11.0@sha256:61862eba1fcf09a484ebcc6feea46f1782532571a34ed51fedf90dd25f925a8d
GITLEAKS_IMAGE := zricethezav/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f
SYFT_IMAGE := anchore/syft:v1.42.3@sha256:5999d209a342e55e9edf70bf8930fb5b86d8f2a783fa401178372c50e21b1d36
TRIVY_IMAGE := aquasec/trivy:0.69.3@sha256:bcc376de8d77cfe086a917230e818dc9f8528e3c852f7b1aff648949b6258d1c
COSIGN_IMAGE := ghcr.io/sigstore/cosign/cosign:v3.0.5@sha256:be924970ba7438c22e18067dec5637946d6566eac711f5bedd1584e7137008fb
# BuildKit of the image builds. The CI jobs image and publish use the same one
# (BUILDKIT_IMAGE in .github/workflows/ci.yml); another BuildKit version writes
# another image history, so the release digest is built with this one
# (`make release-builder`, then BUILDX_BUILDER=$(RELEASE_BUILDER)).
BUILDKIT_IMAGE := moby/buildkit:v0.35.1@sha256:baf6138eb8c37644800c7c913fba051e840ebb9ba13eaf92d92ef9a1712d0b4c
RELEASE_BUILDER := papaia-connect-release

# Containers of the tools: no network, read-only, the caller's user.
DOCKER_RUN := docker run --rm --network none --read-only --tmpfs /tmp:mode=1777 -e HOME=/tmp --user "$$(id -u):$$(id -g)"
IMAGE_NAME := papaia-connect
comma := ,
PLATFORMS := linux/amd64,linux/arm64
ARCHES = $(subst linux/,,$(subst $(comma), ,$(PLATFORMS)))
DIST := dist
REVISION = $(shell git rev-parse HEAD)
SOURCE_DATE_EPOCH = $(shell git log -1 --format=%ct)
VERSION ?= $(shell git rev-parse --short=12 HEAD)
LICENSE_INPUTS := --python-project . --records licenses/images.json

.PHONY: help lint lint-style typecheck test test-live test-hsm test-s3 check-words check-static \
	check-error-codes check-manifest check-catalog-consumer check-traceability \
	check-licenses notice base-image-packages check-commits check-pr-title secrets image sbom vulns scan-gate-selftest \
	image-packages publish ci-local release-builder

help: ## List the targets
	@awk 'BEGIN {FS = ":.*## "} /^[a-z0-9-]+:.*## / {printf "  %-16s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

lint: lint-style typecheck check-words check-static check-error-codes check-manifest check-catalog-consumer check-licenses check-traceability ## Every static check

lint-style: ## ruff, yamllint, shellcheck and hadolint
	$(UV_RUN) ruff check .
	$(UV_RUN) ruff format --check .
	$(UV_RUN) yamllint --strict .
	git ls-files -z '*.sh' | xargs -0 $(DOCKER_RUN) -v "$(CURDIR):/src:ro" -w /src \
		$(SHELLCHECK_IMAGE) --severity=warning
	$(STRICT) for file in $$(git ls-files 'Dockerfile' '*/Dockerfile'); do \
		echo "hadolint $$file"; $(DOCKER_RUN) -i $(HADOLINT_IMAGE) hadolint - < "$$file"; \
	done

typecheck: ## mypy --strict
	$(UV_RUN) mypy

test: ## Unit tests
	$(UV_RUN) pytest -q

# The suites against live backends start throw-away containers with
# credentials made per run and remove them afterwards (CI jobs of the same
# name). TEST_PREFIX names the containers and the test image.
TEST_PREFIX ?= papaia-connect-test
export TEST_PREFIX

test-live: ## Tests against PostgreSQL and OpenBao in containers
	deploy/dev/test-live.sh

# PKCS#11 against SoftHSM2 in a container; the source is mounted read-only.
test-hsm: ## Tests against SoftHSM2 in a container
	docker build --quiet --tag $(TEST_PREFIX)-softhsm --file deploy/dev/softhsm/Dockerfile .
	docker run --rm --network none --read-only --tmpfs /tmp \
		--volume "$(CURDIR):/src:ro" $(TEST_PREFIX)-softhsm tests/test_hsm_live.py

test-s3: ## Tests against an S3 server with object lock in a container
	deploy/dev/seaweedfs/test-s3.sh

check-words: ## Denied terms in tracked and new files
	$(KIT) repo words

check-static: ## Conformance: static suite of the kit over the server code
	mkdir -p $(DIST)
	$(KIT) conformance static src/papaia_connect --junit $(DIST)/conformance-static.xml

check-error-codes: ## Every CONNECT-* code of the server code is in the error list of the kit
	$(UV_RUN) python ci/error_codes.py src/papaia_connect

check-traceability: ## Every requirement of docs/traceability.md has a test; the joint run is cited
	$(UV_RUN) python ci/traceability.py docs/traceability.md

check-manifest: ## Conformance: manifest suite of the kit over the catalog entry
	mkdir -p $(DIST)
	$(KIT) conformance manifest --core-profile deploy/catalog/exposes.yaml \
		--junit $(DIST)/conformance-manifest.xml

check-catalog-consumer: ## Conformance: catalog reader vectors of the kit (four-eyes setting)
	mkdir -p $(DIST)
	$(KIT) conformance catalog-consumer --junit $(DIST)/conformance-catalog-consumer.xml

check-licenses: ## Licenses of dependencies and images; THIRD_PARTY_LICENSES.md is current
	mkdir -p $(DIST)
	$(KIT) licenses check $(LICENSE_INPUTS) --report $(DIST)/licenses-report.json
	$(KIT) licenses render $(LICENSE_INPUTS) --check

notice: ## Regenerate THIRD_PARTY_LICENSES.md
	$(KIT) licenses render $(LICENSE_INPUTS)

# The base image of the Dockerfile, read from its FROM line; the list is taken
# without network from the image itself.
BASE_REF = $(shell sed -n 's/^FROM \([^ ]*\).*/\1/p' Dockerfile | head -n 1)
BASE_PLATFORM ?= linux/amd64
base-image-packages: ## Regenerate licenses/base-image-packages.md from the base image
	mkdir -p $(DIST)
	$(STRICT) docker run --rm --name $(TEST_PREFIX)-base-packages --platform $(BASE_PLATFORM) \
		--network none --read-only --user "$$(id -u):$$(id -g)" \
		-v "$(CURDIR)/deploy/base_image_packages.py:/tmp/base_image_packages.py:ro" \
		$(BASE_REF) python /tmp/base_image_packages.py "$(BASE_REF)" "$(BASE_PLATFORM)" \
		> $(DIST)/base-image-packages.md; \
	cp $(DIST)/base-image-packages.md licenses/base-image-packages.md

check-commits: ## Author, committer, sign-off and wording for RANGE (e.g. releases/0.1.0..HEAD)
	@test -n "$(RANGE)" || { echo "usage: make check-commits RANGE=releases/0.1.0..HEAD"; exit 2; }
	$(KIT) repo commits "$(RANGE)"

check-pr-title: ## Conventional Commits and wording of PR_TITLE
	$(UV_RUN) python ci/pr_title.py

# The scan reads the whole history, so the git directory of a worktree is
# mounted at its own path next to the checkout. It reads every ref; a shallow
# clone, or a scan that read fewer commits than the refs hold, fails. Merge
# commits carry no diff of their own and are not scanned, so they are not
# counted either (a self-hosted runner keeps old pull request merge refs).
secrets: ## Secret scan over the full git history
	$(STRICT) [[ "$$(git rev-parse --is-shallow-repository)" == false ]] || { echo "secrets: shallow clone"; exit 2; }; \
	expected="$$(git rev-list --count --all --no-merges)"; \
	git_dir="$$(cd "$$(git rev-parse --git-common-dir)" && pwd)"; \
	log="$$($(DOCKER_RUN) -v "$(CURDIR):$(CURDIR):ro" -v "$$git_dir:$$git_dir:ro" -w "$(CURDIR)" \
		-e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0='*' \
		$(GITLEAKS_IMAGE) git --redact --no-banner --no-color --exit-code 1 . 2>&1)" || { echo "$$log"; exit 1; }; \
	echo "$$log"; \
	grep -q " $$expected commits scanned" <<<"$$log" || { echo "secrets: expected $$expected commits"; exit 1; }

# The index (all platforms, the digest that is pushed) and one archive per
# platform (docker archive) for SBOM and scan; timestamps follow the commit, so every build of
# a commit gives the same manifests.
BUILDX = created="$$(date -u -r $(SOURCE_DATE_EPOCH) +%FT%TZ 2>/dev/null || date -u -d @$(SOURCE_DATE_EPOCH) +%FT%TZ)"; \
	SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) docker buildx build --provenance=false --sbom=false \
	--build-arg VERSION=$(VERSION) --build-arg REVISION=$(REVISION) --build-arg CREATED="$$created"

image: ## Multi-arch image (dist/image.oci.tar) and one archive per platform, labels and digest
	mkdir -p $(DIST)
	$(BUILDX) --platform $(PLATFORMS) --metadata-file $(DIST)/image-metadata.json \
		--output type=oci,dest=$(DIST)/image.oci.tar,rewrite-timestamp=true $(BUILD_FLAGS) .
	$(STRICT) for arch in $(ARCHES); do \
		$(BUILDX) --platform "linux/$$arch" \
			--output "type=docker,oci-mediatypes=true,dest=$(DIST)/image.$$arch.tar,rewrite-timestamp=true" .; \
	done

release-builder: ## Builder with the BuildKit of the CI, for the release digest
	@docker buildx inspect $(RELEASE_BUILDER) >/dev/null 2>&1 \
		|| docker buildx create --name $(RELEASE_BUILDER) --driver docker-container \
			--driver-opt image=$(BUILDKIT_IMAGE) >/dev/null
	docker buildx inspect --bootstrap $(RELEASE_BUILDER) | grep -E '^(Driver|BuildKit version):'

sbom: ## CycloneDX SBOM per platform of the built image
	$(STRICT) for arch in $(ARCHES); do \
		$(DOCKER_RUN) -e SYFT_CHECK_FOR_APP_UPDATE=false -v "$(CURDIR)/$(DIST):/dist" $(SYFT_IMAGE) \
			scan "docker-archive:/dist/image.$$arch.tar" -o "cyclonedx-json=/dist/sbom.$$arch.cdx.json"; \
	done

# The scanner writes the complete JSON report per platform (every severity,
# fixed and unfixed) into $(SCAN_DIR); ci/scan_gate.py decides from it: a
# CRITICAL or HIGH finding with a fix fails unless a countersigned third-party
# entry of security/exceptions.yaml covers it, one without a fix passes and is
# listed in $(SCAN_DIR)/no-fix.txt and, in CI, in the step summary
# (SECURITY.md, "Image scan"). The vulnerability database is cached in .cache/trivy.
SCAN_DIR := $(DIST)/scan
SCAN_GATE ?= $(UV_RUN) python ci/scan_gate.py
vulns: ## Trivy report per platform of the built image, decided by the scan gate
	mkdir -p .cache/trivy $(SCAN_DIR)
	$(STRICT) for arch in $(ARCHES); do \
		docker run --rm --read-only --tmpfs /tmp:mode=1777 -e HOME=/tmp --user "$$(id -u):$$(id -g)" \
			-v "$(CURDIR)/$(DIST):/dist:ro" -v "$(CURDIR)/$(SCAN_DIR):/report" \
			-v "$(CURDIR)/.cache/trivy:/cache" $(TRIVY_IMAGE) \
			image --cache-dir /cache --timeout 20m --scanners vuln --format json \
			--output "/report/image.$$arch.json" --input "/dist/image.$$arch.tar"; \
	done; \
	$(SCAN_GATE) --metadata $(DIST)/image-metadata.json --no-fix $(SCAN_DIR)/no-fix.txt \
		$${GITHUB_STEP_SUMMARY:+--summary "$$GITHUB_STEP_SUMMARY"} \
		$(foreach arch,$(ARCHES),$(SCAN_DIR)/image.$(arch).json)

# CI self test of the gate: the seeded fixable findings must fail it (exit 1),
# the seeded findings without a fix must pass it with one report line each, so
# a gate that stopped gating is noticed on every pull request.
SCAN_FIXTURES := tests/fixtures/scan-gate
SELFTEST_NO_FIX := $(DIST)/scan-selftest/no-fix.txt
scan-gate-selftest: ## The scan gate fails seeded fixable findings and passes seeded unfixed ones
	mkdir -p $(dir $(SELFTEST_NO_FIX))
	$(STRICT) status=0; \
	$(SCAN_GATE) --no-fix $(SELFTEST_NO_FIX) $(SCAN_FIXTURES)/fixable.json || status=$$?; \
	[[ "$$status" == 1 ]] \
		|| { echo "scan-gate-selftest: the gate did not fail the seeded fixable findings (exit $$status)"; exit 1; }; \
	$(SCAN_GATE) --no-fix $(SELFTEST_NO_FIX) $(SCAN_FIXTURES)/no-fix.json \
		|| { echo "scan-gate-selftest: the gate failed the seeded findings without a fix"; exit 1; }; \
	[[ "$$(grep -c . $(SELFTEST_NO_FIX))" == 2 ]] \
		|| { echo "scan-gate-selftest: expected two lines in no-fix.txt"; exit 1; }; \
	echo "scan-gate-selftest: ok"

# The Debian packages that deploy/fixed-packages.json records are installed in
# at least their fixed version, on every platform of the built image. Each
# archive is loaded, listed with dpkg-query in a container without network and
# removed again.
FIXED_PACKAGES := deploy/fixed-packages.json
image-packages: ## Fixed Debian packages per platform of the built image
	$(STRICT) for arch in $(ARCHES); do \
		image="$$(docker load --quiet --input "$(DIST)/image.$$arch.tar" | sed -n 's/^Loaded image ID: //p')"; \
		[[ -n "$$image" ]] || { echo "image-packages: no image in $(DIST)/image.$$arch.tar"; exit 2; }; \
		status=0; \
		docker run --rm --name "$(TEST_PREFIX)-packages-$$arch" --platform "linux/$$arch" \
			--network none --read-only --entrypoint dpkg-query "$$image" \
			-W -f '$${Package} $${Version}\n' \
			| $(UV_RUN) python ci/image_packages.py --record $(FIXED_PACKAGES) --platform "linux/$$arch" \
			|| status=$$?; \
		docker image rm "$$image" > /dev/null; \
		[[ "$$status" == 0 ]] || exit "$$status"; \
	done

# On a tag only. The digest of the release is recorded before the tag is
# pushed: the annotated tag carries the line `Image-Digest: sha256:<hex>` of
# `make image VERSION=X.Y.Z` on the tagged commit (README, "Release"). The job
# checks version, changelog and open decisions (ci/release.py), builds the
# image without pushing and refuses when its digest differs from the recorded
# one. Only then it pushes the same build (from the build cache), compares the
# pushed digest once more, signs it and attaches each platform's SBOM as
# attestation to its manifest. The image is tagged and labelled with the
# version without the leading v (0.1.0 for v0.1.0).
# REGISTRY (e.g. ghcr.io/<owner>), VERSION (the tag), COSIGN_PRIVATE_KEY and
# COSIGN_PASSWORD come from the environment of the job, which has logged in to
# the registry; the key never touches the disk. COSIGN_FLAGS takes further
# options of cosign; REGISTRY_AUTH is the docker configuration with the
# registry login that cosign reads.
REGISTRY_AUTH ?= $${DOCKER_CONFIG:-$$HOME/.docker}
RELEASE_VERSION = $(patsubst v%,%,$(VERSION))
RELEASE := $(UV_RUN) python ci/release.py
publish: ## Check, build, compare with the recorded digest, push, sign, attest (tags only)
	@[[ "$(VERSION)" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$$ ]] || { echo "publish: VERSION must be a tag vX.Y.Z"; exit 2; }
	@[[ -n "$(REGISTRY)" && -n "$${COSIGN_PRIVATE_KEY:-}" ]] || { echo "publish: REGISTRY and COSIGN_PRIVATE_KEY required"; exit 2; }
	$(RELEASE) check --tag $(VERSION)
	$(STRICT) [[ "$$(git cat-file -t "refs/tags/$(VERSION)" 2>/dev/null)" == tag ]] \
		|| git fetch --force --no-tags origin "+refs/tags/$(VERSION):refs/tags/$(VERSION)"
	$(RELEASE) recorded-digest --tag $(VERSION)
	$(MAKE) image sbom VERSION=$(RELEASE_VERSION)
	$(RELEASE) compare --tag $(VERSION) --metadata $(DIST)/image-metadata.json
	$(MAKE) image VERSION=$(RELEASE_VERSION) \
		BUILD_FLAGS="--output type=registry,name=$(REGISTRY)/$(IMAGE_NAME):$(RELEASE_VERSION),rewrite-timestamp=true"
	$(RELEASE) compare --tag $(VERSION) --metadata $(DIST)/image-metadata.json
	$(STRICT) repo="$(REGISTRY)/$(IMAGE_NAME)"; \
	index="$$(jq -er '."containerimage.digest"' $(DIST)/image-metadata.json)"; \
	cosign=(docker run --rm --network host -e COSIGN_PRIVATE_KEY -e COSIGN_PASSWORD \
		-e DOCKER_CONFIG=/config -v "$(CURDIR)/$(DIST):/dist:ro" \
		-v "$(REGISTRY_AUTH):/config:ro" $(COSIGN_IMAGE)); \
	"$${cosign[@]}" sign --yes --key env://COSIGN_PRIVATE_KEY $(COSIGN_FLAGS) "$$repo@$$index"; \
	for arch in $(ARCHES); do \
		manifest="$$(docker buildx imagetools inspect --raw "$$repo@$$index" \
			| jq -er --arg a "$$arch" '.manifests[] | select(.platform.architecture == $$a) | .digest')"; \
		"$${cosign[@]}" attest --yes --key env://COSIGN_PRIVATE_KEY $(COSIGN_FLAGS) --type cyclonedx \
			--predicate "/dist/sbom.$$arch.cdx.json" "$$repo@$$manifest"; \
	done; \
	echo "$$repo:$(RELEASE_VERSION)@$$index" | tee $(DIST)/published.txt

ci-local: ## CI-L: every job of the workflow here, protocol in dist/ci-l/
	$(UV_RUN) python ci/ci_local.py
