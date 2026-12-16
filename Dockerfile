# Base images by digest: a rebuild gets the same bytes until the digest is
# changed on purpose (python 3.13-slim, uv 0.11.28).
FROM python:3.13-slim@sha256:7249d5587b78209a006dc4a3b5340678f84ea729239193aa559962cd8c1fce50 AS build
COPY --from=ghcr.io/astral-sh/uv:0.11.28@sha256:0f36cb9361a3346885ca3677e3767016687b5a170c1a6b88465ec14aefec90aa /uv /bin/uv
WORKDIR /app
COPY pyproject.toml uv.lock README.md LICENSE ./
# The vendored kit is a runtime dependency (audit rows, correlation id); it is
# installed into the environment and the wheel itself stays in this stage.
COPY vendor ./vendor
COPY src ./src
COPY deploy/license_texts.py deploy/reproducible_build.py /tmp/
# Two builds of one commit give the same bytes (the release digest is recorded
# from a local build): no bytecode written at build time, no install times in
# the environment, SBOM time and serial number from the commit.
ARG REVISION=unknown
ARG CREATED=1970-01-01T00:00:00Z
ENV PYTHONDONTWRITEBYTECODE=1
# The extra hsm brings the PKCS#11 binding; the token's module is mounted.
RUN uv sync --locked --no-dev --no-editable --extra hsm \
    && uv export --locked --no-dev --extra hsm --format cyclonedx1.5 --output-file /app/sbom.cdx.json \
    && /app/.venv/bin/python /tmp/license_texts.py /app/license-texts \
    && python -I /tmp/reproducible_build.py /app/.venv /app/sbom.cdx.json "${REVISION}" "${CREATED}"

FROM python:3.13-slim@sha256:7249d5587b78209a006dc4a3b5340678f84ea729239193aa559962cd8c1fce50
ARG VERSION=0.1.1
ARG REVISION=unknown
ARG CREATED=1970-01-01T00:00:00Z
# The kit version equals kit.lock; the tests compare both.
LABEL org.opencontainers.image.title="papaia-connect" \
      org.opencontainers.image.description="Connection registry of the papaia platform" \
      org.opencontainers.image.vendor="Fidonis GmbH" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.created="${CREATED}" \
      org.opencontainers.image.papaia-kit="0.1.0"
# Security fixes from the Debian security archive that the base digest does
# not carry yet (deploy/fixed-packages.json, checked by `make image-packages`):
# libzstd1 1.5.7+dfsg-1+deb13u1 (CVE-2026-124851), libc6 and libc-bin
# 2.41-12+deb13u6 (CVE-2026-136270), libssl3t64, openssl and
# openssl-provider-legacy 3.5.10-1~deb13u1 (CVE-2026-107494, CVE-2026-124709),
# passwd and login.defs 1:4.17.5-0+deb13u1 (CVE-2026-150246).
# Only these packages are upgraded, each in its exact version, with the archive
# signatures checked by apt.
# The step goes once the digest of the base tag carries the fix. The logs of
# apt and dpkg and the ldconfig cache hold the time of the build and are removed.
RUN apt-get update \
    && apt-get install --yes --no-install-recommends --only-upgrade \
       libzstd1=1.5.7+dfsg-1+deb13u1 \
       libc6=2.41-12+deb13u6 \
       libc-bin=2.41-12+deb13u6 \
       libssl3t64=3.5.10-1~deb13u1 \
       openssl=3.5.10-1~deb13u1 \
       openssl-provider-legacy=3.5.10-1~deb13u1 \
       passwd=1:4.17.5-0+deb13u1 \
       login.defs=1:4.17.5-0+deb13u1 \
    && rm -rf /var/lib/apt/lists/* /var/log/apt/*.log /var/log/dpkg.log \
       /var/cache/ldconfig/aux-cache
# The runtime needs neither pip nor setuptools.
RUN python -m pip uninstall --yes pip setuptools wheel 2>/dev/null || true \
    && useradd --system --uid 10001 connect \
    && install -d -o 10001 -g 10001 -m 0700 /var/lib/connect/keys
COPY --from=build /app/.venv /app/.venv
# Software bill of materials of the installed packages (CycloneDX 1.5).
COPY --from=build /app/sbom.cdx.json /app/sbom.cdx.json
# Own license, third-party list, the packages of the base image and the full
# license text of every Python package.
COPY LICENSE /usr/share/licenses/papaia-connect/LICENSE
COPY THIRD_PARTY_LICENSES.md /usr/share/licenses/papaia-connect/THIRD_PARTY_LICENSES.md
COPY licenses/base-image-packages.md /usr/share/licenses/papaia-connect/BASE_IMAGE_PACKAGES.md
COPY --from=build /app/license-texts /usr/share/licenses/papaia-connect/texts/
# Key exchange groups of TLS (hybrid post-quantum first); see deploy/.
COPY deploy/openssl-connect.cnf deploy/openssl-connect-kritis.cnf /app/
ENV OPENSSL_CONF=/app/openssl-connect.cnf
USER 10001
EXPOSE 8080
ENTRYPOINT ["/app/.venv/bin/python", "-m", "papaia_connect.main"]
