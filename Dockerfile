# Base images by digest: a rebuild gets the same bytes until the digest is
# changed on purpose (python 3.13-slim, uv 0.11.28).
FROM python:3.13-slim@sha256:e48f59cdba69a3cbd9ed2cf0f348d90d45a8d350d98134cf1070bc106ee9ed90 AS build
COPY --from=ghcr.io/astral-sh/uv:0.11.28@sha256:0f36cb9361a3346885ca3677e3767016687b5a170c1a6b88465ec14aefec90aa /uv /bin/uv
WORKDIR /app
COPY pyproject.toml uv.lock README.md LICENSE ./
# The vendored kit is a runtime dependency (audit rows, correlation id); it is
# installed into the environment and the wheel itself stays in this stage.
COPY vendor ./vendor
COPY src ./src
COPY deploy/license_texts.py /tmp/license_texts.py
# The extra hsm brings the PKCS#11 binding; the token's module is mounted.
RUN uv sync --locked --no-dev --no-editable --extra hsm \
    && uv export --locked --no-dev --extra hsm --format cyclonedx1.5 --output-file /app/sbom.cdx.json \
    && /app/.venv/bin/python /tmp/license_texts.py /app/license-texts

FROM python:3.13-slim@sha256:e48f59cdba69a3cbd9ed2cf0f348d90d45a8d350d98134cf1070bc106ee9ed90
ARG VERSION=0.1.0
ARG REVISION=unknown
ARG CREATED=1970-01-01T00:00:00Z
# The kit version equals kit.lock; the tests compare both.
LABEL org.opencontainers.image.title="papaia-connections" \
      org.opencontainers.image.description="Connection registry of the papaia platform" \
      org.opencontainers.image.vendor="Fidonis GmbH" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.created="${CREATED}" \
      org.opencontainers.image.papaia-kit="0.1.0"
# The runtime needs neither pip nor setuptools.
RUN python -m pip uninstall --yes pip setuptools wheel 2>/dev/null || true \
    && useradd --system --uid 10001 connections \
    && install -d -o 10001 -g 10001 -m 0700 /var/lib/connections/keys
COPY --from=build /app/.venv /app/.venv
# Software bill of materials of the installed packages (CycloneDX 1.5).
COPY --from=build /app/sbom.cdx.json /app/sbom.cdx.json
# Own license, third-party list, the packages of the base image and the full
# license text of every Python package.
COPY LICENSE /usr/share/licenses/papaia-connections/LICENSE
COPY THIRD_PARTY_LICENSES.md /usr/share/licenses/papaia-connections/THIRD_PARTY_LICENSES.md
COPY licenses/base-image-packages.md /usr/share/licenses/papaia-connections/BASE_IMAGE_PACKAGES.md
COPY --from=build /app/license-texts /usr/share/licenses/papaia-connections/texts/
# Key exchange groups of TLS (hybrid post-quantum first); see deploy/.
COPY deploy/openssl-connections.cnf deploy/openssl-connections-kritis.cnf /app/
ENV OPENSSL_CONF=/app/openssl-connections.cnf
USER 10001
EXPOSE 8080
ENTRYPOINT ["/app/.venv/bin/python", "-m", "papaia_connections.main"]
