# Base images by digest: a rebuild gets the same bytes until the digest is
# changed on purpose (python 3.13-slim, uv 0.11.28).
FROM python:3.13-slim@sha256:e48f59cdba69a3cbd9ed2cf0f348d90d45a8d350d98134cf1070bc106ee9ed90 AS build
COPY --from=ghcr.io/astral-sh/uv:0.11.28@sha256:0f36cb9361a3346885ca3677e3767016687b5a170c1a6b88465ec14aefec90aa /uv /bin/uv
WORKDIR /app
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY src ./src
# The extra hsm brings the PKCS#11 binding; the token's module is mounted.
RUN uv sync --locked --no-dev --no-editable --extra hsm \
    && uv export --locked --no-dev --extra hsm --format cyclonedx1.5 --output-file /app/sbom.cdx.json

FROM python:3.13-slim@sha256:e48f59cdba69a3cbd9ed2cf0f348d90d45a8d350d98134cf1070bc106ee9ed90
# The runtime needs neither pip nor setuptools.
RUN python -m pip uninstall --yes pip setuptools wheel 2>/dev/null || true \
    && useradd --system --uid 10001 connections \
    && install -d -o 10001 -g 10001 -m 0700 /var/lib/connections/keys
COPY --from=build /app/.venv /app/.venv
# Software bill of materials of the installed packages (CycloneDX 1.5).
COPY --from=build /app/sbom.cdx.json /app/sbom.cdx.json
# Key exchange groups of TLS (hybrid post-quantum first); see deploy/.
COPY deploy/openssl-connections.cnf deploy/openssl-connections-kritis.cnf /app/
ENV OPENSSL_CONF=/app/openssl-connections.cnf
USER 10001
EXPOSE 8080
ENTRYPOINT ["/app/.venv/bin/python", "-m", "papaia_connections.main"]
