FROM python:3.13-slim AS build
COPY --from=ghcr.io/astral-sh/uv:0.9.7 /uv /bin/uv
WORKDIR /app
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY src ./src
RUN uv sync --locked --no-dev --no-editable

FROM python:3.13-slim
RUN useradd --system --uid 10001 connections \
    && install -d -o 10001 -g 10001 -m 0700 /var/lib/connections/keys
COPY --from=build /app/.venv /app/.venv
USER 10001
EXPOSE 8080
ENTRYPOINT ["/app/.venv/bin/python", "-m", "papaia_connections.main"]
