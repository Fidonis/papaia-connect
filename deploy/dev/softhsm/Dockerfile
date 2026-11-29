# Test image of `make test-hsm`: SoftHSM2 (BSD-2-Clause) as a PKCS#11 token
# and the locked test environment. Development only, never shipped. Base
# images by digest as in the service image (python 3.13-slim, uv 0.11.28).
FROM python:3.13-slim@sha256:7249d5587b78209a006dc4a3b5340678f84ea729239193aa559962cd8c1fce50
COPY --from=ghcr.io/astral-sh/uv:0.11.28@sha256:0f36cb9361a3346885ca3677e3767016687b5a170c1a6b88465ec14aefec90aa /uv /bin/uv
RUN apt-get update \
    && apt-get install --yes --no-install-recommends softhsm2=2.6.1-3 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 tester
# The environment lives outside the mounted source tree, so the host's own
# virtual environment stays untouched.
ENV UV_PROJECT_ENVIRONMENT=/opt/venv \
    UV_LINK_MODE=copy \
    PYTHONDONTWRITEBYTECODE=1 \
    SOFTHSM2_MODULE=/usr/lib/softhsm/libsofthsm2.so
WORKDIR /src
COPY pyproject.toml uv.lock README.md ./
# The vendored kit is a development dependency of the test environment.
COPY vendor ./vendor
RUN uv sync --locked --extra hsm --no-install-project
USER 10001
ENTRYPOINT ["/opt/venv/bin/python", "-m", "pytest", "-q", "-p", "no:cacheprovider", "-m", "hsm"]
