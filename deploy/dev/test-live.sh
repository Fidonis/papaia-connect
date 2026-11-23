#!/usr/bin/env bash
# Tests marked `live` against PostgreSQL and OpenBao in throw-away containers.
# Every run makes its own credentials, binds the containers to free ports on
# 127.0.0.1 and removes them afterwards; nothing is written to the checkout.
# Arguments go to pytest (for example a single test file).
#
# TEST_PREFIX names the containers (default papaia-connections-test);
# TEST_PORT_DB and TEST_PORT_BAO fix the host ports, else free ones are taken.
set -euo pipefail

postgres_image="postgres:18.3@sha256:7e32e9833a6fb1c92c32552794cb6ed569d51b445a54907d35fc112ef39684db"
openbao_image="openbao/openbao:2.4.4@sha256:595c83b42614a4d2b044608e4593c05b019c5db25bc9c185d8fff3ac96c03ddd"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

random_hex() {
    od -An -tx1 -N"$1" /dev/urandom | tr -d ' \n'
}

run="${TEST_PREFIX:-papaia-connections-test}-live-$(random_hex 4)"
db="${run}-db"
bao="${run}-bao"
# Passed by name (`-e NAME`), so the values never show on a command line.
POSTGRES_PASSWORD="$(random_hex 24)"
BAO_DEV_ROOT_TOKEN_ID="$(random_hex 24)"
export POSTGRES_PASSWORD BAO_DEV_ROOT_TOKEN_ID

trap 'docker rm --force "${db}" "${bao}" >/dev/null 2>&1 || true' EXIT

docker run --detach --rm --name "${db}" -p "127.0.0.1:${TEST_PORT_DB:-}:5432" \
    -e POSTGRES_DB=connections -e POSTGRES_USER=connections -e POSTGRES_PASSWORD \
    --tmpfs /var/lib/postgresql \
    --mount "type=bind,source=${here}/initdb,target=/docker-entrypoint-initdb.d,readonly" \
    "${postgres_image}" >/dev/null
docker run --detach --rm --name "${bao}" -p "127.0.0.1:${TEST_PORT_BAO:-}:8200" \
    -e BAO_DEV_ROOT_TOKEN_ID \
    "${openbao_image}" server -dev -dev-listen-address=0.0.0.0:8200 >/dev/null

host_port() {
    docker port "$1" "$2/tcp" | head -n 1 | sed 's/.*://'
}
db_port="$(host_port "${db}" 5432)"
bao_port="$(host_port "${bao}" 8200)"

# The entrypoint first runs a server without TCP for the init scripts; a
# check over TCP answers only once the real server is up.
ready=""
for _ in $(seq 90); do
    if docker exec "${db}" pg_isready --quiet --host 127.0.0.1 --username connections \
        --dbname connections_test \
        && curl --silent --fail --output /dev/null "http://127.0.0.1:${bao_port}/v1/sys/health"; then
        ready=yes
        break
    fi
    sleep 1
done
[[ -n "${ready}" ]] || { echo "test-live: database or OpenBao did not start" >&2; exit 1; }

export CONNECTIONS_TEST_DB_URL="postgresql://connections:${POSTGRES_PASSWORD}@127.0.0.1:${db_port}/connections_test"
export CONNECTIONS_TEST_BAO_URL="http://127.0.0.1:${bao_port}"
export CONNECTIONS_TEST_BAO_TOKEN="${BAO_DEV_ROOT_TOKEN_ID}"
unset POSTGRES_PASSWORD BAO_DEV_ROOT_TOKEN_ID
uv run --locked pytest -q -m live "$@"
