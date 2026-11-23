#!/usr/bin/env bash
# Journal export against SeaweedFS (Apache-2.0) with object lock, in a
# throw-away container on a free port of 127.0.0.1 that is removed afterwards.
# The access key and secret are made for this run and reach the server as its
# configuration through the environment; nothing is written to the checkout.
# Arguments go to pytest.
#
# TEST_PREFIX names the container (default papaia-connections-test);
# TEST_PORT_S3 fixes the host port, else a free one is taken.
set -euo pipefail

image="chrislusf/seaweedfs:4.50@sha256:c2658820e763294a9e9de7b36c81e59b879e3459148351aee4e31a126ca64860"

random_hex() {
    od -An -tx1 -N"$1" /dev/urandom | tr -d ' \n'
}

name="${TEST_PREFIX:-papaia-connections-test}-s3-$(random_hex 4)"
access="worm-$(random_hex 8)"
secret="$(random_hex 24)"
S3_CONFIG="$(printf '{"identities":[{"name":"journal-export","credentials":[{"accessKey":"%s","secretKey":"%s"}],"actions":["Admin","Read","Write","List","Tagging"]}]}' "${access}" "${secret}")"
export S3_CONFIG

trap 'docker rm --force "${name}" >/dev/null 2>&1 || true' EXIT

# Passed by name (`-e NAME`) and written inside the container's own file
# system, then the server starts with it.
docker run --detach --rm --name "${name}" -p "127.0.0.1:${TEST_PORT_S3:-}:8333" \
    -e S3_CONFIG --entrypoint /bin/sh "${image}" -c \
    'printf "%s" "${S3_CONFIG}" > /tmp/s3.json && exec weed server -dir=/data -filer -s3 -s3.port=8333 -s3.config=/tmp/s3.json -master.volumeSizeLimitMB=64 -volume.max=8' \
    >/dev/null
port="$(docker port "${name}" 8333/tcp | head -n 1 | sed 's/.*://')"

ready=""
for _ in $(seq 60); do
    if curl --silent --output /dev/null "http://127.0.0.1:${port}/"; then
        ready=yes
        break
    fi
    sleep 1
done
[[ -n "${ready}" ]] || { echo "test-s3: the S3 server did not start" >&2; exit 1; }
# The S3 port answers before the filer has its volumes; the first write
# would otherwise wait for them.
sleep 5

export CONNECTIONS_TEST_S3_URL="http://127.0.0.1:${port}"
export CONNECTIONS_TEST_S3_ACCESS_KEY="${access}"
export CONNECTIONS_TEST_S3_SECRET_KEY="${secret}"
unset S3_CONFIG
uv run --locked pytest -q -m s3 "$@"
