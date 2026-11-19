#!/usr/bin/env bash
# Journal export against SeaweedFS (Apache-2.0) with object lock, in a
# throw-away container on 127.0.0.1:56791 that is removed afterwards.
set -euo pipefail

image="chrislusf/seaweedfs:4.50@sha256:c2658820e763294a9e9de7b36c81e59b879e3459148351aee4e31a126ca64860"
name="papaia-connections-s3-test"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

docker run --detach --rm --name "${name}" -p 127.0.0.1:56791:8333 \
    --volume "${here}/s3.json:/etc/seaweedfs/s3.json:ro" \
    "${image}" server -dir=/data -filer -s3 -s3.port=8333 \
    -s3.config=/etc/seaweedfs/s3.json -master.volumeSizeLimitMB=64 -volume.max=8 >/dev/null
trap 'docker stop "${name}" >/dev/null' EXIT

for _ in $(seq 60); do
    if curl --silent --output /dev/null http://127.0.0.1:56791/; then
        break
    fi
    sleep 1
done
# The S3 port answers before the filer has its volumes; the first write
# would otherwise wait for them.
sleep 5
uv run --locked pytest -q -m s3
