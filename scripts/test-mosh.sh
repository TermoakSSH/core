#!/usr/bin/env bash
# Mosh terminals against the real mosh-server, in a container of its own
# (the tests are skipped where there is none). Needs Docker.
set -euo pipefail
cd "$(dirname "$0")/.."

docker build -q -t termoak-mosh-test -f scripts/mosh-test.Dockerfile scripts > /dev/null
binary=$(cargo test -p termoak-ssh --test mosh --no-run --message-format=json \
  | grep -o '"executable":"[^"]*/mosh-[^"]*"' | tail -1 | cut -d'"' -f4)
# NET_ADMIN: one of them cuts the UDP ports of the container.
docker run --rm --memory 1g --cap-add NET_ADMIN -e USER=root -e MOSH_TEST_FIREWALL=1 \
  -v "$binary":/mosh-tests:ro termoak-mosh-test /mosh-tests --test-threads 1 "$@"
