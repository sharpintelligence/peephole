#!/usr/bin/env bash
# Lets peephole's client and its whole controller work with a real doorstep. Needs git, go and a container engine.
set -euo pipefail

source=${1:?usage: doorstep-contract.sh <checkout or URL of doorstep> [branch, tag or commit]}
version=${2:-HEAD}
image=${POSTGRES_IMAGE:?set POSTGRES_IMAGE}
here=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
database=peephole-contract-$$
trap 'docker rm -f -v "$database" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT

git clone -q --no-checkout "$source" "$work/doorstep"
git -C "$work/doorstep" fetch -q origin "$version"
git -C "$work/doorstep" checkout -q FETCH_HEAD
echo "doorstep $(git -C "$work/doorstep" rev-parse HEAD), peephole $(git -C "$here" rev-parse HEAD)"
cp "$here/internal/merger/testdata/doorstep_contract.go.txt" "$work/doorstep/internal/cli/zz_peephole_contract_test.go"
(cd "$here" && go test -c -o "$work/contract" ./internal/merger && go test -c -o "$work/controller" ./internal/controller)

docker run -d --name "$database" -e POSTGRES_PASSWORD=contract -e POSTGRES_DB=contract -p 127.0.0.1::5432 "$image" \
  -c max_locks_per_transaction=512 -c max_connections=200 >/dev/null
address=$(docker port "$database" 5432/tcp | head -1)
until docker exec "$database" pg_isready -q -h 127.0.0.1 -U postgres -d contract; do sleep 1; done

cd "$work/doorstep"
PEEPHOLE_CONTRACT=$work/contract PEEPHOLE_CONTROLLER=$work/controller DOORSTEP_TEST_REQUIRE_DATABASE=true \
  DOORSTEP_TEST_DATABASE_URL="postgres://postgres:contract@$address/contract?sslmode=disable" \
  go test -count=1 -v -run '^TestPeephole(Contract|Controller)$' ./internal/cli
