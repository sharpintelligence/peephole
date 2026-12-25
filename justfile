set shell := ["bash", "-euo", "pipefail", "-c"]

version := env("PEEPHOLE_VERSION", "dev")
image_name := env("PEEPHOLE_IMAGE", "peephole")
govulncheck_version := "v1.10.0"
buildinfo_package := "github.com/sharpintelligence/peephole/internal/buildinfo"
test_database_port := env("PEEPHOLE_TEST_DATABASE_PORT", "55432")
test_database_image := "mirror.gcr.io/library/postgres:18-alpine@sha256:0115267ab5a509022df9319c77be365cef335adb71556c75f60f5360ee247e71"
ldflags := "-s -w -X " + buildinfo_package + ".version=" + version

default:
    @just --list

fmt:
    golangci-lint fmt

fmt-check:
    golangci-lint fmt --diff

vet:
    go vet ./...

lint:
    golangci-lint run

# this repository's workflows, and those of the synthetic cases, which GitHub would have to accept
lint-actions:
    actionlint
    find cases/synthetic -path '*/files/.github/workflows/*' -type f \( -name '*.yml' -o -name '*.yaml' \) -exec actionlint {} +

tidy-check:
    go mod tidy -diff

test *args:
    go test -race -shuffle=on -count=1 {{args}} ./...

# check the code against the synthetic updates, or score a reviewer: just replay -- ./review.sh
replay *args:
    go run ./cmd/peephole replay run --cases cases/synthetic {{args}}

coverage:
    go test -race -coverprofile=coverage.out ./...
    go tool cover -func=coverage.out | awk '/^total:/ { sub("%", "", $3); print "coverage " $3 "%"; if ($3 + 0 < 95) { print "below 95%"; exit 1 } }'

# start a throwaway Postgres for the tests and print the variable that selects it
database:
    docker run -d --rm --name peephole-test-database -e POSTGRES_PASSWORD=peephole -e POSTGRES_DB=peephole_test -p 127.0.0.1:{{test_database_port}}:5432 {{test_database_image}} -c max_connections=500
    @echo "export PEEPHOLE_TEST_DATABASE_URL='postgres://postgres:peephole@127.0.0.1:{{test_database_port}}/peephole_test?sslmode=disable'"

database-stop:
    docker stop peephole-test-database

doorstep-contract source="https://github.com/sharpintelligence/doorstep" version="HEAD":
    POSTGRES_IMAGE={{quote(test_database_image)}} scripts/doorstep-contract.sh {{quote(source)}} {{quote(version)}}

build:
    CGO_ENABLED=0 go build -trimpath -ldflags {{quote(ldflags)}} -o bin/peephole ./cmd/peephole

image:
    docker build --build-arg VERSION={{version}} --build-arg COMMIT=$(git rev-parse HEAD) --build-arg COMMIT_TIME=$(git log -1 --format=%cI) -t {{image_name}}:{{version}} .

# the render worker's image, with helm and kustomize
render-worker-image:
    docker build --target render-worker --build-arg VERSION={{version}} --build-arg COMMIT=$(git rev-parse HEAD) --build-arg COMMIT_TIME=$(git log -1 --format=%cI) -t {{image_name}}-render-worker:{{version}} .

# put the pinned Syft and Grype for Linux into bin/scan-tools and print the variable that selects Syft
scan-tools:
    docker build --target scan-tools --output type=local,dest=bin/scan-tools .
    @echo "export PEEPHOLE_SYFT='$PWD/bin/scan-tools/syft'"

# put the pinned helm and kustomize for Linux into bin/render-tools and print the variables that select them
render-tools:
    docker build --target render-tools --output type=local,dest=bin/render-tools .
    @echo "export PEEPHOLE_HELM='$PWD/bin/render-tools/helm' PEEPHOLE_KUSTOMIZE='$PWD/bin/render-tools/kustomize'"

# put the pinned uv for Linux into bin/lock-tools and print the variable that selects it; no image contains it
lock-tools:
    docker build --target lock-tools --output type=local,dest=bin/lock-tools .
    @echo "export PEEPHOLE_UV='$PWD/bin/lock-tools/uv'"

# the scan worker's image, with Syft and Grype
scan-worker-image:
    docker build --target scan-worker --build-arg VERSION={{version}} --build-arg COMMIT=$(git rev-parse HEAD) --build-arg COMMIT_TIME=$(git log -1 --format=%cI) -t {{image_name}}-scan-worker:{{version}} .

vuln:
    go run golang.org/x/vuln/cmd/govulncheck@{{govulncheck_version}} ./...

clean:
    rm -rf bin coverage.out

check: fmt-check vet lint lint-actions tidy-check test
