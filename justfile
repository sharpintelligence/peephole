set shell := ["bash", "-euo", "pipefail", "-c"]

version := env("PEEPHOLE_VERSION", "dev")
image_name := env("PEEPHOLE_IMAGE", "peephole")
govulncheck_version := "v1.10.0"
buildinfo_package := "github.com/sharpintelligence/peephole/internal/buildinfo"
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

lint-actions:
    actionlint

tidy-check:
    go mod tidy -diff

test *args:
    go test -race -shuffle=on -count=1 {{args}} ./...

coverage:
    go test -race -coverprofile=coverage.out ./...
    go tool cover -func=coverage.out | awk '/^total:/ { sub("%", "", $3); print "coverage " $3 "%"; if ($3 + 0 < 95) { print "below 95%"; exit 1 } }'

build:
    CGO_ENABLED=0 go build -trimpath -ldflags {{quote(ldflags)}} -o bin/peephole ./cmd/peephole

image:
    docker build --build-arg VERSION={{version}} --build-arg COMMIT=$(git rev-parse HEAD) --build-arg COMMIT_TIME=$(git log -1 --format=%cI) -t {{image_name}}:{{version}} .

vuln:
    go run golang.org/x/vuln/cmd/govulncheck@{{govulncheck_version}} ./...

clean:
    rm -rf bin coverage.out

check: fmt-check vet lint lint-actions tidy-check test
