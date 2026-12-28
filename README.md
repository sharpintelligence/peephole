# peephole

Reviews dependency update pull requests and decides which are safe to merge.

## Relation to doorstep

[doorstep](https://github.com/sharpintelligence/doorstep) deploys what has been merged. peephole works upstream of it: it looks at a dependency update before it is merged and decides whether it is safe, so that doorstep only has to deploy changes that passed review.

## Status

Early, and in shadow mode by default. `peephole serve` watches repositories, checks every open pull request of the update bot, records a decision with its evidence, and can report it in one comment. It merges nothing unless you [switch merging on](docs/merging.md), and then it asks doorstep to do it. If you [switch fixes on](docs/fixes.md), it opens pull requests from branches of its own for updates that left a checksum behind, for a person to merge.

Container images pinned by tag and digest in deployment manifests, Compose files and Dockerfiles can be approved, and Go modules, GitHub Actions pinned by commit and the version of a tool that a workflow passes to such an action or that `mise.toml` and `mise.lock` name if a rule names them. The packages that a `uv.lock` file moves are compared with pypi.org if a rule names them, and still go to a person wherever a reviewer is asked, because their release notes are not collected yet. Changes to other package manifests and lock files, chart versions, anything else in CI workflows, secrets and everything else go to a person, because no check covers them yet.

A [runner](docs/runners.md) can have any program or model review an update. Until one is connected, every decision is "hold" or "needs a person". The comment lists each reason, so you can see what else stands in the way.

## Use

```sh
peephole config validate --config config.yaml
peephole serve --config config.yaml
```

It needs a Postgres database and read access to the repositories. Releases publish three container images: `peephole`, `peephole-render-worker` (renders charts and kustomizations in a sandbox) and `peephole-scan-worker` (scans container images), all under `ghcr.io/sharpintelligence`, signed, with an SBOM and provenance. Container images are scanned by a separate worker. See the [configuration reference](docs/configuration.md), [how to run a reviewer](docs/runners.md), [how to measure one on recorded updates](docs/replay.md), [how it decides](docs/architecture.md), [image scans](docs/scanning.md), [which updates cannot be rolled back](docs/rollback.md) and [the weekly report](docs/report.md).

## Build and test

Tools are pinned with [mise](https://mise.jdx.dev); recipes are in the `justfile`.

```sh
mise trust ./mise.toml && mise install
just check      # format, vet, lint, actionlint, tidy, tests
just coverage   # tests with the 95% coverage gate CI enforces
just build      # writes bin/peephole
just image      # container image, needs docker
just render-worker-image
just scan-worker-image
just vuln       # govulncheck
```

```sh
bin/peephole version
```

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md). Licensed under [Apache-2.0](LICENSE).
