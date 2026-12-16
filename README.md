# peephole

Reviews dependency update pull requests and decides which are safe to merge.

## Relation to doorstep

[doorstep](https://github.com/sharpintelligence/doorstep) deploys what has been merged. peephole works upstream of it: it looks at a dependency update before it is merged and decides whether it is safe, so that doorstep only has to deploy changes that passed review.

## Status

Early. peephole cannot review anything yet: the only command is `peephole version`. Do not rely on it.

## Build and test

Tools are pinned with [mise](https://mise.jdx.dev); recipes are in the `justfile`.

```sh
mise trust ./mise.toml && mise install
just check      # format, vet, lint, actionlint, tidy, tests
just coverage   # tests with the 95% coverage gate CI enforces
just build      # writes bin/peephole
just image      # container image, needs docker
just vuln       # govulncheck
```

```sh
bin/peephole version
```

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md). Licensed under [Apache-2.0](LICENSE).
