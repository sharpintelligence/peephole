# Contributing

peephole is early and not usable yet. Open an issue before starting anything large.

## Setup

Tools are pinned in `mise.toml`:

```sh
mise trust ./mise.toml && mise install
just            # lists the recipes
just check      # format, vet, lint, actionlint, tidy, tests
```

Tests of the store, the controller and `serve` need Postgres and are skipped without it, which also lowers the coverage below the gate. With a container engine running:

```sh
just database        # prints the export line to run next
just coverage
just database-stop
```

Tests of the render worker need Linux with Landlock and the pinned helm and kustomize. They are skipped unless `PEEPHOLE_HELM` and `PEEPHOLE_KUSTOMIZE` are set:

```sh
just render-tools    # prints the export line to run next
```

CI also runs `just vuln`, a 95% coverage gate and an image build.

## Conventions

- Standard library only unless a dependency earns its place.
- No code comments; explain in names and commit messages. Doc comments on exported names are fine.
- Standard library `testing`, table-driven, `t.Parallel()`. No testify.
- Pin actions by commit SHA and images by digest.

## Pull requests

One focused change with an imperative subject. `just check` passes, and behaviour changes come with tests. Pull requests are squash merged. Commit with a GitHub noreply address, and keep private details out of code, fixtures, docs and logs.

Report vulnerabilities privately per [SECURITY.md](SECURITY.md). Contributions are accepted under Apache-2.0.

## Verifying a release image

```sh
cosign verify ghcr.io/sharpintelligence/peephole@sha256:<digest> \
  --certificate-identity-regexp '^https://github.com/sharpintelligence/peephole/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/sharpintelligence/peephole@sha256:<digest> \
  --repo sharpintelligence/peephole \
  --signer-workflow sharpintelligence/peephole/.github/workflows/release.yml
```
