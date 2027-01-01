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

Tests that send image files through the real Syft are skipped unless `PEEPHOLE_SYFT` is set (`just scan-tools` on Linux, or any Syft of the version in the `Dockerfile`).

Tests that let the real uv judge the comparison of `uv.lock` files are skipped unless `PEEPHOLE_UV` is set. They run uv against a made-up index on a local test server and need a Python interpreter on the machine, which uv finds but never downloads. `mise install` gets the pinned uv for any system, and `just lock-tools` the one for Linux that CI uses:

```sh
export PEEPHOLE_UV="$(mise which uv)"
```

uv is a tool of the tests only. No image contains it.

Tests that let the real mise judge the comparison of `mise.toml` and `mise.lock` are skipped unless `PEEPHOLE_MISE` names it by its full path. They have it install made-up tools from a local test server, in directories of their own. In a shell with `mise activate`, `mise` is a function, so name the program itself:

```sh
export PEEPHOLE_MISE="$HOME/.local/bin/mise"
```

Tests that let the real BuildKit judge the comparison of versions in an `ARG` of a `Dockerfile` are skipped unless `PEEPHOLE_DOCKER` names `docker` by its full path. They build stages from scratch that download made-up files from a local test server, so the builder has to reach the loopback address of the machine, as the one of Docker does on Linux. They pull no image, and remove the image they make and what they put into the build cache. CI fails without them:

```sh
export PEEPHOLE_DOCKER="$(command -v docker)"
```

Tests that let GnuPG sign and judge OpenPGP signatures are skipped unless `PEEPHOLE_GPG` and `PEEPHOLE_GPGV` name `gpg` and `gpgv` by their full paths. Run them when you change which signatures or keys a [fix](docs/fixes.md#projects-that-sign-with-gpg) accepts. CI fails without them.

`go test ./internal/material -large` searches files of the largest size and more invented repositories. Run it when you change how a repository is searched. CI does not.

CI also runs `just vuln`, a 95% coverage gate and an image build. The log of its `go-test` job names every test of the render worker and the sandbox, so it shows whether one ran or was skipped.

The [merge requests](docs/merging.md) are tested against a stand-in for doorstep. To check the contract with the real one, after either side changed it:

```sh
just doorstep-contract                                  # the default branch of doorstep
just doorstep-contract ../doorstep some-branch          # a checkout, with a branch, tag or commit
```

It runs the client and the whole controller. It builds doorstep in a temporary clone, with doorstep's own stand-ins for GitHub and Argo CD, and needs a container engine. It is not part of CI. Correct `internal/merger/mergertest` if the answers differ.

## Conventions

- Standard library only unless a dependency earns its place.
- No code comments; explain in names and commit messages. Doc comments on exported names are fine.
- Standard library `testing`, table-driven, `t.Parallel()`. No testify.
- Pin actions by commit SHA and images by digest.

## Pull requests

One focused change with an imperative subject. `just check` passes, and behaviour changes come with tests. Pull requests are squash merged. Commit with a GitHub noreply address, and keep private details out of code, fixtures, docs and logs.

Report vulnerabilities privately per [SECURITY.md](SECURITY.md). Contributions are accepted under Apache-2.0.

## Release images

A release tag publishes three images for linux/amd64 and linux/arm64: `ghcr.io/sharpintelligence/peephole`, `ghcr.io/sharpintelligence/peephole-render-worker` (helm and kustomize) and `ghcr.io/sharpintelligence/peephole-scan-worker` (Syft and Grype). Each has an SBOM and a build provenance attestation per platform, and a cosign signature. The release notes list the digest of every image, and the commands below are repeated there.

CI also publishes the three images for every commit on `main`, tagged with the full commit SHA. An install that follows `main` uses these. They have no SBOM, attestation or signature. The check `publish-images (<image>)` of a commit passes once its image is there. The `multi-architecture-images` checks exist only on pull requests, so nothing may wait for them on `main`. The job that publishes runs only on `main`, so no pull request gets a token that can write packages.

## Verifying a release image

```sh
for image in peephole peephole-render-worker peephole-scan-worker; do
  reference=ghcr.io/sharpintelligence/$image@sha256:<digest of that image>
  cosign verify "$reference" \
    --certificate-identity-regexp '^https://github.com/sharpintelligence/peephole/\.github/workflows/release\.yml@refs/tags/v' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
  gh attestation verify "oci://$reference" \
    --repo sharpintelligence/peephole \
    --signer-workflow sharpintelligence/peephole/.github/workflows/release.yml
done
```

## Updating the pinned tools

helm, kustomize, Syft and Grype are pinned in the `Dockerfile` by an `ARG` for the version and a SHA-256 for each architecture. Renovate opens a pull request when a new version has been out for 7 days (see `renovate.json`), and `renovate.json` asks for the two `--checksum` values of Syft as well. It does not ask for those of the other three, so the image build in CI fails until a person replaces them with the ones the project publishes for the release (its `checksums.txt`, or for helm the `.sha256sum` files). If Renovate left those of Syft behind, the image build fails too, and they are replaced in the same way. For the tools released on GitHub, `peephole preview-fix --repository sharpintelligence/peephole --number <pull request>` prints those values, checked against the signed checksum file and the downloads ([fixes](docs/fixes.md)). helm is downloaded from `get.helm.sh` and signed with GPG, so for helm add `--config` with a configuration that lists that host and the keys of helm's maintainers, [as described there](docs/fixes.md#downloads-outside-github-releases). Without it the command refuses helm. The release tags of kustomize, Syft and Grype have a prefix that the version in the `Dockerfile` lacks, and Renovate finds a checksum only under the whole tag. The entry for the checksums of Syft adds the prefix with `currentValueTemplate`. kustomize and Grype have no such entry yet, and helm's files are not in a GitHub release. Syft is also pinned in the release workflow, and Renovate updates both. A pull request that a person or peephole completed in this way always needs a person, also where the policy [lists the argument](docs/configuration.md#tools-that-a-dockerfile-downloads).

The tools of `mise.toml` get pull requests from Renovate too, with the checksums in `mise.lock`. golangci-lint is also pinned in the CI workflow, and one pull request updates both. A test fails if the two versions differ, or if `mise.lock` was left behind. In that case run `mise lock` on the branch. Renovate updates the mise version in the CI workflow as well.

Renovate waits 7 days after a release before it creates a branch, as Dependabot does here, so CI does not run a release on its first days. A test fails if the two bots wait for different times. The 7 days count from the date of the GitHub release. For a tag without one, which is always the case for Go, they count from the date in the tag, which whoever pushes the tag can choose. mise releases on most days, so its pull request is opened and updated only on Mondays, between 00:00 and 04:00 UTC.

The issue "Dependency Dashboard", which Renovate opens and edits, shows what it holds. An update of which no version is old enough yet is under "Pending Status Checks". An update beyond Renovate's default limits, 2 new pull requests an hour and 10 open ones, is under "Rate-Limited". A mise update that is old enough but waits for Monday is under "Awaiting Schedule". To have one early, such as a security fix in Syft, Grype or helm, a person with write access ticks its checkbox. Renovate then opens the pull request at its next run, and CI runs the release whatever its age. If a version between ours and the young one is old enough, Renovate proposes that one and the dashboard does not offer the young one: change the pin by hand to have it. Nothing on the dashboard has to be approved for the other updates.

Renovate waits as long for a new digest of an image tag, but the status `renovate/stability-days` on such a pull request stays pending however old the digest is. For the age, look at the last push of the tag on Docker Hub.

Go is pinned in `mise.toml` and in the `golang` images of the `Dockerfile`. Renovate updates both in one pull request, and Dependabot ignores `golang`. govulncheck checks the standard library of the first, and the published binaries contain that of the second, so a test fails until both have the same version. The 7 days of an image count from the last push of its tag to Docker Hub, which can be later than the Go release: the pull request can then start with `mise.toml` alone, fails that test, and gets the images from Renovate when they are old enough. `go.mod` has the lowest Go version that can build peephole and can stay as it is.

Renovate also updates govulncheck in the `justfile`, cosign in the release workflow, and the images that commands and settings name: gitleaks, Postgres and buildkit. Postgres is pinned in the CI workflow and in the `justfile`, and one pull request updates both. These images are pulled from `ghcr.io` or `mirror.gcr.io`, but Renovate looks them up on Docker Hub, which has the same digests: the other two do not report when a tag was pushed, and Renovate would never propose an update without that date. Dependabot updates the other images of the `Dockerfile`. A test fails if a pinned image is updated by neither bot or by both.

uv is pinned in `mise.toml` as well and in the `Dockerfile`, with the checksums of the `.sha256` files of its release. One pull request updates both, and `renovate.json` asks for the two `--checksum` values as well. If one was left behind, the test job in CI fails until a person replaces it.

For uv and Syft, the entry for the checksums in `renovate.json` has to stand above the one for the version, because Renovate applies them from last to first, and have the same name. A test fails if it does not, if it asks for another tag than the download has, or if it misses a download of the tool. The entries for uv are also the [recipe in the docs](docs/configuration.md#let-renovate-write-the-checksums), and a test fails if the two differ.
