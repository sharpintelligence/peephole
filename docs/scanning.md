# Advisories and image scans

For every package update peephole compares the known vulnerabilities of the old and the new version and records three lists: fixed, introduced and unchanged. Each entry has its identifiers, a severity, the vulnerable package and a link to its source. The lists are part of the evidence in the decision log.

- An advisory that the update **fixes** shortens the soak, if its severity is named in `security_soak`.
- An advisory that the update **introduces** holds it, from the severity in `advisories.hold_introduced`.
- An update that was **not scanned** holds, and its soak is not shortened.

## What is scanned

| Update | Source | Compared |
| --- | --- | --- |
| npm, PyPI, crates.io, Go | [OSV](https://osv.dev) | Advisories for the exact old and new version |
| GitHub repository | Advisories published by its maintainers | The affected version ranges |
| Container image | The scan worker, with Syft and Grype | Packages inside both images, for each platform |

The names and versions of packages are sent to OSV, and those of upstream repositories to GitHub. That includes the names of private packages.

## What is not scanned

These updates hold with the reason `advisories-unscanned`:

- Helm charts and anything peephole cannot look up.
- A version that is not exact, such as `^1.2`.
- A GitHub repository with an advisory whose affected versions cannot be compared with the tag. Their authors write them as free text.
- An image that is not pinned by digest before and after, or that needs a login to pull.
- An image without any package the scanner recognises.
- An image whose operating system is unknown, out of support or missing from the vulnerability database. Grype reports no vulnerability for such an image, which looks the same as a clean one, so the worker checks that the database has entries for that system.
- An image that is too large, takes too long, or is not available for the same platforms before and after.
- Advisory data older than `advisories.max_database_age`.

A failed scan is tried again after 5 minutes, then later each time, up to every 6 hours. A good result is renewed every day while the pull request is open. If renewing fails, the last result counts until its data is too old.

A clean result means that no advisory is known. It does not cover malware nobody has reported, software copied into an image without package metadata, or configuration.

## How advisories are compared

- **One vulnerability, many names.** GHSA, CVE, Go, Rust and other identifiers that refer to each other count as one. An advisory that covers several CVEs is split into them, so that it cannot hide a new one.
- **Fixed** means that no package in the new version has the vulnerability any more. If it only moved to another package, it is not fixed.
- **Severity.** If databases disagree, a fix counts with the lowest severity and a new advisory with the highest. If none gives a severity, a fix does not shorten the soak and a new advisory holds. OSV entries that only carry a CVSS vector count as unknown. Grype's `negligible` counts as `low`.

## The scan worker

Reading an image means parsing files written by strangers. The main process never does that. `peephole scan-worker` is a separate program with its own container image, and holds only a scan token.

1. Create a token. The output has the token and the line for `config.yaml`:

   ```sh
   peephole scan-token
   ```

2. Add the hash to [`scan.token_hashes`](configuration.md#scan-worker) and restart peephole. It keeps no copy of the token. To rotate, list both hashes until the worker has the new token.

3. Run the worker:

   ```sh
   docker run --read-only --cap-drop ALL --security-opt no-new-privileges --memory 2g \
     -v scan-work:/work -v ./scan-token:/run/secrets/scan-token:ro \
     ghcr.io/sharpintelligence/peephole-scan-worker@sha256:... \
     --server https://peephole.example --token-file /run/secrets/scan-token
   ```

| Flag | Default | Meaning |
| --- | --- | --- |
| `--server` | required | Address of peephole |
| `--token-file` | required | File with the scan token, read at start |
| `--work-dir` | `/work` in the image | Vulnerability database and temporary files. Each worker needs its own. |
| `--max-image-mib` | `2048` | Largest image, compressed, for one platform |
| `--max-work-mib` | `10240` | Most space the files of one scan may take |
| `--syft`, `--grype` | `/usr/local/bin/...` | The tools |

Plan about 4 GB of disk for the database, another 4 GB while it is updated, and `--max-work-mib` for the images. The first scan downloads the database and takes a few minutes. Several workers can run.

The worker needs HTTPS to the internet, and access to peephole. It downloads images itself, refuses private addresses, checks every byte against the digest and gives Syft a local copy. Still, block its access to everything else in your network: treat it as a machine that may be taken over by an image.

### What a stolen scan token can do

Claim scans and answer them. A false answer can hide a new vulnerability, or claim a fix that shortens a soak. It cannot approve anything: every other check and the reviewer's verdict are still required. Leave out `security_soak` if you do not want to rely on the worker for the soak.

### Scan API

Both calls are `POST` with `Authorization: Bearer <scan token>`. No other token is accepted, and the scan token is accepted nowhere else.

| Call | Answers |
| --- | --- |
| `/api/scan/v1/claim` | `200` with a job, `204` if there is none |
| `/api/scan/v1/result` | `204` stored; `409` the claim ended or the result names another job, image, digest or platform; `413` more than 8 MiB; `422` does not follow the contract |

A job:

```json
{
  "id": 12, "claim": "...",
  "image": "registry.example/web", "old_digest": "sha256:...", "new_digest": "sha256:...", "platforms": ["linux/amd64", "linux/arm64"],
  "database_not_before": "2026-01-01T00:00:00Z", "expires_at": "2026-01-06T00:45:00Z"
}
```

The result repeats `id`, `claim`, `image`, both digests and `platforms`, and adds either `failure` or all of these:

```json
{
  "scanner": "syft 1.57.2, grype 0.122.1", "database_built_at": "2026-01-05T06:00:00Z",
  "old": [{"id": "CVE-2026-0001", "aliases": ["GHSA-..."], "severity": "high", "package": "deb:openssl", "url": "https://..."}],
  "new": []
}
```

`severity` is `critical`, `high`, `moderate`, `low` or `unknown`. `failure` is `pull-failed`, `timed-out`, `too-large`, `unknown-format`, `unsupported-system`, `platforms-differ`, `database-outdated`, `scanner-failed` or `result-not-accepted`. Unknown fields are refused. Any program that follows this contract can be a scanner.

### Updating Syft and Grype

The `Dockerfile` pins both by version and SHA-256 for each architecture, and the build fails if a download differs. To update, take the hashes from the checksum file of the release and verify its signature first:

```sh
cosign verify-blob --bundle syft_1.57.2_checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github.com/anchore/syft/\.github/workflows/release\.yaml@refs/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com syft_1.57.2_checksums.txt
```
