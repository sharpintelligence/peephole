# Image scans

For every image update a scanner lists the packages and known vulnerabilities of the old and the new image, and peephole compares them. The result is part of the evidence in the decision log, with identifiers, severity, package and a link to the source.

These hold the update:

- A vulnerability the new image **introduces** that is critical or known to be exploited.
- **More vulnerabilities** than in the old image.
- An image that was **not scanned**.
- A package the scanner could judge in the old image and **cannot judge** in the new one.
- A program that is **gone although something starts it**: the repository or the image itself.

All of this is what the scanner reports, not proof: the list of packages comes from the new image, so whoever publishes it can make any vulnerability disappear. Nothing in it shortens the soak. A person can merge an urgent fix early.

## When vulnerabilities hold

The question is whether the new image is worse than the one that runs today. Each platform is judged on its own, and one that holds is enough.

1. **Never acceptable:** a new vulnerability that is critical, or that is known to be exploited, whatever its severity. No number of fixes makes up for it. Reason `advisory-introduced`.
2. **The balance:** if the numbers of critical vulnerabilities differ, the image with more of them is worse. If they are equal, the numbers of high ones decide in the same way. An image that is worse holds. A tie passes, also when the individual vulnerabilities are different ones. Reason `more-vulnerable`.

Vulnerabilities that are moderate, low, negligible or of unknown severity never hold, unless they are known to be exploited. They are listed, with whether a fix is available. The rule is compiled in.

The comment sums it up, for example "15 critical and high before, 7 after; 3 new, none critical". A scan is renewed every day and judged again at the next poll, so a hold can end and a pass can turn into a hold.

Which vulnerabilities are known to be exploited comes from the list of the US agency CISA, which is part of Grype's database. The worker fails the scan if a database does not have it.

## What is not scanned

Only container images are scanned. An image update holds with the reason `advisories-unscanned` if:

- an image is not pinned by digest before and after, or needs a login to pull,
- the old or the new image has no package the scanner recognises. Nothing can be compared then,
- the distribution of the new image is out of support, unknown or missing from the vulnerability database. Grype reports no vulnerability for it, which looks the same as a clean image, so the worker checks that the database has entries,
- it leaves open which image a runtime would choose: several entries for one platform and variant, an entry without a platform, or a manifest whose media type and content disagree,
- it is not offered for the same platforms and variants before and after,
- it is too large or takes too long,
- the vulnerability data is older than `advisories.max_database_age`.

Every variant an image offers for the platforms in `scan.platforms` is scanned. Other platforms are ignored, so list all that you run. A platform that neither image offers is listed as not judged.

The second and third of these do not end by themselves, and neither does a missing digest. They have the reason `scan-impossible` instead, and such an image needs a person for every update. If only the distribution of the old image lacks data, the update is judged: the gap can make the old image look better than it is, never the new one.

A failed scan is tried again after 5 minutes, then later each time, up to every 6 hours. A good result is renewed every day while the pull request is open. If renewing fails, or a worker delivers a result from an older database, the last result counts until its data is too old.

A clean result means that no vulnerability is known. It does not cover malware nobody has reported, software copied into an image without package metadata, or configuration.

## What disappeared

What changed in the packages is recorded and shown to the [reviewer](runners.md). Releases drop packages, so a package that is gone is a fact in the log and the comment and not a reason to hold. Neither is a program, unless something starts it. An update holds with the reason `program-missing` if the old image has a program, the new one does not, and one of these names it:

- `command`, `args`, a probe, a lifecycle hook, or the `entrypoint` and `healthcheck` of Compose, for this image in the changed files. A script that starts with `#!` in the same file counts as well.
- `CMD`, `ENTRYPOINT`, `HEALTHCHECK` or `SHELL` in a changed Dockerfile, unless the file seems to install the program.
- the entrypoint or command of the new image.

Programs are looked up in the files of both images, through `PATH` and links. An argument counts only where a shell or a launcher such as `tini`, `env` or `gosu` expects a program, or if it is an absolute path. A path such as `./server` is looked up in the working directory of the container, or else of the image. A program named by a variable, or relative to a directory that is not known, is listed as not judged.

Only the changed files are read, and YAML only where images are read from it: see [what can be approved](architecture.md#what-can-be-approved). If they do not show how the image is started, for example because they only set a tag, the result says that this was not judged.

## What the scanner cannot judge

A scanner lists a package even if it cannot read its version, and then reports no vulnerability for it. An update holds with the reason `packages-unjudged` if, on any platform:

- a package had a usable version in the old image and has none in the new one. Empty, `UNKNOWN`, `(devel)` and commit hashes are not usable,
- a list of 20 or more packages shrinks to less than a quarter, or the packages of the distribution are all gone. This applies to the whole list and to each kind of package, such as Go modules or npm packages. Releases hardly ever drop that much at once, so it is more likely that the scanner does not find the packages any more. Shorter lists change by large parts in honest releases. peephole does not check whether the files of these packages are gone as well, so a release that really drops a whole set of bundled packages needs a person once.

Other packages without a usable version are listed as not judged.

## How vulnerabilities are compared

- **One vulnerability, many names.** GHSA, CVE, Go, Rust and other identifiers that refer to each other count as one. An advisory that covers several CVEs is split into them, so that it cannot hide a new one.
- **Counted once**, however many packages have it.
- **Introduced** means that the old image for the same platform has it in no package. One that moved to another package is unchanged. **Fixed** means that no package has it any more on any platform.
- **Severity.** If databases disagree about a package, the distribution's own rating comes first. If packages or entries differ, the highest counts, for the old and the new image alike. Grype's `negligible` counts as `low`.

## New content under the same tag

When a tag such as `ubuntu:24.04` or a distroless `nonroot` gets new content, no release notes say what changed. The difference between the two images can. If newer packages explain all of it, the update needs no release notes, and code [settles the questions about migrations and breaking changes](runners.md#verdict), saying what stays unknown. Otherwise it goes to a person with the reason `review-impossible`, which names every difference that is not explained. If release notes or git tags already settle what the new content is, they count as before. **It does not interpret a difference: what is not on a list of harmless ones counts, also what peephole does not know.**

| Part | Explained if |
| --- | --- |
| Distribution | It is Debian, Ubuntu or Alpine, and the release is the same: `13` for Debian 13.8, `24.04`, `3.22` |
| Packages | Each one is still there, with the same or a higher version in the order of `dpkg` or `apk`, and the same first two numbers. A distribution keeps those within a release, so a package that moves further probably comes from elsewhere. Exceptions are versions that are dates, and systemd, whose second number counts fixes. Other kinds, such as pip or npm packages and single programs, have no such order, so their version must be the same. New packages are fine and are named. |
| Programs | None is gone |
| Configuration | Every entry is the same. Harmless: `created`, `container`, `docker_version`, `config.Hostname`, `config.Image`, and the labels `org.opencontainers.image.created`, `.revision` and `.base.digest` |
| Files | Every file is the same, or belongs to a package of the distribution that is new or has another version. Harmless: the package database, the cache of the linker, logs of the installation, backups of debconf, the build number of Ubuntu in `/etc/cloud/build.info`, days of password changes, comments in `debian.sources`. Another type, mode or owner is never harmless. |

The soak, the [vulnerability rule](#when-vulnerabilities-hold) and every other check apply as always, and so does the reviewer's verdict.

**What nobody can see here:** which package a file belongs to is written in the image itself, so whoever publishes it could lie about that. The files of updated packages are not compared with what the distribution published, and what changed in them is not known. Extended attributes, such as the capabilities of a program, are not compared either.

Images with a language runtime, such as `python:3.12-slim`, compile it again in every build. No package accounts for those files, so such a rebuild is not explained. With a [release source](configuration.md#release-sources) for such an image, a tag that names a full version needs no explanation.

## The scan worker

Reading an image means parsing files written by strangers. The main process never does that. `peephole scan-worker` is a separate program with its own container image (`ghcr.io/sharpintelligence/peephole-scan-worker`), and holds only a scan token.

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

Claim scans and answer them. A false answer can hide a new vulnerability. It cannot approve anything or shorten a soak: every other check and the reviewer's verdict are still required.

### Scan API

Both calls are `POST` with `Authorization: Bearer <scan token>`. No other token is accepted, and the scan token is accepted nowhere else.

| Call | Answers |
| --- | --- |
| `/api/scan/v1/claim` | `200` with a job, `204` if there is none |
| `/api/scan/v1/result` | `204` stored; `409` the claim ended or the result names another job, image, digest or platform; `413` more than 16 MiB; `422` does not follow the contract |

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
  "images": [{
    "platform": "linux/amd64",
    "old": {
      "packages": [{"name": "deb:libssl3", "version": "3.0.1", "origin": "openssl"}],
      "findings": [{"id": "CVE-2026-0001", "aliases": ["GHSA-..."], "severity": "high", "known_exploited": false, "fix": "available", "package": "deb:libssl3", "url": "https://..."}]
    },
    "new": {"packages": [{"name": "deb:libssl3", "version": "3.0.2", "origin": "openssl"}], "findings": [], "system": "debian 13.8", "settings": {"os": "\"linux\"", "config.User": "\"app\""}},
    "programs": {"gone": ["/usr/bin/curl", "curl"], "missing_at_start": ""},
    "files": {"changed": [{"path": "/etc/ld.so.cache", "how": "content"}], "total": 1, "replaced": 12}
  }]
}
```

There is one entry in `images` for each platform and variant, such as `linux/amd64/v3`. Platforms of the job that neither image offers must be named in `not_offered`. A package name starts with its kind. `version` is empty if the scanner could not read it, and `origin` is the source package of a distribution's package. Every finding must name a listed package. `old` has `"system_unsupported": true` if the data for its distribution is incomplete. `programs.gone` lists what the old image can start and the new one cannot, by name and path; `programs` is `null` if the scanner does not list files.

These fields serve the comparison of [new content under the same tag](#new-content-under-the-same-tag). A scanner may leave them out, and then the answer is not known:

- `system`: the distribution and its version.
- `settings`: every entry of the image configuration, with its value as JSON. Entries of `config` have the name `config.User` and so on, each variable is one (`config.Env.PATH`) and each label too (`config.Labels.maintainer`). Left out are empty values and `history`, `rootfs` and `container_config`, which record the build. At most 2000.
- `files.changed`: every path that differs, at most 2000, with `total` for all. `how` is `added`, `gone`, `content`, `properties` (type, mode or owner), or `dates` and `comments` if nothing else in the file differs: the days of password changes in `/etc/shadow`, and comment lines in Debian's `debian.sources`. Files of a distribution's package that has another version are only counted, in `replaced`, unless such a file stays and has another mode or owner.

A text that is too long or has characters nobody can see is quoted, cut and followed by its hash.

Update peephole before its workers: it refuses fields it does not know.

`severity` is `critical`, `high`, `moderate`, `low` or `unknown`. `fix` is `available`, `none`, `refused` or `unknown`. `failure` is `pull-failed`, `timed-out`, `too-large`, `unknown-format`, `no-packages`, `unsupported-system`, `expired-system`, `platforms-differ`, `database-outdated`, `scanner-failed` or `result-not-accepted`. Unknown fields are refused. Any program that follows this contract can be a scanner.

### Updating Syft and Grype

The `Dockerfile` pins both by version and SHA-256 for each architecture, and the build fails if a download differs. To update, take the hashes from the checksum file of the release and verify its signature first:

```sh
cosign verify-blob --bundle syft_1.57.2_checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github.com/anchore/syft/\.github/workflows/release\.yaml@refs/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com syft_1.57.2_checksums.txt
```
