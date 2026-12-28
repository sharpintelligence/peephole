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
- the scanner's copy of the vulnerability data is older than `advisories.max_database_age`.

Every variant an image offers for the platforms in `scan.platforms` is scanned. Other platforms are ignored, so list all that you run. A platform that neither image offers is listed as not judged.

The second and third of these do not end by themselves, and neither does a missing digest. They have the reason `scan-impossible` instead, and such an image needs a person for every update. If only the distribution of the old image lacks data, the update is judged: the gap can make the old image look better than it is, never the new one.

A failed scan is tried again after 5 minutes, then later each time, up to every 6 hours. An update without a usable scan at every poll for more than 24 hours [needs a person](architecture.md#when-something-keeps-failing). A good result is renewed every day while the pull request is open. If renewing fails, or a worker delivers a result from an older database, the last result counts until its data is [too old](configuration.md#policyyaml). From then on it is no usable scan either.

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

**If nothing differs at all**, there is nothing to explain. That happens when only a platform was built again that is not in `scan.platforms`. Every package, setting and file has to be known and the same, the date of the build too. Then it does not matter which distribution the image has, or whether peephole knows its settings. Platforms are judged each on its own. If the name of a file or the target of a link is not valid UTF-8, or two files arrive under one name, the files count as not known, because the scanner shows different names as the same.

For everything else:

| Part | Explained if |
| --- | --- |
| Distribution | It is Debian, Ubuntu or Alpine, and the release is the same: `13` for Debian 13.8, `24.04`, `3.22` |
| Packages | Each one is still there, with the same or a higher version in the order of `dpkg` or `apk`, the same epoch and the same first two numbers. A distribution keeps those within a release, so a package that moves further probably comes from elsewhere. Exceptions are versions that are dates, and systemd, whose second number counts fixes. Other kinds, such as pip or npm packages and single programs, have no such order, so their version must be the same. If a package has no usable version, such as the tools in an image of Go, every file the scanner found it in must be the same. New packages are fine and are named. |
| Programs | None is gone. `/usr/lib/os-release` is no program, see below. |
| Configuration | Every entry is the same, and peephole knows all of them in exactly this spelling. Harmless: `created`, `container`, `docker_version`, `config.Hostname`, `config.Image`, and the labels `org.opencontainers.image.created`, `.revision` and `.base.digest` |
| Files of updated packages | Each has the checksum its package database lists. The same package owned it before, or it is new and stands below `/usr`, `/bin`, `/sbin` or `/lib` without setuid or setgid. Type, mode and owner are the same as before. A file that is gone is not in the package database any more. Every file it lists is there, unless the same package already listed it without its being there, or it stands below `/usr/share/doc`, `man`, `info`, `locale` or `lintian`, which small images leave out. |
| Links of updated packages | A new target is an ordinary file beside the link that the same package lists with its checksum, and its name begins with that of the link. The old target was a file of that package beside the link too. This is how `libz.so.1` moves from `libz.so.1.3.1` to `libz.so.1.3.2`. The target has to be written as the name alone, or as the directory of the link and the name. Any other way to write it counts, such as `../lib/libz.so.1.3.2` or `libz.so.1.3.2/`, because it can lead elsewhere. The same holds for a new link. |
| Links | None leads nowhere that led somewhere before |
| Devices, pipes and sockets | There are none. Nobody knows what is behind them. |
| Other files | Every file is the same, or on the list below |

Being on the list is not enough. Apart from the exceptions in it, the file must have been there before, with the same mode and owner, nobody may be able to execute it, and its content must be what is expected:

| File | Expected |
| --- | --- |
| Logs of `apk`, `dpkg`, `apt`, `alternatives` and the bootstrap, backups of debconf, `/etc/cloud/build.info`, the package databases of `dpkg` and `apk` | text |
| What `dpkg` keeps about an updated package, except its scripts. Also if it is new, for a package that is new. | text |
| `/etc/debian_version`, if `base-files` was updated | text |
| A file below `/usr/share/doc` that an updated package listed before and still lists | it took the place of a link, has its listed checksum, belongs to root and cannot be executed, or the image leaves it out now. What was there before could not be executed either: a link that led to a program or a directory counts. |
| `/usr/lib/os-release`, only if its mode differs | a text of root with the same content that could be executed, and has the mode `0644` now. Never the other way round. |
| `/var/log/apt/eipp.log.xz`, also if it comes or goes | a whole xz archive of at most 1 MiB that belongs to root, with text of at most 16 MiB in it and nothing behind it |
| `/var/cache/debconf/tmp.ci`, only if it comes or goes | an empty directory of root with the mode `0775` |
| `/var/cache/ldconfig/aux-cache` | starts as `ldconfig` writes it. **The rest is not checked.** Only `ldconfig` reads this file, to save time when it looks at libraries again. Programs are started and libraries loaded without it. It differs between builds of Ubuntu. |
| `/etc/ld.so.cache` | every library, path and flag is the same, byte by byte. Only the version of `ldconfig` may differ. |
| `/etc/shadow`, `/etc/shadow-`, `debian.sources` | the same, apart from days of password changes or comments |

So an image needs a person if a package brings another installation script, or if any other log comes or goes. That is stricter than necessary for honest images, and it is meant to be.

The soak, the [vulnerability rule](#when-vulnerabilities-hold) and every other check apply as always, and so does the reviewer's verdict.

**What nobody can see here:** the package database is part of the image, so whoever publishes it can forge the list of packages, their files and the checksums together. Nothing is compared with what the distribution published, and what changed inside updated packages is not known. Extended attributes, such as the capabilities of a program, are not compared either.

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

If a scan fails with `database-outdated`, the database is missing, damaged or older than `advisories.max_database_age`. If the last update failed, the worker's log says why, for example `no space left on device`.

The worker logs JSON lines to standard error, so `docker logs` shows them. Look there for:

- `vulnerability database not updated`, a warning. The update of the database failed. Scans go on with the one the worker has, which `built` dates, until it is older than `advisories.max_database_age`. Then they fail with `database-outdated`, so fix what `error` names before that.
- `scan failed`, a warning. `failure` is the reason peephole gets, and `error` has the details. For `scanner-failed` that is usually what Syft or Grype printed, shortened in the middle if it is long. If a `scanner-failed` entry says `signal: killed`, the system ended the tool, most likely because it needed more memory than the container may use. Warnings of the tool after that are not the reason.

The worker needs HTTPS to the internet, and access to peephole. It downloads images itself, refuses private addresses, checks every byte against the digest and gives Syft a local copy. Still, block its access to everything else in your network: treat it as a machine that may be taken over by an image.

### What a stolen scan token can do

Claim scans and answer them. A false answer can hide a new vulnerability. It can also make [new content under the same tag](#new-content-under-the-same-tag) look explained by newer packages. Then no person is asked, code settles what release notes would say, and a reviewer is told that the comparison is established. It cannot approve anything or shorten a soak: every other check and the reviewer's verdict are still required.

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
    "new": {"packages": [{"name": "deb:libssl3", "version": "3.0.2", "origin": "openssl"}], "findings": [], "system": "debian 13.8", "settings": [{"path": ["config", "User"], "value": "\"app\""}]},
    "programs": {"gone": ["/usr/bin/curl", "curl"], "missing_at_start": ""},
    "files": {"changed": [{"path": "/etc/ld.so.cache", "how": "generator"}], "total": 1, "replaced": 12}
  }]
}
```

There is one entry in `images` for each platform and variant, such as `linux/amd64/v3`. Platforms of the job that neither image offers must be named in `not_offered`. A package name starts with its kind. `version` is empty if the scanner could not read it, and `origin` is the source package of a distribution's package. Every finding must name a listed package. `old` has `"system_unsupported": true` if the data for its distribution is incomplete. `programs.gone` lists what the old image can start and the new one cannot, by name and path; `programs` is `null` if the scanner does not list files.

These fields serve the comparison of [new content under the same tag](#new-content-under-the-same-tag). A scanner may leave them out, and then the answer is not known:

- `system`: the distribution and its version.
- `settings`: every entry of the image configuration, with its value as JSON. `path` holds the names on the way to it, such as `["config", "User"]`, so that no name can look like another. Each variable (`["config", "Env", "PATH"]`) and each label is an entry. Entries without a value are listed too. Left out are only `history`, `rootfs` and `container_config`, which record the build. At most 2000.
- `files.changed`: every path that differs, at most 2000, with `total` for all. `replaced` counts the files that the update of their package explains, see below. `how` is one of these:

  | `how` | Meaning |
  | --- | --- |
  | `added`, `gone`, `content` | New, missing, or with other content |
  | `properties` | Another type, mode or owner |
  | `claimed` | Belonged to another package or to none before, and now to one that has another version |
  | `unlisted` | Belongs to a package that has another version, and does not have the checksum the package database lists |
  | `redirected` | A link of an updated package that leads to anything but a file of the same package whose name begins with its own, or any link that leads nowhere now |
  | `missing` | An updated package lists it, and neither image has it |
  | `text`, `added-text` | Text before and after, or new and text: no control characters, no `#!` |
  | `archive`, `added-archive`, `gone-archive` | `/var/log/apt/eipp.log.xz` is an xz archive of text before and after, or where it exists |
  | `documentation` | A file below `/usr/share/doc` took the place of a link, or is left out now, see below |
  | `no-program` | `/usr/lib/os-release` could be executed and cannot now, and nothing else about it differs |
  | `added-empty`, `gone-empty` | `/var/cache/debconf/tmp.ci` comes or goes, as an empty directory with the owner and mode Debian gives it |
  | `library-scan` | The notes of `ldconfig` about the libraries it saw, before and after |
  | `generator` | The cache of `ldconfig`, and only the version of the program that wrote it differs |
  | `dates`, `comments` | Only days of password changes in `/etc/shadow`, or only comments in `debian.sources` |

  Those from `text` to `comments` are given only for files nobody can execute, and for files that stay only with the same mode and owner. An archive has to belong to root.

- `files.kept`: the packages of the new image without a usable version that were found in the same files before, none of which differs.

A text that is too long or has characters nobody can see starts with `~` and is quoted, cut and followed by its hash.

Update peephole before its workers: it refuses fields it does not know.

`severity` is `critical`, `high`, `moderate`, `low` or `unknown`. `fix` is `available`, `none`, `refused` or `unknown`. `failure` is `pull-failed`, `timed-out`, `too-large`, `unknown-format`, `no-packages`, `unsupported-system`, `expired-system`, `platforms-differ`, `database-outdated`, `scanner-failed` or `result-not-accepted`. Unknown fields are refused. Any program that follows this contract can be a scanner.

### Updating Syft and Grype

The `Dockerfile` pins both by version and SHA-256 for each architecture, and the build fails if a download differs. To update, take the hashes from the checksum file of the release and verify its signature first:

```sh
cosign verify-blob --bundle syft_1.57.2_checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github.com/anchore/syft/\.github/workflows/release\.yaml@refs/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com syft_1.57.2_checksums.txt
```
