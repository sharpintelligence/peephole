# Configuration

Two YAML files: `config.yaml` says how peephole is connected, `policy.yaml` says what may merge. Both are strict. An unknown or repeated field, a missing `version` or a second document is an error. Check them with:

```sh
peephole config validate --config config.yaml
```

Neither file holds a secret. Secrets are read from files named in `config.yaml`.

## config.yaml

```yaml
version: 1
policy_file: policy.yaml
repositories: [acme/shop]
database:
  url_file: /run/secrets/database-url
github:
  token_file: /run/secrets/github-token
comments:
  enabled: true
```

| Field | Default | Meaning |
| --- | --- | --- |
| `version` | required | `1` |
| `mode` | `shadow` | `shadow` merges nothing. `approve` asks doorstep to merge and needs `merge.enabled` as well. |
| `merge.*` | off | Where doorstep is and for which repositories it may be asked. See [merging](merging.md). |
| `fixes.*` | off | Pull requests that fix an update, from peephole's own branches, with a credential of their own. See [fixes](fixes.md). |
| `policy_file` | required | Relative to `config.yaml`, or absolute |
| `repositories` | required | `owner/name` of each repository to watch |
| `database.url_file` | required | File with a `postgres://` URL |
| `listen` | `:8080` | Address for `/healthz`, `/readyz`, `/metrics` and the scan API |
| `poll_interval` | `5m` | Between `1m` and `1h` |
| `go.private_modules` | none | Patterns of Go module paths that no public service may be asked about, one per entry. They work as in `GOPRIVATE`: `git.example.com` and `github.com/acme-*` also cover everything below, and `*` stays within one segment. This differs from the patterns in `policy.yaml`. Upper and lower case are the same. A pattern that can never match is an error. Set it before a rule names `go`; see [private modules](architecture.md#go-modules). |
| `comments.enabled` | `false` | Keep one comment on each pull request |
| `reviews.enabled` | `false` | Offer updates to [runners](runners.md) and use their verdicts |
| `reviews.listen` | `:8081` | Address for the [runner API](runners.md), used only with `reviews.enabled` |
| `reviews.claim_lifetime` | `45m` | How long a runner may work on one review, `5m` to `4h` |
| `reviews.verdict_lifetime` | `14d` | How long an approval counts, `1h` to `60d`. It should outlast your longest soak. A hold never expires. |
| `reviews.max_attempts` | `3` | Claims of one review before it rests for a day, at most `20` |
| `reviews.claims_per_runner` | `4` | Reviews one runner may hold at once, at most `100` |
| `reviews.jobs.url` | none | A [job service](runners.md#reviews-by-a-job-service) whose agents answer the questions of each review, so that no runner is needed. `https`, or `http` to a cluster Service. |
| `reviews.jobs.token_file` | required with `reviews.jobs` | File with the bearer token for the job service, read again for every request |
| `reviews.jobs.agent` | `pi` | Agent that the job service starts |
| `reviews.jobs.time_limit` | `20m` | How long one question may take once its job runs, `1m` to `2h` |
| `rendering` | none | Which charts and kustomizations to render, and where the render worker is. See [Which updates cannot be rolled back](rollback.md#configuration). |
| `report.*` | off | The weekly report: an issue and a webhook, `https` or `http` to a cluster Service. See [the weekly report](report.md). |
| `github.api_url` | `https://api.github.com` | For GitHub Enterprise Server. With any other address, [images on `ghcr.io`](#release-sources) and [Go modules](architecture.md#go-modules) have no release notes by their name. |

### GitHub credentials

Set exactly one.

```yaml
github:
  token_file: /run/secrets/github-token
```

The file is read again for every request, so the token can be rotated.

```yaml
github:
  app:
    app_id: "12345"
    private_key_file: /run/secrets/app.pem
```

Each token is issued for one repository with only the permissions below.

```yaml
github:
  token_endpoint:
    url: https://tokens.example/github
    bearer_file: /run/secrets/bearer
```

peephole sends `GET <url>?repo=owner/name` with `Authorization: Bearer <content of bearer_file>` and expects `{"token": "...", "expires_at": "2026-01-02T03:04:05Z"}`. The bearer is read again for every call. Redirects are not followed.

| Permission | Access | Used for |
| --- | --- | --- |
| Metadata | read | Always needed |
| Contents | read | Commits, changed files, who pushed to the branch, charts and manifests to render; with `reviews.enabled` all files of the head commit |
| Pull requests | read; write with `comments.enabled` | Pull requests; its own comment |
| Checks, Commit statuses, Actions | read | Check runs, statuses, workflow runs |

The weekly report needs **Issues: write** in its issue repository, and only if `report.issue.repository` is set. A token endpoint can issue that repository a token of its own, with Issues: write and Metadata: read only. See [the weekly report](report.md#permissions-and-privacy).

Never give this credential write access to contents. Only [fixes](fixes.md) write, with a credential of their own.

### Scan worker

```yaml
scan:
  token_hashes: ["sha256:..."]
  platforms: [linux/amd64, linux/arm64]
```

Without `scan`, every image update is unscanned and holds. `token_hashes` takes what `peephole scan-token` prints. It is a hash of a random token, not a secret. List in `platforms` every one that images run on in your installation; both are the default. See [image scans](scanning.md).

### Database

Postgres with a database or schema of its own. `serve` applies its migrations at start. Several replicas can run: one of them works on a repository at a time. If it crashes, another takes over within `poll_interval` plus ten minutes.

Each migration's SHA-256 is recorded when it is applied, and every start compares the applied ones with the files in the binary. A changed file, or a migration the binary does not have (a newer build ran against this database), stops the start with an error that names it: run the build that applied it, or put the file back and add a new migration for the change. A database from before checksums existed is refused the same way and has to be recreated; no release was made without them.

A process that runs while a newer build migrates the database stops working with it, because the newer build can have rules that the older one does not know. Every write checks the schema in its own transaction, under a lock that a migration excludes, so nothing is written after the migration: no claim, verdict or decision, and no hold either. The newer replica examines every pull request again, and a runner whose verdict was refused has to deliver it again while its claim lasts; after that the review is offered anew. The old process says once in its log that a newer peephole has taken over, answers `/readyz` and the runner API with 503 and ends with exit code 1, also if it is the only replica. Started again, it refuses the database as described above. Upgrade by replacing every replica; until the new one is ready there can be a gap. It can take over the repositories at once, because the migration ends the leases of the older replicas.

Builds from before this check do not have it and cannot learn it: upgrading from one of them, stop all its replicas before the first new one starts.

#### When the checksum database contradicts itself

For [Go modules](architecture.md#go-modules), peephole saves the newest signed state of the checksum database that it has seen, one for each of the two keys, in the table `checksum_log_heads`. Everything the database says later must continue it. The database can contradict itself in two ways. Both log a record at level `ERROR` with the message `the checksum database contradicts itself` and the fields `verifier` (the key), `database`, `kind`, `version` (the one that was asked for) and `proof` or `evidence`, and the warnings that follow, `facts are incomplete` or `registry lookup failed`, have the same message in `error`. The `kind` says what was found. Both keys are asked every time, and an error names each key that failed.

##### A log that does not continue the one seen before

Every peephole that meets this logs the `ERROR` record once for each key since its start: also after a restart, also another replica. An alert on the message therefore works on every replica, except in the second of the two cases below the table. What was found is saved in the table `checksum_log_forks`, the first time for each key, as one of two things:

| | Proof | Marker |
| --- | --- | --- |
| Found when | The database signed a tree that does not contain the saved one | The database answers for the saved state with hashes that do not belong to it, and there is no signed tree that proves another history |
| `kind` in the log | `a log that does not continue the one seen before` | `a saved state that the log no longer serves, without a proof` |
| Contains | Both signed trees, and the hashes that show that one does not continue the other, in `proof` | The saved state, and the tree served now if the key signed it, in `evidence` |
| Holds | Every Go update on every replica until you set the key aside, even if the database serves the first log again. The database is not asked with that key meanwhile | The same, but the database is still asked, because it can yet give the proof |

If the proof or marker was saved before, the log record has `seen_at`, the time it was saved.

A marker is not signed: anything between peephole and the database can cause one, such as a broken cache. It holds all the same, also after the cause is gone, because peephole cannot tell a broken cache from another log.

Two cases show less than there is:

- If the signed tree served now is smaller than the saved one, a peephole that did not download the earlier log itself has at most a marker.
- If the database fails to answer a request, or says that a part of the log is missing, nothing is saved and there is no `ERROR` record, because that also happens when it is down or an old copy answers. The Go updates that needed the answer are held all the same, with a warning at every poll. A rewritten log that is shorter than the saved one looks like this until it has grown.

So do not rely on the `ERROR` record alone: also watch for Go updates that are all held with the same warning at every poll.

With a proof or a marker the updates wait until you act, and [need a person after a day](architecture.md#when-something-keeps-failing), because peephole never replaces the saved state itself. **Do not delete the rows to get updates moving.** They are the only evidence, and without them peephole believes whatever the database says next.

1. Keep what was found. This prints the saved states, the proofs and the markers, and changes nothing:

   ```sh
   peephole checksum-log show --config config.yaml > checksum-log.txt
   ```

   Characters that a terminal could obey are printed as escapes, such as `\x1b`.

2. Rule out a cause of your own. The saved state is from another log if the database was restored from a backup of another installation, or if peephole ran against a test database before. A backup of the same installation is only older, which is fine. For a marker, look for a cache or proxy between peephole and the checksum database, and repair it before you go on.
3. Compare with a go command you trust on another machine and network. `go mod download` of any module makes it check the log, and `$(go env GOPATH)/pkg/sumdb/sum.golang.org/latest` then holds the signed state it accepted. If the go command reports a security error as well, the public log has forked.
4. If the public log has forked, report the proof to the [Go security team](https://go.dev/doc/security/policy) and leave Go updates held. Merge what you need yourself, after checking it by other means.
5. Only when the cause is explained, and the saved state is known to be the wrong one or the cause of a marker is gone, stop every replica and set the key aside, as `show` prints it:

   ```sh
   peephole checksum-log set-aside --config config.yaml sum.golang.org+033de0ae
   ```

   Repeat it for each key that `show` lists with the wrong state or with a marker. Then start peephole again. The command cannot tell whether a replica still runs. One that does can save the old state again from its memory, and the next answer of the database is then a new proof against it: every Go update is held again, and you have to stop every replica and set the key aside once more.

Setting a key aside renames its saved state, proof and marker to the key followed by ` set aside ` and the time. Nothing is deleted, and `show` still prints them. It makes peephole trust the next answer of the database without anything to compare it with, as it did at its first start. Whoever controlled the answers at that moment could show it a log of their own. That is why this step needs a known cause and is not a way to end a hold.

##### A record of another version than the one asked for

The database, or whatever answered in its place, returned a record that is in its signed log but belongs to another version. Only the updates that need the version asked for are held. Nothing about it is saved in the database, every other version is still accepted, and the hold ends by itself once the database answers what it was asked. The steps above do nothing for it.

The `ERROR` record is logged once for each key and each version asked for, with the record that came back in `proof`. After 16 versions since the start, one record with the message `further records of another version are not logged` follows, and the warnings of later ones end in `the log has the proof of earlier ones only`.

1. Keep the log records with the proof.
2. Rule out a cause of your own: something between peephole and the checksum database that answers one address with the content of another, such as a cache.
3. Ask a go command you trust on another machine and network for the same version: `go mod download <module>@<version>` in an empty directory, with `GOMODCACHE` set to another empty directory so that nothing is answered from a cache. If it reports a security error as well, report the proof to the [Go security team](https://go.dev/doc/security/policy).
4. Until the cause is known, consider what else that database tells peephole. Other Go updates still merge on its word; a rule with `datasources: [go]` that you take out stops them.

#### When the Go vulnerability database went back

The table `vulnerability_database_states` holds the time of the last change of the [Go vulnerability database](architecture.md#go-modules) in the newest state that peephole has used. The time only moves forward. If the database gives an earlier one, every Go update is held with the reason `the Go vulnerability database is older than the one that answered before`, and the warning `facts are incomplete` has both times in `error`.

Usually an older copy answered, and the hold ends by itself when a current one does. A restart does not end it. If it lasts, compare the time in `https://vuln.go.dev/index/db.json`, fetched from another network, with the saved one:

```sql
SELECT address, modified, saved_at FROM vulnerability_database_states;
```

If the other network gets the saved time or a later one, peephole is served an old copy: look for a cache or proxy in between. Only if the database itself has gone back for good, delete the saved time:

```sql
DELETE FROM vulnerability_database_states WHERE address = 'https://vuln.go.dev';
```

peephole then accepts whatever state the database gives next, as it did at its first start, and an old copy can lack the newest vulnerabilities. No restart is needed.

The decision log refuses `UPDATE`, `DELETE` and `TRUNCATE` through triggers. The owner of a table can remove its triggers, so people and reports that read the log should use another role.

## policy.yaml

```yaml
version: 1
update_bot:
  id: 29139614
  login: renovate[bot]
required_checks:
  acme/shop:
    - {name: test, app_id: 15368}
    - {name: build image, app_id: 15368, paths: ["images/**"]}
ignored_statuses:
  - {context: renovate/stability-days, set_by: {id: 29139614, login: "renovate[bot]"}}
never_approve_paths: ["deploy/payments/**"]
never_approve_packages: ["registry.example/models/**"]
advisories:
  max_database_age: 5d
release_sources:
  - {image: docker.io/library/traefik, repository: traefik/traefik}
tool_inputs:
  - {action: sigstore/cosign-installer, input: cosign-release, repository: sigstore/cosign}
  - {action: golangci/golangci-lint-action, input: version, repository: golangci/golangci-lint}
mise_tools:
  - {tool: golangci-lint, repository: golangci/golangci-lint}
dockerfile_args:
  - {arg: SYFT_VERSION, repository: anchore/syft}
module_sources:
  - {module: google.golang.org/grpc, repository: grpc/grpc-go}
package_sources:
  - {package: requests, repository: psf/requests}
rules:
  - name: everyday images
    datasources: [docker]
    packages: ["**"]
    paths: ["deploy/**"]
    kinds: [digest, patch, minor]
    soak: 7d
  - name: go modules
    datasources: [go]
    packages: ["**"]
    paths: ["**/go.mod", "**/go.sum"]
    kinds: [patch, minor]
    soak: 7d
  - name: go modules of the Go project
    datasources: [go]
    packages: ["golang.org/x/**"]
    paths: ["**/go.mod", "**/go.sum"]
    kinds: [major]
    soak: 14d
  - name: actions
    datasources: [github-actions]
    packages: ["actions/**", "docker/**", "jdx/mise-action"]
    paths: [".github/workflows/*"]
    kinds: [patch, minor]
    soak: 7d
  - name: tools that actions install
    datasources: [github-releases]
    packages: ["sigstore/cosign"]
    paths: [".github/workflows/*"]
    kinds: [patch, minor]
    soak: 7d
  - name: tools of mise
    datasources: [github-releases]
    packages: ["golangci/golangci-lint"]
    paths: [".github/workflows/*", "**/mise.toml", "**/mise.lock"]
    kinds: [patch, minor]
    soak: 7d
  - name: tools that a Dockerfile downloads
    datasources: [github-releases]
    packages: ["anchore/syft"]
    paths: ["**/Dockerfile"]
    kinds: [patch, minor]
    soak: 7d
```

| Field | Meaning |
| --- | --- |
| `update_bot` | The only account whose work qualifies, unless there is `update_bots`. `id` is compared, `login` is for people. Find it with `gh api 'users/renovate[bot]' --jq .id`. |
| `update_bots` | In place of `update_bot`: a list of such accounts, if more than one bot updates your repositories. Every commit and push of a pull request must be from the bot that opened it, so one bot's commit on the other's branch is refused like anyone else's. Example: `[{id: 29139614, login: "renovate[bot]"}, {id: 49699333, login: "dependabot[bot]"}]`. |
| `required_checks` | For each repository, the check runs that must have passed and the `app_id` of the App that must have reported them. GitHub Actions is `15368`. With `paths`, the check is required only when a matching file changed. A pull request to which no required check applies is held. |
| `ignored_statuses` | Optional, off by default. Commit statuses that do not hold a pull request while they are pending, each with its exact `context` and the account in `set_by` (`id` is compared, `login` is for people) that must have set it. Failed still holds, and so does the same context set by another account. A required check can never be listed. See [checks](architecture.md#checks). |
| `never_approve_paths`, `never_approve_packages` | Optional. Paths, images, modules and packages that should always go to a person in your installation. |
| `advisories.max_database_age` | Vulnerability data older than this counts as no scan. Between `1d` and `14d`, `5d` by default. For images it is the age of the scanner's copy of the data. The databases for [Go modules](architecture.md#go-modules) and [actions](architecture.md#github-actions), the advisories about [a tool](architecture.md#a-tool-version-passed-to-an-action) and the list of pypi.org for [Python lock files](architecture.md#python-lock-files) are asked at every check, so for them it is the time since they were asked, not since they last changed. |
| `release_sources` | Where the releases of an image are published, see [below](#release-sources) |
| `tool_inputs` | Optional. Inputs of actions that name the version of a tool, and the repository that releases it, see [below](#tool-versions-passed-to-actions) |
| `mise_tools` | Optional. Tools of `mise.toml` files, and the repository that releases each, see [below](#tools-of-mise) |
| `dockerfile_args` | Optional. Arguments of Dockerfiles that are the version of a tool, and the repository that releases each, see [below](#tools-that-a-dockerfile-downloads) |
| `module_sources` | Optional. Where the releases of Go modules are published whose path is not on `github.com`, and the changelog files of modules on any host, see [below](#go-modules-on-other-hosts) |
| `package_sources` | Optional. Where the releases of packages of pypi.org are published, see [below](#packages-of-pypiorg) |
| `rules` | What may merge. The default is nothing. |
| `two_number_tags_move` | Optional. Images whose tags of two numbers, such as `3.12`, move with their releases, as patterns like those of `never_approve_packages`. Needed only if peephole holds one with `newer-release` and [cannot tell](architecture.md#is-there-a-newer-release-already): nothing in the list shows that the tag moves, for example because the tags with one number more are written differently, such as `v1.31.0` beside `v1.31-latest`, or its publisher builds it apart from the tags with numbers added, such as `3.12.4` or `9.8.20260525.0`, so that it never serves the content of the one that is compared. Nothing counts as newer for such a tag then, and the registry is not asked for the content of a tag with numbers added, so a `tags-unlisted` hold for such a tag that is not served or cannot be compared ends too. The setting only takes holds away: it never makes peephole see a newer release that it misses. |
| `update_bot_waits` | Optional. How long your update bot waits before it proposes a release, `0d` to `60d`. It applies to every bot, so with several enter the longest wait: with a shorter one, updates of the slower bot can be held for good. The soak of the matching rule by default. A [newer release](architecture.md#is-there-a-newer-release-already) holds an update only after this time and the soak together. |
| `reviewers_judge_unread_changes` | Optional, off by default. Repositories in which a reviewer decides about changes that no check covers and updates that no rule allows, in place of a person, see [below](#changes-that-no-check-covers). Example: `[{repository: acme/shop, deploys_nothing: true}]`. |
| `unbuilt_modules_need_no_rule` | Optional. Repositories in which Go modules that are not built need no rule and no release notes, see [below](#modules-that-are-not-built). Off by default. |

A rule matches an update when its `datasources`, `packages`, `kinds`, `paths` and, if set, `repositories` all match. `paths` must cover every file in which this image, module, action, tool version or package changes. The first match counts. Every update in a pull request needs a rule. `soak` is at least `24h`, and nothing shortens it: what an update is said to fix comes from its own publisher. A person can merge an urgent fix early.

`deploys_nothing: true` in a rule says that no running program comes from the files it covers, such as a workflow that only tests, or the version of a linter. There is nothing to roll back then, so peephole does not [flag the merge as a migration](merging.md#what-is-asked-for) for want of a rendering. Without it, doorstep refuses every such update in a repository it deploys nothing from, with `migration_not_tracked`. It counts only if rules with it allow every update of the pull request and nothing was rendered. A Go module that [needs no rule](#modules-that-are-not-built) has none, so a pull request that moves one is still flagged. Any other reason of the [rollback analysis](rollback.md), such as a label, and the answers of a reviewer still raise the risk. Leave it out of every rule for something that ends up in an image or a cluster. The default is `false`.

Rules can only allow updates of container images pinned by tag and digest, of Go modules, of GitHub Actions pinned by commit, of the version of a tool that a workflow passes to such an action in an input that `tool_inputs` names, of the version of a tool that `mise.toml` and `mise.lock` name and `mise_tools` lists, of the version of a tool in an `ARG` of a Dockerfile that `dockerfile_args` lists, and of packages of pypi.org that a `uv.lock` file names. Other package manifests and lock files, chart versions and every other change go to a person, because no check covers them yet; see [what can be approved](architecture.md#what-can-be-approved).

- `datasources`: `docker` for images, `go` for Go modules, `github-actions` for actions, `github-releases` for [tool versions passed to actions](#tool-versions-passed-to-actions), [tools of mise](#tools-of-mise) and [tools that a Dockerfile downloads](#tools-that-a-dockerfile-downloads), and `pypi` for the packages of a `uv.lock` file. Anything else is refused. Go modules are off until a rule names `go`: their names are sent to the public module proxy and checksum database, so list [private modules](architecture.md#go-modules) first.
- [Actions](architecture.md#github-actions) are off until a rule names `github-actions`. The package is what stands before the `@`, such as `actions/checkout` or `github/codeql-action/init`. An action gets the token and the secrets your workflow gives it, so name the publishers you trust instead of `**`. A rule also decides about the actions that an allowed action [pins inside](architecture.md#pins-inside-a-composite-action): when `acme/tools` moves its pin of `other/attest`, a rule must allow `other/attest` too, with its own kinds and soak, or the update needs a person. The `paths` of that rule are matched against the workflows that use the action around it, and all of them must match: the workflows of every updated action that moves this pin, and those that name the inner action in a step of their own. The kind `digest` never applies: the same version with another commit means a moved tag. The credentials need no further permission, because only public repositories are read. GitHub Enterprise Server has no global advisory database, so actions are always held there.
- [Tool versions](#tool-versions-passed-to-actions) are off until a rule names `github-releases` and `tool_inputs` lists the input. The package is the repository of the tool, such as `sigstore/cosign`. With such a rule peephole reads the workflows of the repository, so an action that moves in the same file is then refused with `not-allowed` unless a rule for `github-actions` allows it, where it was refused with `workflow-change` before. It needs a person either way. The kind `digest` never applies.
- [Tools of mise](#tools-of-mise) are off until a rule names `github-releases` and `mise_tools` lists the tool. The package is the repository of the tool, and `paths` must cover both `mise.toml` and `mise.lock`. If a pull request moves the tool [in an input of an action as well](architecture.md#one-tool-in-several-places), the `paths` of one rule must cover the workflows, `mise.toml` and `mise.lock`. Two rules that each cover some of them give `not-allowed`. The kind `digest` never applies.
- [Tools that a Dockerfile downloads](#tools-that-a-dockerfile-downloads) are off until a rule names `github-releases` and `dockerfile_args` lists the argument. The package is the repository of the tool, and `paths` must cover the Dockerfile. If the pull request moves the tool [in other places too](architecture.md#one-tool-in-several-places), the `paths` of one rule must cover all of these files. The kind `digest` never applies.
- For `go`, a pull request needs a rule for every module that moves, also if `go.mod` does not name it. The exception is [below](#modules-that-are-not-built). With `reviews.enabled`, a pull request also needs a person if one of its modules publishes no GitHub releases and has no [changelog file](#a-changelog-file-as-release-notes) that the policy names, or is not on `github.com` and [`module_sources`](#go-modules-on-other-hosts) does not name its repository, and always if `github.api_url` is not github.com; see [Go modules](architecture.md#go-modules). A reviewer is not asked whether the repository still compiles, so a check in `required_checks` must build the code and run its tests.
- [Python lock files](architecture.md#python-lock-files) are off until a rule names `pypi`. Then the names and versions of the packages that move are sent to pypi.org; a package from another index is never asked about and needs a person. A pull request needs a rule for every package that moves, also if only other packages depend on it. `paths` is matched against the path of the lock file, such as `services/api/uv.lock`, and, if the pull request [raises the version in a requirement](architecture.md#python-lock-files), against the `pyproject.toml` beside it, and a package name counts in any spelling: `Acme_Example.Glob` and `acme-example-glob` are the same package. The kind `digest` never applies. With `reviews.enabled`, a pull request also needs a person if [`package_sources`](#packages-of-pypiorg) does not name the repository of each of these packages, or if one of them publishes no GitHub releases, and always if `github.api_url` is not github.com. peephole does not check that the packages install together, so a check in `required_checks` must install from the lock file and run the tests.

  ```yaml
  - name: python packages
    datasources: [pypi]
    packages: ["**"]
    paths: ["**/uv.lock", "**/pyproject.toml"]
    kinds: [patch, minor]
    soak: 7d
  ```
- `kinds`: `digest`, `patch`, `minor`, `major`. While the major version is 0, a new minor version counts as `major`. So does a Go module version without a tag. A patch release of an image whose suffix has a number that rises with it, such as `1.2.3-alpine3.22` to `1.2.4-alpine3.23` or `1.2.3-ls43` to `1.2.4-ls50`, counts as `minor`, unless that number is a build revision such as `-r5`; see [is it newer](architecture.md#is-it-newer).
- Image names are compared in one spelling: `postgres`, `library/postgres` and `docker.io/library/postgres` are the same image. This applies to `rules`, `never_approve_packages` and advisories.
- In patterns, `*` stays within one path segment and `**` spans any number. A pattern that ends in a plain name also covers everything below it.

### Changes that no check covers

Code can judge only what it has a check for. Everything else, such as a `package-lock.json` or a `pyproject.toml`, goes to a person. In a repository under `reviewers_judge_unread_changes` it goes to a reviewer instead:

```yaml
reviewers_judge_unread_changes:
  - {repository: acme/shop}
  - {repository: acme/scripts, deploys_nothing: true}
```

- The reviewer gets one more question, `unread_changes`: does anything speak against merging this pull request? It is shown every changed line, the reasons why code could not judge the change, the hosts of addresses that are new in it, and the text of the bot, which usually holds the release notes.
- This settles the reasons `package-file`, `unexpected-change`, `no-update`, `workflow-change`, `not-allowed`, `unknown-kind` and `title-mismatch`. So a rule does not limit such a repository any more: list what must stay with a person under `never_approve_paths`, which also covers the old path of a renamed file. `never_approve_packages` only knows the updates that code recognised, so it does not stop a package in a file that code cannot read. Every other reason holds as before, and an objection of the reviewer too.
- Release notes that code did not find, and lines of the repository that were too many to show, do not send an update to a person here either, also one that a rule allows. The reviewer is told what is missing in every question, and decides with the text of the bot.
- The soak is the longest of your rules. For what code could not read, it counts from the last push to the pull request.
- **Code does not check where such a release comes from or whether it has known vulnerabilities.** List a repository only if its tests and the reviewer are enough for you.
- `deploys_nothing: true` says that no running program comes from the repository. It works for all of it like [the same key of a rule](#the-policy-file).
- The merger has its own list of what it merges, and needs these paths too.
- A change with more than 84 KiB of changed lines still goes to a person, because the reviewer could not see all of it.

### Release sources

A reviewer needs the release notes of every version between the old and the new one. For images on `ghcr.io`, peephole reads them from the repository on github.com with the same owner and name. For every other image, or to override that, name the repository. A new version needs one that publishes releases, on GitHub or on a [Forgejo server](#sources-on-a-forgejo-server), as these do, or one on GitHub with a [changelog file](#a-changelog-file-as-release-notes):

```yaml
release_sources:
  - image: docker.io/library/traefik
    repository: traefik/traefik
  - image: docker.io/library/nginx
    repository: nginx/nginx
    image_tag: "{version}-alpine*"
    release_tag: "release-{version}"
  - image: docker.io/library/redis
    repository: redis/redis
    image_tag: "{version}-alpine"
    release_tag: "{version}"
  - image: codeberg.org/forgejo/forgejo
    repository: forgejo/forgejo
    forgejo: codeberg.org
```

| Field | Meaning |
| --- | --- |
| `image` | The full name: `docker.io/library/nginx`, not `nginx`. Lower case, no patterns, each image once. |
| `repository` | `owner/name` of a public repository: on GitHub, or with `forgejo` on that server |
| `forgejo` | Optional. The host of the [Forgejo server](#sources-on-a-forgejo-server) that has the repository, such as `codeberg.org`. Without it the repository is on GitHub. |
| `image_tag`, `release_tag` | Where the version is in an image tag and in a release tag. Set both or neither. `{version}` stands for numbers with dots. `image_tag` may end in `*`. In `release_tag`, `{version_}` stands for numbers with underscores. `release_tag` also describes the git tags of the repository. |
| `changelog` | Optional. The [changelog file](#a-changelog-file-as-release-notes) of a repository on GitHub, such as `docs/CHANGELOG.md`. The lines it gained are then the release notes, and releases are not read for a new version. |

Without the patterns both tags must be the version itself, with or without a leading `v`.

With a `github.api_url` other than `https://api.github.com`, such as GitHub Enterprise Server or a proxy, an image on `ghcr.io` has no source by its name. On that server `owner/name` is another repository, which anyone there could have created, so neither its release notes nor its git tags are used. An update of such an image needs a person, unless newer packages explain a rebuild. To have it reviewed, name its repository in this list. It is read from the GitHub at `github.api_url` too, so name one there that you trust, or one on a Forgejo server. Open reviews and approvals from before `github.api_url` changed between github.com and another address are void when `serve` next starts.

The reviewer believes what these repositories publish, so peephole never takes a source from an image's labels, which whoever publishes the image can write. Check that the repository really belongs to the image. `serve` refuses to start when one is private or does not exist; `config validate` asks neither GitHub nor a Forgejo server. Changing the list voids open reviews and approvals when `serve` next starts. Holds stay.

**A repository on GitHub that was renamed or moved is not read.** GitHub answers under the old name with the repository of the new one, and peephole compares the name in the answer with the one it asked for. If they differ in more than upper and lower case, every update of the image needs a person, with the reason `review-impossible` and a text that says that the source was renamed. This also holds for a rebuild that would need no release notes, and for an image on `ghcr.io` whose source comes from its name. `serve` starts with a warning for such an entry of the list. Check the new name and write it into `release_sources`. If somebody else has registered the old name again, GitHub answers with exactly that name and peephole does not notice it for a new version of an image. For a rebuild, and for an image with a [changelog file](#a-changelog-file-as-release-notes), the [git tags it remembers](runners.md#verdict) show it.

peephole looks for a release for every tag with a plain version in the range. Pre-releases are not listed. A tag such as `1.3` may also mean any `1.3.x`, so those releases are included. The update goes to a person, without a review, when

- no source is known, or it has no release for the new version,
- a version in between has a tag and no release, or exists only with a suffix that is not a pre-release,
- an image tag does not fit the pattern, such as `latest` or a nightly build,
- there are more than 12 releases in between, or notes are empty,
- the notes are too long: more than 44 KiB for one release, 128 KiB for all, or [4 parts](runners.md#long-release-notes).

A new digest under the same tag is a rebuild and has no release notes. For that, git tags are enough: the source needs a tag for exactly this version, and none for a longer one or with a suffix other than a pre-release. So a repository that publishes no GitHub releases, such as `golang/go` or `postgres/postgres`, can still be a source for rebuilds. Such entries go in the same list:

```yaml
release_sources:
  - image: docker.io/library/golang
    repository: golang/go
    image_tag: "{version}-alpine*"
    release_tag: "go{version}"
  - image: docker.io/library/postgres
    repository: postgres/postgres
    image_tag: "{version}-alpine"
    release_tag: "REL_{version_}"
```

A new version of these images still goes to a person, because there are no release notes for it, unless the repository has a [changelog file](#a-changelog-file-as-release-notes) that you name.

#### A changelog file as release notes

Some projects tag their versions, publish no GitHub releases or only a few, and write what changed into a file of the repository. Name that file with `changelog`, in an entry of `release_sources` or of [`module_sources`](#go-modules-on-other-hosts):

```yaml
release_sources:
  - {image: docker.io/acme/web, repository: acme/web, changelog: docs/CHANGELOG.md}
module_sources:
  - {module: github.com/jackc/pgx/v5, changelog: CHANGELOG.md}
  - {module: go.example.org/kit, repository: acme/kit, changelog: CHANGELOG.md}
```

The path starts at the root of the repository, also for a module in a directory. It has at most 200 letters, digits, dots, hyphens, underscores and slashes. peephole never looks for such a file by itself, and `serve` does not check that it exists.

**The release notes are the lines the file gained between the tag of the old version and the tag of the new one.** peephole compares the two texts and reads no headings. The reviewer gets these lines as one note, with both tags, and is told that lines from before are not shown. For a new version no release of the repository is read, also if it has some.

The update goes to a person, without a review, when

- a line of the older file was changed or removed, or lines were added in more than one place. That is so when a project corrects an older entry, and when it collects changes under a heading such as "Unreleased" that becomes the version: the changes were in the file before and would not be among the new lines,
- no new line has text of its own. A line counts only if it has a letter, names none of these versions and was not in the older file. So a release that only puts the heading of the version above entries from before needs a person, and so does one whose whole entry is a single line that names the version,
- the new lines do not name every version the update brings: the new one, and each one in between that has a plain tag. `1.2.3` is named by `v1.2.3` or `[1.2.3]`, not by `1.2.30`, `1.2.3-rc1` or the start of a range such as `1.2.3...1.2.4`,
- the file is the same at both tags, is missing at one of them, or is not a text file in UTF-8,
- the file has more than 512 KiB, or the new lines more than 44 KiB,
- the old or the new version has no tag of its own, or has two, with and without a `v`, that point to different things,
- an image tag such as `1.3` can mean a `1.3.1` that has a tag,
- or for the reasons that apply to every source: a version that exists only with a suffix, a repository that is private.

That the versions are named shows that somebody wrote about each of them. It does not show that the lines are complete, and it shows less for a short version: `16` also stands in `2026-05-16` or `#16`. If a release adds its heading and one more line above entries that were in the file before, a reviewer sees only the heading and that line. So name a file only if the project really keeps it.

**Both git tags must stay what they were.** Which lines are new depends on the tag of the old version as much as on that of the new one. So peephole remembers what each of the two pointed to when it first compared the file there, for images and for modules, and compares that [whenever it looks at the tags of a rebuild](runners.md#verdict). If one points elsewhere or is gone, every update of the image or module that begins at that version, ends at it or passes it needs a person, with the reason `source-tag-moved`. A tag that moved before peephole first used it is not noticed.

A new digest under the same tag is judged as without `changelog`. If the path is a link to another file of the repository, that file is read.

It is not supported for repositories on a Forgejo server, for [tools](#tool-versions-passed-to-actions), for actions and for packages of pypi.org.

#### Sources on a Forgejo server

With `forgejo`, peephole reads the repository, its git tags and its releases from the API of that server, `https://<host>/api/v1`, and from nowhere else. Everything above applies unchanged: the same range of versions, the same reasons for a person, and git tags as proof of a rebuild. Only entries in this list are read this way. An image on a Forgejo server's registry gets no source by itself, as one on `ghcr.io` does on github.com.

- **The host is believed like the repository is**, because the reviewer reads what it serves. Name only a server whose operator you would believe about this image, and check that the repository there belongs to the image.
- **The host is a name and nothing else:** lowercase letters, digits, hyphens and dots, such as `codeberg.org`. A scheme, a port, a path, an IP address or `github.com` is refused when the policy is loaded. So a server on another port, or below a path such as `example.org/git`, cannot be a source.
- **No credentials are sent**, so the repository must be readable without signing in. There is no setting for a token. A server that turns away readers who are not signed in, with status 401 or 403, counts as one that does not answer: `serve` starts with a warning, and an update of that image is held and [needs a person after a day](architecture.md#when-something-keeps-failing).
- **Redirects are not followed.** A server redirects after a repository was renamed or moved. `serve` then refuses to start, and while it runs an update that needs release notes goes to a person. A rebuild that git tags already proved is asked only for those tags, so it is held first and [needs a person after a day](architecture.md#when-something-keeps-failing). Write the new name into the policy once you have checked it.
- **Only HTTPS and public addresses.** A server in your own network, or one that resolves to a private address, cannot be reached. Proxy settings are ignored.
- **What the server says is compared with what was asked:** the name of the repository, the tag of each release and the form of each git tag. A release that the server returns for another tag counts as no release: Forgejo ignores case there, so a release `v1.2.5-rc1` is not the one of an image tag `1.2.5-RC1`. Anything else that differs counts as incomplete, and nothing is decided on it. A link to release notes that the reviewer cites is built from the host, the repository and the tag in the policy and never taken from the answer.

`serve` asks each such server once at the start. A server that does not answer then is asked again when one of its images is updated. Each time review material is collected, an update costs:

| Update | Requests |
|---|---|
| New version | 1 for the repository, 1 or 2 for its tags, and usually 1 for each release in between |
| Rebuild that git tags prove | 1 for the repository and 2 for its tags |
| Rebuild that git tags do not prove | 1 for the repository and up to 4 for its tags, and those for its releases |

A rebuild that git tags proved costs one more request for each such tag at every poll, while it waits. That is one, or two if the source has no `release_tag` and the repository has the version with and without a `v`. peephole keeps no copies of the answers, so a small server may limit an installation with many such images.

A server that answers with status 429 is not asked again for as long as its `Retry-After` says, for an hour at most, and for a minute if it does not say. Until then every update that needs the server stays on hold with an error in the log at every poll, and [needs a person after a day](architecture.md#when-something-keeps-failing) of that. Other updates go on. The wait is kept in memory only, so a restart ends it.

Forgejo is the only kind of server this is tested with and supported for. peephole does not check what kind of server answers, so a Gitea server named under `forgejo` is asked the same way, but that is not tested and not supported. Release notes that a project keeps on a web page or in the text of its tags are not read.

For a new digest under a tag that names no full version, such as `ubuntu:24.04`, `debian:trixie-slim` or `nonroot`, [the two images are compared](scanning.md#new-content-under-the-same-tag), and a person is needed if newer packages of the same distribution release do not explain every difference. If the source has release notes for every version such a tag can mean, the reviewer gets those instead.

### Tool versions passed to actions

Many workflows install a program through an action and name its version in an input:

```yaml
- uses: sigstore/cosign-installer@<full commit hash> # v4.1.2
  with:
    cosign-release: v3.1.7
```

Nothing in the workflow says which repository releases that program, so you say it:

```yaml
tool_inputs:
  - {action: sigstore/cosign-installer, input: cosign-release, repository: sigstore/cosign}
  - {action: jdx/mise-action, input: version, repository: jdx/mise}
  - {action: golangci/golangci-lint-action, input: version, repository: golangci/golangci-lint}
  - {action: anchore/sbom-action, input: syft-version, repository: anchore/syft}
  - {action: acme/setup-cli, input: version, repository: acme/cli, release_tag: "cli/{version}"}
```

| Field | Meaning |
| --- | --- |
| `action` | What stands before the `@` in `uses`, in full: `sigstore/cosign-installer`, or `owner/name/path` for an action in a directory. No pattern and no version. Case does not matter. |
| `input` | The name of one input of that action. Case does not matter. Each input of an action once. |
| `repository` | `owner/name` of the public repository on GitHub that publishes the releases of the tool |
| `release_tag` | Optional. Where the version is in a release tag of that repository, `v{version}` by default. `{version}` stands for the value of the input without a `v` in front, so `v3.1.7` and `3.1.7` both mean the tag `v3.1.7`. Write `"{version}"` for a repository whose tags have no `v`. One repository has one pattern. |
| `advisory_packages` | Optional. The names of the tool in [GitHub's global advisory database](https://github.com/advisories), each with an `ecosystem` and a `name`, see [below](#known-vulnerabilities-of-a-tool) |

peephole asks for the release with exactly that tag and tries no other spelling. Without a release under it the update is held with `release-missing`.

**The tie between the input and the repository is believed because you wrote it.** peephole does not check that the action downloads from that repository, or that the input means a version of it at all. Read the action's documentation before you add an entry, and name only an input whose value the action uses as the version of exactly this tool. Nothing in a pull request can add an entry: a comment for the update bot or the bot's description is never read for this.

An entry does nothing without a rule that names `github-releases`. What is then read, what is asked and what stays unseen is described under [a tool version passed to an action](architecture.md#a-tool-version-passed-to-an-action). Release notes are read from the same repository, with the limits [above](#release-sources): more than 12 releases between the old and the new version go to a person.

Changing the list voids open reviews and approvals when `serve` next starts, as changing `release_sources` does. Holds stay. `config validate` does not ask GitHub whether the repositories exist.

#### Known vulnerabilities of a tool

peephole always reads the advisories that the repository of the tool publishes about itself. Many projects publish none there although GitHub's global advisory database has entries about them. Name the tool as the database does, and those entries hold its updates as well:

```yaml
tool_inputs:
  - action: sigstore/cosign-installer
    input: cosign-release
    repository: sigstore/cosign
    advisory_packages:
      - {ecosystem: go, name: github.com/sigstore/cosign}
      - {ecosystem: go, name: github.com/sigstore/cosign/v2}
      - {ecosystem: go, name: github.com/sigstore/cosign/v3}
```

- `ecosystem` is one of `actions`, `composer`, `erlang`, `go`, `maven`, `npm`, `nuget`, `other`, `pip`, `pub`, `rubygems`, `rust` and `swift`.
- `name` is the full name of one package, without a version. Copy it from an entry of the database: only the exact name is found, and only case does not matter.
- List several names if the tool has several. The path of a Go module changes with its major version, so add the new path before you allow a major update. Keep the path without a major version as well: the database has entries under it that cover later major versions, and a search for `/v3` does not find them.
- If several entries of `tool_inputs` have the same `repository`, give each of them the same list.

**A wrong name finds nothing, and nothing tells you.** The database answers it like a package without entries. Search the database for the name before you rely on it.

The list only adds holds. Without it nothing but the advisories of the repository is read, and peephole never guesses a name. If the database does not answer, the update is held with `advisories-unscanned`. What counts as new is described under [a tool version passed to an action](architecture.md#a-tool-version-passed-to-an-action).

**A tool that releases almost daily mostly still needs a person.** Its release is usually [followed by the next one within 72 hours](architecture.md#is-there-a-newer-release-already), which is refused with `quickly-replaced`, and more than 12 releases often lie between two updates. Let your update bot wait before it proposes a release of such a tool, with a minimum release age of a few days, and set [`update_bot_waits`](#policyyaml) to match.

### Tools of mise

`mise.toml` names tools and their versions, and says nothing about who releases them. So you say it:

```yaml
mise_tools:
  - {tool: golangci-lint, repository: golangci/golangci-lint}
  - {tool: just, repository: casey/just, release_tag: "{version}"}
```

| Field | Meaning |
| --- | --- |
| `tool` | The name of the tool as it stands in `[tools]` of `mise.toml`, in lower case. A name with a backend in front, such as `aqua:casey/just`, is not read. Each tool once. |
| `repository` | `owner/name` of the public repository on GitHub that publishes the releases of the tool |
| `release_tag` | Optional. Where the version is in a release tag of that repository, `v{version}` by default |
| `advisory_packages` | Optional. The names of the tool in GitHub's global advisory database, as [above](#known-vulnerabilities-of-a-tool) |

An entry counts for every `mise.toml` of every repository that has a rule for `github-releases`. If `tool_inputs`, `dockerfile_args` or another entry names the same repository, each needs the same `release_tag` and `advisory_packages`. Write the repository in the same letters too: otherwise a pull request that moves the tool [in both places](architecture.md#one-tool-in-several-places) needs a person. It also needs one rule whose `paths` cover the workflows, `mise.toml` and `mise.lock`.

**The tie between the tool and the repository is believed because you wrote it.** peephole does not derive it from the `backend` in `mise.lock` and does not compare the two. A wrong entry approves nothing by itself: the addresses in `mise.lock` must be those of files of that repository's release.

Keep a `mise.lock` with checksums for every platform you use, and set `locked` in mise or `MISE_LOCKED=1` where you install, because peephole [cannot see](architecture.md#tools-of-mise) whether you use the lock file. Without an entry or without a rule, and for everything else in these files, a person is needed.

Changing the list voids open reviews and approvals, as changing `tool_inputs` does.

### Tools that a Dockerfile downloads

A Dockerfile can have the version of a tool in an `ARG` and download the release with `ADD --checksum`. Say which repository releases it:

```yaml
dockerfile_args:
  - {arg: SYFT_VERSION, repository: anchore/syft}
  - {arg: UV_VERSION, repository: astral-sh/uv, release_tag: "{version}"}
```

| Field | Meaning |
| --- | --- |
| `arg` | The name of the argument as the Dockerfile has it, in the same letters. Each argument once. |
| `repository` | `owner/name` of the public repository on GitHub that publishes the releases of the tool |
| `release_tag` | Optional. Where the version is in a release tag of that repository, `v{version}` by default |
| `advisory_packages` | Optional. The names of the tool in GitHub's global advisory database, as [above](#known-vulnerabilities-of-a-tool) |
| `hosts` | Optional. Hosts other than `github.com` from which the project publishes the downloads, see [below](#downloads-from-other-hosts). None by default |

**This covers only a pull request that moves the version and every checksum next to it.** An update bot that cannot compute checksums, as Renovate with a rule for the `ARG` alone, leaves them behind. Its pull request needs a person as before, and peephole can [propose the checksums](fixes.md). It never approves that proposal. A pull request can be approved only if the bot's own commits carry the version and every checksum. [Renovate can write them](#let-renovate-write-the-checksums) for some tools if its settings ask for it. peephole compares them with GitHub's digests in the same way, whoever computed them.

An entry counts for every Dockerfile of every repository that has a rule for `github-releases` whose `paths` cover it. If `tool_inputs` or `mise_tools` names the same repository, each entry needs the same `release_tag` and `advisory_packages`, and the repository in the same letters. The Dockerfile has to have [one of the forms that are compared](architecture.md#tools-that-a-dockerfile-downloads), and the download has to be a file of the release on `github.com`, or come from a host in `hosts`.

**The tie between the argument and the repository is believed because you wrote it.** A wrong entry approves nothing by itself: each download must be a file of that repository's release. Write its address as GitHub does. For a tag with a slash that is `/` and not `%2F`, with which the update ends in `content-mismatch`.

Changing the list voids open reviews and approvals, as changing `tool_inputs` does.

#### Let Renovate write the checksums

Renovate can find the new checksums of release files itself, with its datasource [`github-release-attachments`](https://docs.renovatebot.com/modules/datasource/github-release-attachments/). It needs one custom manager for the checksums and one for the version. For uv, with `ARG UV_VERSION=0.14.0` in the Dockerfile:

```json
{
  "customManagers": [
    {
      "customType": "regex",
      "managerFilePatterns": ["/^Dockerfile$/"],
      "matchStringsStrategy": "recursive",
      "matchStrings": [
        "(?m)^ARG UV_VERSION=(?<currentValue>[0-9.]+)$[\\s\\S]*",
        "(?m)^ADD --checksum=sha256:(?<currentDigest>[0-9a-f]{64}) https://github\\.com/astral-sh/uv/releases/download/\\$\\{UV_VERSION\\}/\\S+ /\\S+$"
      ],
      "datasourceTemplate": "github-release-attachments",
      "depNameTemplate": "uv",
      "packageNameTemplate": "astral-sh/uv"
    },
    {
      "customType": "regex",
      "managerFilePatterns": ["/^Dockerfile$/"],
      "matchStrings": ["(?m)^ARG UV_VERSION=(?<currentValue>[0-9.]+)$"],
      "datasourceTemplate": "github-releases",
      "depNameTemplate": "uv",
      "packageNameTemplate": "astral-sh/uv"
    }
  ]
}
```

Three conditions must hold:

- **The value of the `ARG` is the release tag as written**, as `0.14.0` for uv. Renovate asks GitHub for the release by this value. If the tag is `v1.2.3` and the value `1.2.3`, it finds no release with this recipe.
- **Each `ARG` has a checksum manager of its own, which stands above its version manager and has the same `depNameTemplate`.** Renovate applies the managers of a branch from last to first, and the version has to change first. In the other order it gives up the branch and there is no pull request. With another name the checksums are not in the same pull request.
- **The downloads are files of the release on `github.com`.** For another host, such as `get.helm.sh`, Renovate finds no checksums.

The second pattern has to match every download of the tool, for each platform. A line that it misses keeps the old checksum, the build fails, and the pull request needs a person.

#### Downloads from other hosts

Some projects publish their files on a host of their own and only sign them in their GitHub releases, as helm does on `get.helm.sh`. List such a host in the policy:

```yaml
dockerfile_args:
  - {arg: HELM_VERSION, repository: helm/helm, hosts: [get.helm.sh]}
```

and say in the configuration whose it is and which keys count:

```yaml
fixes:
  hosts:
    get.helm.sh:
      repository: helm/helm
      tag: v{version}
  keys:
    helm/helm:
      file: /etc/peephole/keys/helm.asc
      fingerprints:
        - 0123456789ABCDEF0123456789ABCDEF01234567   # one for each maintainer who signs releases
```

**With a host in the policy, [`fixes.hosts`](fixes.md#downloads-outside-github-releases) and [`fixes.keys`](fixes.md#projects-that-sign-with-gpg) carry approvals and not only proposals.** Both are then required, also with `fixes.enabled: false`, which switches off nothing but the pull requests of fixes. `serve` does not start, and `config validate` fails, if a host of the policy is missing from `fixes.hosts`, has another repository or another tag there than `repository` and `release_tag` say, if `fixes.keys` has no entry for the repository, or if a key file cannot be read. A host that only `fixes.hosts` lists counts for fixes alone.

- A host is matched exactly, in lowercase and without a port: `get.helm.sh` covers neither `mirror.get.helm.sh` nor `helm.sh`. It can belong to one repository only, so do not list one that several projects share.
- An update passes only if the checksum it wrote is the one that peephole would have [put into a fix](fixes.md#downloads-outside-github-releases). peephole downloads each file to compute it, and [nothing runs](architecture.md#downloads-from-other-hosts-than-githubcom).
- A project that signs nothing, or signs with something else than OpenPGP, stays with a person.

### Go modules on other hosts

The release notes of a module whose path begins with `github.com/owner/name` are read from that repository. Any other path, such as `google.golang.org/grpc`, does not say where its releases are, so you say it:

```yaml
module_sources:
  - {module: google.golang.org/grpc, repository: grpc/grpc-go}
  - {module: go.opentelemetry.io/otel, repository: open-telemetry/opentelemetry-go}
  - {module: go.opentelemetry.io/otel/trace, repository: open-telemetry/opentelemetry-go, release_tag: "v{version}"}
```

| Field | Meaning |
| --- | --- |
| `module` | The full path of a module, as `go.mod` has it. No pattern. The major version at the end, `/v2` or on `gopkg.in` `.v3`, does not matter, and each path without it can be listed once. A path on `github.com` names its repository itself, so its entry has `changelog` and nothing else. |
| `repository` | `owner/name` of the public repository on GitHub that publishes the releases of the module. Not for a path on `github.com`. |
| `release_tag` | Optional. The release tag of this one module, with `{version}` once for the version without its `v`. Leave it out for the root of a repository. Not for a path on `github.com`. |
| `changelog` | Optional. The [changelog file](#a-changelog-file-as-release-notes) whose new lines are the release notes of this one module |

What an entry covers depends on `release_tag`:

- **Without `release_tag`, `module` is the root of the repository.** The entry covers the module there and every module below it, in every major version. The tags are the ones the go command reads: `v1.2.3` for the root, and `sub/v1.2.3` for a module in the directory `sub`. On `gopkg.in` an entry covers no module below it.
- **With `release_tag`, the entry covers only this module**, in every major version, and the tag is used as you wrote it. No directory is put in front of it.

**`changelog` counts only for the module the entry names**, in every major version, also if the entry covers modules below it. Those have versions of their own, so they need their releases or an entry with a file: on another host one with `release_tag`, and on `github.com` one with the path of that module.

peephole does not check that `module` is a module. An entry without `release_tag` for a host or a namespace, such as `example.org` or `example.org/x`, covers everything below it.

If several entries cover a module, the longest path counts. A module below an entry with `release_tag` belongs to a shorter entry without one, or to none.

Many repositories have a tag for each module and publish one release for all of them, as the third entry above shows: `go.opentelemetry.io/otel/trace` has the tag `trace/v1.42.0`, and its release notes are in the release `v1.42.0`. Without an entry of its own such a module needs a person, because its own tag has no release.

**Write `"v{version}"` for a module in a directory only if its versions have the same numbers as the releases of the root.** peephole cannot check this, and a wrong entry gives the reviewer the notes of another release without any sign of it. In the same repository, `go.opentelemetry.io/otel/sdk/trace/x` has version numbers of its own: its `v0.1.1` is from 2026 and part of the joint release `v1.48.0`, while the release `v0.1.1` of the root is from 2019. So choose by how the module is released:

- **In a joint release under its own version number**: an entry with the tag of that release, such as `"v{version}"`.
- **In releases of its own**, on tags such as `sub/v1.2.3`: no entry, if one without `release_tag` covers the root.
- **In a joint release under another number**: no entry of its own. `release_tag` cannot express this, and its updates need a person.

An entry for a module in a directory needs `release_tag`. Without it the entry says that another repository begins there.

With `release_tag`, the git tag that peephole [remembers](architecture.md#go-modules) is the one you wrote, such as `v1.42.0`. It is not the module's own tag `trace/v1.42.0`, from which the go command takes the code, so peephole does not notice if that one moves.

**The tie between the module and the repository is believed because you wrote it.** peephole does not check that the code of the module comes from that repository. Look the module up on [pkg.go.dev](https://pkg.go.dev) and check that the repository really is its source. Nothing in a pull request can add an entry, and peephole asks neither the module proxy nor the host in the path where a module lives.

An entry says where release notes are looked for, and peephole remembers [which repository is behind the name](architecture.md#go-modules), also if reviews are off. The module still needs a rule that names `go`, and the update goes to a person for the [same reasons](architecture.md#go-modules) as one of a module on `github.com`. In particular:

- **A repository that publishes no GitHub releases helps only with a `changelog` file.** Nearly all modules under `golang.org/x` are in repositories with neither: their versions have tags and nothing else. Their updates still end with `review-impossible`.
- The repository must have the name you wrote. After a rename, updates go to a person until you correct the entry. If another repository takes over the name, they go to a person with the reason `repository-replaced`.
- The repository must be on GitHub, and `github.api_url` must be github.com. Repositories on a Forgejo server are not supported for modules.

Changing the list voids open reviews and approvals when `serve` next starts, as changing `release_sources` does. Holds stay. Neither `serve` nor `config validate` asks GitHub whether the repositories exist.

### Packages of pypi.org

The name of a package says nothing about where its releases are, and what pypi.org shows about a project is written by its publisher. So you say it:

```yaml
package_sources:
  - {package: requests, repository: psf/requests}
  - {package: urllib3, repository: urllib3/urllib3, release_tag: "{version}"}
```

| Field | Meaning |
| --- | --- |
| `package` | The name of one package, in any spelling: `Acme_Example.Glob` and `acme-example-glob` are the same. No pattern. Each package can be listed once. |
| `repository` | `owner/name` of the public repository on GitHub that publishes the releases of the package |
| `release_tag` | Optional, `v{version}` by default. The tag of its releases, with `{version}` once for the version as pypi.org writes it. Write `"{version}"` for tags without a `v`, and for example `"glob-v{version}"` where a repository releases several packages. |

An entry covers this one package. Several packages can name the same repository, also with the same `release_tag` if they are released together.

**The tie between the package and the repository is believed because you wrote it.** peephole does not check that the package is built from that repository. A link on pypi.org proves nothing by itself, unless pypi.org shows it as verified. Nothing in a pull request can add an entry, and peephole does not read the links.

An entry says where release notes are looked for, and peephole remembers [which repository is behind the name](architecture.md#python-lock-files), also if reviews are off. So with an entry GitHub is asked about the repository, and the update is held while it does not answer. The package still needs a rule that names `pypi`, and what else sends the update to a person is listed under [Python lock files](architecture.md#python-lock-files). In particular:

- **Every package that moves needs an entry**, also one that only other packages depend on.
- **A repository that publishes no GitHub releases does not help**, and neither does one whose tags write the version in another way than pypi.org, such as `2025.10.05` for `2025.10.5`.
- The repository must have the name you wrote. After a rename, updates go to a person until you correct the entry. If another repository takes over the name, they go to a person with the reason `repository-replaced`.
- The repository must be on GitHub, and `github.api_url` must be github.com. Repositories on a Forgejo server are not supported for packages.

Changing the list voids open reviews and approvals when `serve` next starts, as changing `release_sources` does. Another spelling of a name or the default `release_tag` written out is no change. Holds stay. Neither `serve` nor `config validate` asks GitHub whether the repositories exist.

An action on a Forgejo server needs a person.

The policy version in the log and in comments is the SHA-256 of the file.

### Modules that are not built

Many Go modules only take part in choosing versions. `go.sum` has no hash of their content, so the go command refuses to compile them. With this setting a higher version of such a module needs no rule:

```yaml
unbuilt_modules_need_no_rule: [acme/shop]
```

With [reviews](runners.md), such a module also needs no release notes in a listed repository: no reviewer reads what upstream wrote about it, wherever it is published. The reviewer is told that it is not built.

**List a repository only if nothing in its CI or its release build adds hashes to `go.sum`.** `go get`, `go mod tidy` and `go build -mod=mod` do. A build that runs one of them can compile a module that no rule allowed and whose release notes nobody read, and the checks are green. peephole cannot see this. `go mod tidy -diff` and `go mod download` are safe.

## Keep the digest through the soak

A digest soaks from the first time peephole saw its tag serve it, or from the bot's push of the pull request's head if that was earlier. The commit of an action that a workflow pins is dated the same way, so a bot that rebases an open pull request starts that date again too. An official image of Docker Hub soaks from the time Docker Hub reports for the push of its tag, if that was earlier still and for as long as the tag serves the digest ([how the soak starts](architecture.md#is-the-content-genuine)). If a registry answered that it did not have the version after peephole first saw it, the soak starts again the first time peephole sees the version back, whatever the push and Docker Hub say; one such answer is enough. A bot that puts the newest digest into an open pull request starts the soak again with each rebuild, and a tag that is rebuilt more often than the soak lasts never gets through. Configure the bot to leave an open pull request alone. peephole changes no labels and none of the bot's branches.

Both settings also stop the bot from resolving conflicts and from replacing a version that turned out to be bad. A pull request that is stuck, for example on `merge-conflict`, `tag-went-back` or `newer-release`, has to be refreshed or closed by hand. A refreshed digest has its own soak.

### Renovate

By default Renovate regenerates the branch when [a newer version is released](https://docs.renovatebot.com/updating-rebasing/#newer-dependency-versions), and does the same for a newer digest. It stops when the pull request has the label [`stop-updating`](https://docs.renovatebot.com/configuration-options/#stopupdatinglabel). Let Renovate set it when it opens the pull request:

```json
{
  "packageRules": [
    {
      "matchDatasources": ["docker"],
      "addLabels": ["stop-updating"]
    }
  ]
}
```

To refresh a pull request, tick its rebase checkbox or remove the label. [`"rebaseWhen": "never"`](https://docs.renovatebot.com/configuration-options/#rebasewhen) has the same effect without a label. Renovate advises against it because branches can stay in conflict, which is true of the label as well.

[`minimumReleaseAge`](https://docs.renovatebot.com/key-concepts/minimum-release-age/#digest-updates) does not replace this. On Docker Hub the age restarts with every push of the tag, and most other registries report no date, so by default such updates are never proposed. Use it only to have fewer pull requests.

For actions GitHub has dates, so there the age works. peephole expects a bot that waits up to one soak. If yours waits longer, set [`update_bot_waits`](#policyyaml) to that time. Otherwise updates of projects with many patch releases are held for good by [the check for newer releases](architecture.md#is-there-a-newer-release-already). If it does not wait at all, `0d` holds an update as soon as the newer release is as old as the soak.

### Dependabot

By default Dependabot [rebases its open pull requests](https://docs.github.com/en/code-security/reference/supply-chain-security/dependabot-options-reference#rebase-strategy--) when its schedule runs and when they conflict. It looks the digest up again when it does. Switch it off:

```yaml
version: 2
updates:
  - package-ecosystem: docker
    directory: /
    schedule:
      interval: weekly
    rebase-strategy: disabled
```

Pull requests that were open before the change are still rebased until they are 30 days old. To refresh one, comment `@dependabot rebase`. GitHub does not document what happens when a newer version, and not only a newer digest, appears: expect a new pull request that replaces the old one, with a soak of its own. `cooldown` delays new versions and does not keep the digest of an open pull request.
