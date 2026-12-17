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
| `mode` | `shadow` | The only supported value. `approve` is refused. |
| `policy_file` | required | Relative to `config.yaml`, or absolute |
| `repositories` | required | `owner/name` of each repository to watch |
| `database.url_file` | required | File with a `postgres://` URL |
| `listen` | `:8080` | Address for `/healthz`, `/readyz`, `/metrics` and the scan API |
| `poll_interval` | `5m` | Between `1m` and `1h` |
| `comments.enabled` | `false` | Keep one comment on each pull request |
| `rendering` | none | Which charts and kustomizations to render, and where the render worker is. See [Which updates cannot be rolled back](rollback.md#configuration). |
| `github.api_url` | `https://api.github.com` | For GitHub Enterprise Server |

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
| Contents | read | Commits, changed files, who pushed to the branch, charts and manifests to render |
| Pull requests | read; write with `comments.enabled` | Pull requests; its own comment |
| Checks, Commit statuses, Actions | read | Check runs, statuses, workflow runs |

Never give peephole write access to contents. It has no use for it.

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
never_approve_paths: ["deploy/payments/**"]
never_approve_packages: ["registry.example/models/**"]
advisories:
  max_database_age: 5d
rules:
  - name: everyday images
    datasources: [docker]
    packages: ["**"]
    paths: ["deploy/**"]
    kinds: [digest, patch, minor]
    soak: 7d
```

| Field | Meaning |
| --- | --- |
| `update_bot` | The only account whose work qualifies. `id` is compared, `login` is for people. Find it with `gh api 'users/renovate[bot]' --jq .id`. |
| `required_checks` | For each repository, the check runs that must have passed and the `app_id` of the App that must have reported them. GitHub Actions is `15368`. With `paths`, the check is required only when a matching file changed. A pull request to which no required check applies is held. |
| `never_approve_paths`, `never_approve_packages` | Optional. Paths and images that should always go to a person in your installation. |
| `advisories.max_database_age` | Vulnerability data older than this counts as no scan. Between `1d` and `14d`, `5d` by default. |
| `rules` | What may merge. The default is nothing. |

A rule matches an update when its `datasources`, `packages`, `kinds`, `paths` and, if set, `repositories` all match. `paths` must cover every file in which this image changes. The first match counts. Every update in a pull request needs a rule. `soak` is at least `24h`, and nothing shortens it: what an update is said to fix comes from its own publisher. A person can merge an urgent fix early.

Rules can only allow updates of container images pinned by tag and digest. Package manifests and lock files, chart versions and every other change go to a person, because no check covers them yet; see [what can be approved](architecture.md#what-can-be-approved).

- `datasources`: only `docker`. Anything else is refused.
- `kinds`: `digest`, `patch`, `minor`, `major`. While the major version is 0, a new minor version counts as `major`.
- Image names are compared in one spelling: `postgres`, `library/postgres` and `docker.io/library/postgres` are the same image. This applies to `rules`, `never_approve_packages` and advisories.
- In patterns, `*` stays within one path segment and `**` spans any number. A pattern that ends in a plain name also covers everything below it.

The policy version in the log and in comments is the SHA-256 of the file.
