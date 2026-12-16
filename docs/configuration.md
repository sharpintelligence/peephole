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
| Contents | read | Commits, changed files, who pushed to the branch |
| Pull requests | read; write with `comments.enabled` | Pull requests; its own comment |
| Checks, Commit statuses, Actions | read | Check runs, statuses, workflow runs |

Never give peephole write access to contents. It has no use for it.

### Scan worker

```yaml
scan:
  token_hashes: ["sha256:..."]
  platforms: [linux/amd64, linux/arm64]
```

Without `scan`, every image update is unscanned and holds. `token_hashes` takes what `peephole scan-token` prints. It is a hash of a random token, not a secret. `platforms` are the ones images run on in your installation; both are the default. See [image scans](scanning.md).

### Database

Postgres with a database or schema of its own. `serve` applies its migrations at start. Several replicas can run: one of them works on a repository at a time. If it crashes, another takes over within `poll_interval` plus ten minutes.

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
protected:
  peephole:
    packages: ["registry.example/tools/peephole"]
    paths: ["deploy/peephole/**"]
  merger:
    packages: ["registry.example/tools/merger"]
    paths: ["deploy/merger/**"]
  reviewer:
    packages: ["registry.example/models/**"]
    paths: ["deploy/reviewer/**"]
security_soak:
  severities: [critical, high]
  soak: 0s
advisories:
  hold_introduced: low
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
| `never_approve_paths` | More paths that always need a person |
| `protected` | What always needs a person in your installation: peephole, the merger and everything the reviewer runs on, with the paths of their configuration. Shadow mode cannot end until all six lists are filled. |
| `security_soak` | Replaces the soak for a package in which the update fixes an advisory of a named severity. Without it, nothing shortens a soak. |
| `advisories.hold_introduced` | The lowest severity at which an advisory the update introduces holds it: `low` (default), `moderate`, `high` or `critical`. An unknown severity always holds. |
| `advisories.max_database_age` | Advisory data older than this counts as no scan. Between `1d` and `14d`, `5d` by default. |
| `rules` | What may merge. The default is nothing. |

A rule matches a package update when its `datasources`, `packages`, `kinds`, `paths` and, if set, `repositories` all match. `paths` must cover every file in which this package changes. The first match counts. Every direct update in a pull request needs a rule, and changed files that belong to no update must be covered by the `paths` of a rule that matched. `soak` is at least `24h`. Indirect packages wait for the longest soak of all rules.

- `datasources`: `docker`, `github`, `go`, `helm`, `npm`, `pypi`, `crate`.
- `kinds`: `digest`, `patch`, `minor`, `major`. While the major version is 0, a new minor version counts as `major`.
- Package names are compared in one spelling: `postgres`, `library/postgres` and `docker.io/library/postgres` are the same image, and `Foo_Bar` and `foo-bar` the same Python package. This applies to `rules`, `protected` and advisories.
- In patterns, `*` stays within one path segment and `**` spans any number. A pattern that ends in a plain name also covers everything below it.

The policy version in the log and in comments is the SHA-256 of the file.
