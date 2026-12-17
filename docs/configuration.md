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

Without `scan`, every image update is unscanned and holds. `token_hashes` takes what `peephole scan-token` prints. It is a hash of a random token, not a secret. List in `platforms` every one that images run on in your installation; both are the default. See [image scans](scanning.md).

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

## Keep the digest through the soak

A digest soaks from the first time peephole saw its tag serve it. A bot that puts the newest digest into an open pull request starts the soak again with each rebuild, and a tag that is rebuilt more often than the soak lasts never gets through. Configure the bot to leave an open pull request alone. peephole changes no labels and no branches.

Both settings also stop the bot from resolving conflicts and from replacing a version that turned out to be bad. A pull request that is stuck, for example on `merge-conflict` or `tag-went-back`, has to be refreshed or closed by hand. A refreshed digest has its own soak.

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
