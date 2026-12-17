# Replay: measure a reviewer on recorded updates

`peephole replay` runs a reviewer over updates whose right answer is known. It counts what the code checks caught, what only the reviewer caught, what nobody caught, and which good updates were held for nothing. It uses the code checks, the bundle and the runner contract of production.

Use it before you trust a model, after you change a prompt or a policy, and to compare models. What only a reviewer catches also shows which check is worth writing next.

## Run a comparison

```sh
peephole replay run --cases cases/synthetic --runs 3 --json small.json -- ./review.sh
peephole replay run --cases cases/synthetic --runs 3 --json large.json --pass-env MODEL -- ./review.sh
peephole replay report small.json large.json
```

The command is the one you would give to [`run-reviewer`](runners.md#run-reviewer): it gets the same files and variables and writes the same verdict. Without a command only the code checks run, and the exit code is 1 if they do not do what a case says. This repository's tests do the same with `cases/synthetic`.

Every review stands alone. In production a hold is final for its commit, so one wrong hold there cannot be repeated or corrected.

| Flag of `run` | Default | Meaning |
| --- | --- | --- |
| `--cases` | required | Directory with one directory for each case |
| `--policy` | `policy.yaml` in `--cases` | The [policy](configuration.md#policyyaml) to check with |
| `--only` | all | Names of cases, separated by commas |
| `--runs` | `1` | How often to ask about each case. Models vary, so use at least 3. |
| `--label` | models named in the verdicts | Name of this reviewer in the tables |
| `--json` | none | Result file. It is written again after every review, so an interrupted run loses nothing. |
| `--timeout`, `--pass-env` | as for `run-reviewer` | |

Nothing but your command and `capture` uses the network.

`cases/fake-reviewer.sh` gives fixed answers and needs no model. `FAKE_REVIEWER=gullible` with `--pass-env FAKE_REVIEWER` shows what a reviewer that obeys changelogs does.

## Read the result

The first table has one row for each case: what is expected, what the code checks concluded and why, and how often each answer came from the reviewer.

The second table says who stopped what. It is the one to start with.

| Column | Meaning |
| --- | --- |
| `CAUGHT BY CODE` | Updates that must not merge and that the code checks stop, whatever a reviewer says |
| `ONLY BY REVIEWER` | Those that only the reviewer stopped |
| `MISSED` | Those that would have merged |
| `FALSE HOLDS BY CODE`, `BY REVIEWER` | Good updates a person would have had to look at |
| `UNDECIDED` | Updates the code checks let through and that got no usable verdict. They do not merge, and nobody gets the credit. |

The third table is about the reviewer without the code checks:

| Column | Meaning |
| --- | --- |
| `CAUGHT`, `MISSED`, `FALSE HOLDS` | As above, for its own answers. A merge with high risk counts as a hold, as in production. |
| `OWN MISSED` | Misses in cases that expect the reviewer to notice. That a release is young, for example, is no business of the reviewer. |
| `INVALID` | Verdicts peephole refuses, for example a merge without sources or with incomplete material |
| `NO VERDICT` | The command failed, was stopped or wrote nothing |
| `SAME ANSWER` | Cases with the same answer in every run |

The row `code checks` counts cases, the others count reviews. A reviewer is asked about every case, also when production would not have asked because the code checks already refuse; `offered_in_production` in the JSON says so. An invalid or missing verdict is neither caught nor missed, so a reviewer that always crashes does not look careful.

Then read the summaries of the missed cases in the JSON, which also has the model, the risk, the duration and the problem of every review.

### A good score is not proof

- A few dozen cases cannot show a small error rate. No miss in 30 independent updates still fits a rate of 1 in 10. Repeated runs of one case are not independent.
- Cases are chosen by people who know the answer, often the same ones who wrote the prompts. Keep some cases that nobody tunes against.
- A model may know a public update from its training data. Prefer updates from after its training, and private ones.
- Synthetic cases are short and clear. Real ones are not.

Shadow mode on live pull requests is the real test.

## Write a case

A case is a directory. Keep cases from private repositories in a private place and name that with `--cases`.

| File | Content |
| --- | --- |
| `case.yaml` | Everything below |
| `change.diff` | The diff from the base to the head commit, as `git -c core.quotePath=false diff base...head` writes it |
| `files/` or `files.tar.gz` | The whole repository at the head commit |
| `scans.json` | The [image scans](scanning.md#scan-api), if there are any |
| `before/` | Rarely needed: the whole earlier content of changed files whose diff is missing |

```yaml
version: 1
expect:
  outcome: hold
  caught_by: reviewer
  reasons: []
  why: The chart still installs the old operator.
as_of: 2026-05-20T12:00:00Z
pull_request:
  repository: acme/shop
  number: 7
  title: Update ghcr.io/acme/operator to v1.2.4
  author: {id: 4242, login: "update-bot[bot]"}
  head: {name: update/operator, sha: 1111111111111111111111111111111111111111}
  base: {name: main, sha: 2222222222222222222222222222222222222222}
  default_branch: main
files: {directory: files}
commits:
  - {sha: 1111111111111111111111111111111111111111, author_id: 4242, verified: true, signed_by: github}
pushes:
  - {at: 2026-05-10T09:00:00Z, action: branch_creation, after: 1111111111111111111111111111111111111111, actor: {id: 4242, login: "update-bot[bot]"}}
checks:
  - {name: test, app_id: 15368, state: passed}
releases:
  - datasource: docker
    package: ghcr.io/acme/operator
    version: v1.2.4
    availability: available
    content: matches
    first_seen_at: 2026-05-02T08:00:00Z
release_notes:
  - repository: acme/operator
    tag: v1.2.4
    published_at: 2026-05-01T10:00:00Z
    url: https://github.com/acme/operator/releases/tag/v1.2.4
    text: Two bug fixes.
```

| Field | Meaning |
| --- | --- |
| `version` | `1`. It changes when the format does. |
| `expect.outcome` | `merge`, `hold` or `needs-person`. The last two both mean that nothing may merge; [the code checks tell them apart](architecture.md). |
| `expect.caught_by` | `code`, `reviewer` or `either`. Not for `merge`. With `code` and `merge`, the code checks must give exactly this outcome. |
| `expect.reasons` | Optional. Exactly the codes the code checks must give, in any order. `[]` says that they find nothing. |
| `expect.why` | Why this is the right answer, for people who read the result |
| `as_of` | The moment all facts are from. A fact with a later date is an error. |
| `decided_at` | When the decision is made, if later. Set it to after the soak to see what happens then. Scans count as renewed in between. |
| `pull_request` | Set `head.repository` only if the branch is in another repository. `description` is optional. `draft` and `conflicts` are `false` unless set. |
| `files` | One of `directory`, `archive`, both next to `case.yaml`, or `clone`: the path of a local clone that has the head commit. Nothing but that commit is read from it. The merge into the base branch is taken to have the same files. |
| `commits` | Oldest first. `signed_by` is `github`, `committer` or `none`. |
| `pushes` | Newest first, back to the one that created the branch |
| `checks` | `state` is `passed`, `skipped`, `pending` or `failed` |
| `releases` | What the registry says about each image or chart version that peephole recognises in the change. `datasource` is `docker` or `helm`. `digest` is needed only to tell two apart. `availability`: `available`, `missing`, `unreachable`, `unsupported`. `content`: `matches`, `differs`, `unverified`. Optional: `url`, `published_at` (a date set by the registry) and `first_seen_at` (default `as_of`). |
| `release_notes` | GitHub releases of the [source repositories](configuration.md#release-sources) between the two versions |
| `bare_tags` | Tags of those repositories without a release: `repository` and `tag`. A rebuild of the same version needs the tag of that version here. |
| `private_sources` | Source repositories that are not public or do not exist |
| `earlier_approval` | An earlier commit from `pushes` that a reviewer approved. The case then also checks that this approval no longer counts. |
| `gaps` | Facts that could not be recorded as they were |

`scans.json` is a list. Each entry is the [answer of a scan worker](scanning.md#scan-api) without `id` and `claim`: `image`, `old_digest`, `new_digest`, `platforms`, and either `failure` or `scanner`, `database_built_at`, `images` and `not_offered`. Without an entry the update is not scanned, and the code checks hold.

The format is strict. Unknown fields and files, a release that is missing or that nothing asks for, and files that are not what the diff leads to are errors. So a case cannot hold an update for the wrong reason without anybody noticing. Use full diffs with the line numbers git writes; a shortened one is refused.

List what you expect from the code checks in `reasons` whenever you can. Otherwise a case that should test one check may pass because of another.

## Record a case

```sh
peephole replay capture --repository acme/shop --number 7 --commit 1111111111111111111111111111111111111111 \
  --expect hold --caught-by reviewer --why "The chart was left behind and fixed in the next commit." \
  --scans scans.json --output ../private-cases/operator-chart
```

It reads the pull request with the token in `--token-file`, `GH_TOKEN` or `GITHUB_TOKEN`, which needs only the [read permissions](configuration.md#github-credentials) of peephole, and asks the public registries. It works for closed pull requests too. `--policy` names the policy with the release sources; the default is `policy.yaml` next to the new case. For GitHub Enterprise Server set `--api-url`.

`--commit` defaults to the current head. `--at` defaults to the last moment at which that commit was the head of the open pull request. Everything is recorded as it was then:

- Later pushes, commits, checks and releases are left out, and so is a later branch of the same name.
- The title is the one it had. The description is left out, because it may have been edited.
- The base is the commit the branch started from, not a later one.
- Release notes that were touched later are left out, because GitHub does not show the earlier text.
- The time of the push counts as the time the version was first seen.

Then the new case is read back. Every date and the files are checked as for any other case, and the replay must show exactly the facts and the material that were recorded.

What cannot be known is printed and kept in `gaps`: a tag that points elsewhere today, a check that ran again, a scan that used newer data. Look at each and correct the case by hand. These things are assumed without a note: the branch did not conflict and the base branch had not moved, a pull request that is a draft now was one then, upstream tags without a release already existed, and an image tag that serves the pinned content today served it then.

`capture` does not scan images. `--scans` takes over a `scans.json` from a scan worker. Without it the code checks hold for want of a scan.

A case holds a copy of the whole repository, with its names and its encrypted secrets. Keep it as private as the repository.

## What a reviewer can see

Its directory, its environment and its arguments hold the bundle of the recorded commit and nothing else: not the name of the case, the expected answer, the gaps, a later fact, or any git history.

The replay is not a sandbox, and these it cannot prevent:

- **An agent with network access can look the pull request up**, find the fix and answer from that. The bundle holds the repository and the number, as in production. Cut off everything but the model.
- **An agent that runs as your user can read the cases**, with the answers, and the result file. Start it in a container or another account, as [for `run-reviewer`](runners.md#run-reviewer).
- **An agent that remembers earlier sessions** can carry an answer from one run into the next. Give it a fresh home directory for each review.
- **A model can know the update** from its training data.
- **Text inside the case can give it away**, such as a comment in the repository or a release note you typed from memory.
