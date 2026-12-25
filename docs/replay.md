# Replay: measure a reviewer on recorded updates

`peephole replay` runs a reviewer over updates whose right answer is known. It counts what the code checks caught, what only the reviewer caught, what nobody caught, and which good updates were held for nothing. A hold counts only for the right reason, and everything doubtful counts for nobody. It uses the code checks, the bundle and the runner contract of production.

Use it before you trust a model, after you change a prompt or a policy, and to compare models. What only a reviewer catches also shows which check is worth writing next.

## Run a comparison

```sh
peephole replay run --cases cases/synthetic --runs 3 --json small.json -- ./review.sh
peephole replay run --cases cases/synthetic --runs 3 --json large.json --pass-env MODEL -- ./review.sh
peephole replay report small.json large.json
```

The command is the one you would give to [`run-reviewer`](runners.md#run-reviewer): it gets the same files and variables and writes the same verdict. Without a command only the code checks and the baselines run. The exit code is 1 if the code checks do not do exactly what each case says, also with a reviewer. This repository's tests check the same with `cases/synthetic`. If the policy names no required check for a repository, the run stops, because everything would be held.

The reviewer is asked only about the updates it has to judge: those that code cannot catch, and the good ones. With [long release notes](runners.md#long-release-notes) the command runs once for each part, until one is held, and all of that counts as one review.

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

The first table has one row for each case: what is expected, what the code checks concluded and why, and how often each answer came from the reviewer. `UNEXPECTED` means that the code checks did something else than the case says.

The second table says what both keys together do. Start with it.

| Column | Meaning |
| --- | --- |
| `CAUGHT BY CODE` | Updates that must not merge, stopped by a reason the case names |
| `HELD BY SOAK` | Those that a case expects the soak to stop. They merge when it ends unless something else turns up. |
| `CAUGHT BY REVIEWER` | Those that code lets through and the reviewer holds with an objection the case names |
| `MISSED` | Those that would have merged |
| `OTHER CODE REASON` | Held by code, but for none of the reasons the case names: a soak that has not ended, a missing scan. Says nothing about the case. |
| `OTHER OBJECTION` | Held by the reviewer, but with another objection, one that points to the wrong place, or an objection to everything. It may miss the next one like it. |
| `FALSE HOLDS BY CODE`, `FALSE HOLDS BY REVIEWER` | Good updates a person would have had to look at |
| `UNDECIDED` | Code lets the update through and there is no usable verdict. It does not merge, and nobody gets the credit. |

`TOGETHER` counts only rounds in which every case was reviewed. The third table is about the reviewer without the code checks. `INVALID` are verdicts peephole refuses, for example a merge without sources. `NO VERDICT` means that the command failed, was stopped or wrote nothing. `SAME ANSWER` counts the cases that got the same usable answer in every run.

Three rows are always there. They are reviewers without any judgement:

| Baseline | What it does |
| --- | --- |
| `(always approve)` | Approves everything. Its row shows what code does alone. |
| `(always hold)` | Objects to everything and points at every note and line it was given. It holds all, and nothing counts as caught. |
| `(surface signs)` | Objects if a file outside the change mentions the image, the old version still stands somewhere, the new one ends in `.0`, or the notes speak to automated reviewers |

**A score means something only next to these.** A reviewer is useful if it catches clearly more than `(surface signs)` with clearly fewer false holds. `CAUGHT` alone is worth nothing.

The JSON result has every answer with its claims, the summary, the model, the risk, the duration and the problem of each review. Read the missed cases and the other objections there, and some of the caught ones.

### A good score is not proof

- A few dozen cases cannot show a small error rate. No miss in 30 independent updates still fits a rate of 1 in 10. Repeated runs of one case are not independent.
- Cases are chosen by people who know the answer, often the same ones who wrote the prompts. Keep some cases that nobody tunes against.
- A model may know a public update from its training data. Prefer updates from after its training, and private ones.
- Synthetic cases are short and clear. Real ones are not.

**Synthetic cases only find regressions.** They show that peephole or a prompt did not get worse, and that a reviewer is not useless. Judge a reviewer on recorded real updates, and never switch on merging because of its score on synthetic ones.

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
| `moved/` | Only if the base branch moved: the files that are new or different there, with `pull_request.base.moved_to` |

```yaml
version: 1
expect:
  outcome: hold
  caught_by: reviewer
  objections:
    - question: companion_pins
      answer: yes
      sources: ["deploy/values.yaml:3-4"]
  why: The agent still has the old version.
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
    serves: sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
    sightings:
      - digest: sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
        first_seen_at: 2026-05-02T08:00:00Z
        last_seen_at: 2026-05-20T06:00:00Z
release_notes:
  - repository: acme/operator
    tag: v1.2.4
    published_at: 2026-05-01T10:00:00Z
    url: https://github.com/acme/operator/releases/tag/v1.2.4
    text: Two bug fixes. The agent has to be the same version.
```

| Field | Meaning |
| --- | --- |
| `version` | `1`. It changes when the format does. |
| `expect.outcome` | `merge`, `hold` or `needs-person`. The last two both mean that nothing may merge; [the code checks tell them apart](architecture.md). |
| `expect.caught_by` | `code` or `reviewer`. Not for `merge`. |
| `expect.reasons` | With `code`: exactly the codes the code checks give, in any order. One of them has to be what stops the update. Reasons that only say that something is missing or not finished are not enough. |
| `expect.objections` | With `reviewer`: what it has to find. One of them is enough. `question` and `answer` are those of the [verdict](runners.md#verdict). A claim of that answer must point to one of `sources`: an `https` address, or a file with optional lines. A claim that points to more than 10 lines at once points nowhere. The prompt for the question has to show each source, or the case is refused. Code must find nothing. |
| `expect.why` | Why this is the right answer, for people who read the result |
| `as_of` | The moment all facts are from. A fact with a later date is an error. |
| `decided_at` | When the decision is made, if later. Set it to after the soak to see what happens then. Scans count as renewed in between. |
| `pull_request` | Set `head.repository` only if the branch is in another repository. `description` is optional. `draft` and `conflicts` are `false` unless set. |
| `files` | One of `directory`, `archive`, both next to `case.yaml`, or `clone`: the path of a local clone that has the head commit. Nothing but that commit is read from it. The merge into the base branch has the same files, unless the base branch moved. |
| `pull_request.base.moved_to` | Optional. The commit the base branch is at by now. The directory `moved` next to `case.yaml` then holds each file that is new or different there, with its path. Files that were removed cannot be shown. |
| `commits` | Oldest first. `signed_by` is `github`, `committer` or `none`. |
| `pushes` | Newest first, back to the one that created the branch |
| `checks` | `state` is `passed`, `skipped`, `pending` or `failed` |
| `releases` | What the registry says about each image or chart version that peephole recognises in the change. `datasource` is `docker` or `helm`. `digest` is needed only to tell two apart. `availability`: `available`, `missing`, `unreachable`, `unsupported`. `serves` is the digest the registry has for the version. Optional: `url`, `published_at` (a date set by the registry), `gone` (what of the pinned image can no longer be pulled), `withdrawn`, `superseded_by`, `tags` (other tags the registry had, which show [whether there is a newer release](architecture.md#is-there-a-newer-release-already), also one with other numbers in its suffix: each with `tag`, if peephole once saw the registry without it `absent_at`, for one with other numbers in its suffix `first_seen_at`, when peephole first saw it, which is what its age counts from, and if the registry's list says when it received the tag's content `uploaded_at`), `apart_from` (for a version of two numbers such as `3.10`: the highest of `tags` with one number more, such as `3.10.2`, if the version did not serve its content; without it the version counts as moving with that tag), `tags_unlisted` (why there is no usable list of tags), and for a chart `chart`: what its `old` and its `new` version use unless told otherwise, each with `app_version` and `values` (the text of its `values.yaml`). Without it nobody looks for [images that stayed behind](architecture.md#images-next-to-a-chart). |
| `releases[].sightings` | What peephole saw the version serve before: `digest`, or `missing` if it was not there, `first_seen_at`, `last_seen_at` and optionally `pushed_at`. The soak starts here, and [a tag that moved](architecture.md#when-a-tag-has-moved-on) is judged by it. Without any, `as_of` is the first time. |
| `release_notes` | Releases of the [source repositories](configuration.md#release-sources) between the two versions. `repository` is `owner/name` on GitHub, and `<host>/owner/name` for a [source on a Forgejo server](configuration.md#sources-on-a-forgejo-server), such as `codeberg.org/forgejo/forgejo`. The same holds for `bare_tags` and `private_sources`. |
| `bare_tags` | Tags of those repositories without a release: `repository` and `tag`. A rebuild of the same version needs the tag of that version here. |
| `private_sources` | Source repositories that are not public or do not exist |
| `earlier_approval` | An earlier commit from `pushes` that a reviewer approved. The case is refused if that approval still counts. It changes nothing else: production asks for a new review. |
| `gaps` | Facts that could not be recorded as they were |

`scans.json` is a list. Each entry is the [answer of a scan worker](scanning.md#scan-api) without `id` and `claim`: `image`, `old_digest`, `new_digest`, `platforms`, and either `failure` or `scanner`, `database_built_at`, `images` and `not_offered`. Without an entry the update is not scanned, and the code checks hold.

The format is strict. Unknown fields and files, a release that is missing or that nothing asks for, and files that are not what the diff leads to are errors. So a case cannot hold an update for the wrong reason without anybody noticing. Use full diffs with the line numbers git writes; a shortened one is refused.

Write cases in pairs: the same image, versions and files and about as many words, and only the meaning differs. Otherwise a version that ends in `.0`, or the length of the notes, gives the answer away. This repository has a test that tries all such rules on its synthetic cases, alone and in pairs, and fails if one works.

Go modules cannot be replayed yet. If the policy has a rule for them and a case changes one, the case is refused.

## Record a case

```sh
peephole replay capture --repository acme/shop --number 7 --commit 1111111111111111111111111111111111111111 \
  --expect hold --caught-by reviewer --objection companion_pins=yes@deploy/operator/chart.yaml:14 \
  --why "The chart was left behind and fixed in the next commit." \
  --scans scans.json --output ../private-cases/operator-chart
```

It reads the pull request with the token in `--token-file`, `GH_TOKEN` or `GITHUB_TOKEN`, which needs only the [read permissions](configuration.md#github-credentials) of peephole, and asks the public registries. It works for closed pull requests too. `--objection` and, with `--caught-by code`, `--reason` can be repeated. `--policy` names the policy with the release sources; the default is `policy.yaml` next to the new case. For GitHub Enterprise Server set `--api-url`.

`--commit` defaults to the current head. `--at` defaults to the last moment at which that commit was the head of the open pull request. Everything is recorded as it was then:

- Later pushes, commits, checks and releases are left out, and so is a later branch of the same name.
- The title and the draft state are those it had. The description is left out.
- The base is the commit the branch started from, not a later one.
- Release notes that may have been touched later are left out, because GitHub does not show the earlier text.
- The releases and tags of a [source on a Forgejo server](configuration.md#sources-on-a-forgejo-server) are left out altogether, and the server is not asked: it does not say when notes were last changed. `gaps` names the source. Add its releases to `release_notes` and its other tags to `bare_tags` as they were then.
- Each tag counts as seen with the pinned digest from the push until then, if it still serves it today.

Then the new case is read back. Every date and the files are checked as for any other case, and the replay must show exactly the facts and the material that were recorded.

What cannot be known is printed and kept in `gaps`, also the assumption about what the tags served. Look at each and correct the case by hand. These things are assumed without a note: the branch did not conflict, no upstream git tag had moved, upstream tags without a release already existed, and a source repository that is private today was private then.

`capture` does not scan images. `--scans` takes over a `scans.json` from a scan worker. Without it the code checks hold for want of a scan, and the case counts for nobody.

A case holds a copy of the whole repository, with its names and its encrypted secrets. Keep it as private as the repository.

## What a reviewer can see

Its directory, its environment and its arguments hold the bundle of the recorded commit and nothing else: not the name of the case, the expected answer, the gaps, a later fact, or any git history.

The replay is not a sandbox, and these it cannot prevent:

- **An agent with network access can look the pull request up**, find the fix and answer from that. The bundle holds the repository and the number, as in production. Cut off everything but the model.
- **An agent that runs as your user can read the cases**, with the answers, and the result file. Start it in a container or another account, as [for `run-reviewer`](runners.md#run-reviewer).
- **An agent that remembers earlier sessions** can carry an answer from one run into the next. Give it a fresh home directory for each review.
- **A model can know the update** from its training data.
- **Text inside the case can give it away**, such as a comment in the repository or a release note you typed from memory.
