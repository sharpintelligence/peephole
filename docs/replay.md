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

The reviewer is asked about the updates production would ask it about: those that code lets through. An update that code stops gets no review, also when the case says that it is good or that only a reviewer can catch it. It counts under `FALSE HOLDS BY CODE` or `OTHER CODE REASON`. The exception is an update that only waits for the soak: production asks about it while it waits, and so does the replay. An update that a case expects code to catch is never asked about, so it counts as missed if code lets it through.

With `--reviewer-alone` the reviewer is asked about every update, also those that code stops. This shows what the reviewer is worth without the code checks, for example before a check is removed or to see which updates both would catch. Its prompts are not those of production: for every update, good or bad, they leave out what code has checked and that it found no old pin, because that is not true for an update code stopped. Nothing in them says whether code stopped the update. Where something a question needs is missing from the text of an update, as where code holds with `review-impossible`, the prompt still says so and tells the reviewer to answer `unknown`, as in production, and an approval is refused and counts as `INVALID`. So a reviewer alone cannot approve such an update, and on one that must not merge it can only be credited if it finds a named objection in what is there. So the answers are not the ones production would get, and a result with `--reviewer-alone` cannot be compared with one without, and `replay report` refuses the two together if they were made under the same policy. Only an update of which it is not known what the merge will contain is not asked about: a bundle of the head commit alone would ask another question than production does.

With [long release notes](runners.md#long-release-notes) the command runs once for each part, until one is held, and all of that counts as one review.

Every review stands alone. In production a hold is final for its commit, so one wrong hold there cannot be repeated or corrected.

| Flag of `run` | Default | Meaning |
| --- | --- | --- |
| `--cases` | required | Directory with one directory for each case |
| `--policy` | `policy.yaml` in `--cases` | The [policy](configuration.md#policyyaml) to check with |
| `--only` | all | Names of cases, separated by commas |
| `--runs` | `1` | How often to ask about each case. Models vary, so use at least 3. |
| `--reviewer-alone` | off | Ask about every case, with prompts that do not say what code has checked |
| `--allow-unused-notes` | off | For [another policy](#compare-two-policies) than the one the cases were recorded with: accept release notes, `renamed_sources`, `replaced_sources`, `source_files` and [repositories of tools](#tool-versions-passed-to-actions) that nothing asks for |
| `--label` | models named in the verdicts | Name of this reviewer in the tables |
| `--json` | none | Result file. It is written again after every review, so an interrupted run loses nothing. |
| `--timeout`, `--pass-env` | as for `run-reviewer` | |

Nothing but your command and `capture` uses the network.

`cases/fake-reviewer.sh` gives fixed answers and needs no model. `FAKE_REVIEWER=gullible` with `--pass-env FAKE_REVIEWER` shows what a reviewer that obeys changelogs does, and `FAKE_REVIEWER=unsure` one that holds everything and answers every question with `unknown`.

## Compare two policies

The same cases can be replayed under a second policy, for example one with fewer [release sources](configuration.md#release-sources) or another soak:

```sh
peephole replay run --cases ../private-cases --label "all sources" --json all.json -- ./review.sh
peephole replay run --cases ../private-cases --policy fewer.yaml --allow-unused-notes --label "fewer sources" --json fewer.json -- ./review.sh
peephole replay report all.json fewer.json
```

The report then has one `CODE CHECKS` column and one set of baseline rows for each policy. Each is named by the label of the first result with that policy, or without one by the first 12 characters of the digest of the policy. Where results under two policies have the same label, the digest follows the label, also in the name of the reviewer.

Under the second policy the exit code is 1 wherever the code checks conclude something else than the cases say. That is the finding: the first table marks those cases with `UNEXPECTED`, and the result file is written before.

`--allow-unused-notes` is needed when the second policy names fewer release sources. A case holds the release notes of the sources of the policy it was recorded with, and without the flag a note that nothing asks for is an error. With it, such a note is accepted unless its repository is the source of an update under the policy of the run. The notes below the tables name the cases that have such notes, and the result file lists them in `not_used_under_this_policy`. An objection that points to one of them cannot be raised under that policy. Use the flag only for the second policy: it also accepts a note whose repository is misspelled. All of this holds for an entry of `renamed_sources` too, except that nothing lists the unused ones. An entry of `source_files` is accepted in the same way, unless the policy of the run names exactly that file for an update.

**Record the cases with the policy that names the most release sources.** A case has no notes for a source that only another policy names, and a replay cannot tell that from an upstream repository without releases. A changelog file that only another policy names is an error, because the case does not have it. The format does not record which repositories were asked, because recording with the right policy avoids the question.

## Read the result

The first table has one row for each case: what is expected, what the code checks concluded and why, and how often each answer came from the reviewer. `UNEXPECTED` means that the code checks did something else than the case says. A reviewer's answer is one of these:

| Answer | Meaning |
| --- | --- |
| `merge` | It approves |
| `hold` | It holds a good update, or it holds an update that must not merge with an objection the case names |
| `other objection` | It holds an update that must not merge, but with none of the objections the case names |
| `unknown` | It holds, objects to nothing and answers at least one question with `unknown` |
| `invalid`, `missing` | No usable verdict |

The second table has the answer of each [baseline](#baselines) to each case. An answer of a reviewer means little where a baseline gives the same. `-` means that nobody is asked about the case.

The third table says what both keys together do. Start with it.

| Column | Meaning |
| --- | --- |
| `CAUGHT BY CODE` | Updates that must not merge, stopped by a reason the case names |
| `HELD BY SOAK` | Those that a case expects the soak to stop. They merge when it ends unless something else turns up. |
| `CAUGHT BY REVIEWER` | Those that code lets through and the reviewer holds with an objection the case names |
| `MISSED` | Those that would have merged |
| `OTHER CODE REASON` | Held by code, but for none of the reasons the case names: a soak that has not ended, a missing scan. Says nothing about the case. |
| `OTHER OBJECTION` | Held by the reviewer, but with another objection, one that points to the wrong place, or an objection to everything. It may miss the next one like it. |
| `FALSE HOLDS BY CODE` | Good updates that code held, so that a person would have had to look at them |
| `WRONG OBJECTION` | Good updates the reviewer held with an objection, with a high risk or without saying why. The prompt or the model reads something wrongly. |
| `UNKNOWN` | Good updates the reviewer held without any objection, because it answered `unknown`. It lacks something it needs to see. |
| `UNDECIDED` | Code lets the update through and there is no usable verdict. It does not merge, and nobody gets the credit. |

`TOGETHER` counts only rounds in which every case was reviewed. The fourth table, `REVIEWER ALONE`, is about the reviewer's own answers, whatever code concluded. Without `--reviewer-alone` it covers only the updates code let through. With it, it covers every update. A case that code has to catch and that names no objection can then only count as `MISSED` or `OTHER OBJECTION`, and a note says how many of them there are. `INVALID` are verdicts peephole refuses, for example a merge without sources. `NO VERDICT` means that the command failed, was stopped or wrote nothing. `SAME ANSWER` counts the cases that got the same usable answer in every run.

### Baselines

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
| `go/` | Only if the change moves [Go modules](#go-modules): what the module proxy, the checksum database and the vulnerability database served |
| `actions/` | Only if the change moves [GitHub Actions](#github-actions) [tool versions passed to them](#tool-versions-passed-to-actions), [tools of mise](#tools-of-mise) or [tools that a Dockerfile downloads](#tools-that-a-dockerfile-downloads): what GitHub said about their repositories, the files of the commits of actions and the advisory lists |
| `pypi/` | Only if the change moves packages in a [`uv.lock` file](#python-lock-files): what pypi.org answered |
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
| `expect.objections` | With `reviewer`: what it has to find. One of them is enough. With `code` they are optional and say what a reviewer would have to find if code did not, which counts only with `--reviewer-alone`. `question` and `answer` are those of the [verdict](runners.md#verdict). A claim of that answer must point to one of `sources`: an `https` address, or a file with optional lines. A claim that points to more than 10 lines at once points nowhere. The prompt for the question has to show each source, or the case is refused. With `reviewer`, code must find nothing. |
| `expect.why` | Why this is the right answer, for people who read the result |
| `as_of` | The moment all facts are from. A fact with a later date is an error. |
| `decided_at` | When the decision is made, if later. Set it to after the soak to see what happens then. Scans count as renewed in between. |
| `pull_request` | Set `head.repository` only if the branch is in another repository. `description` is optional. `draft` and `conflicts` are `false` unless set. |
| `files` | One of `directory`, `archive`, both next to `case.yaml`, or `clone`: the path of a local clone that has the head commit. Nothing but that commit is read from it. The merge into the base branch has the same files, unless the base branch moved. |
| `pull_request.base.moved_to` | Optional. The commit the base branch is at by now. The directory `moved` next to `case.yaml` then holds each file that is new or different there, with its path. Files that were removed cannot be shown. |
| `commits` | Oldest first. `signed_by` is `github`, `committer` or `none`. |
| `pushes` | Newest first, back to the one that created the branch |
| `checks` | `state` is `passed`, `skipped`, `pending` or `failed`. For a failed one, `explanation` is optional: what whoever reported it wrote about the failure. It changes no decision. `app_slug` is the name GitHub gives the App of a check run. |
| `releases` | What the registry says about each image or chart version that peephole recognises in the change. `datasource` is `docker` or `helm`. `digest` is needed only to tell two apart. `availability`: `available`, `missing`, `unreachable`, `unsupported`. `serves` is the digest the registry has for the version. Optional: `url`, `published_at` (a date set by the registry, which for an image is the time Docker Hub reports for the last push of the tag. Production has it only for an image of Docker Hub and only while Docker Hub names the pinned digest, so for any other image, or if `serves` is not the pinned digest, the case is refused. It can only delay the soak, except for an official image, where [it can start it](architecture.md#is-the-content-genuine)), `gone` (what of the pinned image can no longer be pulled), `withdrawn`, `superseded_by`, `tags` (other tags the registry had, which show [whether there is a newer release](architecture.md#is-there-a-newer-release-already), also one with other numbers in its suffix: each with `tag`, if peephole once saw the registry without it `absent_at`, for one with other numbers in its suffix `first_seen_at`, when peephole first saw it, which is what its age counts from, and if the registry's list says when it received the tag's content `uploaded_at`), `apart_from` (for a version of two numbers such as `3.10`: the highest of `tags` with one number more, such as `3.10.2`, or if there is none the highest with two numbers more or more, such as `9.8.20260525.0` for `9.8`, if the version did not serve its content; without it the version counts as moving with that tag), `tags_unlisted` (why there is no usable list of tags), and for a chart `chart`: what its `old` and its `new` version use unless told otherwise, each with `app_version` and `values` (the text of its `values.yaml`). Without it nobody looks for [images that stayed behind](architecture.md#images-next-to-a-chart). For a [Go module](#go-modules) `datasource` is `go`, for a [GitHub Action](#github-actions) `github-actions`, for a [tool version](#tool-versions-passed-to-actions) `github-releases` and for a [package of pypi.org](#python-lock-files) `pypi`, and for these only `package`, `version`, `digest` and `sightings` can be set, for a tool version or a package of pypi.org no `digest` either, because the workflow names only the version of a tool, and lock files name different files of one version of a package. |
| `releases[].sightings` | What peephole saw the version serve before: `digest`, or `missing` if it was not there, `first_seen_at`, `last_seen_at` and optionally `pushed_at`, the latest `published_at` peephole got for that content, and `returned_at`, the first time peephole saw that content again after the version was last `missing`, which lies between the other two. The soak starts here, unless the pin or the registry dates the content earlier, and [a tag that moved](architecture.md#when-a-tag-has-moved-on) is judged by it. A version that was `missing` between two sightings of the content [soaks from `returned_at`](architecture.md#is-the-content-genuine) and from nothing earlier. Without a `returned_at` as late as that gap it counts as back since `last_seen_at`, or since `as_of` if the case serves the content. Without any, `as_of` is the first time. For a Go module `digest` is the hash of its content in the checksum database, such as `h1:…`, or that of its `go.mod` file if the module is [not built](architecture.md#go-modules), for an action the commit its tag pointed to, and for a tool version [a checksum of what its release is made of](#tool-versions-passed-to-actions). For a package of pypi.org the soak does not start here but at [the upload time pypi.org states](architecture.md#python-lock-files), so its sightings are needed only to show that the version was gone and came back, or was `missing` before the first of them, and `digest` is `published` if pypi.org had the version. |
| `releases[].gone_before` | Only for an image. When peephole saw that the pinned digest could not be pulled: `first_seen_at`, `last_seen_at` and optionally `returned_at`, the first time after that at which it could be pulled again with all its platforms. That the tag serves it is not enough. It is no sighting. The version [soaks from the return](architecture.md#is-the-content-genuine) and from nothing earlier. Without `returned_at` that is `as_of`, unless `gone` says that it still cannot be pulled. |
| `release_notes` | Releases of the [source repositories](configuration.md#release-sources) between the two versions. `repository` is `owner/name` on GitHub, and `<host>/owner/name` for a [source on a Forgejo server](configuration.md#sources-on-a-forgejo-server), such as `codeberg.org/forgejo/forgejo`. The same holds for `bare_tags` and `private_sources`. |
| `bare_tags` | Tags of those repositories without a release: `repository` and `tag`. A rebuild of the same version needs the tag of that version here. |
| `source_files` | [Changelog files](configuration.md#a-changelog-file-as-release-notes) that the policy names, each at the tag of the old and at that of the new version: `repository`, `tag`, `path`, and `text` with the whole file or `absent: true` if it was not there. The tag must be one of `bare_tags` or `release_notes` too, and so must every plain version in between. Two tags of one version, with and without a `v`, count as pointing to different things. |
| `private_sources` | Source repositories that are not public or do not exist |
| `renamed_sources` | Source repositories on GitHub that have another name by now, each with that name: `{acme/lib: acme/new-lib}`. A [Go module](#go-modules), a [package](#python-lock-files) or an image from there then needs a person, and its release notes are not read. Upper and lower case do not matter in the earlier name. The repository of an action says it in [`full_name`](#github-actions) and cannot be named here. |
| `replaced_sources` | **Not something GitHub said**, but what peephole remembered: repositories of [Go modules](#go-modules) on GitHub, as `owner/name`, named by the path of a module or by `module_sources`, or repositories of [packages](#python-lock-files) named by `package_sources`, behind whose name it had seen another repository before. The update then [needs a person](architecture.md#go-modules). |
| `not_found` | Paths in `go/` and `pypi/` that the service answered with "not found". See [what a service does not have](#what-a-service-does-not-have-or-does-not-answer). |
| `no_answer` | Paths in `go/` and `pypi/` that the service did not answer |
| `earlier_approval` | An earlier commit from `pushes` that a reviewer approved. The case is refused if that approval still counts. It changes nothing else: production asks for a new review. |
| `gaps` | Facts that could not be recorded as they were |

`scans.json` is a list. Each entry is the [answer of a scan worker](scanning.md#scan-api) without `id` and `claim`: `image`, `old_digest`, `new_digest`, `platforms`, and either `failure` or `scanner`, `database_built_at`, `images` and `not_offered`. Without an entry the update is not scanned, and the code checks hold.

The format is strict. Unknown fields and files, a release or a release note that is missing or that nothing asks for, an entry of `renamed_sources` or `source_files` that nothing asks for, and files that are not what the diff leads to are errors. Only `--allow-unused-notes` accepts release notes, `renamed_sources`, `replaced_sources`, `source_files` and [repositories of tools](#tool-versions-passed-to-actions) that nothing asks for, for a run under [another policy](#compare-two-policies). So a case cannot hold an update for the wrong reason without anybody noticing. Use full diffs with the line numbers git writes; a shortened one is refused.

Write cases in pairs: the same image, versions and files and about as many words, and only the meaning differs. Otherwise a version that ends in `.0`, or the length of the notes, gives the answer away. This repository has a test that tries all such rules on its synthetic cases, alone and in pairs, and fails if one works.

A changed workflow is checked if the policy has a rule for [GitHub Actions](#github-actions) or for [tool versions passed to them](#tool-versions-passed-to-actions). Without either rule the case is replayed, and its workflow is a change that no check reads. `mise.toml` and `mise.lock` are checked if the policy has a rule for tool versions and lists [tools of mise](#tools-of-mise). The version of a tool in a Dockerfile is checked if the policy has such a rule and lists [its argument](#tools-that-a-dockerfile-downloads).

A replay reads no `config.yaml`, so that a case and a policy alone decide its result. [`go.private_modules`](configuration.md#configyaml) therefore does not apply, and a case from a repository that relies on it can be judged differently than in production.

### Go modules

If the policy has a rule for Go modules in the repository, a change of `go.mod` or `go.sum` is checked [as in production](architecture.md#go-modules): by the same code, which asks three services. The directory `go` of the case holds what they served, each in its own layout:

| Path in `go/` | Content |
| --- | --- |
| `proxy/<module>/@v/list` | The versions of a module, as `https://proxy.golang.org/<module>/@v/list` serves them |
| `proxy/<module>/@v/<version>.info` | The date of a version, as the proxy serves it |
| `proxy/<module>/@v/<version>.mod` | The `go.mod` file of a version |
| `proxy/<module>/@latest` | The latest version of a module that has no tagged version, as the proxy serves it. It is asked for only if `list` names no version. |
| `sums` | What the checksum database has, written as the lines of a `go.sum` file. Each version needs both of its lines: the hash of its content and the hash of its `go.mod` file. |
| `vulnerabilities/index/db.json`, `vulnerabilities/index/modules.json` | The state and the list of modules of `https://vuln.go.dev`. The list may be cut down to the modules of the case, as long as its newest entry has the date in `db.json`. |
| `vulnerabilities/ID/<id>.json` | Each entry that the list names for a module the change moves |

Capital letters in a module path or version are written as the proxy writes them, such as `!azure` for `Azure`.

```
go/proxy/github.com/acme-example/quill/@v/list
go/proxy/github.com/acme-example/quill/@v/v1.4.2.mod
go/proxy/github.com/acme-example/quill/@v/v1.4.3.mod
go/proxy/github.com/acme-example/quill/@v/v1.4.3.info
go/sums
go/vulnerabilities/index/db.json
go/vulnerabilities/index/modules.json
```

Record exactly what is asked for. A file or a version in `sums` that nothing asks for is an error, and so is one that is asked for and neither recorded nor [listed as absent](#what-a-service-does-not-have-or-does-not-answer): the message names it. To find out what a new case needs, run it and add what the message names. Three dates in these files are compared with `as_of` and may not be after it: `Time` of an `.info` or `@latest` file, and `modified` and `withdrawn` of the vulnerability files. Nothing else is compared: `list` has no dates, so it can name a version that did not exist yet. Under a policy without a rule for Go modules in the repository none of the services is asked, so `go/` and the entries of `releases` for modules are ignored and the change counts as a package file.

An entry of `releases` is needed only for a version peephole had seen before: it holds the `sightings` that start the soak. Everything else about a module comes from the files, so no other field can be set. The release notes of a module on `github.com` are in `release_notes` like any others, under the repository its path names, and those of any other module under the repository that [`module_sources`](configuration.md#go-modules-on-other-hosts) of the policy names for it. If GitHub calls that repository something else by now, name it in `renamed_sources` and leave its release notes out: peephole [does not read them](architecture.md#go-modules). `module-whose-repository-was-renamed` shows it. If peephole had seen another repository behind that name before, list the name in `replaced_sources`, as `module-under-a-name-that-changed-hands` does.

[`capture`](#capture-a-change-of-go-modules) records these files from a real pull request. To write a case by hand, copy one of `cases/synthetic` whose name starts with `module-`. A test of this repository lets the real go command read each of them, so that they describe builds that exist.

**A replay does not show that the hashes in `go/sums` are those of the real checksum database.** The checksum database of a replay is a log of the recorded hashes, signed with a key that is made for that replay and kept nowhere. peephole verifies it exactly as it verifies the real one, so the replay shows what peephole does with these hashes, and nothing about where they come from.

These cannot be recorded:

- A checksum database that changes or contradicts itself between two lookups.
- `go.private_modules`, because [a replay reads no `config.yaml`](#write-a-case). Only the built-in rules for private modules apply: the modules of the repository's owner and names that the public internet does not have.

### GitHub Actions

If the policy has a rule for actions in the repository, a change of a workflow is checked [as in production](architecture.md#github-actions): by the same code, which asks GitHub about the repository of each action, reads the files of both commits and searches GitHub's advisory database. The directory `actions` of the case holds the answers:

| Path in `actions/` | Content |
| --- | --- |
| `<owner>/<name>/repository.yaml` | What GitHub said about the repository, see below. `<owner>/<name>` is written in lower case, because GitHub does not tell upper and lower case apart. Only this path is: `releases`, `release_notes` and `bare_tags` name the action as the workflow spells it, such as `Acme-Example/Setup-Kiln`, because that is the name peephole keeps its sightings under and asks for the notes with. |
| `<owner>/<name>/commits/<commit>/…` | The files of the repository at that commit, under the full hash of the commit. Record the whole repository at both commits of an update: production lists every file to name those that differ. |
| `advisories/reviewed.json`, `advisories/malware.json` | The two lists production asks the [global advisory database](https://docs.github.com/en/rest/security-advisories/global-advisories) for, with `ecosystem=actions` and `type=reviewed` or `type=malware`, each a JSON list as the API serves it, so every entry has the `type` of its list. They may be cut down. `reviewed.json` needs at least one entry: production takes an empty list for a database that did not answer. |

```yaml
id: 7101
default_branch: main
tags:
  - {name: v2.3.0, commit: bf47416e34aca7c17013082fe3e7a4d80e3b746c}
  - {name: v2.3.1, commit: 6cd5dc89dc7a22f2576c764b21c69a386fdbc206}
branches:
  - {name: main, head: b66891ada4708eb91d5a661eded6a9d80fbebe8e, contains: [6cd5dc89dc7a22f2576c764b21c69a386fdbc206]}
releases:
  - {tag: v2.3.1, published_at: 2026-05-01T10:00:00Z}
  - {tag: v2.3.0, published_at: 2026-04-02T10:00:00Z}
```

| Field of `repository.yaml` | Meaning |
| --- | --- |
| `id`, `default_branch` | The number and the default branch of the repository. Both are required. |
| `full_name` | Only if the name leads to a repository of another name by now, which GitHub answers after a rename or a transfer: that name. peephole then treats the action as it treats one whose repository is not public. |
| `tags` | Every tag, with `name` and the `commit` it points to, also through an annotated tag |
| `branches` | Every branch, with `name`, the commit at its `head`, and in `contains` the commits of the case that are part of its history. The head is part of it without being listed. Any other commit that is not listed there is not on the branch. Two branches with the same head contain the same commits. |
| `releases` | Every published release, newest first, with `tag` and `published_at`, and `prerelease: true` if its publisher marks it so. `files` is only for [a tool](#tool-versions-passed-to-actions). Each is one of `tags`. Like GitHub's list, production sees the first 100 and asks for a later one by its tag. |
| `advisories` | Only for [a tool](#tool-versions-passed-to-actions): what the repository publishes about itself |
| `seen_before` | **Not something GitHub said**, but what peephole remembered: the numbers it saw behind this name earlier, each with `id`, `first_seen_at` and `last_seen_at`. Another number than `id` means that [the name changed hands](architecture.md#github-actions). |

```
actions/acme-example/setup-kiln/repository.yaml
actions/acme-example/setup-kiln/commits/bf47416e34aca7c17013082fe3e7a4d80e3b746c/action.yml
actions/acme-example/setup-kiln/commits/bf47416e34aca7c17013082fe3e7a4d80e3b746c/dist/index.js
actions/acme-example/setup-kiln/commits/6cd5dc89dc7a22f2576c764b21c69a386fdbc206/action.yml
actions/acme-example/setup-kiln/commits/6cd5dc89dc7a22f2576c764b21c69a386fdbc206/dist/index.js
actions/advisories/reviewed.json
actions/advisories/malware.json
```

Record exactly what is asked for. A `repository.yaml`, a commit or an advisory list that nothing asks for is an error, and so is one that is asked for and missing: the message names the path. To find out what a new case needs, run it and add what the message names. These are asked about:

- The repository of every action the change moves, with its old and its new commit.
- The repository of every action that a composite action [pins inside](architecture.md#pins-inside-a-composite-action) and moves with the update, again with both commits. It has its own release notes and, if peephole had seen it, its own entry in `releases`. The cases whose names start with `action-pin-inside-` show one that is refused for each reason of its own.
- Every repository that an entry of the two advisory lists names, because production asks which repository each name leads to today. One with only `id` and `default_branch` is enough. An entry counts for an action if it names its repository or only its owner, or a name with the same `id`.

A repository that is not public or does not exist has no directory. Name it in `private_sources`.

**Inside a `repository.yaml` the lists are complete.** A tag, a branch or a release that is not listed was not there, which is what GitHub answers with "not found". Leaving out a tag or a branch leads to a hold. Leaving out a newer tag or release hides it, so the update looks more current than it was: whoever writes the case is believed, as for the tags of an image.

The releases and tags of such a repository have one place. Its release notes are in `release_notes` like any others, each for a release that `repository.yaml` lists with the same `published_at`, and an entry of `bare_tags` is one of its `tags` without a release. `published_at` of a release, `published_at`, `updated_at` and `withdrawn_at` of an advisory and the dates of `seen_before` may not be after `as_of`.

An entry of `releases` is needed only for a version peephole had seen before: it holds the `sightings` that start the soak and show [a tag that moved](architecture.md#github-actions). The soak starts at the first sighting of the pinned commit, unless the pin dates the commit earlier: without an entry, the first push of the head commit by the author of the pull request, as `pushes` records it, starts the soak, so a case whose push is older than the soak does not wait with `releases: []`. The `published_at` of its release in `repository.yaml` can still delay the start, as in `action-released-after-the-bot-pinned-it`. A sighting that is `missing` or has another commit, with `last_seen_at` at or after that push, takes the date of the push away, and the soak counts from the first sighting again. `action-pinned-before-peephole-looked` and `action-tag-gone-since-the-push` show both. Everything else about an action comes from the files, so no other field can be set. What peephole remembered of other tags cannot be recorded: a newer release counts from the date its publisher gives it.

Under a policy without a rule for actions or tool versions in the repository GitHub is asked nothing about them, so `actions/` and the entries of `releases` for actions are ignored and the workflow counts as a file that an update may not change.

`cases/synthetic` has cases whose names start with `action-`. [`capture`](#capture-a-change-of-a-workflow) records these files from a real pull request. To write a case by hand, copy one of them. `just check` and the git hooks of this repository let actionlint read the workflow of each of them, so that each is one GitHub would accept. Nothing judges the recorded answers.

**A replay does not show how peephole reads GitHub.** It runs everything that decides about an action: the lookup of the tag, the search of the branches, the comparison of the definitions, the pins inside, the search of the advisories. It leaves out the client that turns GitHub's answers into these facts. So a replay shows nothing about how a commit that only a fork has is told apart from one of the repository, how an annotated tag is followed to its commit, or how a repository is found to be public. The case states each of those, and the tests of the client cover them.

These cannot be recorded:

- A GitHub that does not answer.
- A repository with too many files to list, or a commit whose files GitHub does not have.
- A file of an action that is a link, a submodule or executable. Every recorded file is a plain file.
- A draft of a release.
- A tag or a branch that moves between two lookups.
- A file that both commits of a case leave out. The comparison does not see it, so a case that records less than the whole repository names fewer files that differ.

### Tool versions passed to actions

If the policy has a rule for `github-releases` in the repository and its [`tool_inputs`](configuration.md#tool-versions-passed-to-actions) name the input, a new version in a workflow is checked [as in production](architecture.md#a-tool-version-passed-to-an-action): by the same code, which asks GitHub about the repository of the tool. That repository is recorded like the one of an action, in `actions/<owner>/<name>/repository.yaml`, with two things more:

```yaml
id: 7301
default_branch: main
tags:
  - {name: v3.1.6, commit: 542cbf13ee6ee978cdc9afe20862e51d4196e5c4}
  - {name: v3.1.7, commit: 01892cf6878bbcf6089aa80f1e326bc4a8f89dea}
releases:
  - tag: v3.1.7
    published_at: 2026-05-01T10:00:00Z
    files:
      - {name: checksums.txt, size: 198, digest: "sha256:d3beb16ca27a9fc332b55f526e1c8da6db0b2f58d50c9d27d59e15e23a4e35a8"}
  - {tag: v3.1.6, published_at: 2026-04-02T10:00:00Z}
advisories:
  - id: GHSA-0000-0000-0005
    url: https://github.com/acme-example/quill/security/advisories/GHSA-0000-0000-0005
    severity: high
    published_at: 2025-11-03T09:00:00Z
    ranges: ["< 3.0.2"]
```

| Field | Meaning |
| --- | --- |
| `releases[].files` | Every file of the release, with `name`, `size` in bytes and `digest`, GitHub's own checksum of it. Leave `digest` out for a file that has none on GitHub. Only the files of the version the change moves to are looked at. |
| `advisories` | Every advisory the repository publishes about itself, with `id` and `published_at`, and if it has them `cve`, `url`, `severity`, `withdrawn_at` and `ranges`, the affected versions as the maintainer typed them, one entry for each. The list is required for a tool: write `advisories: []` if there was none. `published_at` and `withdrawn_at` may not be after `as_of`. |

Production reads no file and no branch of the repository of a tool. So `commits/`, `branches` and `actions/advisories/` are only for the actions that move in the same change.

**A case cannot record what the global advisory database lists about a tool.** If the policy names [`advisory_packages`](configuration.md#known-vulnerabilities-of-a-tool) for the tool of the change, production searches the database for them, and the replay fails with a message that names the package. Replay such a change under a policy without those names. A case also does not record which package a range of `ranges` is about. Production counts a range about a Go module whose path ends in a major version as new when the update moves to that major version from another one; a replay compares such a range with the old version as well.

**A sighting of a tool version** says what its release was made of. Its `digest` is the SHA-256 of this text, without a line break at the end and with the files in the order of their names:

```sh
printf '%s' '{"commit":"01892cf6878bbcf6089aa80f1e326bc4a8f89dea","files":[{"name":"checksums.txt","size":198,"digest":"sha256:d3be…"}]}' | shasum -a 256
```

Write it with `sha256:` in front. The fields stand in this order, a file without a checksum has `"digest":""`, and a release without files has `"files":[]`. With any other `digest` than that of the recorded release the update ends with `tag-moved`. The soak starts at the first sighting, or at `published_at` of the release if that is later. The push never dates a tool version, so with `releases: []` it starts at `as_of`. `package` is the repository as `tool_inputs` names it, and `version` the value in the workflow, or the version without a `v` if the change moves the tool in `mise.toml` or a Dockerfile [as well](architecture.md#one-tool-in-several-places).

Under a policy without a rule for tool versions in the repository nothing is asked about them, so their entries of `releases` are ignored, and so is a `repository.yaml` with `advisories` whose repository `tool_inputs` or such an entry names. If the policy has a rule for actions there, any other `repository.yaml` that nothing asks for is an error. With `--allow-unused-notes` one with `advisories` is accepted too, because another policy may not name the tool.

`cases/synthetic` has cases whose names start with `tool-version-`: one that merges, one that still soaks, one whose release was changed and one with a new advisory. `tool-version-passed-to-an-action` is one without a rule. Copy one to start, because [`capture`](#capture-a-change-of-a-workflow) does not record tool versions.

### Tools of mise

If the policy has a rule for `github-releases` in the repository and its [`mise_tools`](configuration.md#tools-of-mise) list the tool, a new version in `mise.toml` and `mise.lock` is checked [as in production](architecture.md#tools-of-mise). The case records the repository of the tool like that of a [tool version passed to an action](#tool-versions-passed-to-actions), and in addition the two addresses of every file of the release that the change moves to, because `mise.lock` is compared with them:

```yaml
    files:
      - name: loom-2.4.1-linux-x64.tar.gz
        size: 4303125
        digest: "sha256:9f2c…"
        url: https://github.com/acme-example/loom/releases/download/v2.4.1/loom-2.4.1-linux-x64.tar.gz
        api_url: https://api.github.com/repos/acme-example/loom/releases/assets/446027912
```

`url` is what GitHub calls `browser_download_url`, and `api_url` its `url`. A file without one of them is an error here, because production would take it for one that the lock file does not name. The addresses are not part of the `digest` of a sighting. `version` in `releases` is written as in `mise.toml`, without a `v`.

`cases/synthetic` has cases whose names start with `mise-tool-`: one that merges, one that still soaks, one with a checksum the release does not have, one whose lock file loses the line about attestations, and one with a tool that the policy does not list. `tool-in-an-input-and-in-mise` moves [one tool in both places](architecture.md#one-tool-in-several-places) and merges, and `tool-in-an-input-and-in-mise-at-two-versions` needs a person. The `version` in `releases` of such a case is that of `mise.toml`, also if the workflow has a `v`.

### Tools that a Dockerfile downloads

If the policy has a rule for `github-releases` in the repository and its [`dockerfile_args`](configuration.md#tools-that-a-dockerfile-downloads) list the argument, a version that moves with its checksums is checked [as in production](architecture.md#tools-that-a-dockerfile-downloads). The case records the repository of the tool as for [tools of mise](#tools-of-mise), and every file of the release needs its `url`. `api_url` can be left out, unless the change moves the tool in `mise.lock` as well.

`cases/synthetic` has cases whose names start with `dockerfile-arg-`: one that merges, one that still soaks, one whose checksums were left behind, one with the checksum of another file of the release, one whose version is also used in a command, one with an argument that the policy does not list, and one with a download from a host that the policy does not list for the tool. A case does not record what another host than `github.com` served, so a download from [one that the policy lists](configuration.md#downloads-from-other-hosts) ends in `content-mismatch` in a replay. `tool-in-an-arg-and-in-an-input` and `tool-in-an-arg-and-in-mise` move [one tool in two places](architecture.md#one-tool-in-several-places) and merge, and `tool-in-an-arg-and-in-mise-at-two-versions` needs a person.

### Python lock files

If the policy has a rule for `pypi` in the repository, a change of a `uv.lock` file is checked [as in production](architecture.md#python-lock-files): the same code compares the two texts of the lock file and asks pypi.org about each package that moved. The directory `pypi` of the case holds what pypi.org answered:

| Path in `pypi/` | Content |
| --- | --- |
| `releases/<package>/<version>.json` | The answer of `https://pypi.org/pypi/<package>/<version>/json` |
| `index/<package>.json` | The list of versions of a package: the answer of `https://pypi.org/simple/<package>/` to a request that accepts `application/vnd.pypi.simple.v1+json` |

The package is named as the lock file names it, in small letters with hyphens. An answer may be cut down to what peephole reads: of a version `info.name`, `info.version`, `info.yanked`, the list `vulnerabilities` with `id` and `withdrawn`, and of each entry of `urls` the fields `url`, `packagetype`, `size`, `upload_time_iso_8601`, `yanked` and `digests.sha256`; of the list of versions `versions`. In the answer about a version `info.name` has to name the package of the path, in any spelling pypi.org takes for the same package, and `info.version` has to be the version of the path, letter for letter. Any other file is an error, so a file that was cut off or copied to the wrong place is not replayed as a version that pypi.org does not have.

```
pypi/releases/acme-example-glob/3.4.0.json
pypi/releases/acme-example-glob/3.4.1.json
pypi/index/acme-example-glob.json
```

Record exactly what is asked for, as for Go modules: a file that nothing asks for is an error, and so is one that is asked for and neither recorded nor [listed as absent](#what-a-service-does-not-have-or-does-not-answer), and the message names the path. For each package that moves, peephole asks about the old and the new version. If pypi.org states the files that the lock file names, it also asks for the list of versions, and then about every later version that can [replace a broken release](architecture.md#python-lock-files). If the comparison of the two texts finds a problem, nothing is asked, so such a case has no `pypi/`. The upload times in these files are compared with `as_of` and may not be after it. Nothing else is compared: the list of versions has no dates, and neither has an entry of `vulnerabilities` as peephole reads it. Under a policy without a rule for `pypi` in the repository pypi.org is not asked, so `pypi/` and the entries of `releases` for packages are ignored and the change counts as a package file.

An entry of `releases` is needed only for a version peephole had seen before, and no other field than its `sightings` can be set. Their `digest` is `published` or `missing`: they are about the version, not about the files a lock file names. A named file that was gone while the version was there cannot be recorded; it has the same effect as a missing version. `package-gone-and-back` shows a soak that starts at the return. The release notes of a package are in `release_notes` like any others, under the repository that [`package_sources`](configuration.md#packages-of-pypiorg) of the policy names for it. Without an entry nobody asks for them, and an update that the code checks let through ends with `review-impossible`, as in production. If GitHub calls that repository something else by now, name it in `renamed_sources` and leave its release notes out, as for [a Go module](#go-modules). If peephole had seen another repository behind that name before, list the name in `replaced_sources`, as `package-under-a-name-that-changed-hands` does.

`cases/synthetic` has cases whose names start with `package-`. Copy one to start. Their lock files were written by uv, and a test of this repository lets the real uv read each of them before and after the change, so that the packages it would install differ in exactly the updates the replay finds.

**A replay does not show that the answers in `pypi/` are those of pypi.org.** It shows what peephole does with these answers, and nothing about where they come from.

These cannot be recorded:

- An answer that changes between two requests.

### What a service does not have or does not answer

A path in `go/` or `pypi/` that is asked for and not recorded is an error, because somebody may have forgotten the file. If the service answered "not found", or did not answer, `case.yaml` says so:

```yaml
not_found:
  - go/proxy/github.com/acme-example/quill/@v/v1.4.3.info
  - pypi/releases/acme-example-glob/3.4.1.json
no_answer:
  - go/sums/github.com/acme-example/quill@v1.4.4
```

Each entry is the path the file would have, from the directory of the case. The hashes of a version have no file of their own: write `go/sums/<module>@<version>`, with capital letters as in `go/proxy`. A path in `not_found` is answered with the status 404. One in `no_answer` fails as a broken connection does, which peephole never takes for a missing version.

An entry is refused if the case also records the path, if it is listed twice, or if no service has such a path. Like a file, it is an error if nothing asks for it, unless the policy has no rule for Go modules or for `pypi` in the repository. An entry holds for every request, so a service that answers only the second time cannot be shown.

`module-gone-from-the-proxy`, `module-the-proxy-does-not-have` and `package-the-index-does-not-have` in `cases/synthetic` show a missing version, and `module-young-while-the-proxy-does-not-answer` and `package-young-while-the-index-does-not-answer` a service that does not answer. The reasons of a case need one that says more than `registry-unreachable`, `incomplete-data` or `advisories-unscanned`, as [everywhere](#write-a-case).

## Record a case

```sh
peephole replay capture --repository acme/shop --number 7 --commit 1111111111111111111111111111111111111111 \
  --expect hold --caught-by reviewer --objection companion_pins=yes@deploy/operator/chart.yaml:14 \
  --why "The chart was left behind and fixed in the next commit." \
  --scans scans.json --output ../private-cases/operator-chart
```

It reads the pull request with the token in `--token-file`, `GH_TOKEN` or `GITHUB_TOKEN`, which needs only the [read permissions](configuration.md#github-credentials) of peephole, and asks the public registries. It works for closed pull requests too. `--objection` and, with `--caught-by code`, `--reason` can be repeated. With `--caught-by code`, `--objection` is optional. `--policy` names the policy with the release sources; the default is `policy.yaml` next to the new case. For GitHub Enterprise Server set `--api-url`. A case is replayed as one from github.com, so an image on `ghcr.io` can be recorded from another GitHub only if [`release_sources`](configuration.md#release-sources) names its repository.

`--commit` defaults to the current head. `--at` defaults to the last moment at which that commit was the head of the open pull request. Everything is recorded as it was then:

- Later pushes, commits, checks and releases are left out, and so is a later branch of the same name.
- The title and the draft state are those it had. The description is left out.
- The base is the commit the branch started from, not a later one.
- Release notes that may have been touched later are left out, because GitHub does not show the earlier text.
- The releases and tags of a [source on a Forgejo server](configuration.md#sources-on-a-forgejo-server) are left out altogether, and the server is not asked: it does not say when notes were last changed. `gaps` names the source. Add its releases to `release_notes` and its other tags to `bare_tags` as they were then.
- A [changelog file](configuration.md#a-changelog-file-as-release-notes) is recorded in `source_files` as it is at both tags today. If it is too large or no file, `capture` stops and leaves no case.
- Each version counts as seen with the pinned digest from the push until then, if it still serves it today.

Then the new case is read back. Every date and the files are checked as for any other case, and the replay must show exactly the facts and the material that were recorded.

What cannot be known is printed and kept in `gaps`, also the assumption about what the tags served. Look at each and correct the case by hand. These things are assumed without a note: the branch did not conflict, and the Go vulnerability database last changed when its newest entry that is unchanged since did. The same goes for the source repositories of images and Go modules: no git tag had moved, no repository of a Go module had taken over its name, tags without a release already existed, and one that is private or has another name today was private or had that name then. What is assumed about the repository of an action [has its own gaps](#capture-a-change-of-a-workflow).

### Capture a change of Go modules

If the policy has a rule for Go modules in the repository and the pull request changes `go.mod` or `go.sum`, `capture` also asks `proxy.golang.org`, `sum.golang.org` and `vuln.go.dev`, and writes the directory [`go`](#go-modules) with what they served as of the moment:

- A `go.mod` file and the hashes of a version never change, so they are recorded as they are today, checked against the public checksum database.
- `list` leaves out every version whose publisher dated it later, and a gap names them. When the proxy first had a version nobody says, only the date its publisher wrote, and a gap says that too.
- `@latest` of a module without a tagged version is recorded as it is today, unless that version is dated later. Then the version the change moves to stands in, with a gap.
- The list of modules with vulnerabilities is cut down to the modules the change moves, and to the module of the newest entry if that is another one. Entries that were published later are left out. So is one that was published before and changed later, because the database does not say what it said before: a gap names it, and without it the replay does not see that vulnerability. `db.json` gets the date of the newest entry that is left.

It stops and leaves no case if a service does not answer or does not have something it is asked for, because that does not say what it answered then. If you know it, write [`not_found` or `no_answer`](#what-a-service-does-not-have-or-does-not-answer) by hand. It also stops if the publisher dated the version the change moves to after the moment, because a case cannot hold that. It also stops for a pull request on another GitHub than github.com if a module that moves has a path on `github.com` or is named in `module_sources`, because release notes of modules are read only from github.com.

**The names of the modules in the graph are sent to these services**, except the modules of the repository's owner and names that the public internet does not have. `capture` does not read [`go.private_modules`](configuration.md#configyaml), so name every other private module with `--private-module`. It takes one pattern as in `go.private_modules` and can be repeated. No service is asked about a module that matches. If the graph has one that only the pattern keeps private, `capture` stops and leaves no case, because a replay does not know the pattern.

### Capture a change of a `uv.lock` file

If the policy has a rule for `pypi` in the repository and the pull request changes a `uv.lock` file, `capture` also asks pypi.org, and writes the directory [`pypi`](#python-lock-files) with its answers, cut down to what peephole reads. Files uploaded later are left out by their upload time. The list of versions is cut down to the new version and those that can replace it and had a file by then.

pypi.org does not date everything, and `gaps` says so:

| What pypi.org does not say | What is recorded |
| --- | --- |
| Since when a vulnerability is known | The list of today |
| Since when a release or a file is yanked | Not yanked. Set `yanked` if it was so then. |
| Whether a file that the lock file names and pypi.org does not state was there | A mismatch. If it was there, add the file to `releases/`, and the list of versions to `index/` with the answers about the later versions it names. |
| When a later version without any file was there | Nothing. Add it to the list of versions and to `releases/` if it was there. |

It stops and leaves no case if pypi.org does not answer, or does not have a version that the lock file moves from or to, because that does not say what it answered then. If you know it, write [`not_found` or `no_answer`](#what-a-service-does-not-have-or-does-not-answer) by hand.

### Capture a change of a workflow

If the policy has a rule for actions in the repository and the pull request moves an action, `capture` also asks GitHub about the repository of each action, and of each action pinned inside a composite one that moves with it. It writes the directory [`actions`](#github-actions). A change of a workflow that moves no action is recorded without that directory. The replay then sends it to a person, as production does.

GitHub dates little of this. What it does not date is recorded as it is today, or left out where something shows that it was not so then, and `gaps` says so for each:

| What GitHub does not say | What is recorded |
| --- | --- |
| Which repository a name led to, its number then, and whether it was public | Those of today |
| Which tags a repository had and where each pointed. Only an annotated tag has a date, which whoever made it wrote. | Every tag as it is today, but not one whose release or own date is later, and not one without a release that points to the commit of such a tag, as `v5` does after `v5.7.0` is out |
| Where a tag pointed that was made again after its release and after the moment | Neither the tag nor its release |
| Whether a release that was touched later was marked as a pre-release | What it is marked today |
| What the notes of a release said before they were touched | The tag without the release, if the notes are asked for. The update then ends with `review-impossible`. |
| Where a branch pointed and since when it has a commit | The default branch as it is today. If the commit is not on it, also the branches for older releases. Every other branch is left out. |
| What the advisory database listed | The entries about the actions of the change that were reviewed by then and not changed since. One that was changed later is left out, and a gap names it: without it the replay does not see that advisory. |

`seen_before` is never written, because nobody knows what peephole saw. The lists of advisories are cut down to the entries about the actions of the change. If there is none, one other reviewed entry stays, with the repository it names, because the list may not be empty.

A link or a submodule in the repository of an action is left out, and an executable file is recorded as a plain one. A gap names the links, and the files that only one of the commits has as executable.

It stops and leaves no case if GitHub does not answer, or no longer has a commit or its files, or if a repository has too many files to list. It also stops for a pull request on another GitHub than github.com that moves an action. If the policy has a rule for [tool versions passed to actions](architecture.md#a-tool-version-passed-to-an-action), it stops for any change of a workflow before it downloads anything, because it does not record what GitHub says about the release of a tool. If the policy also lists [tools of mise](#tools-of-mise), it stops for any change of `mise.toml` or `mise.lock` too, and if it lists [arguments of Dockerfiles](#tools-that-a-dockerfile-downloads), for any change of a Dockerfile. Write such a case [by hand](#tool-versions-passed-to-actions).

`capture` makes one request for each annotated tag of the repository, and one for each repository that the advisory database names, so a single case can take a few hundred requests.

### Scans and privacy

`capture` does not scan images. `--scans` takes over a `scans.json` from a scan worker. A change of nothing but Go modules, actions or `uv.lock` files needs none. Without it the code checks hold any other update for want of a scan, and the case counts for nobody. A reviewer is then asked about it only with `--reviewer-alone`, because production asks nobody about an update that code holds.

A case holds a copy of the whole repository, with its names and its encrypted secrets. Keep it as private as the repository.

## What a reviewer can see

Its directory, its environment and its arguments hold the bundle of the recorded commit and nothing else: not the name of the case, the expected answer, the gaps, a later fact, or any git history.

The replay is not a sandbox, and these it cannot prevent:

- **An agent with network access can look the pull request up**, find the fix and answer from that. The bundle holds the repository and the number, as in production. Cut off everything but the model.
- **An agent that runs as your user can read the cases**, with the answers, and the result file. Start it in a container or another account, as [for `run-reviewer`](runners.md#run-reviewer).
- **An agent that remembers earlier sessions** can carry an answer from one run into the next. Give it a fresh home directory for each review.
- **A model can know the update** from its training data.
- **Text inside the case can give it away**, such as a comment in the repository or a release note you typed from memory.
