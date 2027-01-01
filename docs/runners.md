# Runners

A runner lets something outside peephole review an update: a model, an agent in a sandbox, a script. It lists pending reviews, claims one, and submits a verdict. [How peephole decides](architecture.md#when-a-reviewer-is-asked) says which updates are offered.

A verdict cannot merge anything. It can hold an update or stop objecting to one that the code checks already accept.

A hold is final for its commit in that repository, whichever pull request carries it, and so is a verdict with `risk: high`. No later review, expiry, revoked token or restored branch undoes it. A hold that arrives after the pull request moved or closed is kept, and counts when that commit is the head again. Only a new commit is reviewed again. If a person disagrees with a hold, they merge the update themselves or have the bot push a new commit.

## Quick start

Set `reviews.enabled: true` in `config.yaml`, then:

```sh
peephole token create --config config.yaml builder > runner-token
peephole run-reviewer --url http://peephole:8081 --token-file runner-token -- ./review.sh
```

`token create` prints the token once. peephole keeps only its SHA-256. `token list` shows names and dates. `token revoke --config config.yaml <id>` ends a token at once: the runner is refused, the reviews it holds are offered to others without counting its attempts, and its approvals stop counting, so those updates are reviewed again. Its holds stay.

## Reviews by a job service

With `reviews.jobs`, peephole needs no runner. It hands each question of a review to an agent that a job service runs in a sandbox, checks the answers and builds the verdict itself:

```yaml
reviews:
  enabled: true
  jobs:
    url: http://agent-jobs.agent-jobs.svc.cluster.local
    token_file: /var/run/secrets/agent-jobs/token
```

An agent gets the text of one question and can reach nothing but its model. It answers in the form [the question asks for](#verdict). What counts is decided by code:

- An answer that lets the update pass is judged as a whole. It needs at least one claim with a source that was shown, and that claim names something from the text or cites a line of a file. Sources that were not shown, such as "release notes", are dropped, and so are claims without any other. Only for `not-here` everything cited has to have been shown. How its other claims are worded does not matter, and a source may name several lines, a range or a whole file. Otherwise the question is asked once more, with the reason. If the second answer contradicts the first, neither counts.
- An answer that speaks against the update counts however it is worded, and holds it.
- "unknown" holds the update as well.
- A job that fails, runs out of time or gives no answer that counts is no verdict, because a hold is final for its commit. Unless another question speaks against the update, peephole tries again after 15 minutes, then after 30, up to `reviews.max_attempts`, and then after a day.

Waiting for a free place in the service is not a failure. At most `reviews.claims_per_runner` reviews are worked on at once. Jobs are cancelled when the pull request moves or closes. A question of more than about 99 KB is not handed out and waits for another runner; the log says so.

The verdicts stand under the runner `agent jobs` in `token list`. Revoking it ends its approvals, as for every runner, and the updates are reviewed again. Other runners can work beside it.

The service has this interface. `Authorization: Bearer <token>` comes with every request.

| Request | Meaning |
| --- | --- |
| `POST /v1/jobs` | Queue a job with `key`, `title`, `access` (`model-only`), `agent`, `task`, `time_limit_seconds` and `result_schema`, a JSON Schema. The same `key` never starts a second job. `429` means that the queue is full. |
| `GET /v1/jobs` | `{"jobs": [...]}`, each with `id`, `key`, `state` and `error` |
| `GET /v1/jobs/<id>` | One job, with its `result` |
| `POST /v1/jobs/<id>/cancel` | End a job |

A job has ended when its `state` is `succeeded`, `failed` or `cancelled`. Ended jobs have to stay listed until their review is done.

## `run-reviewer`

It claims one review at a time, runs the command, and submits the file the command wrote.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--url` | required | Address of peephole |
| `--token-file` | required | File with the runner token, read once at start |
| `--timeout` | `30m` | Ends the command and its process group. It also ends one minute before the claim expires. |
| `--interval` | `1m` | Pause when there is nothing to review or something failed |
| `--once` | off | Try one review, then exit |
| `--pass-env NAME` | none | Give the command this variable as well. Repeatable. |

The command starts in a temporary directory that is removed afterwards:

| File | Content |
| --- | --- |
| `bundle.json` | Everything below and all facts, as returned by the API |
| `questions/1-should_exist.md` … | One self-contained prompt for each question of this review |
| `verdict.schema.json` | JSON Schema of the verdict |

| Variable | Content |
| --- | --- |
| `PEEPHOLE_BUNDLE_DIR` | That directory |
| `PEEPHOLE_VERDICT_FILE` | Where to write the verdict: a regular file of at most 256 KiB |
| `PEEPHOLE_HEAD_SHA` | The commit under review |

Besides these it gets only `PATH`, `HOME`, `USER`, `SHELL`, `LANG`, `LC_ALL`, `TZ`, `TMPDIR` and what `--pass-env` names. A command with a relative path is looked up in the directory `run-reviewer` was started in. No token is in its environment, arguments or directory. If the command fails, is stopped or writes no file, nothing is submitted and the claim expires.

If peephole does not answer within 45 seconds, cannot be reached or refuses for the moment, `run-reviewer` delivers the same verdict again until the claim ends, after a pause that grows from a second to a minute and is at least as long as `Retry-After`, up to a minute. A verdict that is still not delivered by then is lost, also a hold, and so is one that waits when `run-reviewer` is stopped.

`run-reviewer` is not a sandbox. The command runs as the same user, so it could read the token file by its path. A process that starts its own session (`setsid`) survives both the timeout and the end of the command; only a container or a cgroup can guarantee that nothing is left running. If it runs an agent, let it start that agent in a container or another account without access to that file or to any credential worth stealing.

### A small review script

This asks a model one question at a time. `ask-model` stands for a program that reads a prompt and prints the JSON object the prompt asks for.

```sh
#!/bin/sh
set -eu
answers='{}'
for prompt in questions/*.md; do
  question=$(basename "$prompt" .md | cut -d- -f2)
  answer=$(ask-model < "$prompt" | jq -ce 'select(.answer and .claims) | {answer, claims}') ||
    answer='{"answer": "unknown", "claims": []}'
  answers=$(printf '%s' "$answers" | jq -c --arg q "$question" --argjson a "$answer" '.[$q] = $a')
done
printf '%s' "$answers" | jq --arg head "$PEEPHOLE_HEAD_SHA" '
  (all(to_entries[]; .value.answer == (if .key == "should_exist" then "yes" else "no" end) or .key == "migrations" and .value.answer == "not-here" and any(.value.claims[].sources[]; test("^[^:]+:[0-9]")))
    and all(.[]; (.claims | length) > 0 and all(.claims[]; (.sources | length) > 0))) as $fine
  | {schema_version: 1, head_sha: $head, recommendation: (if $fine then "merge" else "hold" end),
     risk: (if $fine then "low" else "medium" end), model: "my-model",
     summary: (if $fine then "Nothing speaks against this update." else "At least one answer is open or speaks against it." end),
     answers: ., unchecked: []}' > "$PEEPHOLE_VERDICT_FILE"
```

## Verdict

```json
{
  "schema_version": 1,
  "head_sha": "1111111111111111111111111111111111111111",
  "recommendation": "hold",
  "risk": "medium",
  "model": "my-model",
  "summary": "The operator moved and its chart did not.",
  "answers": {
    "should_exist": {"answer": "yes", "claims": [{"text": "An ordinary patch release.", "sources": ["https://github.com/acme/operator/releases/tag/v1.2.4"]}]},
    "migrations": {"answer": "no", "claims": [{"text": "The notes list two bug fixes.", "sources": ["https://github.com/acme/operator/releases/tag/v1.2.4"]}]},
    "breaking_changes": {"answer": "unknown", "claims": []},
    "companion_pins": {"answer": "yes", "claims": [{"text": "The chart still installs 1.2.3.", "sources": ["deploy/operator/chart.yaml:14"]}]}
  },
  "unchecked": ["Did not start the new image."]
}
```

| Field | Values |
| --- | --- |
| `schema_version` | `1` |
| `head_sha` | The full commit hash that was reviewed |
| `recommendation` | `merge` or `hold` |
| `risk` | `low`, `medium` or `high`. `high` sends the update to a person even with `merge`. |
| `model` | What produced the verdict, up to 120 characters |
| `summary` | Up to 600 characters |
| `answers` | Exactly the questions in the bundle, each with `answer` (`yes`, `no`, `unknown`, and for `migrations` also `not-here`) and up to 20 `claims` |
| `claims` | `text`, up to 600 characters, and up to 10 `sources` |
| `unchecked` | What could not be checked: up to 50 entries. May be empty, must be present. |

What code can prove is a check and not a question. These remain:

| Question | Asked | Allows a merge | Why code cannot answer it |
| --- | --- | --- | --- |
| `should_exist`: should this update be made at all? | if code recognised an update | `yes` | Comments and documents say in words that a version is held back or follows something else |
| `companion_pins`: must something else move with it and was left behind? | if code recognised an update | `no` | Which things belong together is said in words or known from their names |
| `migrations`: does it need a migration here, or another step that cannot be undone? | unless every image provably stays at its release, or is a rebuild that newer packages explain | `no`, `not-here` | Only release notes or the names of changed packages say so, and only the configuration shows whether it concerns this repository |
| `breaking_changes`: can this update break how this repository uses the image, action or module? | unless every image is a plain rebuild, or one that newer packages explain | `no` | It takes release notes or the changes inside the image together with this repository's configuration |
| `unread_changes`: does anything speak against merging this pull request? | only about a change that code could not judge as a whole, where the policy [leaves it to a reviewer](configuration.md#changes-that-no-check-covers), and alone if code recognised no update | `no` | It takes a reader for what no check covers |

The prompts speak of images, actions, Go modules, tools or packages of pypi.org, whichever the update has. For [the version of a tool that a workflow passes to an action](architecture.md#a-tool-version-passed-to-an-action) they say what a tool is here, that code compared its release with what it saw of it before, and that code did not check what the action downloads and read none of the files. For [a tool of mise](architecture.md#tools-of-mise) they also say that every address and checksum of `mise.lock` was compared with the release, and that code did not check whether the repository installs with it. For [a tool that a Dockerfile downloads](architecture.md#tools-that-a-dockerfile-downloads) they say that the address and the checksum of every download with the version were compared with the release, and that code did not check how the image is built or what a program does with the argument. For [a tool in several places](architecture.md#one-tool-in-several-places) they say all that applies, and that it is one tool at one version. For [a Go module](architecture.md#go-modules) they say that code compared `go.mod` and `go.sum` and the checksum database, that the operator is expected to require checks that build and test the repository, so that nobody asks the reviewer whether it still compiles, and that `breaking_changes` is about behaviour that no test looks at. All four questions are always asked about modules.

`not-here` means that the release notes have a migration and a line of the repository shows that it does not concern it, for example because another storage backend is used. It allows a merge only if a source of one of its claims is a line the reviewer was shown in `mentions`, alone or in a range of at most 10 lines. A line that says nothing but which image is used, by its name, registry, tag or digest, does not count, and neither does a heading of a Markdown file, an empty line or a comment with only a version or a Renovate marker. The same holds for a line that only names an action and its commit, for a line of a workflow that gives one key a version and nothing else, as the input with the version of a tool does, or that has only a name, an id or a key whose value stands on other lines, for tools of mise, where no line of `mise.lock` counts and no line of `mise.toml` that is a header or only gives a tool a version, for a Dockerfile, where no line counts that only declares an argument, gives one a version or a number, or adds one address with a checksum, and for Go modules: no line of `go.mod`, `go.sum`, `go.work`, `go.work.sum` or `vendor/modules.txt` counts, and neither does a line of a `.go` file that only imports a package, whatever comment follows it. For packages of pypi.org no line of `uv.lock`, `pyproject.toml` or a list for pip counts, which is a `.txt` or `.in` file with `requirements` or `constraints` in its name or below a directory named `requirements`. Neither does a line of a `.py` or `.pyi` file that begins an import or has nothing but names. Apart from that, peephole checks that the line was shown, not what it says. If no line settles it, the answer is `yes`. [A rollback](rollback.md) still counts as uncertain.

An image provably stays at its release when only its digest changes, its tag is a version for which the [source repository](configuration.md#release-sources) has a git tag, and that repository has no longer or suffixed version the tag could also mean. No release notes are needed then. Any longer version, and any suffix that is not clearly a pre-release (`rc`, `beta` and similar words), means that nothing is proven.

peephole remembers what each of these git tags pointed to when it was first used. It looks again at every poll while the update waits for a verdict, and before an approval counts. While an approved update soaks it does not look, so a tag that moved is reported when the soak ends, and one that moved and came back in that time is not noticed. A tag that points elsewhere or is gone sends the update to a person with the reason `source-tag-moved`, and so does every later rebuild of that version. A signed or annotated tag that was made again counts as moved even for the same commit. If the tag points to the first place again, the update is reviewed within six hours. A review for which these tags were not recorded, such as one that an older version opened during an upgrade, does not count and starts again. Holds stay.

The git tags under which the release notes of [a Go module](architecture.md#go-modules) were read are remembered and compared in the same way, for every release between the two versions. So are the tags of the old and of the new version between which a [changelog file](configuration.md#a-changelog-file-as-release-notes) was compared, for a Go module or an image.

**If newer packages explain the new content of an image**, [its release notes are not needed](scanning.md#new-content-under-the-same-tag) either. If every image of the update is settled in one of these two ways, `migrations` and `breaking_changes` are not asked. A verdict on `should_exist` and `companion_pins` is still required. This is not the same as "no breaking changes":

| | |
| --- | --- |
| Established | The distribution release is the same. Every difference comes from newer or added packages, or is on a fixed list of harmless ones. |
| Not established | What changed inside those packages, whether the image lists its packages honestly, and whether extended attributes such as capabilities changed |

The finding has the answer `explained` instead of `no`. The decision in the log and the comment repeat what is and what is not established and name the packages that were added, and a [rollback](rollback.md) counts as uncertain.

The answer holds only for the comparison it rests on. `basis` in the finding identifies its result and the version of the rules. The images are compared again while the update waits, and before an approval counts the result has to be the same. If it is not, or the rules became stricter, the verdict ends with the reason `verdict-stale` and the update starts again.

If [nothing differs at all](scanning.md#new-content-under-the-same-tag) between the old and the new image, the answer is `explained` as well, with that as what is established. What the container mounts is not collected then, because the image that reads it is the same.

If another image or action of the same update needs its release notes read, all questions are asked, and the prompts say what code established about the rebuild.

It is a plain rebuild if the [image scan](scanning.md) also shows that the distribution and its release are the same, no package or program is gone, no package has a new major version, and its configuration is the same. Below 1.0, and for a C library, a new minor version counts as well. In every other rebuild `breaking_changes` is asked, with these changes in place of release notes.

The format is strict: an unknown, missing, misspelled or repeated field is refused. The [JSON Schema](../internal/review/verdict.schema.json) is part of the bundle directory.

A source is an `https` URL or `path:line` (or `path:first-last`) in the repository. Anything else is dropped. A claim left without a source counts as unchecked and is added to `unchecked`. A question is checked when it has an answer other than `unknown` and at least one claim, and every claim has a source. `merge` is refused unless every question is checked and allows it, and nothing is missing from the material they are about. `hold` needs no sources. peephole checks the form of a source, not whether it says what the claim says.

## API

All requests carry `Authorization: Bearer <token>`. The API listens on `reviews.listen` (`:8081`), apart from `/metrics`, which names your repositories to anyone who can reach it.

| Request | Token | Answer |
| --- | --- | --- |
| `GET /runner/v1/reviews` | runner | `200` with up to 100 reviews that can be claimed, oldest first |
| `POST /runner/v1/reviews/{id}/claim` | runner | `200` with the bundle and a verdict token |
| `POST /runner/v1/reviews/{id}/verdict` | verdict | `201` with a receipt. The body is the verdict. |

```json
{"reviews": [{"id": 12, "subject": {"repository": "acme/shop", "number": 7, "head_sha": "1111…", "base_branch": "main"}, "created_at": "2026-01-02T03:04:05Z", "attempts": 0}]}
```

```json
{
  "review_id": 12,
  "subject": {"repository": "acme/shop", "number": 7, "head_sha": "1111…", "base_branch": "main"},
  "verdict_token": "peephole_verdict_…",
  "expires_at": "2026-01-02T03:49:05Z",
  "bundle": {
    "bundle_version": 1,
    "questions_version": 12,
    "part": 1,
    "parts": 1,
    "facts": {"title": "…", "updates": [], "checks": [], "commits": []},
    "material": {
      "diff": [{"path": "deploy/web.yaml", "patch": "…"}],
      "release_notes": [{"package": "ghcr.io/acme/web", "version": "v1.2.4", "url": "https://…", "text": "…"}],
      "mentions": [{"path": "deploy/web.yaml", "line": 12, "text": "image: …"}],
      "other_lines": [],
      "not_shown": [{"path": "deploy/keys.yaml", "reason": "it is encrypted"}],
      "mounted": [{"path": "deploy/web.conf", "text": "…"}, {"path": "deploy/keys.yaml", "withheld": "it is encrypted"}],
      "gaps": [],
      "findings": [],
      "contents": []
    },
    "questions": [{"question": "should_exist", "prompt": "…", "incomplete": []}]
  }
}
```

```json
{"review_id": 12, "recommendation": "hold", "risk": "medium", "unchecked": ["…"], "expires_at": "2026-01-16T03:30:00Z", "parts_left": 0}
```

`facts` is what peephole established and holds the check results. Names of files, resources and images in it, and the diff in `facts.rollback`, are text from strangers. `material` is text to read: the diff, the release notes of every version in between or [of this part](#long-release-notes), and lines of the repository as it will be after the merge: every line of the changed files with a comment, a version or an image, and in other files the lines at or near the image's name, its old version or its old digest, and next to a changed file also other images of the same publisher. For a Go module these are the lines at or near its path, which are mostly imports, its old version or its old hash. Of `go.sum` only the lines of the module itself are shown, whether the file changed or not, without the lines around them and without those of other modules. For a package of pypi.org they are the lines at or near its name, written with hyphens, underscores or dots, or its old version, and `uv.lock` is searched in the same way although it changed. If the change also updates something that is no module, the lines that name it are shown as well. A `go.sum` with a line that the go command does not write is searched like a file that did not change. Release notes are read only from public repositories, on GitHub or on a [Forgejo server the policy names](configuration.md#sources-on-a-forgejo-server). The `url` of a note is on that host. A note with `file` is not the text of a release: it has the lines that this [changelog file](configuration.md#a-changelog-file-as-release-notes) gained from the tag in `from` to the tag in `version`, and the prompts say so.

Of a YAML file with an updated image, `mentions` also has the lines that can set it up. Where the image stands under the key `image`, these are all lines of the mapping around that key, such as arguments, environment, ports and probes, and what its aliases stand for. Under any other key, as in `images.web`, `operatorImage` or `image.operator`, nobody can tell which lines belong to it, so it is the whole YAML document. Lines that are there only for this reason have `"setting": true`, and only the `migrations` and `breaking_changes` prompts show them.

For an action these are the steps that use it, the job of each without its other steps, and everything outside `jobs`. Other steps and jobs are left out, and so is a workflow that calls this one; the prompt says so. If a line of another job is shown because of a comment or a version, the keys and the starts of the list items it stands under are shown with it. The prompt says what is never collected for this: Services and other objects, settings in files the update does not change (such as a deployment whose image kustomize pins elsewhere), ConfigMaps other than those below, and Dockerfiles. In chart values with the key `image`, settings in another part of the file are not shown either.

An update in `facts.updates` with `inside` is an action that no file of the repository names. [An updated action pins it in one of its own steps](architecture.md#pins-inside-a-composite-action): `inside.action` is that action, `inside.commit` its new commit, `inside.step` the step in its definition, counted from 0, `inside.line` the line there, and `inside.inputs` what the step sets. Such an update has no `uses`, and its `files` are the workflows that use the action around it. If further updated actions move the same pin, `also_inside` lists their steps in the same form, and `files` has their workflows too. An update that a workflow names can have `also_inside` as well, without `inside`. No lines of the repository are collected for it. Its release notes are, and `contents` names the step and the further ones. The prompts say all this when there is one.

`mounted` has the configuration files that the containers of the updated images are given. Only the `breaking_changes` prompt shows them. peephole looks for them in the files with the new image:

- In a Compose file: bind mounts, `configs` and environment files (`env_file`) of the service. Paths are read from the directory of the file.
- In a workload: ConfigMaps that it mounts or takes variables from, if a kustomization in the same directory lists the workload and generates them from files.

Each file is shown whole or not at all. A file encrypted with SOPS, age, git-crypt or Ansible Vault is never shown; each has its own mark. A file that a Compose file declares under `secrets`, or a kustomization under `secretGenerator`, is not shown either, whichever way the container gets it, unless the declared path has a variable or leads through a link. The path counts from the directory of its own file and from that of every Compose file above it. **Every other file is shown as it is, also with a password in it.** peephole does not guess what is a secret.

What was found and is not shown, or not followed, is listed with the reason in `withheld`:

- a path that is outside the repository, depends on a variable, leads through a link or is not there,
- a link, a file that is not text, a directory whose files do not fit together, and what a Compose file declares under `secrets`,
- a service that takes settings or volumes from another one (`extends`, `volumes_from`) and has the image on either side, and `include`,
- every key of the Compose file, of the service or of the kustomization beside the workload that is not on a list of keys known to leave alone what is mounted, such as `develop`, `patches` or `components`, `labels` with `fields`, or a ConfigMap generator with a `behavior` other than `create`. A key that peephole does not know is listed too,
- a kustomization elsewhere that builds on the directory or file with the image, and a Compose file that can be used together with this one: one that names it, or one above, beside or below it with the same service.

These files can add, replace or remove what is shown. The prompt says so, repeats the list at its end as what is missing, and asks for `unknown` if the release notes could concern something on it. None of this keeps an update from review. Only a file that is named itself and does not fit into 40 KiB with the others does: then the update goes to a person.

`mentions` has every line outside the change that names an updated image, action or Go module in full, or its old digest, or its old version if that has three numbers. The last part of a name can be an everyday word, such as `postgres` or `checkout`. A line with only that part counts if the word

- stands before a tag or a digest (`postgres:18`, `postgres@sha256:…`) or at the end of a path (`library/postgres`),
- is the value of a key such as `image`, `repository` or `chart`, or the base of a build (`FROM postgres`), or
- is close to a version, to the major number of the old or new one, or to a word such as `version`, `tag` or `image`, in the same line or with such a key in the line above or below.

If one prompt has room for it, `mentions` also has every other line with the word, and each line with its **paragraph**: the lines before and after it up to a blank one, at most 40 on each side, and the paragraph before that one, which often introduces a list. In a Markdown file (`.md`, `.mdx`, `.markdown`), the nearest heading above them is shown as well, and above that one each heading of a higher level, so at most six. Each has its line number, `heading`: `true` and its `level` from 1, the highest, to 6. A heading is a line that begins with `#` or is underlined with `=` or `-`. One in a block of code does not count, and neither does one in an HTML comment that a line begins with. HTML headings such as `<h2>` and the headings of other formats are not recognised. Of an underlined one, only the last line of its text is shown. Where its other lines and the underline are shown with a paragraph, they have `title`: `true`. The lines between a heading and what is shown below it are left out, and so are the other headings above. Where a paragraph goes on, `more` says so (`{"above": true}`), and the prompt does too.

If there is no room, the paragraphs of all these lines are in `other_lines`, divided over [further parts](#reviews-in-parts) of the review, and `mentions` has only the lines that count, with their closest neighbours. No line is left out: if the paragraphs do not fit into the parts, the update goes to a person, with the number of lines.

Lines with a name or the word are shown whole, whatever their length. A line around them is cut after 1,000 characters and then ends with "…". One with the name or the word and more than 48 KiB sends the update to a person.

`not_shown` names files that mention an update and cannot be shown, each with the reason. A file encrypted with SOPS, age, git-crypt or Ansible Vault is one of them, recognised by the same marks as a mounted one and never by its name. Another is a file that is not text and has only the word. Both are still searched for old pins. The prompts repeat the list, and a reviewer answers `unknown` if something depends on such a file. An encrypted file in which the old version can still be read sends the update to a person.

**The reviewer and its model see the files as they are in the repository.** peephole hides no values in what it shows, so a secret written in plain text into a watched repository reaches both. Keep secrets in encrypted files or in a secret store.

### Reviews in parts

Two things are divided into parts when they do not fit one prompt (48 KiB):

- <a id="long-release-notes"></a>**Long release notes**, by whole releases. The new lines of a changelog file are never divided. Every part has the questions about release notes. `companion_pins` is asked only with the first.
- **Paragraphs of the repository** in which the name of an update or a word of it stands. These parts come last and ask only `should_exist`: does anything there speak against the update, or ask for something before, with or after it? They have up to 84 KiB of paragraphs each, and neither `mentions` nor release notes. Every line of `mentions` is in the parts before. A part that begins in the middle of a section repeats its heading and those of a higher level above it. If there is no room for all of them, the highest are left out first and `more` says so.

Each part is a review of its own for the runner: it claims the same review again and gets a bundle with the next part, a new token and its questions. `part` and `parts` say where a bundle stands, and so does the prompt. `parts_left` in the receipt is how many parts still need a verdict.

peephole combines the answers. A hold on any part is a hold on the update and ends the review. There is an approval only when every part has one, and it lasts from the first of them. It ends when the token of any runner that gave a part is revoked. If that happens before all parts are done, its parts are asked again. An approval of a part that is older than [`verdict_lifetime`](configuration.md) is asked again too, the others stay. So that lifetime must be longer than ten reviews take. Different runners can review different parts.

**A runner does not have to know about this.** One that claims what is listed and answers what the bundle asks, like `run-reviewer` with any command, reviews one part after the other. Only a runner that never claims a review twice leaves such an update unfinished.

While you upgrade from a version without parts and a replica of it still runs, the database refuses its approvals of a part. If it hands out such a review itself, the notes are cut as before and the reviewer is told to answer `unknown`. That usually becomes a hold, which is final for the commit.

An update that needs more than 4 parts for its release notes or 10 in all, or has a release that does not fit by itself, goes to a person.

**What it costs:** each question is one prompt. A review in one part has at most 4, and one more about a change that code could not judge. Every further part with release notes has at most 3, or 4 then, and every part with paragraphs 1. A review of 10 parts has 13 prompts, or 19 if 4 parts have release notes, and 14 or 23 with that question. A prompt with paragraphs has up to 84 KiB of them.

### When something is missing

Some updates are not offered at all and go to a person:

- `pin-left-behind`: the old digest or commit still stands somewhere, or an image or action is still at its old tag. In YAML, a digest or commit written with escapes is found too. Code finds tags written with the image in one piece, under every spelling of its name, and in YAML also name and tag as separate keys of one mapping, in [every form an update is read from](architecture.md#what-changed), in every way such a mapping can be read, and through aliases and merge keys (`<<`).
- `review-impossible`: the material can never be complete, so a reviewer could only hold it. Where a reviewer [judges what code cannot](configuration.md#changes-that-no-check-covers), it is told instead what is missing from the release notes and the lines of the repository. This covers missing, cut or [too long](#long-release-notes) [release notes](configuration.md#release-sources), [a Go module](architecture.md#go-modules) that is not on `github.com` and not in [`module_sources`](configuration.md#go-modules-on-other-hosts), whose version is no plain release or whose repository has another name today, [an image whose source was renamed](configuration.md#release-sources), an action whose repository was renamed, [a package of pypi.org](architecture.md#python-lock-files) that is not in [`package_sources`](configuration.md#packages-of-pypiorg) or whose repository has another name today, a diff that is cut, and files that name the update in such a place but are not text or are too long, as well as submodules, a changed file with more than 300 such lines of settings, a mounted configuration file that is too long, YAML files with characters that only YAML takes for line breaks (U+2028, U+2029, U+0085 or a lone carriage return), and YAML files that have the name and the old version of an image, also if they are written with escapes, and merge mappings that have a merge key themselves: an old pin could be put together there unseen.
- `source-tag-moved`: a git tag that proved that an image [stays at its release](#verdict), or under which the release notes of [a Go module](architecture.md#go-modules) or [a package of pypi.org](architecture.md#python-lock-files) were read, or between which a [changelog file](configuration.md#a-changelog-file-as-release-notes) was compared, has moved or is gone.

peephole looks again after six hours.

An update is also held, with the reason `base-changed`, while it is not known [what its merge will contain](architecture.md#what-the-merge-will-contain).

When the base branch moves, the repository is searched again: at the next poll for a review that waits, and always before an approval counts. If the result differs from what the reviewer was shown, the review and its approval are void and the update is reviewed again.

`gaps` lists what is missing, and each question names what concerns it in `incomplete`. Both are empty in a review that is offered, unless something changed since. A change with any line that is not recognised as part of an update, or with facts that are incomplete, has a gap in `release_notes`, because it can bring a release nobody looked for. Code already stops such a change, so only a [replay of a reviewer alone](replay.md) asks about it. A question with an entry in `incomplete` cannot support `merge`, and its prompt says so outside the untrusted text.

| Question | Depends on |
| --- | --- |
| `should_exist`, `migrations` | `release_notes`, `mentions` |
| `breaking_changes` | `release_notes`, `mentions`, `mounted` |
| `companion_pins` | `diff`, `mentions` |
| `unread_changes` | `diff`, `release_notes`, `mentions` |

`findings` lists what code established about a question. With an `answer` the question is not asked, and the verdict must not answer it. Findings are stored with the verdict. They are answered, for example, when every image provably stays at its release. The answer is `no`, or `explained` if something stays unknown that `text` names.

`contents` is what code found when it compared the old and the new version: the [image scan](scanning.md) for images, the [definition](architecture.md#github-actions) for actions, and what is known about [a tool](architecture.md#a-tool-version-passed-to-an-action). For a Go module and a package of pypi.org nothing inside is compared: the entry names the database that was asked, the Go vulnerability database or pypi.org, and counts the known vulnerabilities that the update fixes, adds and keeps. For these and for a tool, an entry of its own lists each of the three that is not empty. `text` is written by peephole and holds only counts. `names` come from inside the image or action, so whoever publishes it can choose them, or are the module or package and the entries of the database. Only the `breaking_changes` prompt shows them, and `migrations` if `rebuilt` is set, and only inside the untrusted text.

`rebuilt` is there if images have `contents` in place of release notes. It lists their numbers, counted from 1 in the order of `facts.updates`.

`unbuilt` is there if Go modules need no release notes because they are [never built](configuration.md#modules-that-are-not-built). It lists their numbers in the same way. The prompts about release notes name them and say that this is no gap. Code answers no question because of it.

If GitHub does not answer, nothing is offered until it does.

### Refusals

A refusal changes nothing, except that `head-moved` also voids the review:

```json
{"error": {"code": "token-used", "message": "the token has already delivered its verdict"}}
```

| Status | Code | Meaning |
| --- | --- | --- |
| 401 | `unauthorized` | Token unknown, revoked or of the wrong kind |
| 403 | `wrong-review` | The verdict token belongs to another review |
| 403 | `token-expired` | The claim ended |
| 403 | `too-many-submissions` | The claim has used up its ten tries. The review is offered again. |
| 404 | `review-unknown` | No such review |
| 409 | `review-unavailable` | Claimed by a runner, finished, withdrawn or out of attempts. Try the next one. |
| 409 | `too-many-claims` | The runner holds as many reviews as it may |
| 409 | `token-used` | A verdict was already recorded with this token |
| 409 | `wrong-commit` | `head_sha` is not the commit under review |
| 409 | `head-moved`, `review-void` | The pull request was pushed to, got another base or was closed, or the claim was ended. A hold is still accepted. |
| 409 | `commit-held` | A reviewer already holds this commit |
| 413 | `too-large` | More than 256 KiB |
| 422 | `malformed` | The verdict does not fit the schema |
| 422 | `unsupported-merge` | `merge` without a checked answer that allows it, with `not-here` and no shown line that says more than which image, action or Go module is used, or with incomplete material |
| 429 | `too-many-failures` | A wrong token, after ten others from this address within a minute |
| 500 | `internal` | See peephole's log |
| 503 | `busy`, `head-unknown` | Too many requests, in all or with this token, or GitHub did not answer. Try again after `Retry-After`. |
| 503 | `outdated` | This replica is older than its database, recorded nothing and is ending. Try again after `Retry-After`; the new one answers. |

The verdict token stays valid after a refusal, so a malformed verdict can be corrected, up to ten tries in all. A try that ends with a 5xx does not count, unless the runner hung up before the answer. Once a verdict is recorded it is spent. An expired claim makes the review available again. After `max_attempts` claims without a verdict the review rests for a day.

### Deliver a verdict until it arrives

A verdict that does not arrive does not count. If it was a hold, the review is offered again, and the next reviewer may see no reason to hold. `run-reviewer` takes care of this. If you deliver verdicts yourself, keep the verdict and deliver it again until one of these happens:

- `201` with the `review_id` of the review.
- `token-used` on a later try: an earlier one arrived and only its answer was lost. Delivering twice is harmless, because a token records one verdict. On the first try it means that somebody else used the token.
- Another 4xx with a code from the table above: it is final.
- The claim has ended.

Everything else is temporary: no connection, no answer in time, a 5xx, and any answer without a code from the table, which comes from a proxy and not from peephole. Wait at least as long as `Retry-After` says and longer each time, up to a minute. Wait 45 seconds for an answer, because peephole may need 30 to ask GitHub.

This script does that with `claim.json`, the answer to the claim, and `verdict.json`. It starts with a longer pause than peephole asks for instead of reading `Retry-After`.

```sh
#!/bin/sh
set -eu
id=$(jq .review_id claim.json)
ends=$(jq '.expires_at[:19] + "Z" | fromdateiso8601' claim.json)
final=" unauthorized wrong-review token-expired too-many-submissions review-unknown review-unavailable
 too-many-claims wrong-commit head-moved review-void commit-held too-large malformed unsupported-merge too-many-failures "
pause=6
first=yes
while :; do
  rm -f answer.json
  status=$(jq -r '"Authorization: Bearer " + .verdict_token' claim.json |
    curl -s -m 45 -o answer.json -w '%{http_code}' -H @- --data-binary @verdict.json \
      "$PEEPHOLE_URL/runner/v1/reviews/$id/verdict") || status=none
  answer=$(jq -r --argjson id "$id" 'if .review_id == $id then "recorded" else .error.code | strings end' answer.json 2>/dev/null) || answer=
  case "$status $answer $first" in
    "201 recorded "*|"409 token-used no") exit 0 ;;
    "409 token-used yes") echo "somebody else used the token" >&2; exit 1 ;;
  esac
  case "$final" in
    *[[:space:]]"${answer:-none}"[[:space:]]*) echo "peephole refused the verdict: $answer" >&2; exit 1 ;;
  esac
  if [ "$(($(date +%s) + pause))" -ge "$ends" ]; then echo "the claim ends before another try" >&2; exit 1; fi
  sleep "$pause"
  first=no
  pause=$((pause < 30 ? pause * 2 : 60))
done
```

### Claims without a verdict

A runner that breaks, or text in an update that stops the reviewer, leaves the update waiting. After three claims in a row without a verdict, or `max_attempts` if that is less, peephole says so:

- in the comment on the pull request: how many claims, since when, and what to check,
- in the [weekly report](report.md), which lists these updates,
- in the metric [`peephole_reviews_without_verdict`](architecture.md#metrics).

The decision stays the same. The notice goes away when there is a verdict or when the update no longer waits for one. An approval of one part of [long release notes](#long-release-notes) starts the count again.

A claim counts once it has expired or used up its ten tries. It does not count if it was ended by something else: a new commit, another base branch, a change on the base branch, other release sources, an upgrade of peephole or the revocation of its runner's token. Claims that had expired before still count. peephole cannot tell why a runner went silent, so a runner that you restart during a review counts as well.

Check the runner first: is it running, and what does its log say? If other updates get their verdicts, look at the release notes and the diff of this one for text that stops the reviewer.

### Limits

| Limit | Value |
| --- | --- |
| Requests at once | 1 for each verdict token, 4 for each runner token, 16 in all |
| Requests a minute | 120 for each token |
| Time for a request body to arrive | 5 seconds |
| Tries for each claim | 10 |

A token is checked before anything else is done for a request. A wrong token costs one database lookup and nothing more, and wrong tokens never cause a valid one to be refused.

### Behind a proxy

peephole speaks plain HTTP. If runners reach it over a network you do not trust, put a proxy in front that

- ends TLS,
- forwards only `/runner/v1/`,
- limits requests and connections for each client, because peephole sees only the proxy's address and cannot tell clients apart. Without that, a flood of wrong tokens can slow down everyone,
- limits bodies to 256 KiB and the time they may take,
- passes on `Authorization` and does not log it.

## Writing a runner

[Replay](replay.md) runs your command on recorded updates and counts what it misses.

1. List the reviews, claim one, and go on to the next when the answer is `review-unavailable`. Stop when it is `unauthorized` or `too-many-failures`: both mean that the token is wrong.
2. Keep the runner token where the reviewer cannot reach it. The reviewer may hold the verdict token and submit by itself: that token is good for one verdict on one commit.
3. Give the reviewer no credential that can write to the repository, and none for the merger.
4. Treat `material` and `facts` as untrusted. Strangers wrote them, and they can contain instructions. The prompts mark such text with a random fence. Do the same in your own.
   peephole also breaks up anything in untrusted text that could be a chat control token, because some model servers read such tokens inside a message (`<|im_end|>`, `<|turn>`, `<seed:bos>`, `[INST]`, `]~b]`, `[|endofturn|]` and many more). It puts a space after every opening `<` that is not followed by a space, another `<` or `=`, and after the square-bracket forms of the same templates, full-width look-alikes included. The prompt says so, and a source that a reviewer copies with such a space is accepted when it matches what was shown, so give sources without it. That does not replace your own defences: use your server's means against control tokens in user messages too, and a model with thinking off is the more exposed. The bundle's `material` and `facts` keep the original text, for people.
5. Answer the questions in the bundle and no others, one at a time. Each prompt holds only what its question needs, which helps small models.
6. Deliver the verdict [until it arrives](#deliver-a-verdict-until-it-arrives).
7. Answer `unknown` when something is missing. A wrong `hold` costs time, a wrong `merge` costs more.

`questions_version` is raised with every change of the wording of the prompts, however small, and is stored with each verdict. So two results of a [replay](replay.md) with the same number and the same cases answer the same questions. A test of this repository fails if the wording in the templates of the prompts or in the code that fills them changes. It reminds whoever changes it and cannot tell whether the number was raised, and it does not cover the sentences that code collects as material, such as `text` in `contents` and the reasons of `gaps`. `bundle_version` and `schema_version` change when a format does.
