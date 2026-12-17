# How peephole decides

peephole is one process with a Postgres database. Every few minutes it lists the open pull requests of the update bot and, for each one:

1. gathers facts about the exact head commit and base branch,
2. reads the pull request again and starts over later if it moved,
3. applies the compiled checks and the policy,
4. appends the decision and its evidence to the log, if it differs from the last one,
5. updates its comment, if comments are enabled.

There are three outcomes. **merge** means that nothing objects. **hold** can end by itself, for example when the soak is over. **needs-person** cannot. Both the code checks and a reviewer's verdict are required; the log and the comment also show what the code checks alone concluded. [ADR 0001](decisions/0001-two-key-approval.md) explains why.

In this version no code can merge, approve or push. Missing data is always a reason to refuse.

## Packages

| Package | Role |
| --- | --- |
| `controller` | Polls, gathers facts, records, reports |
| `github` | GitHub client and credentials |
| `change` | Reads the changed files: image and chart updates, and everything else that changed |
| `gomodule` | Works out which Go modules a change moves, and checks their hashes |
| `govulndb` | Compares known vulnerabilities of Go modules |
| `upstream` | Asks registries about an image, chart or Go module |
| `guardedhttp` | HTTPS client that refuses private addresses, for hosts named in a pull request |
| `facts` | The data passed between all of these |
| `policy` | Compiled checks, policy file, decisions |
| `review` | The reviewer's verdict and where it comes from |
| `store` | Postgres: leases, soak ledger, snapshots, decision log |
| `comment`, `safetext` | The comment, and escaping for text from strangers |

## Whose work is it

Anyone can write any name and email address into a git commit, and GitHub shows the matching account as its author. peephole therefore uses only what GitHub establishes itself, and needs all of it:

- **The author of the pull request**, by numeric account id.
- **Every push to the branch** since it was created, from the repository activity log. GitHub records the account that authenticated each push, so a push by anyone else is seen even if the commit looks like the bot's. The newest entry must be the head commit, and the log must reach back to the creation of the branch.
- **The signature of every commit.** It must be verified, and made either by GitHub for the bot's account or with a key registered to the bot's account. GitHub signs what an App commits through its API.

Signatures alone are not enough: when someone squash merges one of the bot's pull requests into another branch of the bot, GitHub signs the result with the bot as author. The activity log shows who did it.

A bot that pushes unsigned commits never qualifies. For self-hosted Renovate, run it as a GitHub App with `platformCommit` enabled.

The title and description can be edited by others. The description is kept as evidence and never used. The title can only cause a refusal, when it announces a version the diff does not contain.

## What can be approved

Two kinds of updates: **Go modules**, if a rule names them, as described in [Go modules](#go-modules), and **container images pinned by tag and digest** in files known to deploy or build something:

- Kubernetes workloads (`Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `ReplicaSet`, `ReplicationController`, `PodTemplate`, `Job`, `CronJob`), Argo CD `Application` and `ApplicationSet`, and Flux `HelmRelease`, recognised by `apiVersion` and `kind`
- `kustomization.yaml`, Helm values (`values.yaml`, `values-<name>.yaml`) and Compose files (`compose.yaml`, `docker-compose.<name>.yml`)
- `FROM` lines of Dockerfiles

This is a compiled-in list of what the checks can judge. Everything else goes to a person because no check covers it yet, not because of whose it is. peephole and its merger get no special treatment: the running version judges its own update like any other.


- **Package manifests and lock files of every other language.** They decide what is installed in ways that differ by tool and version, and a small mistake in reading them lets code through unseen. For these pull requests the log holds the files, the reasons and the bot's own description, marked as unverified. Nothing in that description influences the outcome.
- **Chart versions.** They are recognised and looked up, but a chart version has no content to compare.
- CI workflows and encrypted secrets. Well-known ones are named as such. Pipelines of a CI system peephole does not know are YAML of an unknown kind, so they go to a person too.
- Any other file or line, and added, removed, renamed or copied files.

Support for a lock file format can come back on its own, with its own threat analysis.

## What changed

Both versions of a file are read in full, at the merge base and at the head commit. An update is recorded only where an image is written as:

- one value with tag and digest, such as `image: registry.example/web:1.2.4@sha256:...`,
- `repository` or `image` with `tag` and `digest` in the same mapping, optionally with `registry`,
- `newName` or `name` with `newTag` and `digest` in the same mapping, as in kustomize,
- `FROM image:tag@sha256:...` in a Dockerfile, written literally.

Then peephole puts the recorded pins into the old text. **The result must equal the new text exactly**, character by character. If anything else differs, even a comment or a space, a person is needed. A tag and a digest count together only when they stand in the same value or the same mapping.

YAML must be valid and without anchors, aliases, merge keys and repeated keys, because there one value can have an effect in several places. A value that YAML does not read as text, such as `tag: 1.10`, is not accepted.

Each file is judged on its own. Several old versions of one new version are several updates.

The text comes from the git objects the comparison names, not from the path, because a path can be a link to another file. A link, a submodule and a changed file mode need a person.

One limit remains: peephole cannot know whether a chart uses the `digest` in its values.

## Go modules

peephole reads `go.mod` and `go.sum` with the Go project's own parser and repeats the version selection of the go command. It does not run the go command, and never runs or downloads code of the pull request or of a module. The only other input is the `go.mod` files on the public module proxy.

**Only versions may change in `go.mod`.** Everything that is not a requirement must be the same before and after: `go`, `toolchain`, `godebug`, `retract`, `tool`, `ignore` and the module name. Then peephole puts the new versions into the old text and takes out the lines of indirect requirements that are gone. The result must be the new text exactly, so a comment, a moved line or an unknown statement needs a person. A new requirement and a missing direct one do too.

**Every module that moves is an update of its own**, with its own soak, rule and vulnerability check, also if `go.mod` does not name it. peephole computes the version of every module in the graph, before and after:

1. Start with the requirements of `go.mod`, and read the `go.mod` file of each.
2. Follow their requirements further only where a module is for a Go version before 1.17, as the go command does (graph pruning).
3. Of all versions required of a module, the highest is selected.

Every `go.mod` file that is read must have the hash `go.sum` names, so the proxy cannot influence the result. `go.mod` must require at least what the others ask for, and a Go version that is new enough for all of them.

| What happens to a module | Result |
| --- | --- |
| Higher version | An update. `kinds` applies. A version without a tag, such as `v0.0.0-20260101000000-abcdefabcdef`, can contain anything and counts as `major`, before or after. |
| Lower version | A person |
| New in the graph, or its code enters the build for the first time | A person |
| Requirement gone, module still in the graph | A person: the requirement may have held its version up |
| Gone from the graph | Recorded in the log and the comment |

The graph has modules that only take part in the selection and contribute no code. The same rules apply to them, so some harmless updates go to a person.

**`go.sum`** may only have lines the go command writes, each once. A new hash must be one the new build uses, and the hash of a version cannot change. Every new hash is compared with the [checksum database](https://sum.golang.org), not only with the proxy. The answer must be in the database's signed log, signed with both keys the go command has built in, and the log must continue the one peephole saw before. peephole forgets that log when it restarts. Hashes that were there before and are no longer needed may stay or go.

**When** a version was published is known only from its publisher, because the proxy passes on the date of the commit. The soak therefore starts when peephole first saw the version, or at the publisher's date if that is later. A version that its author retracted, or replaced within 72 hours by another patch release, is held.

**Known vulnerabilities** come from the [Go vulnerability database](https://vuln.go.dev). peephole downloads its list of affected modules and searches it locally. A vulnerability holds the update if the new version has it and the old one does not. For images only critical or exploited ones do that, but this database has no severity, so each could be critical. Fixes do not make up for it. A vulnerability both versions have does not hold, because the update does not make it worse. Whether your code calls the affected function is not considered. A pull request that also changes an image has no vulnerability check, and holds.

**Private modules.** Nobody is asked about a module that

- matches `go.private_modules`,
- belongs to the owner of the repository (the second part of its path, as in `github.com/acme/lib`),
- is on a host that is an IP address, has no dot, or ends in `.internal`, `.local`, `.lan`, `.corp`, `.home`, `.intranet`, `.localdomain`, `.localhost` or `.private`,
- or is the module of the repository itself.

If one is anywhere in the graph, the pull request needs a person. peephole cannot recognise other private modules, so **list them before a rule names `go`**. Until a rule does, no service is asked about any module.

These need a person as well: `replace` and `exclude`, also if unchanged; `go.mod` for a Go version before 1.17; more than one `go.mod` in the repository; a `go.work` file; a `vendor` directory. If the proxy or a database does not answer, the pull request is held and tried again at the next poll.

peephole does not check that the result compiles. Your required checks do that.

## Is it newer

A Go module must have a higher version, in the order the go command uses. Any other update must be provably newer, or be new content under the same tag (`digest`). Versions are ordered by their numbers. If these are equal, the numbers in the suffix decide, so `-r5` to `-r4` and `-rc.2` to `-rc.1` are not updates. When the version number rises, the words of the suffix must stay the same and their numbers must not fall, except for a build revision (`-r0`, `-k3s1`) or the number of a pre-release, which may start again. What cannot be ordered needs a person: another flavour, a commit hash, build metadata after `+`, or a tag with more or fewer numbers than before, such as `1.2` to `1.2.1`.

## Is the content genuine

A compromised bot could pin a digest that has nothing to do with the tag next to it, so the digest is compared with what the registry serves for that tag. A missing digest or tag, or a registry that cannot be asked anonymously, means there is nothing to compare, and a person is needed. A tag that moved after the pull request was opened counts as a mismatch. Tags that are rebuilt more often than the soak lasts, as those of many base images are, therefore never qualify today.

The soak starts at the later of two moments: the time Docker Hub reports for the last push of the tag, and the first time peephole saw the registry serve exactly this content for this tag. Other registries report no time. For Go modules see [above](#go-modules). A version the registry does not have yet, or serves with other content, has not started to soak. New content starts again. So updates that were already open when peephole starts for the first time wait for a full soak.

A version is also held when the registry no longer has it.

## Checks

All check runs, commit statuses and workflow runs of the head commit must be finished, and none may have failed or been cancelled. Workflow runs are read as well because a run that is queued or waits for permission has no check run yet. At least one check must have passed, and at least one required check must apply to the changed files. An App that has not reported anything is invisible, so name every check that matters in `required_checks`.

CI runs the update's code before any of this. Give pull requests of the bot no secrets worth stealing.

## How long facts last

Registry answers are reused for up to 30 minutes between polls, and each one records when it was asked for. An approval expires 15 minutes after the oldest fact it rests on: the moment before the pull request was first read, the oldest registry answer or the advisory scan. One that rests on an older answer has expired from the start. Before a merge is requested, every registry must be asked again (`upstream.MergeAnswerAge`). Every approval is logged, also when nothing changed since the last one.

## The comment

peephole stores the identifier of the comment it created and edits only that one. It never reads or searches comments, so a look-alike has no effect. If the database is lost, it writes a new comment. Text from the pull request, a registry or a reviewer is shortened and placed in a code span, where mentions, links and HTML do nothing.

## Metrics

| Metric | Meaning |
| --- | --- |
| `peephole_last_successful_poll_timestamp_seconds` | Alert when this stops moving |
| `peephole_polls_total` | Polls by `repository` and `result` |
| `peephole_pull_requests` | Open pull requests of the bot by `outcome` |
| `peephole_decisions_recorded_total` | Entries added to the log by `outcome` |
| `peephole_github_requests_remaining` | Requests left before GitHub's rate limit |
