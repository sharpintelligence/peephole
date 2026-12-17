# How peephole decides

peephole is one process with a Postgres database. Every few minutes it lists the open pull requests of the update bot and, for each one:

1. gathers facts about the exact head commit and base branch,
2. reads the pull request again and starts over later if it moved,
3. applies the compiled checks and the policy,
4. appends the decision and its evidence to the log, if it differs from the last one,
5. offers the change to a reviewer, if only a verdict is missing,
6. updates its comment, if comments are enabled.

There are three outcomes. **merge** means that nothing objects. **hold** can end by itself, for example when the soak is over. **needs-person** cannot. Both the code checks and a reviewer's verdict are required; the log and the comment also show what the code checks alone concluded. ADR 0001 explains why.

In this version no code can merge, approve or push. Missing data is always a reason to refuse.

## Packages

| Package | Role |
| --- | --- |
| `controller` | Polls, gathers facts, records, reports |
| `github` | GitHub client and credentials |
| `change` | Reads the diff: package updates and lines nothing explains |
| `upstream` | Asks registries about a version |
| `guardedhttp` | HTTPS client that refuses private addresses, for hosts named in a pull request |
| `facts` | The data passed between all of these |
| `policy` | Compiled checks, policy file, decisions |
| `review` | Verdict schema, review questions, the bundle a reviewer gets |
| `material` | Collects the diff, release notes and mentions for that bundle |
| `runnerapi` | HTTP interface for runners |
| `runner` | Reference runner behind `peephole run-reviewer` |
| `replay` | Recorded updates, and the scores of reviewers and code checks on them |
| `store` | Postgres: leases, soak ledger, snapshots, decision log, runner tokens, reviews and verdicts |
| `comment`, `safetext` | The comment, and escaping for text from strangers |

## Whose work is it

Anyone can write any name and email address into a git commit, and GitHub shows the matching account as its author. peephole therefore uses only what GitHub establishes itself, and needs all of it:

- **The author of the pull request**, by numeric account id.
- **Every push to the branch** since it was created, from the repository activity log. GitHub records the account that authenticated each push, so a push by anyone else is seen even if the commit looks like the bot's. The newest entry must be the head commit, and the log must reach back to the creation of the branch.
- **The signature of every commit.** It must be verified, and made either by GitHub for the bot's account or with a key registered to the bot's account. GitHub signs what an App commits through its API.

Signatures alone are not enough: when someone squash merges one of the bot's pull requests into another branch of the bot, GitHub signs the result with the bot as author. The activity log shows who did it.

A bot that pushes unsigned commits never qualifies. For self-hosted Renovate, run it as a GitHub App with `platformCommit` enabled.

The title and description can be edited by others. The description is not used. The title can only cause a refusal, when it announces a version the diff does not contain.

## What changed

Every difference must end up in one of three places: an update that is checked under its own rule, a removed package in the log, or a line that needs a person. Nothing is dropped.

**Lock files and Go modules** are read in full at the merge base and at the head commit, and compared entry by entry: `go.mod` with `go.sum`, `package-lock.json` (lockfileVersion 3), `pnpm-lock.yaml` (9.0), `yarn.lock` (version 1), `Cargo.lock`, `uv.lock`, `poetry.lock` and `requirements*.txt`. A changed entry that peephole does not fully understand needs a person, for example one with another source, an alias, a download that belongs to another package, or an unknown field. So does an entry that changed without a new version, and an added or removed direct dependency.

Every package that moves is recorded with its own old and new version, per file. Several old versions of one new version are several updates. A downgrade always needs a person, also when it only happens because a nested copy appeared or an entry now points at an older version.

A package counts as **indirect** only if the lock file itself lists what the repository asks for and this package is not on that list, before or after. `yarn.lock`, `poetry.lock` and `requirements*.txt` do not have such a list, so everything in them counts as direct. Indirect updates need no rule for their kind, but they must be genuine and must have soaked.

**Other files** are read line by line. Each changed line must replace a line that differs in nothing but the version or digest of the same package. Entries of `package.json`, `Cargo.toml` and `pyproject.toml` are tied to the version that the nearest changed lock file installs for them. Without one, their content is unverified.

Everything else needs a person, including added, removed and renamed files.

Two limits: GitHub does not report a changed file mode, so it is not detected. A new indirect package must be what its registry published, but peephole cannot tell whether the update needed it, so a compromised bot could add a genuine, older package to a lock file. Changes to what an updated entry says about its own dependencies are not compared with the registry; the packages installed for them are.

## Is the content genuine

A compromised bot could pin a digest that has nothing to do with the version next to it, so each pinned digest or hash is compared with what the registry serves for that version.

| Datasource | Compared | Publish date used |
| --- | --- | --- |
| `docker` | Digest of the tag | Docker Hub: last push of the tag |
| `npm` | Integrity hash | Publish time |
| `pypi` | SHA-256 of each file | Upload of the newest file |
| `crate` | Checksum | Publish time |
| `github` | Commit of the tag | Only of immutable releases |
| `go` | Hashes in the checksum database | None |
| `helm` | Nothing | None |

Where there is nothing to compare, a person is needed. That includes every Helm chart from a chart repository, an image pinned by tag only, and tools peephole cannot look up. A tag that moved after the pull request was opened counts as a mismatch.

The soak starts at the later of two moments: the publish date, and the first time peephole saw the registry serve exactly this content for this version. A version the registry does not have yet, or serves with other content, has not started to soak. New content starts again. A date its publisher could choose, such as the time in a Go module, a chart index or a release that can still be changed, is logged and never used.

So updates that were already open when peephole starts for the first time wait for a full soak.

A version is also held when the registry no longer has it, when it was yanked, deprecated, retracted or marked as a pre-release, or when the next patch release followed within three days.

## Checks

All check runs, commit statuses and workflow runs of the head commit must be finished, and none may have failed or been cancelled. Workflow runs are read as well because a run that is queued or waits for permission has no check run yet. At least one check must have passed, and at least one required check must apply to the changed files. An App that has not reported anything is invisible, so name every check that matters in `required_checks`.

CI runs the update's code before any of this. Give pull requests of the bot no secrets worth stealing.

## When a reviewer is asked

A change is offered for review only if nothing but the soak and the verdict itself stands in its way. A failed or running check, a conflict, an update no rule allows or anything else on the list of reasons means that no reviewer is asked: the verdict could not change the outcome, and reviews cost time. A change that soaks is offered at once, so the verdict is usually there when the soak ends.

If something a reviewer needs can never be complete, such as release notes nobody publishes, the change goes to a person with the reason `review-impossible` instead. A hold is final, so it should come from what a reviewer found and not from what was missing.

The offer is withdrawn when another reason appears and returns when it is gone. A push, a new base branch or closing the pull request voids the review, its token and its approval. That includes a push that puts an earlier commit back. An approval that expired leads to a new review.

A hold is different: it is final for its commit. The database refuses to open a review or record an approval for a commit that a reviewer has held, and a hold is always read before any approval.

A verdict can only add a reason to refuse: `verdict-holds`, or `verdict-high-risk` when the reviewer recommends a merge and still calls the risk high, which needs a person. The approvals of a runner whose token was revoked no longer count; its holds do. [Runners](runners.md) describes the interface.

## How long facts last

Registry answers are reused for up to 30 minutes between polls, and each one records when it was given. An approval expires 15 minutes after its oldest fact, so one that rests on an older answer has expired from the start. Before a merge is requested, every registry must be asked again (`upstream.MergeAnswerAge`). Every approval is logged, also when nothing changed since the last one.

## The comment

peephole stores the identifier of the comment it created and edits only that one. It never reads or searches comments, so a look-alike has no effect. If the database is lost, it writes a new comment. Text from the pull request, a registry or a reviewer is shortened and placed in a code span, where mentions, links and HTML do nothing.

## Metrics

| Metric | Meaning |
| --- | --- |
| `peephole_last_successful_poll_timestamp_seconds` | Alert when this stops moving |
| `peephole_polls_total` | Polls by `repository` and `result` |
| `peephole_pull_requests` | Open pull requests of the bot by `outcome` |
| `peephole_decisions_recorded_total` | Entries added to the log by `outcome` |
| `peephole_verdicts_total` | Verdicts submitted by runners by `result`: `recorded` or the code of the refusal |
| `peephole_github_requests_remaining` | Requests left before GitHub's rate limit |
