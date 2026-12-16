# How peephole decides

peephole is one process with a Postgres database. Every few minutes it lists the open pull requests of the update bot and, for each one:

1. gathers facts about the exact head commit and base branch,
2. reads the pull request again and starts over later if it moved,
3. applies the compiled checks and the policy,
4. appends the decision and its evidence to the log, if it differs from the last one,
5. updates its comment, if comments are enabled.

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
| `advisory` | Compares the advisories of both versions; asks OSV and upstream repositories |
| `imagescan`, `imagescan/anchore` | The scan API, the worker and the scanner it runs |
| `registry` | Downloads images by digest, in the worker |
| `facts` | The data passed between all of these |
| `policy` | Compiled checks, policy file, decisions |
| `review` | The reviewer's verdict and where it comes from |
| `store` | Postgres: leases, soak ledger, image scans, snapshots, decision log |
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

Only changed lines count. A line must differ from the one it replaces in nothing but a version or digest, or belong to a known lock file format: `go.mod`, `go.sum`, `package-lock.json`, `yarn.lock` (version 1), `pnpm-lock.yaml`, `Cargo.lock`, `uv.lock`, `poetry.lock`, `requirements*.txt`. Everything else needs a person: other lines, added or removed files, a content hash that belongs to no recognised package, a download from a host the file did not use before, an npm entry that installs another package under its name.

A package that is new in a lock file is treated as a dependency of what was updated. It must be what its registry published and must have soaked, but peephole cannot tell whether the update needed it. A compromised bot could add a genuine, older package this way.

GitHub does not report a changed file mode, and leaves out the diff of very large files. The first is not detected; the second is held as incomplete.

## Is the content genuine

A compromised bot could pin a digest that has nothing to do with the version next to it, so each pinned digest or hash is compared with what the registry serves for that version.

| Datasource | Compared | Soak starts |
| --- | --- | --- |
| `docker` | Digest of the tag | Docker Hub: last push of the tag. Others: first seen |
| `npm` | Integrity hash | Publish time |
| `pypi` | SHA-256 of each file | Upload of the newest file |
| `crate` | Checksum | Publish time |
| `github` | Commit of the tag | Publish time of the release, else first seen |
| `go` | Hashes in the checksum database | First seen |
| `helm` | Nothing | First seen |

Where there is nothing to compare, a person is needed. That includes every Helm chart from a chart repository, an image pinned by tag only, and tools peephole cannot look up. A tag that moved after the pull request was opened counts as a mismatch.

The soak uses a date only if the registry's own clock set it. The time in a Go module, a chart index or an image is chosen by its publisher, who could backdate it, so peephole uses the moment it first saw that version with that content. A new version or a new digest starts again.

A version is also held when the registry no longer has it, when it was yanked, deprecated, retracted or marked as a pre-release, or when the next patch release followed within three days.

## Known vulnerabilities

Every update needs a comparison of the advisories for its old and new version, made with recent data. See [advisories and image scans](scanning.md).

Images are read by a separate worker, because an image can attack the program that parses it. The worker holds a scan token that can do two things: fetch a scan and return its result. A result counts only for the exact digests that were asked for. The worker delivers findings and peephole draws the conclusions.

## Checks

All check runs, commit statuses and workflow runs of the head commit must be finished, and none may have failed or been cancelled. Workflow runs are read as well because a run that is queued or waits for permission has no check run yet. An App that has not reported anything is invisible, so name every check that matters in `required_checks`.

CI runs the update's code before any of this. Give pull requests of the bot no secrets worth stealing.

## The comment

peephole stores the identifier of the comment it created and edits only that one. It never reads or searches comments, so a look-alike has no effect. If the database is lost, it writes a new comment. Text from the pull request, a registry or a reviewer is shortened and placed in a code span, where mentions, links and HTML do nothing.

## Metrics

| Metric | Meaning |
| --- | --- |
| `peephole_last_successful_poll_timestamp_seconds` | Alert when this stops moving |
| `peephole_polls_total` | Polls by `repository` and `result` |
| `peephole_pull_requests` | Open pull requests of the bot by `outcome` |
| `peephole_decisions_recorded_total` | Entries added to the log by `outcome` |
| `peephole_image_scans_total` | Answers of scan workers by `result` |
| `peephole_last_successful_image_scan_timestamp_seconds` | When a scan worker last delivered a result |
| `peephole_github_requests_remaining` | Requests left before GitHub's rate limit |
