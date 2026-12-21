# 0004: The first push of a pinned digest can start its soak

- Status: Accepted
- Date: 2026-12-21

## Context

The soak of an image digest counted from the first time peephole saw the registry serve it, or from a later push date that Docker Hub reports. peephole asks about a tag only while a pull request pins it, so a pull request that was open before peephole first looked waited a full soak from that look. In shadow mode a digest update of a distroless base image was held for a week more although the bot had pinned the digest six days before peephole's first look, and the registry still served it.

A digest is a SHA-256 of the content, so nobody can write it before the content exists. GitHub records every push to a branch with its own clock, the account that pushed and the commit it pushed (the branch's activity, which peephole already reads for `foreign-push`). A commit carries an author and a committer date too, but whoever makes the commit writes them.

## Decision

The soak of a pinned digest starts at the earlier of two moments, and never before a date the registry reports: the first time peephole saw the registry serve the content, and the first push of the pull request's head commit that GitHub recorded for the account that opened the pull request.

- Only image digests are dated this way. The commit of an action, or the version of a Go module, can exist long before its release.
- The account is the one that opened the pull request. A pull request that the update bot did not open needs a person anyway (`foreign-author`), and the date only tells that person how long the content has been out.
- Only a push of exactly the head commit counts. A commit that a rebase replaced, a push by another account and a push that GitHub dates after the time of the check date nothing.
- The content must still be confirmed by the registry: without a sighting the soak has not started, whatever the push says.
- Dates written into a commit, the pull request or the release are never used.

## Options considered

### A. Count from peephole's first sighting only

Pros:
- Every start of a soak rests on an answer of the registry that peephole received itself.
- Nothing about the bot or the repository is trusted.

Cons:
- Updates that were open before peephole was installed, or before it watched a repository, wait a full soak again, although they have been out for longer.
- The reasons a person reads disagree with what the person can see, so they learn to ignore `soaking`.

### B. Count from the first push of the head commit (chosen)

Pros:
- The time comes from GitHub's clock and the content from a hash, neither from text anybody wrote.
- It reads nothing new: the push history is already part of every snapshot, and the head commit is compared, not interpreted.
- Strict where evidence is missing: no push of the head, or one by somebody else, leaves the sighting.

Cons:
- A push proves that somebody had the content, not that the registry served it publicly. An attacker who controls both the bot's account and the publisher could pin content first and publish it a soak later. A registry date (Docker Hub's push time) still delays the start; other registries report none.
- A rebase by the bot starts the date again, so a branch that is rebased often gains nothing.

### C. Count from the first commit on any branch that pins the digest

Pros:
- Also dates content that was pinned elsewhere first, or before a rebase.

Cons:
- Needs the tree of every pushed commit, which costs a request per push and cannot be replayed from a recorded case.
- Commits on other branches have no push record that peephole reads, and their dates are written by their authors.

### D. Count from the date the publisher or the registry gives the content

Pros:
- Covers updates nobody pinned before.

Cons:
- Image configurations carry a creation date their publisher writes, often 1970 for reproducible builds.
- Most registries report no time of their own.

Option B was chosen: it removes the false wait for updates that predate peephole's first look with facts that cost nothing to read and that a recorded case can replay, and it adds no date anybody writes. Its cost is that a push by the bot's own account now counts as evidence of time, which matters only together with a compromised publisher.

## Consequences

- Updates that were open when peephole started soak from the bot's push, and the comment shows both dates.
- The bot's account is part of what the soak rests on; a stolen bot token together with a compromised publisher could shorten a soak by the time between pinning and publishing.
- A rebased branch soaks from the rebase.
