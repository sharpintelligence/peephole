# 0004: The first push of a pinned digest or of the pinned commit of an action can start its soak

- Status: Accepted
- Date: 2026-12-25

## Context

The soak of an image digest counted from the first time peephole saw the registry serve it, or from a later push date that Docker Hub reports. peephole asks about a tag only while a pull request pins it, so a pull request that was open before peephole first looked waited a full soak from that look. In shadow mode a digest update of a distroless base image was held for a week more although the bot had pinned the digest six days before peephole's first look, and the registry still served it.

The commit of an action soaked the same way: from the first time peephole saw the tag point to it, or from the date of the GitHub release if that was later. In a shadow run with a new database, two open action updates soaked again from peephole's first look, while a digest update next to them kept the soak it had from the bot's push. So after a new database or an outage every open action update started again.

A digest is a SHA-256 of the content, and the commit of an action is a hash of its files and its history, so nobody can write either before the content exists. GitHub records every push to a branch with its own clock, the account that pushed and the commit it pushed (the branch's activity, which peephole already reads for `foreign-push`). A commit carries an author and a committer date too, but whoever makes the commit writes them.

## Decision

The soak of a pinned digest, and of the commit of an action that the change itself pins, starts at the earlier of two moments, and never before a date the registry or GitHub reports for the release: the first time peephole saw the registry serve the content or the tag point to the commit, and the first push of the pull request's head commit that GitHub recorded for the account that opened the pull request.

- Two kinds of pin are dated this way: the digest of an image, and the commit of an action in a workflow that the pull request changes.
- For an action the push proves that the commit existed and that the bot named it for this version. It does not prove that the tag pointed to the commit then. The date of the GitHub release, where there is one, still delays the start, and the checks that the tag points to the commit now, that peephole never saw it on another commit and that the commit is on a branch of the action are unchanged.
- For an action the push does not count when peephole itself saw the tag without the pinned commit, gone or on another commit, at or after the push. The version was then seen not to be out after the commit was named, so the soak starts at the first sighting, as it did before this decision. A repository that was not public under its name then (private, deleted or renamed) is such an answer and is recorded as the tag gone. So is a tag that GitHub answered for and that named no commit: one on a tree or a file, or one behind too many annotated tags. A lookup that GitHub did not answer is none, because the publisher does not decide it. The tag of an image may move on to a rebuild, so for a digest such an answer changes nothing.
- The commit of an action that only another action pins in one of its own steps ([0009](0009-a-pin-inside-a-composite-action-is-an-update-of-its-own.md)) is not dated by the push. The bot never named it; peephole read it from the definition of the action around it. It soaks from the first sighting.
- The version of a Go module is not dated by the push. `go.mod` names a version and not its content, and the commit behind a version can exist long before its release.
- The account is the one that opened the pull request. A pull request that the update bot did not open needs a person anyway (`foreign-author`), and the date only tells that person how long the content has been out.
- Only a push of exactly the head commit counts. A commit that a rebase replaced, a push by another account and a push that GitHub dates after the time of the check date nothing.
- The content must still be confirmed by the registry, or by the tag in the action's repository: without a sighting the soak has not started, whatever the push says.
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
- For an action the gap is wider where the version has no GitHub release. A publisher can show a tag for a moment, remove it and set it again a soak later. This takes the publisher alone: the bot that pinned the commit in between was honest. It works only while peephole has no answer for the version between the push and the first sighting of the pinned commit, because it was not running, had a new database or polled too late. peephole then sees a tag that points to the pinned commit and a push that is old enough, and takes the time since the bot named the commit for the time the version has been out. An answer without the pinned commit at or after the push makes the push count for nothing. The commit must still be on a branch of the action, and a tag that peephole saw on another commit needs a person.
- A rebase by the bot starts the date again, so a branch that is rebased often gains nothing.

### C. Count from the first commit on any branch that pins the digest

Pros:
- Also dates content that was pinned elsewhere first, or before a rebase.

Cons:
- Needs the tree of every pushed commit, which costs a request per push and cannot be replayed from a recorded case.
- Commits on other branches have no push record that peephole reads, and their dates are written by their authors.

### D. Count from GitHub's record of the push of the tag in the action's repository

Pros:
- Dates the tag itself, with GitHub's clock: the one thing the push of the pull request cannot show for an action.
- Needs nothing from the bot's account.

Cons:
- One more request for every action update, to a repository that belongs to somebody else, and it is not established that GitHub serves the activity of a foreign repository's tags to every reader.
- Does nothing for image digests, so it could only come on top of option B.
- A tag that was deleted and set again has several records, which must be read correctly to mean anything.

### E. Count from the date the publisher or the registry gives the content

Pros:
- Covers updates nobody pinned before.

Cons:
- Image configurations carry a creation date their publisher writes, often 1970 for reproducible builds.
- Most registries report no time of their own.

Option B was chosen, for image digests and for the commits of actions that the change itself pins: it removes the false wait for updates that predate peephole's first look, and the wait after a new database, with facts that cost nothing to read and that a recorded case can replay, and it adds no date anybody writes. Its cost is that a push by the bot's own account now counts as evidence of time, which matters only together with a compromised publisher. For an action without a release that evidence is about the commit and not about the tag, and there a compromised publisher is enough: it can withdraw the tag after an honest bot pinned the commit and set it again later. This was accepted for the time in which peephole has no answer for the version between the push and its first sighting, which is the time the decision exists for: before peephole watched the repository, during an outage and after a new database. Where peephole did look and the tag was not on the pinned commit, the push is not used.

## Consequences

- Updates that were open when peephole started, or when it lost its database, soak from the bot's push, and the comment shows both dates.
- The bot's account is part of what the soak rests on; a stolen bot token together with a compromised publisher could shorten a soak by the time between pinning and publishing.
- For an action without a GitHub release, the soak can count time in which the tag did not exist or was not public, and the publisher alone can bring that about while peephole does not look. The release date, peephole's own answers for the version since the push, the check that peephole never saw the tag on another commit, and the branch check stand against that.
- An action update whose tag peephole saw gone or elsewhere since the push soaks from the first sighting, also after the tag is back. So does one whose repository peephole saw private, gone or under another name since the push.
- A rebased branch soaks from the rebase.
- A pin inside a composite action and a Go module soak again from the first sighting after a new database. That is a hold, never an approval.
