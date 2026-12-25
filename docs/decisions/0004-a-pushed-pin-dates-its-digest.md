# 0004: What can start the soak of a pinned digest

- Status: Accepted
- Date: 2026-12-25

## Context

The soak of an image digest counted from the first time peephole saw the registry serve it, or from a later push date that Docker Hub reports. peephole asks about a tag only while a pull request pins it, so a pull request that was open before peephole first looked waited a full soak from that look. In shadow mode a digest update of a distroless base image was held for a week more although the bot had pinned the digest six days before peephole's first look, and the registry still served it.

The bot's push is not the beginning either. In shadow mode a base image from the official library of Docker Hub was held although the registry had received the content of its tag five days before the bot proposed it, and still served it. A person who looks at the registry counts from that day, and peephole counted five days more.

A digest is a SHA-256 of the content, so nobody can write it before the content exists. GitHub records every push to a branch with its own clock, the account that pushed and the commit it pushed (the branch's activity, which peephole already reads for `foreign-push`). A commit carries an author and a committer date too, but whoever makes the commit writes them.

Docker Hub says for every tag which digest it has and when the tag was last pushed (`tag_last_pushed`), by its own clock. peephole already reads both, and until now the time could only delay a soak. A repository on Docker Hub can be private, and its owner can open it later. The official library (`docker.io/library`) is published by Docker Hub alone and is public. Other registries report no time for a tag: the registries of Google date the upload of content, which can be long before a tag names it, and an image configuration carries a creation date that its publisher writes.

## Decision

The soak of a pinned digest starts at the earliest of three moments, and never before a date the registry reports:

1. The first time peephole saw the registry serve the content.
2. The first push of the pull request's head commit that GitHub recorded for the account that opened the pull request.
3. For an official image of Docker Hub only: the time Docker Hub reports for the last push of the tag.

For the push of the pin:

- Only image digests are dated this way. The commit of an action, or the version of a Go module, can exist long before its release.
- The account is the one that opened the pull request. A pull request that the update bot did not open needs a person anyway (`foreign-author`), and the date only tells that person how long the content has been out.
- Only a push of exactly the head commit counts. A commit that a rebase replaced, a push by another account and a push that GitHub dates after the time of the check date nothing.

For the time of Docker Hub:

- Only an image whose name resolves to `docker.io/library/` is dated this way, by the same reading of the name that chooses the registry to ask. For every other image the time can only delay the soak, as before.
- It counts only while both answers name the pinned digest: Docker Hub's for the tag, and the registry's when it is asked for the tag. A tag that has moved on to other content loses the date, also the one peephole remembers from before, and its soak counts from the pin or the sighting.
- A new push of the tag, also with the same content, moves the date and so the start.
- There is no setting for it.

For all three:

- The content must still be confirmed by the registry: without a sighting the soak has not started, whatever the push or the date says.
- Dates written into a commit, the pull request, the release or the image are never used.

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
- Content that was out for days before the bot proposed it still waits a full soak from the push.

### C. Count from the first commit on any branch that pins the digest

Pros:
- Also dates content that was pinned elsewhere first, or before a rebase.

Cons:
- Needs the tree of every pushed commit, which costs a request per push and cannot be replayed from a recorded case.
- Commits on other branches have no push record that peephole reads, and their dates are written by their authors.

### D. Count from a date the publisher gives the content, or a registry gives its upload

Pros:
- Covers updates nobody pinned before, on more registries than Docker Hub.

Cons:
- Image configurations carry a creation date their publisher writes, often 1970 for reproducible builds.
- The registries of Google date the upload of the content. That can be long before a tag names it, so it does not say since when the tag has offered the content.
- Most registries report no time of their own.

### E. Count from Docker Hub's time of the tag, for every repository there

Pros:
- The time is of the registry's clock and about the tag, and Docker Hub names the digest the tag has, which is compared with the pin.
- Removes the false wait for every image on Docker Hub.

Cons:
- The owner of a repository can push to it while it is private, wait a soak and then open it. The time is then earlier than the first moment at which anybody else could pull the content, with nothing but the publisher's own account needed. That is weaker than B, which also needs the bot's account.
- Docker Hub's tag API becomes evidence that shortens a wait, and what `tag_last_pushed` means is Docker Hub's to define. peephole cannot verify it.

### F. Count from Docker Hub's time of the tag, for the official library only (chosen)

Pros:
- Two comparisons of a hash and one clock: Docker Hub names the pinned digest for the tag, the registry serves that digest, and the time is the registry's. Nothing the bot or a publisher writes is read.
- No repository of the library is opened later by a publisher, so the time is one at which the content could be pulled.
- Removes the false wait for the base images most Dockerfiles start from.
- Errs to the later date: a new push of the same content moves the time forward, and a later remembered push still delays the start.
- Reads nothing new. The same request already delayed soaks.

Cons:
- Docker Hub's tag API is now evidence that shortens a wait. Until now a wrong answer of it could only delay.
- What `tag_last_pushed` means is Docker Hub's to define and not peephole's to verify. If Docker Hub came to report an earlier time for a tag than the one at which it could be pulled, soaks of official images would be shorter than configured by that much.
- Only the official library counts, because a publisher's repository can be private first. Images of publishers on Docker Hub, and all images elsewhere, keep the wait from the pin.
- A tag that moves on loses the date. An official image that is rebuilt while its update is open waits from the pin or the sighting again, although its soak may have ended by the registry's time.
- The rule names one registry and one namespace in code, without a setting to switch it off.

Options B and F were chosen. B removes the false wait for updates that predate peephole's first look with facts that cost nothing to read and that a recorded case can replay, and it adds no date anybody writes. Its cost is that a push by the bot's own account now counts as evidence of time, which matters only together with a compromised publisher. F removes the wait that B leaves for content that was out before the bot proposed it, where a registry states the time of the tag itself and no publisher decides who can pull. Its cost is that Docker Hub's statement about its own tag is believed. E was rejected for private repositories that are opened later, and D because none of its dates says since when a tag has offered the content.

## Consequences

- Updates that were open when peephole started soak from the bot's push, and an official image of Docker Hub soaks from the registry's time of its tag. The comment shows the dates the soak rests on: the registry's time where it counts, the pin and the sighting.
- The bot's account is part of what the soak rests on; a stolen bot token together with a compromised publisher could shorten a soak by the time between pinning and publishing.
- Docker Hub's tag API is part of what the soak of an official image rests on. Whoever can make it name a digest for a tag with an early time, while the registry serves that digest for the tag, shortens the soak of that image. Both are Docker Hub.
- A rebased branch soaks from the rebase, unless the registry's time counts.
- The soak of an official image can restart when its tag moves on before the merge.
- The same update can soak for different times on Docker Hub and on a mirror of it, because only the name `docker.io/library` counts.
