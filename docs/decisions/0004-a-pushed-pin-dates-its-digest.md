# 0004: What can start the soak of a pinned digest or of the pinned commit of an action

- Status: Accepted
- Date: 2026-12-28

## Context

The soak of an image digest counted from the first time peephole saw the registry serve it, or from a later push date that Docker Hub reports. peephole asks about a tag only while a pull request pins it, so a pull request that was open before peephole first looked waited a full soak from that look. In shadow mode a digest update of a distroless base image was held for a week more although the bot had pinned the digest six days before peephole's first look, and the registry still served it.

The bot's push is not the beginning either. In shadow mode a base image from the official library of Docker Hub was held although the registry had received the content of its tag five days before the bot proposed it, and still served it. A person who looks at the registry counts from that day, and peephole counted five days more.

The commit of an action soaked like a digest before either decision: from the first time peephole saw the tag point to it, or from the date of the GitHub release if that was later. In a shadow run with a new database, two open action updates soaked again from peephole's first look, while a digest update next to them kept the soak it had from the bot's push. So after a new database or an outage every open action update started again.

A digest is a SHA-256 of the content, and the commit of an action is a hash of its files and its history, so nobody can write either before the content exists. GitHub records every push to a branch with its own clock, the account that pushed and the commit it pushed (the branch's activity, which peephole already reads for `foreign-push`). A commit carries an author and a committer date too, but whoever makes the commit writes them.

A first sighting has a weakness of its own. peephole saw a version serve the pinned content once, the registry then did not have the version for the whole soak, and the version came back with the same content. The soak still counted from the first sighting, so the update could merge although hardly anybody could get the version in that time. While the version was away the update was held, but nothing remembered the gap once it was back. The publisher alone can bring this about, for an action, an image, a Go module and the release of a tool alike. The record of sightings keeps, for each content a version served, only the first and the last time it was seen, and one more row for the answers that the version was missing, so it could not say when a version came back. It also could not say that content was gone while the version was not: a publisher can move the tag of an image to other content, delete the pinned manifest and restore both a soak later, and the record had only the other content.

Docker Hub says for every tag which digest it has and when the tag was last pushed (`tag_last_pushed`), by its own clock. peephole already reads both, and until now the time could only delay a soak. A repository on Docker Hub can be private, and its owner can open it later. The official library (`docker.io/library`) is published by Docker Hub alone and is public. Other registries report no time for a tag: the registries of Google date the upload of content, which can be long before a tag names it, and an image configuration carries a creation date that its publisher writes.

## Decision

The soak of a pinned digest, and of the commit of an action that the change itself pins, starts at the earliest of three moments, and never before a date the registry or GitHub reports for the release:

1. The first time peephole saw the registry serve the content or the tag point to the commit.
2. The first push of the pull request's head commit that GitHub recorded for the account that opened the pull request.
3. For an official image of Docker Hub only: the time Docker Hub reports for the last push of the tag.

For the push of the pin:

- Two kinds of pin are dated this way: the digest of an image, and the commit of an action in a workflow that the pull request changes.
- For an action the push proves that the commit existed and that the bot named it for this version. It does not prove that the tag pointed to the commit then. The date of the GitHub release, where there is one, still delays the start, and the checks that the tag points to the commit now, that peephole never saw it on another commit and that the commit is on a branch of the action are unchanged.
- For an action the push does not count when peephole itself saw the tag without the pinned commit, gone or on another commit, at or after the push. The version was then seen not to be out after the commit was named, so the soak starts at the first sighting, as it did before this decision. A repository that was not public under its name then (private, deleted or renamed) is such an answer and is recorded as the tag gone. So is a tag that GitHub answered for and that named no commit: one on a tree or a file, or one behind too many annotated tags. A lookup that GitHub did not answer is none, because the publisher does not decide it.
- For a digest the push does not count when peephole was answered, at or after it, that the registry did not have the version, or that the pinned content could not be pulled. A refusal of access counts as the version missing, as described below. The content existed at the push, but it was then seen not to be out. Another digest under the tag does not void the push: tags of images are rebuilt as a matter of course, and the pin names the content.
- The commit of an action that only another action pins in one of its own steps ([0009](0009-a-pin-inside-a-composite-action-is-an-update-of-its-own.md)) is not dated by the push. The bot never named it; peephole read it from the definition of the action around it. It soaks from the first sighting.
- The version of a Go module is not dated by the push. `go.mod` names a version and not its content, and the commit behind a version can exist long before its release.
- The account is the one that opened the pull request. A pull request that the update bot did not open needs a person anyway (`foreign-author`), and the date only tells that person how long the content has been out.
- Only a push of exactly the head commit counts. A commit that a rebase replaced, a push by another account and a push that GitHub dates after the time of the check date nothing.

For the time of Docker Hub:

- Only an image whose name resolves to `docker.io/library/` is dated this way, by the same reading of the name that chooses the registry to ask. For every other image the time can only delay the soak, as before.
- It counts only while both answers name the pinned digest: Docker Hub's for the tag, and the registry's when it is asked for the tag. A tag that has moved on to other content loses the date, also the one peephole remembers from before, and its soak counts from the pin or the sighting.
- It does not count when peephole was answered, at or after that time, that the version or the pinned content was gone. The same rule holds for the push of a digest: neither starts the soak if peephole was answered "gone" at or after it. A later time of the registry, of a tag that was deleted and pushed again, counts.
- A new push of the tag, also with the same content, moves the date and so the start.
- There is no setting for it.

For all three:

- None of the three counts before the return of a version that was gone. A version was gone when the registry answered that it did not have it after peephole had seen it serve the pinned content. A registry that refuses to say what the tag of an image serves without an account (401 or 403) counts as the same answer: many registries answer so for a repository that was deleted or made private. So does the repository of an action or of a tool that is not public under its name, and a tag there that names no commit. Its return is the first time after the last such answer that peephole itself saw it serve the pinned content again, and peephole records that time. It is never the time of the answer that the version was missing: from then until the next sighting nobody saw the content. A later date of the registry or of GitHub for the release still delays the start as before.
- This holds for every version whose soak counts from a sighting: the digest of an image, the commit of an action, a Go module and the release of a tool. A package of pypi.org soaks from its upload time, and that does not count before the return of its version or of a file its lock file names either ([0007](0007-lock-files-are-compared-with-the-registry.md)). Only such an answer counts as a gap. The tag of an image that moves on to a rebuild and back to the pinned digest was never gone, and for any other version other content in between needs a person as before.
- The pinned content of an image can be gone while its tag serves other content: the manifest, or that of one of its platforms, was deleted. peephole then asks for the pinned digest itself, and records for that content when it could not be pulled and when it was there again. Its return is the first time after the last such answer that it could be pulled by its digest with all its platforms. That is the same evidence on which an update under a moved tag is approved at all. A tag that is back on the pinned digest is not enough, because the manifest of a platform can still be missing: until the return is recorded, peephole asks for the digest and its platforms under that tag too, and holds the update while one is missing. The record is kept apart from what the tag served: it is never a sighting, and it does not touch the soak of the other content.
- While the pinned content is gone the soak has not started. If the newest answer without the content is later than anything with it, the soak starts at that answer at the earliest. That happens only when peephole decides with a remembered answer, which is at most 30 minutes old, so it never credits time in which nobody looked.
- One answer is enough. The record cannot tell a false "not found" from a real one, so a single such answer of a registry, for the tag or for the pinned manifest, restarts the soak, and for an official image of Docker Hub the registry's time of the tag no longer counts before the return. A refusal of access to the tag restarts the soak in the same way, also a false one.
- A registry that does not answer, or answers with an error or with something peephole cannot read, leaves no gap. That is decided and not open: an error says nothing about the version, and an honest outage must not restart the soak of everything on that registry. The update is held while it lasts, and an outage of a day reaches a person as `keeps-failing`.
- A lookup that peephole refuses before it asks anybody leaves no gap either, because no publisher can cause it. A Go module is refused only for its path and the operator's `go.private_modules`; what the module proxy or the checksum database does not have is "not found" and a gap. A tool is refused beyond 1000 files of a release, which is more than GitHub allows on one. The other refusals are about configuration, or about charts, whose soak does not count from a sighting.
- The update is held as `soaking`, and the comment and a note say that the version or its content was gone for a time and before which moment nothing counts. No person is asked.
- The content must still be confirmed by the registry, or by the tag in the action's repository: without a sighting the soak has not started, whatever the push or the date says.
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
- For an action the gap is wider where the version has no GitHub release. A publisher can show a tag for a moment, remove it and set it again a soak later. This takes the publisher alone: the bot that pinned the commit in between was honest. It works only while peephole has no answer for the version between the push and the first sighting of the pinned commit, because it was not running, had a new database or polled too late. peephole then sees a tag that points to the pinned commit and a push that is old enough, and takes the time since the bot named the commit for the time the version has been out. An answer without the pinned commit at or after the push makes the push count for nothing, and an answer that the tag is gone after peephole saw it on the pinned commit moves the start to the first sighting after it. The commit must still be on a branch of the action, and a tag that peephole saw on another commit needs a person.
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

### G. Count from GitHub's record of the push of the tag in the action's repository

Pros:
- Dates the tag itself, with GitHub's clock: the one thing the push of the pull request cannot show for an action.
- Needs nothing from the bot's account.

Cons:
- GitHub does not serve it. The list of a repository's activity has branches only: asked for a tag of a public action it was empty, on 2026-12-25 and again on 2026-12-27. The feed of a repository's events names new tags, but it is short, arrives late and is not complete, so a tag that is not in it proves nothing.
- Does nothing for image digests, so it could only come on top of option B.
- A tag that was deleted and set again has several records, which must be read correctly to mean anything.

### H. After the registry did not have the version, count from the first sighting after that (chosen)

Pros:
- Every start of a soak stays an answer that peephole received itself with the pinned content in it.
- A comparison of times that can only make an update wait longer. It cannot let one merge.
- One rule for every version that soaks from a sighting, with no exception for a datasource and no setting.
- A person has nothing to check that the soak does not measure, so nobody is asked.

Cons:
- The record of sightings needs the time of the return, which the first and the last sighting of a content do not give: one more stored time for each content of a version.
- One false "not found" of a registry, for a version or for a pinned manifest under a tag that moved on, or one false refusal of access to an image, costs a full soak. A registry that keeps alternating between the two answers never lets a soak end.
- An image on a registry that fails instead of answering is not seen as gone.
- Pinned content that could not be pulled needs a record of its own, because the version was there all the time.
- An official image of Docker Hub loses the registry's time of its tag after a gap, also one from before the first sighting, unless that time is later. This may cost a soak too many, although a tag that was deleted and pushed again would carry a new time anyway. peephole cannot verify that it always does.
- Rows written before the time was stored have none. For a version with a gap in them, the last sighting stands for the return until the next answer records it, so an open update with an old gap soaks once more.
- A version that is withdrawn and set again entirely between two answers of peephole is not noticed.

### I. After the registry did not have the version, count from the last answer without it

Pros:
- Needs no new stored time: the record already keeps the last answer that the version was missing.

Cons:
- That answer is a moment at which the version was provably not there. If peephole does not look from then until a soak later, the update is approved at the next sighting, although nobody saw the version in between.
- A start of a soak would no longer be a sighting of the content.

### J. After the registry did not have the version, send the update to a person

Pros:
- A person sees every version that was withdrawn and set again.

Cons:
- The person can check nothing that the soak does not already measure: the content is the same, and what is unknown is how long it has been out again.
- One false "not found", or a repository that was private for a moment, blocks the update for as long as the record remembers the answer.
- Differs from an action whose tag was seen gone since the push, which soaks from the sighting and asks nobody.

Options B, F and H were chosen, B for image digests and for the commits of actions that the change itself pins. B removes the false wait for updates that predate peephole's first look, and the wait after a new database, with facts that cost nothing to read and that a recorded case can replay, and it adds no date anybody writes. Its cost is that a push by the bot's own account now counts as evidence of time, which matters only together with a compromised publisher. For an action without a release that evidence is about the commit and not about the tag, and there a compromised publisher is enough: it can withdraw the tag after an honest bot pinned the commit and set it again later. This was accepted for the time in which peephole has no answer for the version between the push and its first sighting, which is the time the decision exists for: before peephole watched the repository, during an outage and after a new database. Where peephole did look and the tag was not on the pinned commit, the push is not used. F removes the wait that B leaves for content that was out before the bot proposed it, where a registry states the time of the tag itself and no publisher decides who can pull. Its cost is that Docker Hub's statement about its own tag is believed. E was rejected for private repositories that are opened later, and D because none of its dates says since when a tag has offered the content. G cannot be built: GitHub does not serve the push of a tag. H limits all three moments where peephole saw the version withdrawn: after that only its own sighting says that the version is out again. A push dates the commit and not the tag, and the registry's time of a tag is believed only as far as F says, so neither counts before the return, nor when peephole was answered "gone" at or after it. I was rejected because it credits time in which nobody saw the version, and J because it hands a person a question only the soak answers.

## Consequences

- Updates that were open when peephole started, or when it lost its database, soak from the bot's push, and an official image of Docker Hub soaks from the registry's time of its tag. The comment shows the dates the soak rests on: the registry's time where it counts, the pin and the sighting.
- The bot's account is part of what the soak rests on; a stolen bot token together with a compromised publisher could shorten a soak by the time between pinning and publishing.
- Docker Hub's tag API is part of what the soak of an official image rests on. Whoever can make it name a digest for a tag with an early time, while the registry serves that digest for the tag, shortens the soak of that image. Both are Docker Hub.
- For an action without a GitHub release, the soak can count time in which the tag did not exist or was not public, and the publisher alone can bring that about while peephole does not look. The release date, peephole's own answers for the version since the push, the check that peephole never saw the tag on another commit, and the branch check stand against that.
- An action update whose tag peephole saw gone or elsewhere since the push soaks from the first sighting, also after the tag is back. So does one whose repository peephole saw private, gone or under another name since the push.
- A version that peephole saw with the pinned content, then gone and then back soaks from the first sighting after the gap, whatever the push and Docker Hub say. The publisher alone can no longer shorten a soak by withdrawing a version so that peephole is answered "not found" or, for an image, is refused access, or by making the repository of an action or of a tool private for a time.
- Neither can the publisher do it by moving the tag of an image to other content, deleting the pinned manifest, or that of one platform, and restoring it later, whether or not the tag is back before.
- The manifest of a platform that is deleted while the tag stays on the pinned digest is not noticed. peephole asks for the platforms only while the tag serves other content or after a gap that has not ended.
- An image whose tag peephole saw gone since the bot's push or since Docker Hub's time of the tag, and first saw with the pinned digest later, soaks from that sighting.
- Whoever runs the registry of an image can still shorten a soak, with a registry that fails instead of answering while the version is away. peephole holds the update while it fails, and counts the soak from the first sighting afterwards.
- One "not found" answer of a registry for a version that peephole saw before, or for a pinned manifest under a tag that moved on, restarts its soak, also a false one, and so does one refusal of access to an image, and an official image of Docker Hub then loses the registry's time of its tag for that update. A registry that keeps alternating between having a version and not having it never lets its soak end.
- A version that is withdrawn and set again between two answers of peephole, while peephole does not look, keeps its soak.
- A rebased branch soaks from the rebase, unless the registry's time counts.
- A pin inside a composite action and a Go module soak again from the first sighting after a new database. That is a hold, never an approval.
- The soak of an official image can restart when its tag moves on before the merge.
- The same update can soak for different times on Docker Hub and on a mirror of it, because only the name `docker.io/library` counts.
