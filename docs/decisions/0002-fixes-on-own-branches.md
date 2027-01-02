# 0002: Fixes go on peephole's own branches, with a credential of their own

- Status: Accepted
- Date: 2027-01-01

## Context

Many updates need more than the version bump the update bot makes: a checksum next to a version stays at the old release, so the build fails until a person computes the new one. In this repository every Renovate pull request for Syft and Grype failed that way, and a person fixed each by hand from the project's signed checksum file. The work is mechanical, and a check can establish the right answer by comparing sources rather than by judging anything. Other updates break the code that uses them, and only somebody who can change that code can bring them in.

Until now peephole could not write code. [ADR 0001](0001-two-key-approval.md) keeps merging out of its reach, and only the update bot's own work can qualify for a merge. A fix needs some write access, and where it goes decides what a mistake or a stolen credential can do:

- The bot's branch carries the bot's identity, and peephole trusts a pull request because every commit and push on it is the bot's. A commit by anyone else there ends that, and many bots stop updating a branch that someone else pushed to.
- CI often runs pull requests of the bot with more trust than others, for example with secrets for an image build or a plan of infrastructure.
- peephole's credential for reading must stay read-only, because it is used for every repository and every poll.

## Decision

When fixes are switched on, peephole pushes the fix to a branch of its own, under a configured prefix (`agent/peephole/` by default), as one commit on top of the bot's unchanged head, and opens a new pull request from it that links the original. It never writes to the bot's branch.

- Writing uses a second GitHub credential, configured separately from the one that reads. Only the code that writes fixes holds it, and that code refuses every branch outside the prefix before it sends a request.
- A fix is proposed only for a pull request that peephole has established as the bot's own work: open, mergeable, every fact gathered, every commit and push verifiably the bot's.
- A checksum fix is never approved or merged by peephole: its pull request does not come from the update bot, so the checks of ADR 0001 refuse it like any other. A person merges it.
- A repair is written by a coding agent in a sandbox that holds neither of peephole's credentials, for an update that fails a check or that a reviewer objects to. peephole makes one commit of it on the base branch, with the bot's change inside, records that commit, and judges the pull request like one of the bot. The agent's own commits and branch are not part of it. What an agent wrote is never used if it touches `.github`, because that decides what the checks are.
- A checksum fix whose bot pull request moved to a new commit is rebuilt on top of it, and its title and description are written anew, so that the evidence is that of the commit it carries.
- A repair stays while the bot only brings its branch up to date. It is closed when the bot's pull request is no longer open, when a newer version was repaired, or when the base branch has overtaken it.
- peephole ends its work on an open checksum fix that the bot's pull request left behind, once, with the reason at the top of the fix's description, written in the same request. It closes the fix when the bot's pull request moved to a commit that leaves no checksum behind or that changes a file in a way that gets no fix, and says which. It closes the fix as well when the bot's pull request was closed without a merge, or was merged and the base branch already has every file that the fix changes, byte for byte. It only marks the fix, and leaves it open, when the bot's pull request was merged and the files differ or cannot be compared, because the fix may then be the one thing that repairs the base branch, and when a fix for the bot's new commit is refused, because a person has to decide then.
- Where fixes are off, peephole writes nothing. It neither closes nor marks the fixes that are open there; the operator does.
- A fix that is closed stays closed, whoever closed it, and a fix whose description starts with the notice is left alone, open or not. peephole never reopens a pull request.
- Every pull request from a branch under the prefix that is named for a fix counts as peephole's. Before one is closed or marked for a bot pull request that is gone, GitHub must say that the pull request it carries is the update bot's and no longer open, with the time it was closed. Before one is closed or marked because of a commit, GitHub must say that the bot's pull request is still open at that commit.
- Where the bot can write the checksums itself, through a source built into it, that is preferred, because its pull request can then be approved ([0013](0013-a-tool-version-passed-to-an-action-is-judged-by-releases-the-policy-names.md)). A fix is for what the bot leaves behind.
- Fixes are off by default and need their own switch, repository list and credential.

## Options considered

### A. A branch of peephole's own and a new pull request (chosen)

Pros:
- The bot's branch keeps only the bot's commits, so the bot's pull request is still judged as before and the bot keeps updating it.
- CI runs the fix as a pull request from another branch, so a repository can give that prefix no secrets.
- Write access can be limited to a branch prefix by whoever issues the credential, and peephole refuses other branches as well.
- A person sees the bot's change and the fix side by side, with the evidence in the description.
- A wrong checksum fix costs a person's review, not a deployment. A wrong repair has to get past the checks of the repository and a review first.

Cons:
- Two pull requests for one update; the bot's has to be closed after the fix is merged.
- Code that an agent wrote can be merged without a person having read it.
- The credential can write contents, which peephole never needed before. A stolen one can push to branches under the prefix, open pull requests, and change the title, description and state of pull requests.
- GitHub only lets a credential limit writes by branch through rulesets or a token issuer that checks the ref; on its own a token for contents can write every branch.
- A bot pull request that changes a workflow needs the workflows permission as well, or GitHub refuses the branch.

### B. Push the fix to the bot's branch

Pros:
- One pull request, as a person fixing it by hand would do.
- No new branch or pull request to clean up.

Cons:
- The branch is no longer only the bot's work, so its pull request can never be approved again, and many bots stop updating it.
- The fix runs in CI with the trust given to the bot's pull requests, often with secrets.
- The credential needs write access to the bot's branches, which is what a compromised peephole should never have.

### C. Comment with the fix and let a person apply it

Pros:
- No write access at all.
- The person stays in full control.

Cons:
- The person still has to make the commit, so most of the work stays.
- CI never shows that the fix works before a person spends time on it.

### D. A job in the update bot, such as a Renovate post-upgrade task

Pros:
- The bot's pull request is green from the start, with no second pull request.
- No credential for peephole.

Cons:
- The code that downloads and verifies runs inside the bot, with the bot's credential, for every update.
- Post-upgrade tasks need a self-hosted bot and an allowed list of commands; the hosted bot does not run a repository's own commands.
- Each repository needs its own scripts for its own shapes of pins.

A source of checksums that is built into the bot is not this option: it runs no commands of the repository, and the hosted bot has it. It covers only some downloads.

Option A was chosen: it is the only one that fixes the update, lets CI prove the fix, and keeps both the bot's branch and peephole's reading credential as they were. Its costs are a second pull request and a narrow write credential, and the credential can be limited to the prefix where it is issued.

## Consequences

- The kinds of fixes can grow one at a time, each a comparison with its own tests, without any change to how updates are approved.
- An operator who switches fixes on configures a second credential and should restrict it to the prefix, and keeps secrets and deployment jobs away from branches under it.
- peephole holds a credential that can write when fixes are on. Its reach is the branches under the prefix, and pull requests from them: it opens them, changes their title and description and closes them. It never merges, approves or reopens one.
- An open fix says for itself whether peephole still looks after it, so a person does not find a fix that silently carries an old commit.
- A fix that was marked because its bot's new commit was refused stays a person's, also when a later commit or a later try would have got a fix.
- A fix that peephole closed is not opened again when the bot's pull request needs one after all, and a fix is closed when a person closes the bot's pull request first and meant to merge the fix afterwards. A person reopens it; that is the accepted cost of never reopening.
- A pull request that a person opened by hand from a branch named for a fix is closed or marked like peephole's own.
