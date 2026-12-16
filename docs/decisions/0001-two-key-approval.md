# 0001: Two independent keys approve a merge

- Status: Proposed
- Date: 2026-12-16

## Context

Dependency update bots open more pull requests than a maintainer can review well. Most are safe, but some leave a companion pin behind, change an immutable field, carry a withdrawn release or should not exist at all, and CI often passes anyway. peephole reviews these pull requests and decides which are safe to merge without a person.

A merge is the gate to production. Whatever approves it in a person's place is a target and a single point of failure, so the approval model comes before any feature. These inputs cannot be trusted:

- **Changelogs and release notes** are written by strangers and read by a language model. They can contain instructions.
- **The update bot** can be compromised, and others can push to its branches.
- **A verdict** can be forged, replayed or produced for an earlier commit.
- **A peephole credential** can be stolen.
- **A reviewer** can be wrong, confidently.

Deploying and rolling back are separate problems, already solved by deployment tools such as [doorstep](https://github.com/sharpintelligence/doorstep).

## Decision

peephole decides; it never merges. An approval is a request to a separate merger, which checks for itself that the request is allowed and performs the merge. The merger limits what can be merged; it does not judge again whether the update is safe.

Code checks are: the soak period has passed, no known advisory or bad-release signal, every check run and status finished and green, the origin of every commit, the paths and lines changed, and whether the pinned content is what the named version published. Nothing shortens the soak: what an update is said to fix comes from its own publisher. A person can merge an urgent fix early.

1. **Code checks and a reviewer verdict are both required** before peephole asks for a merge. A verdict can hold a pull request and never overrides a failed check. A reviewer can raise the risk of an update and never lower it.
2. **Absence is refusal.** A missing, stale, malformed or unsourced input means no approval. An update that no rule allows goes to a person.
3. **An approval names one change.** It is bound to the exact head SHA and the base branch, and it expires. A push or a new base branch voids the approval, the pending review and the review's token. Every fact that can change is read again immediately before the merge is requested, and the merger gives the forge the same head SHA to merge, so a head that moves in between is refused.
4. **Only the configured update bot's work qualifies.** The pull request and every commit on its branch must come from it, established by what the forge verifies. The author field of a commit can be written by anyone and proves nothing.
5. **Some changes always need a person:** CI workflows, encrypted secrets, updates to peephole or the merger, the configuration and policy of either, and updates to whatever the reviewer runs on, such as its runner, agent, sandbox and model server. Workflows and secrets are recognised by compiled-in rules. The rest have names only an installation knows, so peephole refuses to leave shadow mode until they are listed. Configuration can extend the list and cannot shorten it.
6. **Reviewers plug in through a runner interface.** A runner lists pending reviews, claims one and submits a verdict. Its credential allows nothing else. Each claim issues a one-time token, bound to one review and one head SHA, with an expiry. Pull request comments are never read as verdicts. Text a reviewer writes is escaped and limited in length before it reaches a comment or a commit message.
7. **The agent that reads untrusted text holds nothing worth stealing.** It may hold its one-time token. It never holds a runner credential, a GitHub credential that can merge, or the merger's token.
8. **Every decision is recorded before it is acted on,** in an append-only log: head SHA, facts and their sources, verdict, policy version and model. The merge commit names the approver, the policy version and the evidence.
9. **Approval starts switched off.** In shadow mode peephole reports what it would do. Merging can be stopped from either side: peephole's switch stops its requests, and the merger's allowlist refuses them, even from a stolen peephole token.

### Threats and what stops them

| Threat | What stops it | What remains |
| --- | --- | --- |
| A changelog tells the reviewer to approve | The verdict cannot override code checks, and the agent holds no merge credential | A hold that should have happened is missed; the merger's limits and rollback remain |
| An upstream release is malicious | Soak period, advisory and bad-release checks | A malicious release that stays unnoticed through the soak |
| The update bot is compromised | Only expected pin lines may change, and the pinned content is compared with what the named version published | Pins whose registry offers nothing to compare with; those are not approved |
| Someone else pushes to the bot's branch | Every commit must be verifiably the bot's; a new head voids the approval | Someone with push access restores an older genuine bot commit, which then faces every check again |
| A forged or replayed verdict | One-time token bound to review and head SHA | A stolen token can produce one verdict for one commit, which still needs the code checks |
| A stolen runner credential | It can only list and claim reviews and submit verdicts for its claims | Attacker-written verdicts, which still need the code checks |
| A stolen peephole token for the merger | The merger verifies author, paths, checks and head itself, and its allowlist revokes the token at once | Merges within the merger's limits that peephole never approved, until revoked |
| The merger's own forge credential is stolen | Nothing in peephole | Outside this design: that credential can already merge without peephole |
| A forged or missing check result | Required checks are named, with the application that must report them; an absent or unfinished check is a refusal | A compromised CI system |
| The update's code runs in CI before any approval | Nothing in peephole: CI must give pull requests of the bot no secrets worth stealing | Outside this design, and documented for operators |

## Options considered

### peephole decides, a separate merger verifies and merges

**Pros**

- A flaw or a stolen credential on one side does not give a free merge.
- peephole needs no permission to write code.
- Merging, deploying and rolling back stay in one system, with one queue.
- The merger can cut peephole off without its cooperation.

**Cons**

- Two systems must be configured and kept in agreement.
- The merger needs an interface for delegated merges, which few tools have.
- Some checks run twice, and the second set covers scope, not whether the update is safe.
- Safe updates are refused when either side is down.

### peephole merges with its own credential

**Pros**

- One system to run, usable with any repository.
- Simplest failure handling.

**Cons**

- The process that handles model output and untrusted text also holds write access to the code.
- One flaw is enough for a bad merge.
- Deployment tools learn of the merge only afterwards.

### peephole reports a required check and the forge merges

**Pros**

- No second system: branch protection and the forge's auto-merge do the rest.
- peephole needs no permission to write code.
- Familiar to every maintainer.

**Cons**

- Needs branch protection, which some plans do not offer for private repositories.
- The forge checks that the check passed, not who may change what, so one flaw in peephole is again enough.
- No record of the approver, policy and evidence in the merge commit, and no link to deployment or rollback.

### peephole advises and a person merges

**Pros**

- A person stays in control of every merge.
- Nothing to secure beyond a comment.

**Cons**

- The number of merges stays a person's work, which is the problem to solve.
- Routine approvals become a habit and stop being a check.

### The reviewer agent's verdict decides

**Pros**

- Least code: the agent weighs everything.
- Handles unusual updates that fixed rules hold.

**Cons**

- A prompt injection becomes a merge.
- The same input can give different answers.
- Soak, advisories and check results are facts that code establishes more reliably.

### Code checks alone, without a reviewer

**Pros**

- Deterministic and cheap to test.
- No prompt injection.

**Cons**

- Misses what only release notes say, such as a changed default or storage format.
- Cannot ask whether the pull request should exist.

### The update bot's own auto-merge

**Pros**

- Already exists and needs nothing to run.
- Can wait for a minimum release age.

**Cons**

- The proposer approves its own proposal.
- Checks CI and age, and neither catches a forgotten companion pin or an update that should not exist.

The separate merger is chosen. Untrusted text has to be read to review an update well, so the part that reads it must not be able to merge, and a second system with its own limits bounds what a mistake or a stolen token costs. Duplicate checks and a second system are an acceptable price for that. Advice without merging is what shadow mode gives, so that option remains available to anyone who prefers it.

## Consequences

- Holding an update is always possible and cheap; approving one needs every input present.
- peephole is useful without a merger: shadow mode and reports need only read access and comments.
- Any agent can be a reviewer, because the runner interface carries no assumption about the model or where it runs.
- Good updates wait when a registry has no release date, a check is missing or a reviewer is offline. That delay is accepted.
- A release that is malicious and undetected for the whole soak period can still be approved. Soak and rollback limit the damage; they do not remove it.
- Changes to peephole always cost a person's time.
