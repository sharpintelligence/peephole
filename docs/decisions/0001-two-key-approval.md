# 0001: Two independent keys approve a merge

- Status: Proposed
- Date: 2026-12-16

## Context

Dependency update bots open more pull requests than a maintainer can review well. Most are safe, but some leave a companion pin behind, change an immutable field, carry a withdrawn release or should not exist at all, and green CI does not show it. peephole reviews these pull requests and decides which are safe to merge without a person.

A merge is the gate to production. Whatever approves it in a person's place is a target and a single point of failure, so the approval model comes before any feature. These inputs cannot be trusted:

- **Changelogs and release notes** are written by strangers and read by a language model. They can contain instructions.
- **The update bot** can be compromised, and others can push to its branches.
- **A verdict** can be forged, replayed or produced for an earlier commit.
- **A peephole credential** can be stolen.
- **A reviewer** can be wrong, confidently.

Deploying and rolling back are separate problems, already solved by deployment tools such as [doorstep](https://github.com/sharpintelligence/doorstep).

## Decision

peephole decides; it never merges. An approval is a request to a separate merger, which verifies it again by its own rules and performs the merge. Neither trusts the other's word.

1. **Two keys inside peephole.** Code checks and a reviewer verdict are both required. A verdict can hold a pull request and never overrides a failed check. A reviewer can raise the risk of an update and never lower it.
2. **Absence is refusal.** A missing, stale, malformed or unsourced input means no approval. An update that no rule allows goes to a person.
3. **An approval names one commit.** It is bound to the exact head SHA. Any push voids the approval, the pending review and the review's token. The head is read again immediately before the merge is requested.
4. **Only the configured update bot's work qualifies.** The pull request and every commit on its branch must come from it.
5. **Some changes always need a person:** CI workflows, encrypted secrets, peephole itself, its configuration and policy, and the merger's configuration. These rules are compiled in. Configuration can extend the list and cannot shorten it.
6. **Reviewers plug in through a runner interface.** A runner lists pending reviews, claims one and submits a verdict. Its credential allows nothing else. Each claim issues a one-time token, bound to one review and one head SHA, with an expiry. Pull request comments are never read as verdicts.
7. **The agent that reads untrusted text holds nothing worth stealing.** It may hold its one-time token. It never holds a runner credential, a GitHub credential that can merge, or the merger's token.
8. **Every decision is recorded before it is acted on,** in an append-only log: head SHA, facts and their sources, verdict, policy version and model. The merge commit names the approver, the policy version and the evidence.
9. **Approval starts switched off.** In shadow mode peephole reports what it would do. Merging can be stopped from either side: peephole's switch or the merger's allowlist.

### Threats and what stops them

| Threat | What stops it | What remains |
| --- | --- | --- |
| A changelog tells the reviewer to approve | The verdict cannot override code checks, and the agent holds no merge credential | A hold that should have happened is missed; the merger's checks and rollback remain |
| The update bot is compromised | Soak period, advisory and bad-release checks, allowed paths, the merger's own checks | A malicious release that stays unnoticed through the soak |
| Someone else pushes to the bot's branch | Every commit must be the bot's; a new head voids the approval | None known while commit origin is verified by the forge, not by the commit's own author field |
| A forged or replayed verdict | One-time token bound to review and head SHA | A stolen token can produce one verdict for one commit, which still needs the code checks |
| A stolen runner credential | It can only list and claim reviews and submit verdicts for its claims | Attacker-written verdicts, which still need the code checks |
| A stolen peephole or merger token | The merger verifies author, paths, checks and head itself, and its allowlist revokes peephole at once | Merges that satisfy every merger rule without a genuine peephole approval, until revoked |

## Options considered

### peephole decides, a separate merger verifies and merges

**Pros**

- A flaw or a stolen credential on one side does not give a free merge.
- peephole needs no permission to write code.
- Merging, deploying and rolling back stay in one system, with one queue.
- Each side can revoke the other.

**Cons**

- Two systems must be configured and kept in agreement.
- The merger needs an interface for delegated merges, which few tools have.
- Some checks run twice.
- Safe updates are refused when either side is down.

### peephole merges with its own credential

**Pros**

- One system to run, usable with any repository.
- Simplest failure handling.

**Cons**

- The process that handles model output and untrusted text also holds write access to the code.
- One flaw is enough for a bad merge.
- Deployment tools learn of the merge only afterwards.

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

**Cons**

- The proposer approves its own proposal.
- Relies on CI alone, which the updates that motivated this project passed.

The separate merger is chosen. Untrusted text has to be read to review an update well, so the part that reads it must not be able to merge, and a second, independent check limits what a mistake on either side costs. Duplicate checks and a second system are an acceptable price for that.

## Consequences

- Holding an update is always possible and cheap; approving one needs every input present.
- peephole is useful without a merger: shadow mode and reports need only read access and comments.
- Any agent can be a reviewer, because the runner interface carries no assumption about the model or where it runs.
- Good updates wait when a registry has no release date, a check is missing or a reviewer is offline. That delay is accepted.
- A release that is malicious and undetected for the whole soak period can still be approved. Soak and rollback limit the damage; they do not remove it.
- Changes to peephole always cost a person's time.
