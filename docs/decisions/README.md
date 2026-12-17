# Decisions

Architecture decision records (ADRs): one decision each that is expensive to reverse, why it was made and what was given up. ADRs explain why; the code and its documentation describe what exists.

## Index

| ADR | Title | Status | Date |
| --- | --- | --- | --- |
| [0001](0001-two-key-approval.md) | Two independent keys approve a merge | Accepted | 2026-12-16 |

## When to write one

For a decision that is expensive to reverse or constrains other parts of peephole: language or runtime, datastore, trust boundaries (what peephole may write to), the shape of the public API or configuration format, the security model, or replacing a core dependency.

Not for routine library picks, internal refactors or anything cheap to undo; those go in the pull request description.

## Process

1. Copy the template below to `NNNN-kebab-title.md` with the next four-digit number. Numbers are never reused.
2. Set it to Proposed and add a row to the index. It stays Proposed until the repo owner has read it, which may happen before or after a pull request is opened.
3. A pull request that contains a Proposed ADR is opened as a draft. Once the owner approves the ADR, set it to Accepted (in the ADR and the index) and update its date; only then can a pull request that also contains the implementation be marked ready for review. A pull request that contains only the ADR may be merged while the ADR is still Proposed.
4. ADRs describe the design as it is now and must not contradict each other. To change a decision, amend its ADR in place (context, decision, options, consequences and date) and, in the same pull request, every other ADR and document it contradicts. Do not keep the old decision as a superseded record; readers and agents would act on it. Git history keeps earlier versions.
5. An ADR records a decision, the options weighed (each with its full list of pros and cons) and its consequences. Follow-up work, deferred ideas and "revisit later" notes go in the issue tracker, not the ADR.

## Statuses

- Proposed: written, not yet approved by the repo owner.
- Accepted: approved by the repo owner; in force once merged.

No other statuses, and ADRs are never deleted. A decision changes by amending its ADR (rule 4); one that could simply stop applying was not architectural.

## Template

```markdown
# NNNN: Title

- Status: Proposed
- Date: YYYY-MM-DD

## Context

What problem or force prompts this decision, and what constraints apply.

## Decision

What is done, stated in the present tense.

## Options considered

### A. First option

Pros:
- ...

Cons:
- ...

### B. Second option

Pros:
- ...

Cons:
- ...

Which option was chosen, and which pros and cons decided it.

## Consequences

What becomes easier, what becomes harder, and what risks are accepted.
```
