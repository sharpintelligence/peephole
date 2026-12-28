# Decisions

Architecture decision records (ADRs): one decision each that is expensive to reverse, why it was made and what was given up. ADRs explain why; the code and its documentation describe what exists.

## Index

| ADR | Title | Status | Date |
| --- | --- | --- | --- |
| [0001](0001-two-key-approval.md) | Two independent keys approve a merge | Accepted | 2026-12-20 |
| [0002](0002-fixes-on-own-branches.md) | Fixes go on peephole's own branches, with a credential of their own | Accepted | 2026-12-25 |
| [0003](0003-sigstore-for-checksum-files.md) | Checksum files are trusted through Sigstore bundles, verified with sigstore-go | Accepted | 2026-12-25 |
| [0004](0004-a-pushed-pin-dates-its-digest.md) | What can start the soak of a pinned digest or of the pinned commit of an action | Accepted | 2026-12-28 |
| [0005](0005-yaml-checksums-paired-by-structure-or-rule.md) | A checksum in YAML belongs to a version by its mapping or by a rule in configuration | Accepted | 2026-12-21 |
| [0006](0006-plain-http-reaches-a-report-webhook-only-inside-the-cluster.md) | Plain http reaches a report webhook only inside the cluster | Accepted | 2026-12-23 |
| [0007](0007-lock-files-are-compared-with-the-registry.md) | Lock files are compared with their old text and with the registry | Accepted | 2026-12-28 |
| [0008](0008-download-hosts-named-in-configuration-and-in-release-notes.md) | A download host belongs to a project when configuration names it and the project's release notes name the file | Accepted | 2026-12-28 |
| [0009](0009-a-pin-inside-a-composite-action-is-an-update-of-its-own.md) | A pin inside a composite action is an update of its own | Accepted | 2026-12-24 |
| [0010](0010-release-notes-from-hosts-the-policy-names.md) | Release notes come from a host other than GitHub only when the policy names it | Accepted | 2026-12-24 |
| [0011](0011-openpgp-keys-named-in-configuration-by-fingerprint.md) | OpenPGP signatures are trusted through keys that configuration names by fingerprint, verified with go-crypto | Accepted | 2026-12-28 |
| [0012](0012-a-case-records-what-the-go-services-served.md) | A replay case records what the Go services served, and its checksum log is signed for the run | Accepted | 2026-12-25 |
| [0013](0013-a-tool-version-passed-to-an-action-is-judged-by-releases-the-policy-names.md) | A tool version passed to an action, named in mise.toml or in an ARG of a Dockerfile is judged by the releases of a repository the policy names | Accepted | 2026-12-28 |
| [0014](0014-a-case-records-what-github-said-about-an-action.md) | A replay case records what GitHub said about an action as facts in its own layout | Accepted | 2026-12-27 |
| [0015](0015-a-computed-default-is-accepted-as-the-same-text-or-a-listed-text.md) | A default that a runner computes is accepted only as the same text or a listed text | Accepted | 2026-12-25 |
| [0016](0016-the-proof-of-a-forked-checksum-log-is-kept-and-a-saved-head-is-set-aside-by-command.md) | The proof of a forked checksum log is kept, and a saved head is set aside by command | Accepted | 2026-12-28 |
| [0017](0017-release-notes-of-a-module-from-a-repository-the-policy-names.md) | Release notes of a Go module outside github.com come from a repository the policy names | Accepted | 2026-12-28 |
| [0018](0018-lines-a-changelog-gained-between-two-tags-are-release-notes.md) | A file of the source repository counts as release notes only as the lines it gained between two tags | Accepted | 2026-12-28 |

## When to write one

For a decision that is expensive to reverse or constrains other parts of peephole: language or runtime, datastore, trust boundaries (what peephole may write to), the shape of the public API or configuration format, the security model, or replacing a core dependency.

Not for routine library picks, internal refactors or anything cheap to undo; those go in the pull request description.

## Process

1. Copy the template below to `NNNN-kebab-title.md` with the next four-digit number. Numbers are never reused.
2. Set it to Accepted and add a row to the index. It comes in the pull request that carries the decision out; merging that pull request approves it.
3. A design worth keeping, with its options, that is not being carried out can be recorded as Proposed. That puts it aside: nobody is working on it, and nothing waits for it. When it is taken up, the pull request that carries it out sets it to Accepted with a new date.
4. ADRs describe the design as it is now and must not contradict each other. To change a decision, amend its ADR in place (context, decision, options, consequences and date) and, in the same pull request, every other ADR and document it contradicts. Do not keep the old decision as a superseded record; readers and agents would act on it. Git history keeps earlier versions.
5. An ADR records a decision, the options weighed (each with its full list of pros and cons) and its consequences. Follow-up work and "revisit later" notes go in the issue tracker, not the ADR.

## Statuses

- Proposed: a design put aside for later.
- Accepted: decided; in force once merged.

No other statuses, and ADRs are never deleted. A decision changes by amending its ADR (rule 4); one that could simply stop applying was not architectural.

## Template

```markdown
# NNNN: Title

- Status: Accepted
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
