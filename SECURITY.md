# Security policy

peephole decides which dependency update pull requests are safe to merge, so a flaw in it can put unsafe code into a project. Treat its decisions as security-relevant.

## Supported versions

peephole has no release yet and is not usable. Once releases exist, security fixes go to `main` and the latest tagged release. Fixes are not backported.

## Reporting a vulnerability

Report privately through GitHub: the **Security** tab, then **Report a vulnerability**, or <https://github.com/sharpintelligence/peephole/security/advisories/new>. Do not open a public issue, pull request or discussion.

Include:

- the peephole version, commit or image digest;
- the policy and configuration involved, with secrets removed;
- steps to reproduce, or a proof of concept;
- the impact: what an attacker gains and needs first.

## What to expect

One maintainer, so these are best-effort targets:

- an acknowledgement within 7 days;
- coordinated disclosure through a GitHub Security Advisory, with the fix released first;
- credit in the advisory if you want it.

There is no bug bounty.

## Scope

In scope: the `peephole` binary, the container image and the release workflow. Examples:

- approving a change that the configured policy says to refuse or hold;
- a forged, tampered or replayed verdict accepted as genuine, including one produced for a different pull request, commit or policy;
- a changelog, release note, pull request description, commit message or package metadata that steers the review, including text that turns a hold into an approval;
- disclosure of a GitHub token or another credential in logs, errors, verdicts or output;
- a signed image or attestation that does not verify.

Out of scope: vulnerabilities in GitHub, doorstep, package registries or other software peephole talks to (report upstream), and misconfiguration the documentation warns against.

## Design stance

Changelogs, release notes and other text from the dependency being updated are untrusted input. They may inform a review but must never be able to loosen a decision.
