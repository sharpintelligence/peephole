# Fixes

Some updates need more than the version the bot changed. peephole can propose the missing part as a pull request of its own, beside the bot's. It never pushes to the bot's branch, and it never approves or merges a fix: a person does ([ADR 0002](decisions/0002-fixes-on-own-branches.md)).

Fixes are off by default.

## What it fixes

**A checksum left behind.** The bot moved a version in a Dockerfile and the SHA-256 next to the download stayed at the old release:

```dockerfile
ARG GRYPE_VERSION=0.124.0
...
ADD --checksum=sha256:f1ba7e29... https://github.com/anchore/grype/releases/download/v${GRYPE_VERSION}/grype_${GRYPE_VERSION}_linux_amd64.tar.gz /grype.tar.gz
```

The fix replaces each such SHA-256 with the one the project published for the new version, and changes nothing else. peephole proposes it only when all of this holds:

- The pull request is the bot's own work, as for an approval: open, mergeable, every fact gathered, the pull request and every commit and push verifiably the bot's.
- In the Dockerfile, only the values of `ARG` lines changed. Any other change, or a line added or removed, means no fix.
- Each `ADD --checksum=sha256:` line whose address names a moved argument is stale. Every argument in the address needs one value in the file.
- The address is a file of a GitHub release (`https://github.com/<owner>/<name>/releases/download/<tag>/<file>`), and the old version's address is in the same repository.
- The release has exactly one checksum file for the download: one for all files, such as `checksums.txt` or `SHA256SUMS`, or else one for this file alone, such as `<file>.sha256`.
- If the checksum file has a Sigstore bundle (`<checksum file>.sigstore.json`), it verifies: signed by a GitHub Actions workflow of the same repository, for the release's tag or on its default branch, recorded in Sigstore's transparency log ([ADR 0003](decisions/0003-sigstore-for-checksum-files.md)). A checksum file with another kind of signature, such as GPG, gets no fix.
- The sum in the checksum file, GitHub's digest of the file where GitHub has one, and the SHA-256 of the downloaded file are the same, and differ from the old sum.

A checksum file without any signature is used, unless the release of the old version signed its checksum file. The pull request then says so in bold: the new sum rests on the checksum file and the download agreeing, both from the same release.

Downloads from anywhere else, such as `get.helm.sh`, get no fix.

## The pull request

peephole pushes one commit on top of the bot's head commit to `<branch_prefix>pins-<number>`, for example `agent/peephole/pins-47`, and opens a pull request from it into the bot's base branch. The description links the bot's pull request, lists each line with the old and new SHA-256, and says where each sum comes from. GitHub shows the link in the bot's pull request too.

- When the bot's pull request gets a new commit, the fix is rebuilt on top of it and its branch is moved.
- A fix that a person closed is left alone, and so is one that was merged.
- Push nothing to a fix's branch: when the bot's pull request moves, peephole moves the branch to a new commit, and a commit pushed there by hand is lost. To change a fix, close it and open your own pull request.
- If no fix can be worked out or written for a commit, for example because a signature does not verify or GitHub refuses the branch, peephole logs why and tries that commit again after six hours.

The fix's pull request is not the bot's, so peephole does not examine it and never asks for its merge. Review it, merge it, and close the bot's.

## See what it would do

`preview-fix` prints the pull request peephole would open, with the commit and the changed lines, and writes nothing. It needs read access only, from `--token-file` or `GH_TOKEN`:

```sh
peephole preview-fix --repository acme/shop --number 47
peephole preview-fix --repository acme/shop --number 47 --commit <sha>   # another commit of the pull request
```

It downloads the checksum files and the files they describe, so it can take a minute.

## Switch it on

```yaml
fixes:
  enabled: true
  repositories: [acme/shop]
  branch_prefix: agent/peephole/
  github:
    token_endpoint:
      url: https://tokens.example/github-fixes
      bearer_file: /run/secrets/fixes-bearer
```

| Field | Default | Meaning |
| --- | --- | --- |
| `fixes.enabled` | `false` | Propose fixes |
| `fixes.repositories` | none | Where fixes are proposed. Each must be in `repositories` too. |
| `fixes.branch_prefix` | `agent/peephole/` | Where the branches of fixes go. Letters, digits, dots, dashes and underscores, in segments that each end in `/`. It must not overlap `renovate/` or `dependabot/`. |
| `fixes.api_url` | `github.api_url` | Where the branches and pull requests of fixes are written, for a proxy that holds the credential and enforces the prefix itself |
| `fixes.github` | none | A second credential, exactly one of `token_file`, `app` and `token_endpoint`, as for [`github`](configuration.md#github-credentials) |

The credential is used for nothing but the branches and pull requests of fixes. It needs **Contents: write** and **Pull requests: write**. With `app`, each token is narrowed to those two and Metadata. A pull request of the bot that changes a workflow also needs **Workflows: write**; without it GitHub refuses the branch and peephole logs that.

Keep it narrow:

- Restrict it to the prefix where it is issued: a token endpoint can refuse other refs, and a ruleset can stop everything but peephole's account from writing to branches under the prefix, and its account from writing anywhere else.
- Or keep the credential out of peephole: point `fixes.api_url` at a proxy that holds it, forwards only the calls a fix makes, and refuses every branch outside the prefix. peephole then needs only a credential for the proxy. The calls are: create blobs, trees and commits; read a commit; read, create and move a branch under the prefix; list the pull requests from such a branch; open one from it.
- Use an account other than the update bot's, or the fix would count as the bot's work.
- Give CI jobs on branches under the prefix no secrets, as for any pull request that is not reviewed yet.

`serve` warns at every start that fixes are on. **Switch it off** with `fixes.enabled: false` and a restart, or by revoking the credential, which works at once.

peephole fetches Sigstore's trust root from `tuf-repo-cdn.sigstore.dev` when it first verifies a bundle, and again each day.
