# Fixes

Some updates need more than the version the bot changed. peephole can propose the missing part as a pull request of its own, beside the bot's. It never pushes to the bot's branch ([ADR 0002](decisions/0002-fixes-on-own-branches.md)). A person merges a checksum fix; a [repair by a coding agent](#repairs-by-coding-agents) is judged and merged like an update.

Fixes are off by default.

## What it fixes

**A checksum left behind.** The bot moved a version and the SHA-256 of the download stayed at the old release. peephole finds this in two kinds of files. The name decides which kind a file is: `Dockerfile`, `Containerfile`, `Dockerfile.<name>`, `Containerfile.<name>` and `<name>.Dockerfile` are Dockerfiles, and every name that ends in `.yml` or `.yaml` is YAML, also `Dockerfile.yaml`. Capitals matter: `main.YML` is neither, and is not read.

In a Dockerfile, an `ARG` and an `ADD --checksum` line:

```dockerfile
ARG GRYPE_VERSION=0.124.0
...
ADD --checksum=sha256:f1ba7e29... https://github.com/anchore/grype/releases/download/v${GRYPE_VERSION}/grype_${GRYPE_VERSION}_linux_amd64.tar.gz /grype.tar.gz
```

In a YAML file, such as the defaults of an Ansible role, a version key and a `<name>_url` and `<name>_sha256` beside it in the same mapping:

```yaml
lego_version: "5.6.0"
lego_url: "https://github.com/go-acme/lego/releases/download/v{{ lego_version }}/lego_v{{ lego_version }}_linux_amd64.tar.gz"
lego_sha256: "77cb4e0c..."
grype_url:
  amd64: https://github.com/anchore/grype/releases/download/v{{ grype_version }}/grype_{{ grype_version }}_linux_amd64.tar.gz
  arm64: https://github.com/anchore/grype/releases/download/v{{ grype_version }}/grype_{{ grype_version }}_linux_arm64.tar.gz
grype_sha256:
  amd64: sha256:f1ba7e29...
  arm64: sha256:819e5be3...
```

A file that does not show the pairing itself, such as the `env` block of a workflow whose download address is in a script, needs a [rule](#pair-versions-and-checksums-by-rule).

The fix replaces each such SHA-256 with the one the project published for the new version, and changes nothing else. peephole proposes it only when all of this holds:

- The pull request is the bot's own work, as for an approval: open, mergeable, every fact gathered, the pull request and every commit and push verifiably the bot's.
- Only version values changed in the file, at most 25 of them. Any other change, or a line added or removed, means no fix.
  - In a Dockerfile, only the values of `ARG` lines.
  - In a YAML file, only one-line values of keys whose name ends in `_version` (or `_VERSION`), or of the version a rule names, on the same line as their key, with the same quotes. The value is text or a whole number: one that YAML reads as a fraction, such as `1.10`, which Ansible would turn into `1.1`, means no fix. A YAML file whose diff adds no line that mentions a version is not read at all. A key that appears twice in its mapping, a mapping with a merge key (`<<`), an anchor on the value or a line inside a block of text means no fix.
- The file has at most 256 KiB, before and after the update. A larger Dockerfile or YAML file means no fix for the whole pull request if its changed lines could be such version values. It is passed over like a smaller one if they could not: a line was added or removed, a changed line is not an `ARG` line, or, in a YAML file that no rule names, a changed line does not contain `_version`. A large lock file, such as `pnpm-lock.yaml`, is therefore usually passed over.
- The checksums that belong to the version are found by the structure of the file, never by similar names elsewhere ([ADR 0005](decisions/0005-yaml-checksums-paired-by-structure-or-rule.md)):
  - In a Dockerfile, each `ADD --checksum=sha256:` line whose address names a moved argument. Every argument in the address needs one value in the file.
  - In a YAML file without a rule, each `<name>_url` in the version's own mapping whose address names the version as `{{ <version key> }}`, together with the `<name>_sha256` in the same mapping. The address names no other variable and no filter; both are single values, or mappings with the same keys whose values are single values, for example one per architecture. A `<name>_url` without a `<name>_sha256`, such as one for a checksum file that Ansible reads at run time, is left alone.
  - In a YAML file with a rule, only the checksums the rule names.
- The address, with the version written out, is at most 4096 bytes long.
- The SHA-256 is a value of its own, with or without `sha256:` before it, on the line of its key. A folded address (`>-`) must stay on one line, and a file with Windows line endings gets no fix.
- The old SHA-256 is the one the old release has for the old download: GitHub's digest of it, or where GitHub has none, the sum in the old release's checksum file. A checksum paired with the wrong download is never replaced. No signature of the old release is verified, with or without [keys](#projects-that-sign-with-gpg): that file only says which download the sum you already merged belongs to. If it is false, a fix can write a genuine, verified sum of the new release beside the wrong download, which breaks the build and installs nothing. Many projects also signed nothing in their older releases.
- The address is a file of a GitHub release (`https://github.com/<owner>/<name>/releases/download/<tag>/<file>`, where a slash in the tag is `/` or `%2F`), and the old version's address is in the same repository. A download from another host is fixed only under [conditions of its own](#downloads-outside-github-releases), which take the place of this one, the one before it and the three after it.
- The release has exactly one checksum file for the download: one for all files, such as `checksums.txt` or `SHA256SUMS`, or else one for this file alone, such as `<file>.sha256`. A release that publishes only the downloads gets no fix, even where GitHub shows a digest for each.
- If the checksum file has a Sigstore bundle (`<checksum file>.sigstore.json`), it verifies: signed by a GitHub Actions workflow of the same repository, for the release's tag or on its default branch, recorded in Sigstore's transparency log ([ADR 0003](decisions/0003-sigstore-for-checksum-files.md)).
- If the checksum file has an OpenPGP (GPG) signature (`<checksum file>.asc`, `.sig` or `.gpg`), the configuration lists [keys for the project](#projects-that-sign-with-gpg) and every such signature verifies under them, and so does every one for the download itself ([ADR 0011](decisions/0011-openpgp-keys-named-in-configuration-by-fingerprint.md)). Without keys for the project it gets no fix, unless a Sigstore bundle is beside the signature: the bundle then decides alone, and the signature is passed over.
- A checksum file with another kind of signature and no Sigstore bundle, such as a certificate (`.pem`) or minisign (`.minisig`), gets no fix.
- The sum in the checksum file, GitHub's digest of the file where GitHub has one, and the SHA-256 of the downloaded file are the same, and differ from the old sum.

A checksum file without any signature is used, unless the release of the old version signed its checksum file or the configuration lists keys for the project. The pull request then says so in bold: the new sum rests on the checksum file and the download agreeing, both from the same release.

A version that a role sets in one file and a checksum in another, or an address built from other variables, such as `{{ tool_arch }}` or a file name in a key of its own, gets no fix unless a rule pairs them. The values in an inventory can override a role's defaults; peephole fixes the file the bot changed and knows nothing of the inventory.

Downloads from anywhere else get no fix, unless their host is [listed in the configuration](#downloads-outside-github-releases).

### What the bot's pull request says

With or without fixes, the bot's pull request goes to a person, because no check covers a version that moves without the checksums of its downloads. Where only version values changed in a file and every SHA-256 paired with one of them stayed, its `unexpected-change` reason says so, next to the line that changed:

```text
Dockerfile: GRYPE_VERSION went from 0.122.1 to 0.124.0, and the SHA-256 paired with it on lines 57 and 63 did not change
```

Version and checksums are paired as above: by the file, or by a [rule](#pair-versions-and-checksums-by-rule), which is used for this text also while `fixes.enabled` is `false`. The text says what was compared: it does not say that a checksum is wrong, and the conditions on the release, its checksum file and its signature are for the fix alone. It changes no outcome.

A pull request of the bot that moves the version **and** every checksum in a Dockerfile is another matter: it can be approved, with [an entry and a rule](configuration.md#tools-that-a-dockerfile-downloads) in the policy. A checksum fix never is, although its files look the same: it holds a commit that peephole wrote, and only the bot's own work and recorded repairs qualify. If your bot can write the checksums itself, its pull request [needs no fix](configuration.md#tools-that-a-dockerfile-downloads).

While a fix is open for the commit that the comment is about, the comment links it below the last `unexpected-change` reason:

```text
  - peephole proposed the checksums for this commit in #48, for a person to review
```

The link comes with the poll after the one that led to the fix. It goes with the next poll when the fix was closed or marked, when peephole could not bring it up to the bot's commit, or when fixes are switched off. It can be missing for a poll after a restart, or after GitHub could not be read.

The text is for a [Dockerfile or a YAML file](#what-it-fixes) of at most 256 KiB. A version with more than 100 checksums gets none, and an `ARG` that several build stages declare is named once.

## Repairs by coding agents

Where an update fails a check, a reviewer objects to it, or the base branch has since changed the same lock file (`base-changed`), a coding agent can change the code until the update works. It runs in the job service of [`reviews.jobs`](configuration.md#configyaml), which has to let peephole start jobs with a checkout of the repository.

```yaml
fixes:
  enabled: true
  repositories: [acme/shop]
  agents:
    repositories: [acme/shop]
```

| Field | Meaning |
| --- | --- |
| `repositories` | Where agents repair updates. Each has to be in `fixes.repositories` too. |
| `agent` | The agent of the job service, `pi` by default |
| `time_limit` | How long one job may take, `1h` by default and at most `2h` |
| `at_once` | How many repairs are worked on at once, `1` by default |

1. peephole asks for a repair when no check runs any more and nothing else about the update is for a person. It asks once per commit of the bot and at most five times a week for one update, and an update that was given up rests for a week. An update that changes anything in `.github` is not repaired.
2. The agent starts from the bot's commit, brings it up to date with the base branch and pushes a branch of the job service. Its result names the commit that it pushed, and peephole uses nothing else from that branch. If the job fails or pushes nothing that can be used, peephole tries again, three jobs in all. If the agent says that it cannot be done, no other job follows.
3. peephole makes one commit of its own from the bot's change and the repair, and opens a pull request under `branch_prefix`. A result that changes anything in `.github`, or more than 100 files, is not used.
4. That pull request takes the same way as the bot's: the same checks, a new review and the same soak. This holds only for the exact commit that peephole recorded. After a push by anyone else, a person decides. If it fails a check or the reviewer objects, it goes back to an agent with what is wrong, up to three times, and the pull request gets the new commit.

A repair stays when the bot only brings its branch up to date. peephole closes it when the bot's pull request is no longer open, when a newer version was repaired, or when the base branch changed the same lock file or conflicts with it. In the last case the update is repaired anew.

Without `agents`, or for a repository taken out of its list, open repairs are no longer looked at, and a person merges or closes them.

## Downloads outside GitHub releases

Some projects publish their downloads on a host of their own, and only notes and signatures in their GitHub releases. helm does: its files are on `get.helm.sh`. peephole fixes the checksum of such a download only on a host that the configuration lists, with the GitHub repository of the project and the way its tags are written:

```yaml
fixes:
  hosts:
    get.helm.sh:
      repository: helm/helm
      tag: v{version}
```

| Field | Meaning |
| --- | --- |
| the key | The host, in lowercase. It is matched exactly: `get.helm.sh` covers neither `mirror.get.helm.sh` nor `helm.sh`. No port, no address in numbers, and not `github.com`. |
| `repository` | The GitHub repository whose release notes name the downloads |
| `tag` | The tag of the release for a version. `{version}` is the only variable; around it letters, digits, dots, dashes, underscores and plus signs. |

The list is for the whole installation, and a host is listed for one repository. A host that several projects share, such as an object store or a content delivery network, can be listed for one of them only: downloads of the others on it get no fix. Every source is compared with every other, and signatures are verified under the [keys you list for the project](#projects-that-sign-with-gpg). The conditions on the pull request and the file [above](#what-it-fixes) stay, and in place of those on a GitHub release all of this holds ([ADR 0008](decisions/0008-download-hosts-named-in-configuration-and-in-release-notes.md)):

1. The address is `https://<host>/<path>/<file>` on a listed host, with no port, user, query, fragment or escape. Its path has only letters, digits, dots, dashes, underscores, plus signs and tildes.
2. The old address is on the same host and differs from the new one only by the version that moved. An address that names two versions that moved gets no fix. Every place where the text of the new version stands in the address is taken for the version, so a short version that also occurs elsewhere in it, such as `4` in `x86_64`, gets no fix. The old and the new version have only letters, digits, dots, dashes, underscores and plus signs.
3. The repository has a published release for the tag of the old version and for the tag of the new one.
4. The notes of the new release name the address on a line that holds exactly one SHA-256, in lowercase, with no letter or digit directly before or after it. Every line that names the address must hold one sum, and all the same. Nothing is read from the lines around it.
   - The address is there whole: after `(`, `<`, `"`, a space, a tab or the start of the line, and before `)`, `>`, `"`, a space, a tab or the end of the line.
   - The address inside a longer one, such as `<address>.sha256sum` or an address that only contains this one, does not name it.
   - The address written in any other way anywhere in the notes means no fix: in backticks, in a table, in square brackets, or with a comma, a colon, a full stop, a query or a fragment after it.
   - A line that names the address holds no other address than `<address>.sha256` and `<address>.sha256sum`, and only ASCII text without control characters other than tabs.
5. The notes of the old release name the old address with the old SHA-256 in the same way. A checksum paired with the wrong download is never replaced.
6. A checksum file is beside the download: `<address>.sha256` or `<address>.sha256sum`. One that the host does not have (it answers 404) is passed over, but one must exist, and any other failure means no fix. A host that answers something else than 404 for a file it does not have, as many object stores do with 403, gets no fix, whatever it publishes: peephole cannot tell there that a signature is absent (condition 9).
7. The sum in the notes, the sum in each checksum file and the SHA-256 of the downloaded file are the same, and differ from the old sum.
8. If `fixes.keys` lists keys for the repository, the new release has an OpenPGP signature for each checksum file of condition 6: `<file>.sha256.asc` for `<address>.sha256`, for example, or the same with `.sig` or `.gpg`. At least one of these checksum files names the download beside its sum: a signed file that holds only the sum could be the one of an older release. Every such signature verifies, and so does every `<file>.asc`, `.sig` or `.gpg` for the download itself, which the release need not have. What a signature and its key must be is [the same as for a GitHub release](#projects-that-sign-with-gpg).
9. No other signature is found, because peephole does not pass over one that it cannot verify. It looks for a name that ends in `.asc`, `.sig`, `.gpg`, `.pem`, `.minisig`, `.sigstore.json` or `.sigstore`, for the old version and the new one, in these places and in no other:
   - In each release, a file named `<file>`, `<file>.sha256` or `<file>.sha256sum` with one of these endings. Without keys for the repository any of them means no fix. With keys, one in the new release means no fix if it is not an OpenPGP signature as in condition 8, such as a Sigstore bundle or a certificate, or if it is for a checksum file that the host does not have. One in the old release means no fix if the new release has none with the same ending for the same file. The signatures of the old release are not verified.
   - On the host, `<address>`, `<address>.sha256` and `<address>.sha256sum` with one of these endings. Any of them means no fix, with or without keys. Only a 404 means that there is none.
   - In each release, a checksum file for all downloads, such as `checksums.txt` or `SHA256SUMS`, with one of these endings. Any of them means no fix.
10. Neither release has a checksum file for all downloads, signed or not. peephole does not compare one for a download outside GitHub.

**helm needs its keys listed.** Its releases carry a GPG signature for every file and every checksum file, so without [`fixes.keys`](#projects-that-sign-with-gpg) for `helm/helm` it gets no fix:

```yaml
fixes:
  hosts:
    get.helm.sh:
      repository: helm/helm
      tag: v{version}
  keys:
    helm/helm:
      file: /etc/peephole/keys/helm.asc
      fingerprints:
        - 0123456789ABCDEF0123456789ABCDEF01234567   # one for each maintainer who signs releases
```

helm's maintainers sign with keys of their own, and two releases in a row can have different signers. List the key of each one you trust: a release signed with any other key gets no fix. helm publishes the keys in the `KEYS` file of its repository, which has several blocks of armor, so [export the listed keys into one](#projects-that-sign-with-gpg).

With verified signatures the pull request names each of them and the key it verifies against. For a project that publishes no signature it says in bold that none was found: the new sum rests on the host and the notes of the project's GitHub release agreeing. Everyone who can edit the release can change the notes. Notes that GitHub or a release tool generates also carry the titles of merged changes, so a line with an address and a sum can come from whoever wrote such a title.

**The same comparison can carry an approval.** If [`dockerfile_args`](configuration.md#downloads-from-other-hosts) of the policy lists the host as well, a pull request of the bot that moves the version and all checksums in a Dockerfile can pass without a person. That needs the keys of the project, and a fix itself is still never approved.

peephole fetches the checksum files and the download from a listed host, and from wherever that host redirects, over public HTTPS only. A [rule](#pair-versions-and-checksums-by-rule) may name an address on a listed host too.

## The pull request

peephole pushes one commit on top of the bot's head commit to `<branch_prefix>pins-<number>`, for example `agent/peephole/pins-47`, and opens a pull request from it into the bot's base branch. The description links the bot's pull request, names the commit it carries, lists each line with the old and new SHA-256, and says where each sum comes from. GitHub shows the link in the bot's pull request too.

- When the bot's pull request gets a new commit, the fix is rebuilt on top of it: its branch is moved, and its title and description are written anew for the new commit. What a person wrote in them is lost, so write a comment instead. If GitHub refuses the new description after the branch was moved, the fix carries the new commit under the old description until peephole tries again, as described below: compare the commit that the description names. It then writes the commit again too, so that both come from the same downloads. After a restart it only tries again if the old description still has the sentence that says which pull request the fix carries.
- When peephole is done with an open fix, it says why at the top of the fix's description, under the line **peephole no longer updates this pull request.** It does that in these cases:

  | The bot's pull request | The fix |
  | --- | --- |
  | Got a new commit that leaves no checksum behind | Closed |
  | Got a new commit that changes a Dockerfile or a YAML file in a way that gets no fix, so that a checksum may be left behind | Closed, and the notice says so |
  | Got a new commit for which a fix is refused, for example because a signature does not verify, sources disagree or the release has no checksum file | Stays open and is marked at the first refusal, with the reason: it is still for an earlier commit. Write the checksums by hand or close it. peephole does not come back to it, also not for a later commit. |
  | Was closed without a merge, also when the bot replaced it with a new pull request | Closed |
  | Was merged without the fix, and the base branch already has every file that the fix changes, byte for byte | Closed |
  | Was merged without the fix, and a file differs or cannot be compared | Stays open and is marked: the base branch may now have the new version with the old checksums, and the fix is what repairs it. Merge it if it does, close it otherwise. |

- A new commit counts as leaving no checksum behind when no Dockerfile or YAML file that the bot changes still has a SHA-256 that it had before. The digest of an image does not count, and neither does the checksum of an `ADD` line whose address stayed the same with its arguments written out. In doubt, for example in a YAML file whose diff mentions no version, or for an address with a variable that the Dockerfile also sets with `ENV`, the notice says that a checksum may be left behind.
- peephole does this once for a fix. A fix whose description starts with the line is yours: reopened or left open, peephole neither rebuilds it, nor closes it again, nor writes to its description. Finish it by hand or in a pull request of your own.
- Keep the line first. If you write above it or remove it, peephole takes an open fix back: it moves the branch at the bot's next commit, and a commit pushed there by hand is lost, or it closes the fix again.
- A fix that is closed stays closed, whoever closed it, and so does one that was merged. peephole never reopens a pull request and opens no second fix for the same pull request of the bot. The branch is kept, so a closed fix can be reopened.
- A fix is closed when the bot's pull request is closed first. To keep a fix, merge it before you close the bot's.
- A fix stays as it is while the bot's pull request is open but no longer the bot's own work, for example after a person pushed to it or while it conflicts, and when a fix for a new commit fails without a refusal: after a failure that can pass by itself, when GitHub does not let peephole read something, or after an error inside peephole.
- Every open pull request from a branch named `<branch_prefix>pins-<number>` in the repository itself is treated as peephole's fix for that number, also one that a person opened by hand. Before peephole closes or marks one, GitHub must say that the pull request with that number is the update bot's and no longer open, or that it is still open at the commit that gets no fix.
- Push nothing to a fix's branch: when the bot's pull request moves, peephole moves the branch to a new commit, and a commit pushed there by hand is lost. To change a fix, close it and open your own pull request.
- If no fix can be worked out or written for a commit, peephole logs why and tries that commit again later. After a refusal it waits six hours: a signature that does not verify, sources that disagree, GitHub refusing the branch, a release without the download or a checksum file, or any failure it does not know, such as an error inside peephole itself. After a failure that can pass by itself it waits ten minutes, then twice as long each time, up to six hours: a timeout, a connection that is refused, reset, closed before the server answers or cut off in the middle of a file, an answer of 408, 429 or 500 and above, or GitHub's rate limit, where it waits for the reset.
- A project can upload the files of a release some minutes after it publishes the release. peephole also tries again after ten minutes, then twice as long each time, while a GitHub release that is less than six hours old lacks the download or a checksum file, if the old release has one checksum file and the pinned SHA-256 is in it. It does the same while the checksum file lacks a Sigstore bundle or an OpenPGP signature that the one of the old release has. It does not wait for a signature of the download itself: one that is uploaded after the fix was worked out is not checked. For a project whose old release has no such file, and for a [download outside GitHub](#downloads-outside-github-releases), it waits six hours as after any refusal.
- The [metrics](architecture.md#metrics) `peephole_fixes_waiting` and `peephole_fix_proposals_total` show whether fixes are worked off and how they end.

Fixes are worked out one at a time, beside the polls, so a large download delays neither a decision nor a merge.

The fix's pull request is not the bot's, so peephole does not examine it and never asks for its merge. Review it, merge it, and close the bot's.

## See what it would do

`preview-fix` prints the pull request peephole would open, with the commit and the changed lines, and writes nothing. It needs read access only, from `--token-file` or `GH_TOKEN`:

```sh
peephole preview-fix --repository acme/shop --number 47
peephole preview-fix --repository acme/shop --number 47 --commit <sha>   # another commit of the pull request
peephole preview-fix --repository acme/shop --number 47 --config peephole.yaml   # with fixes.pins, fixes.hosts and fixes.keys
```

Without `--config` it knows no host outside GitHub and says that such a download is not from a GitHub release, and it knows no keys and refuses a checksum file that is signed with GPG only. With `--config` it reads the key files that `fixes.keys` names, so run it where they are.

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
| `fixes.pins` | none | [Rules](#pair-versions-and-checksums-by-rule) that pair a version with its checksums in a YAML file, by repository. Each repository must be in `fixes.repositories`. The rules also word [the reason on the bot's pull request](#what-the-bots-pull-request-says), whether or not `fixes.enabled` is set. |
| `fixes.hosts` | none | [Hosts outside GitHub](#downloads-outside-github-releases) from which a project publishes its downloads, each with the project's GitHub repository and the form of its tags. The policy can [let approvals rest on one](configuration.md#downloads-from-other-hosts), whether or not `fixes.enabled` is set |
| `fixes.keys` | none | [OpenPGP keys](#projects-that-sign-with-gpg) that sign the checksum files and downloads of a project, by the project's GitHub repository: a file of public keys and the fingerprints that count |

The credential is used for nothing but the branches and pull requests of fixes: it writes the branches, opens the pull requests, and changes the title and description of a fix and closes it. It needs **Contents: write** and **Pull requests: write**. With `app`, each token is narrowed to those two and Metadata. A pull request of the bot that changes a workflow also needs **Workflows: write**; without it GitHub refuses the branch and peephole logs that.

Keep it narrow:

- Restrict it to the prefix where it is issued: a token endpoint can refuse other refs, and a ruleset can stop everything but peephole's account from writing to branches under the prefix, and its account from writing anywhere else.
- Or keep the credential out of peephole: point `fixes.api_url` at a proxy that holds it, forwards only the calls a fix makes, and refuses every branch outside the prefix. peephole then needs only a credential for the proxy. The calls are: create blobs, trees and commits; read a commit; read, create and move a branch under the prefix; list the pull requests from such a branch; open one from it; change the title and description of one from it, and close it.
- Use an account other than the update bot's, or the fix would count as the bot's work.
- Give CI jobs on branches under the prefix no secrets, as for any pull request that is not reviewed yet.

`serve` warns at every start that fixes are on. **Switch it off** with `fixes.enabled: false` and a restart, or by revoking the credential, which works at once.

**Close the open fixes yourself** when you switch fixes off or take a repository out of `fixes.repositories`. peephole writes nothing where fixes are off, so it neither closes nor marks the fixes that are still open there, and they stay at the commit they carry. This lists them, with your own `branch_prefix`:

```sh
gh pr list --repo acme/shop --state open --limit 1000 --json number,title,headRefName \
  --jq '.[] | select(.headRefName | startswith("agent/peephole/pins-")) | "#\(.number) \(.title)"'
```

If you switch fixes on again, peephole looks after those that are still open and not marked.

peephole fetches Sigstore's trust root from `tuf-repo-cdn.sigstore.dev` when it first verifies a bundle, and again each day.

## Projects that sign with GPG

Some projects sign the checksum file of a release with OpenPGP: `SHA256SUMS.asc` beside `SHA256SUMS`, for example. A signature names only a key, and nothing in a release says whose key it is. So peephole verifies such a signature only under keys that the configuration lists for the project, and without them the release gets no fix:

```yaml
fixes:
  keys:
    acme/tool:
      file: /etc/peephole/keys/tool.asc
      fingerprints:
        - 0123456789ABCDEF0123456789ABCDEF01234567
```

| Field | Meaning |
| --- | --- |
| the key | The GitHub repository of the project that publishes the download, not the repository peephole watches. For a [download outside GitHub](#downloads-outside-github-releases) it is the `repository` of its host. Capitals do not matter. |
| `file` | A file on peephole's disk with the project's public keys: exactly one block of ASCII armor, from `-----BEGIN PGP PUBLIC KEY BLOCK-----` to its end, and nothing else. It may hold more keys than are listed. A listed key needs its own signature over its user ID, which `gpg --export` always writes. |
| `fingerprints` | The primary keys in the file that may sign, each by its full fingerprint of 40 hex digits, without blanks. A key ID or the fingerprint of a subkey is refused. |

The list is for the whole installation. peephole reads each file once, when `serve` starts with `fixes.enabled: true`, and does not start if a file cannot be read or lacks a listed key. `config validate` reads them in the same way and reports the same errors, so run it where the files are. While fixes are off neither reads them, unless the policy [lists a download host](configuration.md#downloads-from-other-hosts): to check the files before you switch fixes on, validate a configuration with `fixes.enabled: true`. `preview-fix --config` reads them in any case. It never fetches a key, and takes none from the watched repository or from the release. To change a key, replace the file and restart.

**Get the key** from where the project publishes it, and compare its fingerprint with one the project states somewhere else, such as its documentation or its website over HTTPS:

```sh
gpg --show-keys --with-fingerprint tool.asc          # the fingerprint of each primary key
gpg --import project-KEYS                            # a file with several blocks or with text in it
gpg --armor --export <fingerprint> > tool.asc        # becomes one block
```

With keys listed for a project, all of this holds for its GitHub releases in place of the condition on an OpenPGP signature [above](#what-it-fixes):

- The release has an OpenPGP signature for its checksum file. Listing keys says that the project signs with them, so a release without one gets no fix, also when a Sigstore bundle beside the checksum file verifies. For a project that has moved from OpenPGP to Sigstore, remove its entry.
- Every file named `<checksum file>.asc`, `.sig` or `.gpg` verifies over the checksum file, also when a Sigstore bundle beside it verifies.
- Every file named `<file>.asc`, `.sig` or `.gpg` verifies over the download itself. A release that signs the download and not the checksum file still gets no fix.
- A signature of cosign named `.sig` is passed over in both places, but only when all of this holds: its certificate (`.pem`) and a Sigstore bundle for the same file are beside it, the bundle verifies as [above](#what-it-fixes), and the `.sig` is one ECDSA signature in base64, as cosign writes it. It does not count as the OpenPGP signature the release needs. Any other `.sig` that does not verify as OpenPGP means no fix.
- So a project that signs its checksum file with OpenPGP and each download with cosign, as `<file>.sig` and `<file>.pem` without a Sigstore bundle for the download, gets no fix. Removing its entry helps only if a Sigstore bundle is beside the checksum file, because without keys the OpenPGP signature alone means no fix. Otherwise write the checksums by hand until the project publishes a bundle for each download.
- A Sigstore bundle for the download itself is read only to pass over such a `.sig`. Without such a `.sig` the bundle is not looked at, whether it would verify or not.
- The signature file is one detached signature over binary data, as `gpg --detach-sign` writes it, with or without `--armor`, and nothing else: no clearsigned file, no signature over text (`--textmode`), no second signature.
- It is hashed with SHA-256, SHA-384 or SHA-512.
- It is made by a listed primary key or by a signing subkey of one, and both are RSA of at least 2048 bits or Ed25519, in the key format of version 4. Other kinds, such as ECDSA, DSA or a version 6 key, get no fix, and a listed key of such a kind stops the start.
- **The key is valid now.** A signing key or primary key that has expired or is revoked means no fix, also for a signature that was made while the key was valid: the time in a signature is written by whoever signs. A signature that has expired, is dated in the future or is older than its key means no fix too.

When a project's key expires, its fixes stop and the log says `key expired`. Projects usually extend the expiry and publish the key again: get it, check that the fingerprint is the same, replace the file and restart. A key that the project replaced has a new fingerprint, which belongs in the configuration only after the same comparison as for the first.

**A signature does not name its release.** It shows that the holder of the key signed these sums at some time, not that they are the sums of this version. Where the names of a project's files carry the version, a checksum file of another release lists no sum for the download and gets no fix. Where they do not, whoever can change the project's releases can put the signed files of an older release into a new one, and the fix then pins the older file. A checksum file that holds only the sum, such as helm's `.sha256`, names no file either, so for a download outside GitHub another one must name it, as helm's `.sha256sum` does.

The pull request names the fingerprint the signature verified against and the repository it is listed for. The other conditions stay: the sum must still be the one in the downloaded file, and in GitHub's digest where GitHub has one.

For [downloads outside GitHub releases](#downloads-outside-github-releases) the same keys count, and the signature and its key must be of the same kinds. Which files need a signature is in condition 8 there. It is stricter in three ways: a signature of cosign or a Sigstore bundle is never passed over, a signature that the old release has must be in the new one too, and a signed checksum file must name the download.

## Pair versions and checksums by rule

Some files do not show which checksum belongs to which version and download, for example a workflow that sets the version and the checksums in `env` and downloads in a script. A rule says it for one file:

```yaml
fixes:
  pins:
    acme/shop:
      - file: .github/workflows/scan.yml
        version: env.GRYPE_VERSION
        checksums:
          env.GRYPE_SHA256_AMD64: https://github.com/anchore/grype/releases/download/v{version}/grype_{version}_linux_amd64.tar.gz
          env.GRYPE_SHA256_ARM64: https://github.com/anchore/grype/releases/download/v{version}/grype_{version}_linux_arm64.tar.gz
```

| Field | Meaning |
| --- | --- |
| `file` | The YAML file, by its path in the repository. Its name ends in `.yml` or `.yaml`, in small letters; any other is refused. |
| `version` | The key that holds the version: keys from the top of the file joined with dots, and the position in a list as a number, such as `jobs.scan.steps.0.env.GRYPE_VERSION` |
| `checksums` | Each key that holds a SHA-256, written the same way, with the address of its download. `{version}` is the only variable, and the address must be a file of a GitHub release or a file on a host in [`fixes.hosts`](#downloads-outside-github-releases). |

Every condition above still holds: only the version named in a rule may change, the file must have one YAML document, and each checksum is a value of its own on the line of its key. With a rule for a file, peephole pairs nothing else in it by itself. A version that changed in that file but is named in no rule means no fix.
