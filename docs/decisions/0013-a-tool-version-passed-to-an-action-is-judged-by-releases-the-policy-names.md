# 0013: A tool version passed to an action, named in mise.toml or in an ARG of a Dockerfile is judged by the releases of a repository the policy names

- Status: Accepted
- Date: 2026-12-28

## Context

Many workflows install a program through an action and name its version in an input of that action:

```yaml
- uses: sigstore/cosign-installer@<commit> # v4.1.2
  with:
    cosign-release: v3.1.7
```

An update bot proposes a new value for such an input like any other update. Until now no check read the line. It was a change of a workflow that nobody could explain, so each of these pull requests went to a person, however ordinary, and came back with every release of the tool.

The value is text. It names no content, unlike the digest of an image, the hash of a Go module or the commit of an action. Nothing in the workflow says which repository releases the program, how the action turns the value into a download, or whether it downloads a release at all. Four questions follow, and each is expensive to answer differently later, because the answer is part of the public policy format, of what is stored about a version, or of whom an approval believes:

- who may say that an input of an action names a release of a repository;
- how the value becomes the one release that is asked for, when some values carry a `v` and some do not;
- what stands in for content: what the soak counts from, and what counts as a release that was changed;
- under which name a database of vulnerabilities knows the program.

A workflow runs with the token and the secrets of the repository ([0009](0009-a-pin-inside-a-composite-action-is-an-update-of-its-own.md)), so a wrong answer lets a program of somebody else's choosing run there. Readers that interpret what a format could mean have been bypassed before; readers that compare the old text, the recorded change and the new text have not.

### Versions in mise.toml

Programs are also named in `mise.toml`, the file of the version manager mise, with the address and the checksum of each platform's file in `mise.lock` beside it. Both files count as package files, so in shadow mode every such update went to a person. The real ones changed one line of `mise.toml`, and in `mise.lock` the version, the specifier and for each platform the checksum and two addresses of the same file, one of them at GitHub's API. Some also gained a line `checksum_source = "mise-versions"` for every platform. mise writes it when it took the checksum from a list of its own and did not download the file.

Here the version does come with content, so more can be compared than for an input. But a lock file names whatever its author wrote. The table shows what mise 2026.10.10 did with lock files that were changed by hand. It ran with `MISE_LOCKED=1`, which allows only what the lock file names, on a server of the tests in place of every host. These are observations of one version.

| What the change hides | What mise did |
| --- | --- |
| The address and the checksum of a file of somebody else, on github.com or another host | installed that file |
| The address and the checksum of another platform's file of the same release | installed that file |
| Another checksum, with or without the line `checksum_source` | refused, and refused as well without `MISE_LOCKED` |
| No checksum, or no address | refused |
| The first address does not answer | installed the file of the address at the API |
| Another `backend`, or `provenance` that is gone or has another value | installed the file of the lock file as if nothing had changed, and asked nobody about attestations |
| Another version in the lock file than in `mise.toml`, a second entry of the tool, a platform twice | refused |
| Unknown fields in the entry, such as `install`, `tree` or `signer`, or an unknown origin of the checksum | installed the file as if they were not there |
| A table of options in the entry, or a list of texts as `additional_artifacts` | refused |

So mise holds a file against the checksum of the lock file, and nothing in the lock file against the project. Whoever wants to know that it names what the project released has to compare the two.

### Versions in an ARG of a Dockerfile

A Dockerfile can give the version of a tool to an `ARG` above its first stage, put it into the addresses of `ADD` lines and have the checksum of each download beside it. The Dockerfile of this repository has five tools of this kind. An update of one changes the version and the checksum of every platform, and nothing else.

**An update bot does not write these checksums by itself.** With settings that match only the value of the `ARG`, its pull requests move the version alone and the build fails. The ones seen so far are of this kind, one with the same version in a workflow and one with it in `mise.toml`. They become complete by a commit of a person, or by a [fix](0002-fixes-on-own-branches.md) that peephole proposes.

Renovate has a datasource for the checksums of release files, `github-release-attachments`. It finds the file with the old checksum in the old release and returns the checksum of the same file in the new one. It asks GitHub for a release by the version exactly as the Dockerfile has it, so without more settings it works only where this value is the whole tag. Of the five tools that is true for uv, and the hosted bot has written both of its checksums in the commit that moves the version. The tags of Syft, Grype and kustomize have a prefix that the value lacks. A template in the settings can add it to the value that is looked up, without a change of the Dockerfile. helm is not a file of a GitHub release at all.

As with the lock file of mise, what is beside the version ties it to content. BuildKit refuses a download whose content does not have the checksum, whatever address it asked. What the checksum belongs to is only in the address, and to know the address the value has to be put into it. The rules for that are those of a language: a stage can give the argument another value, a line can go on in the next one, and a text of several lines can hold what looks like an instruction. The table shows what the BuildKit of Docker 29.4.2 did with such forms, on a server of the tests in place of every host. These are observations of one version, and CI repeats them with the one it has.

| What the Dockerfile has | What BuildKit did |
| --- | --- |
| The version above the first `FROM`, `ARG NAME` in the stage, and `${NAME}` in the address | asked for the address with the version, and stopped if the content did not have the checksum |
| `ENV NAME` or `ARG NAME` with another value in the stage, or another value from `--build-arg` | asked for the address with the other value, and stopped at the checksum |
| No `ARG NAME` in the stage above the download | asked for the address without any version, and stopped at the checksum |
| `$NAME` without braces, or another `ARG` that takes the value | asked for the address with the version |
| The line of the download below one that ends in a backslash, also with a comment in between | took it for a part of the line above and asked for nothing |
| The same below a line that ends in a backtick, with `# escape` set to the backtick | the same |
| The download inside a text of several lines (`<<EOF`) | wrote it into a file and asked for nothing |
| The `FROM` of the stage, or the line of the version, inside of something longer | failed, because there was no such stage or the line could not be read |
| A stage built on one that declares the argument | had the value too, without a line that names it |
| A base image whose own environment has a variable of the argument's name | asked for the address with the version. Without `ARG NAME` in the stage it asked for the one with the value of the image |

## Decision

The policy has a list `tool_inputs`. An entry names an `action`, one `input` of it, the `repository` on GitHub that releases the tool, and optionally `release_tag` and `advisory_packages`. The tie between the input and the repository is believed because the operator wrote it, as a release source is ([0010](0010-release-notes-from-hosts-the-policy-names.md)) and as a download host is ([0008](0008-download-hosts-named-in-configuration-and-in-release-notes.md)). It never comes from the pull request, from a comment for the update bot, from the bot's description or from an answer of a server. The action is a full name and never a pattern.

Such an update has the datasource `github-releases` and the repository as its package. It can be approved only if a rule names that datasource. Without the list, or without such a rule for a repository, nothing changes: the line needs a person.

The reader records one thing: the scalar value of a listed input of a step went from one version to another. Both values are three numbers with or without a `v`, none with a zero in front, both written the same way, in a step whose action is pinned by a full commit and is the same before and after. Whether the file is explained is still decided by putting the recorded edit into the old text and comparing the result with the new text, so a comment, a quote, a space or another input that changed keeps the file with a person. A tool that one change moves in more than one way, to two versions or through two inputs, is not read at all. Different kinds of place together are the only exception, see [below](#one-tool-in-several-places).

`{version}` is the value without one `v` in front. The release tag is `release_tag` with that put in, and `release_tag` is `v{version}` when it is left out. Only a release with exactly this tag counts. No other spelling is tried, and a release that answers under another tag is no release. A repository has one pattern.

What stands in for content is a fingerprint of the release: the SHA-256 of the commit that its tag points to together with the name, the size and GitHub's own digest of every file of the release, in the order of the names. The notes, the dates, the addresses and the download counts are not in it. The fingerprint is kept in the ledger that holds what registries served. The soak starts at the later of the date on which GitHub published the release and the first time peephole saw the release with this fingerprint. If the ledger has another fingerprint for the same version, the release was changed after it was published, and the update needs a person with the reason `tag-moved`, for as long as the ledger remembers. The first push of the pull request never dates a tool ([0004](0004-a-pushed-pin-dates-its-digest.md)): a version in text is no hash, so the push says nothing about content.

The form of the fingerprint is fixed. With another form every release that was seen before would look changed.

Known vulnerabilities come from the advisories that the repository of the tool publishes about itself on GitHub. Every new entry holds the update, whatever its severity, and a range that cannot be read counts as new. An empty list is reported as what it is and is no sign that the tool is safe. A list that cannot be read is no list.

An entry can also say under which names GitHub's global advisory database knows the tool. `advisory_packages` is a list, and each item has an `ecosystem` and a `name` as that database writes them:

```yaml
advisory_packages:
  - {ecosystem: go, name: github.com/sigstore/cosign}
  - {ecosystem: go, name: github.com/sigstore/cosign/v2}
  - {ecosystem: go, name: github.com/sigstore/cosign/v3}
```

Several are allowed because the path of a Go module changes with its major version, and entries under the path without one can cover later major versions. The reviewed entries and the malware entries about each package are then read as well, by the same rules. Malware in the new version is always new. An advisory that both sources have counts once, with the worse of the two answers. So the list only adds holds. In both sources a range for a Go path that ends in a major version is not applied to an old version of another one when the update arrives at that major version, so what the update brings in counts as new. If the database does not answer, the update is held as one that was not looked up. Every entry of a repository has the same list, as it has the same `release_tag`. peephole never derives a package from the repository, and without the list the global database is not asked.

Changing `tool_inputs` ends the open reviews, as changing `release_sources` does. A policy without the list has the digest it had before, so the field itself ends none.

### Tools of mise.toml

The policy has a second list, `mise_tools`. An entry names a `tool` as `mise.toml` does, the `repository` that releases it, and optionally `release_tag` and `advisory_packages`, which mean the same as in `tool_inputs`. A repository has one pattern and one list of packages in all lists. The tie is believed because the operator wrote it, and it is neither derived from the `backend` in `mise.lock` nor compared with it. Without an entry, or without a rule for `github-releases`, nothing changes.

The update has the same datasource and the repository as its package, and everything above applies to it: the tag, the fingerprint, the soak and the advisories. The files are judged by the four rules of [0007](0007-lock-files-are-compared-with-the-registry.md). This is the list of differences that are known to be harmless:

1. The version of a listed tool on its line in the table `[tools]` of `mise.toml`, from three plain numbers to three others. Above it stand only the header, comments, empty lines and lines of the form `name = "text"`.
2. In the one entry of that tool in `mise.lock`, the version and the only specifier, from exactly the old version of `mise.toml` to exactly the new one.
3. For each platform there, the values of `checksum` (a SHA-256), `url` and `url_api`. The new `url` is the old one with the new version put in for the old one.
4. The exact line `checksum_source = "mise-versions"` directly below the checksum, if it is gained for all platforms of the tool at once. mise compares such a checksum like any other. Losing the line is not on the list: mise documents that such a checksum never vouches for a file that is already there, so without the line it trusts more.

These values are put into the old texts, only at the recognised lines, and the results must be the new texts byte for byte. An entry with a line that is not known needs a person even if that line did not change.

Then every platform of the new entry is compared with the release that has exactly the tag. `url` must be the address of exactly one of its files, `checksum` the digest that GitHub itself states for this file, and `url_api` the address of the same file, because mise falls back to it. A file without a digest does not pass. Anything else is a `content-mismatch` and needs a person. No file is downloaded, and the checksum files and signatures of [0003](0003-sigstore-for-checksum-files.md), [0008](0008-download-hosts-named-in-configuration-and-in-release-notes.md) and [0011](0011-openpgp-keys-named-in-configuration-by-fingerprint.md) are not used. The digest is stated by GitHub and not by the project that is being checked, and it is part of the fingerprint, so a file that is replaced later shows as `tag-moved`.

Such an update has no `uses`, unless the same change moves the tool through an input as well. Without them, a build that does not know tools of `mise.toml` finds no place that names the version and holds it.

### Tools that a Dockerfile downloads

The policy has a third list, `dockerfile_args`. An entry names an `arg` as the Dockerfile has it, the `repository` that releases the tool, and optionally `release_tag` and `advisory_packages`, which mean the same as in the other lists. A repository has one pattern and one list of packages across all three. An entry names no file: the paths of a rule already say where it counts, and it gives no trust by itself, because every download has to be a file of the release of this repository. Without an entry, or without a rule for `github-releases`, nothing changes.

The update has the same datasource and the repository as its package, and the tag, the fingerprint, the soak and the advisories apply to it as above. This is the list of differences that are known to be harmless:

1. The value of a listed argument, from three plain numbers to three others, on the only line that gives it one. That line stands above the first `FROM`.
2. The SHA-256 on every line of the form `ADD --checksum=sha256:<digits> https://github.com/<path with ${NAME}> /<path>`, or the same with a host that the entry lists, with one option, no other argument in the address and nothing behind the destination. There are at most 20.

They count only under conditions, each of which compares text:

- Every line that has the name of the argument is one of these, or `ARG NAME` without a value below the first `FROM`.
- Every one of the checksums differs from before.
- Above the first `FROM` stand only empty lines, comments, and lines with one argument with or without a plain value.
- Between such a download and the `FROM` above it stand only empty lines, arguments without a value, among them this one, and downloads of the same form, also from other hosts and with other arguments.
- The instruction above that `FROM` does not go on: the last line above it that is neither empty nor a comment has no backslash. No line has `<<`, and no comment sets `escape` or `syntax`.

The new values are put into the old text, and the result must be the new text byte for byte. The last three conditions are there because a line that looks like a download can be a part of a command. To find that out would take a reader of the format. To require neighbours of a few exact forms takes none.

If no line with the name changed but that of the version, nothing is read and nothing is said: the line stays an unexpected change, with the checksums that were left behind and the link to a fix, as before this list existed. If the version and a checksum moved and a condition does not hold, the reason names the line.

Then every download from github.com is compared with the release that has exactly the tag. The address with the new version put in must be that of exactly one of its files, letter for letter, and the checksum the digest that GitHub itself states for this file. Anything else is a `content-mismatch` and needs a person. An address that spells a slash of the tag as `%2F` is another text than the one GitHub states, so it does not pass. Nothing is downloaded for it, and the hosts and keys that are configured for fixes are not used.

A download from another host passes only if the operator said so in two files:

- The entry lists the host in `hosts`. It is matched exactly, against the whole text between `https://` and the first slash, and belongs to one repository in the whole policy.
- `fixes.hosts` lists the same host for the same repository and the same form of tag ([0008](0008-download-hosts-named-in-configuration-and-in-release-notes.md)), and `fixes.keys` has keys of this repository ([0011](0011-openpgp-keys-named-in-configuration-by-fingerprint.md)). Otherwise `serve` does not start and `config validate` fails. `fixes.enabled` does not matter.

peephole then works out the checksum by the rules of 0008 and 0011, as for a fix, and the update passes only if the Dockerfile has exactly this one. The notes of the old and of the new release, every checksum file beside the download and the downloaded file have to agree, and each of the checksum files needs a signature that verifies under a listed key. The keys are a condition here and an option for a fix. No other verification exists for approvals. The address must be of the plain form that 0008 reads.

Everything that differs, is missing or cannot be verified is a `content-mismatch` and needs a person, and so is every failure that peephole does not know. Only a failure that is known to pass by itself, such as a timeout or an answer of 500, holds the update until there is an answer. No failure counts as agreement. A confirmed file is not downloaded again for a day while both releases stay as they are. One argument can have downloads from github.com and from such hosts, and each is compared by its own means.

An entry without `hosts` changes nothing, and the digest of such a policy stays as it was.

The address only decides with which file a checksum is compared. If BuildKit asked for another one than peephole worked out, it would get content without this checksum and stop.

**A fix is still never approved.** It would move the version and the checksums together, but one of its commits is peephole's own, and only the work of the bot qualifies ([0001](0001-two-key-approval.md), [0002](0002-fixes-on-own-branches.md)). The way to an approval is a commit of the bot that has the version and all of the checksums. Where the bot can find them, its settings ask it for them. In this repository that is uv and Syft. Grype and kustomize follow one at a time, each after the bot was seen to do it for the one before.

A checksum earns no trust by the bot having written it. It is compared like any other, with the digest that GitHub states or with what peephole works out for a listed host, and who computed it makes no difference to the comparison. The two keys stay independent. A checksum that the bot leaves behind or gets wrong needs a person.

### One tool in several places

A repository can use one tool in several kinds of place, such as a linter that the workflow gets through an action and people install with mise, or a scanner that a workflow and an image use. The bot then moves all of them in one pull request. Such a tool becomes one update if all of this holds:

1. The change has at most one update of the repository of each kind: one of an input, in as many steps and workflows as there are, one of an argument of one Dockerfile, and one of `mise.toml` with `mise.lock`.
2. The old versions are the same, and so are the new ones, apart from one `v` in front in the workflow. This is the rule by which all of them name the release tag.
3. Everything else that they say about the tool is the same: the repository as the policy writes it, the kind of update, `release_tag` and `advisory_packages`. Nothing is ever chosen between two answers.

Otherwise they are not joined, and the change needs a person as before.

An unexplained line in one of these files needs a person whether they are joined or not. It does not undo the joining, because the tool still moves in one way, and the person should read only the line that is the cause.

This accepts no text that was not accepted before. Each file is still explained by its own comparison alone. The rule compares what the comparisons recorded, and does not interpret any file. The update carries the evidence of every kind, `uses`, the locked files and the lines of the Dockerfile, and every check of each kind applies. One release is asked about once, and one answer covers one release.

The update is recorded under the versions without a `v`, as `mise.toml` and the Dockerfile write them. They do not depend on how a workflow writes the value, so the key of the update is the same for every repository that moves the tool in this way.

One rule of the policy must cover every file of the update: the workflows, the Dockerfile, `mise.toml` and `mise.lock`.

### One history of a release

The ledger files every row of `github-releases` under the version without one `v` in front, also for an input alone. The update itself keeps the version as the workflow writes it. The rule is the one that names the release tag, so two spellings share a history exactly when they name the same release. With a history for each spelling, a release that was changed between the first look under one and the first look under the other would pass as new. For every other datasource the version stays as it is written: `v1` and `1` are two tags of an image.

Rows from before this rule were merged by a migration, which cannot be undone:

- Rows of one release with the same fingerprint became one, with the earliest first sighting, the latest last sighting, the latest publication and the latest return.
- Another fingerprint stayed a row of its own, so a release that was changed between the two spellings needs a person from then on.
- The answers that the release was not there were merged in the same way and kept apart from the sightings. If such a gap is later than the return that was recorded, the soak starts at the last sighting or later.

The earliest first sighting is the true one: peephole saw this same release then. An open update whose spelling was first seen later therefore soaks from an earlier time than before, and no sign of a change or a gap is lost. The latest first sighting would have recorded something false and made releases soak again for no reason.

### What stays with a person

Of these only the first was seen as a real update that was held. Each lacks something that would have to be decided first:

- **A version in an `ARG` that moves without its checksums, and the fix that completes it.** The first does not build. To approve the second, peephole would have to approve what it wrote itself, which is against [0001](0001-two-key-approval.md) and [0002](0002-fixes-on-own-branches.md). In this repository these are Grype and kustomize, whose tags have a prefix that the value of the `ARG` lacks, and helm, which is on a host of its own. The settings of the bot ask for no checksum of these three.
- **A download in a Dockerfile from a host that the entry does not list, or of a project that does not sign with OpenPGP.** GitHub states no digest of it, and without a signature nothing but the project's unsigned text would vouch for it.
- **A file on such a host in `mise.lock`.** Its address must be that of a file of the release.
- **Every other form in a Dockerfile**: `$NAME` or a default in the address, an address with two arguments, `ADD` with another option, a value with a `v` or a suffix or one that a stage sets, a version in `ENV` or in a command, and one tool in two Dockerfiles or under two arguments.
- **Versions in `env` and in scripts.** Nothing ties the text to any content, and to know what it does a shell would have to be interpreted.
- **Inputs that a composite action hands to an inner action, and the `with` of a job that calls a reusable workflow.** The definition that receives the value is not compared, so nobody knows what it does with it.
- **Tools on a Forgejo server or a download host.** There is no fingerprint of a release there and nobody apart from the project who states a digest.
- **A checksum input beside the version.** peephole does not know which file the action downloads, so it cannot say what the checksum should be.

## Options considered

### A. The operator lists action, input and repository in the policy, and a rule names the datasource (chosen)

Pros:
- The trust is stated in the file that already holds every other tie between a name and a repository, and one line shows it.
- Existing installations do not change: both the list and a rule are needed.
- A wrong entry asks the wrong repository about a line. It cannot explain any other difference of the file, because the reader still only compares one scalar.
- The pull request has no say in it.

Cons:
- Every action that installs a tool needs an entry before its updates can pass.
- Nothing checks that the action really downloads from that repository. The operator vouches for it by writing the entry.
- An action that changes what an input means keeps its entry until somebody notices.

### B. A list of known actions and inputs compiled into peephole

Pros:
- Works without configuration for the common actions.

Cons:
- Trust in other projects ships with the binary and needs a release to change, which [0008](0008-download-hosts-named-in-configuration-and-in-release-notes.md) refused for download hosts.
- An installation cannot see or narrow what it trusts without reading the source.

### C. The comment for the update bot, or the bot's description, says which repository is meant

Pros:
- No configuration: the bot already knows the datasource and the package.

Cons:
- The party that is being checked would say what it is checked against.
- A comment is text that a pull request can change together with the value.

### D. The value is put into the tag as it is written

Pros:
- Nothing is taken away from the value, so the pattern says everything.

Cons:
- With the usual pattern `v{version}` a value such as `v3.1.7` gives `vv3.1.7`. Most inputs would need a pattern of their own.
- Two inputs for one repository, one with a `v` and one without, would need two patterns for the same tags.

### E. Both spellings of the tag are tried

Pros:
- No pattern is needed for most repositories.

Cons:
- It is a guess. A repository with both tags would be asked about whichever answers first.
- An approval would rest on a release that the value does not name exactly.

### F. The soak counts from the publication date alone

Pros:
- A release that is older than the soak passes at the first look, also after a new database.
- No false alarm when a project uploads files late.

Cons:
- The date rests on nothing peephole saw. A tag that was moved or a file that was replaced after publication goes unseen.

### G. The tag commit is watched, and the files of the release are not

Pros:
- A moved tag is seen.
- A project that adds files after publishing causes no alarm.

Cons:
- What runs is a file of the release, not the commit. A replaced file is exactly the change that matters and would go unseen.

### H. The tag commit and the files are watched (chosen)

Pros:
- It compares peephole's own sightings and needs no new store: the ledger already tells two contents of one version apart.
- A replaced, added or removed file and a moved tag all send the update to a person.

Cons:
- A project that uploads files after it published, while peephole looked in between, causes a false alarm for that version, and the alarm stays.
- After a new database every open update soaks in full.
- Files that GitHub received before it kept digests have none, so only their name and size are watched.
- It says that the release stayed as it was. It does not say that the action downloads it, or that any file is what the project built.

### I. GitHub's global advisory database as well, by ecosystems and packages named in the entry (chosen)

Pros:
- Covers advisories that others filed about the tool, also for a project that publishes none.
- It is optional and can only hold an update, so nothing changes for an entry without it.

Cons:
- More public configuration. A module path that changes with a major version has to be added.
- The database answers a name that it does not have with an empty list, so a wrong name looks like a package without entries.
- A package can have another numbering than the releases of the tool, and its ranges are compared all the same.

### J. The advisories of the tool's own repository (chosen)

Pros:
- Needs nothing but the repository that the entry already names.
- It can only hold an update and never free one, so reading what the upstream says about itself takes no trust from it.

Cons:
- A project that publishes no advisories has an empty list, which proves little.
- The ranges are free text. One that is written for another numbering than the tool's releases is compared all the same.

### K. The global database, with a package that peephole derives from the repository

Pros:
- Needs no configuration.

Cons:
- It is a guess. A Go module path has a major version or a directory in it, or a host of its own, and tools in other languages have names that nothing on GitHub ties to the repository.
- A wrong guess gives an empty list, and nobody wrote the name that would have to be corrected.

### L. A list `mise_tools` beside `tool_inputs` (chosen)

Pros:
- One line for each statement of trust, as in A. Existing entries and their validation stay as they are, so no present approval changes.

Cons:
- Two lists can name one repository and have to agree about it.
- An entry counts for every `mise.toml` in every repository with a rule.

### M. An entry of `tool_inputs` can have a tool of mise in place of an action and an input

Pros:
- One list.

Cons:
- Every reader of the list has to tell two kinds of entry apart, and one that forgets to takes one for the other.

### N. A general list of files, tools and repositories

Pros:
- Other version managers would need no new field.

Cons:
- It promises formats that have no list of harmless differences yet.

### O. The repository is derived from `backend` in `mise.lock`

Pros:
- No configuration.

Cons:
- The file that is checked would say what it is checked against, and the names of most backends are those of a registry that mise ships and not of a repository.

### P. The checksum is compared with the digest that GitHub states (chosen)

Pros:
- Nothing is downloaded, and one request that is made anyway answers for all platforms.
- The digest does not come from the project, and it is watched already.

Cons:
- Files from before GitHub kept digests always need a person.
- It says that the file is the one of the release, not that the project built it.

### Q. The file is downloaded and hashed, or its checksum file and signature are verified

Pros:
- Works for files without a digest. A signature says more about who made the file.

Cons:
- peephole would download code of an update for every platform, or need the settings for signatures of every tool.
- No real update needed it.

### R. The lock file is believed, because mise compares the checksum

Pros:
- No comparison with the release is needed.

Cons:
- As the table shows, mise installs whatever file the lock file names.

### S. A tool in several kinds of place is one update if all go between the same two versions (chosen)

Pros:
- It adds no accepted difference to either format, and both kinds of evidence are needed.
- Such a tool no longer needs a person at every update.

Cons:
- The policy needs a rule whose paths cover all places.
- Everything that reads an update has to know that a tool can have several kinds of place.

### T. Such a tool stays with a person

Pros:
- Nothing to build.

Cons:
- Every update of a tool that the workflows and mise share is held for good, although each half would pass alone. That adds no safety.

### U. Two updates side by side, each judged alone

Pros:
- No new kind of update.

Cons:
- The two have the same key when the input has no `v`, so one answer would be taken for both.
- With a `v` in the input the same release would be asked about and watched twice.

### V. A list `dockerfile_args` beside the others, without a path (chosen)

Pros:
- The same shape as `tool_inputs` and `mise_tools`, one line for each statement of trust, and existing entries stay as they are.
- A wrong or too wide entry ends in `content-mismatch`, because every download has to be a file of the release.
- A path can be added later without breaking an entry.

Cons:
- Three lists can name one repository and have to agree about it.
- One name counts in every Dockerfile under a rule, so two Dockerfiles cannot use it for two tools.

### W. The same list with a path in every entry

Pros:
- An entry says exactly which file it is about.

Cons:
- The rule names paths already. A second place for them can only disagree.
- A field that is required cannot be taken away later without breaking policies.

### X. An entry of `tool_inputs` or `mise_tools` can have an argument in place of its own key

Pros:
- One list fewer.

Cons:
- Those of M.

### Y. Lines of a Dockerfile are compared one by one, without a look at the lines around them

Pros:
- Fewer files need a person.

Cons:
- A line inside a command or a text of several lines looks the same. A change of a script would be explained as one of a checksum.

### Z. A reader works out what a Dockerfile does with the value

Pros:
- Other forms and other options could pass.

Cons:
- It has to agree with BuildKit about lines that go on, texts of several lines, stages, `ENV` and defaults, in every version. Readers of this kind have been bypassed before.

### AA. A download from a host that the entry lists passes by the comparison made for fixes, with keys required (chosen)

Pros:
- helm and other tools with a host of their own are covered.
- It is a comparison: what peephole would have written has to be what the bot wrote. It needs no new code for signatures.
- The party that vouches is a key that the operator named by fingerprint. It is neither the bot nor text that anybody who edits a release can change.
- Hosts and keys that were written down for proposals vouch for no approval, because the policy has to list the host as well. That is the file which says what may merge, and changing it ends the open reviews.

Cons:
- A host is written in two files, and a mistake in one stops the start.
- peephole downloads code of an update. It only hashes it, and neither keeps nor runs it.
- Neither the notes nor the files on the host are in the fingerprint of the release.
- A project whose notes do not name its files, or that signs in another way, is not covered.

### AB. The bot writes the checksums in its own commit through its datasource for release files (chosen, for uv and Syft)

Pros:
- The bot proposes and peephole judges, so the two keys stay independent and no rule about who may write changes.
- The comparison of P applies as it is. A wrong checksum is held whoever wrote it.
- Settings of the bot are enough. There is no new service, identity or credential, and the hosted bot is enough.
- The pull request of the bot can build without a commit of anybody else.

Cons:
- It covers only files of GitHub releases, and without more settings only tools whose value is the whole tag. A prefix of the tag needs a template for each tool, and with a wrong one the bot finds no release.
- It needs a second entry in the settings for each argument, above the one for the version and with the same name. The bot applies the entries from last to first and has to change the version first. In the other order it gives up the branch, and then there is no pull request.
- It depends on how the bot applies several changes to one file, which it can change.
- The bot does not verify a signature. A fix does where there is one, so an approval rests on the digest that GitHub states and not on a signature.

### AC. A task after the update in a self-hosted bot computes the checksums

Pros:
- It could cover every host and every form of a tag, helm among them.
- It could verify signatures.

Cons:
- Code that downloads and verifies runs with the credential of the bot, for every update.
- A self-hosted bot has to be run and needs an identity of its own whose commits are signed.
- Each repository needs scripts for its own forms.

### AD. peephole approves its own fix

Pros:
- Every tool that a fix covers would be settled, helm among them, with the signatures that a fix verifies.
- The bot needs no settings.

Cons:
- The proposer would approve its own text. That is no longer two independent keys, and one mistake in peephole would be enough for a wrong merge.
- [0001](0001-two-key-approval.md), [0002](0002-fixes-on-own-branches.md) and the check of the author when merging would have to change.
- A stolen credential for fixes could write what is then approved.

### AE. A person completes every such pull request

Pros:
- Nothing changes, and nothing new can go wrong.
- A person looks at every new version of these tools.

Cons:
- Each update costs a person the same mechanical work, or the review of a fix.
- `dockerfile_args` would settle no update of this repository.

### AF. A download from another host passes by the release notes alone

Pros:
- No download and no keys.

Cons:
- Everyone who can edit the release can change the notes, and the fingerprint would not show it. That is trust taken from the party that is checked.

### AG. The hosts of `fixes.hosts` count for approvals as they are

Pros:
- One place for a host.

Cons:
- Installations that listed a host for proposals would begin to approve with it, without anybody having said so.

### AH. The policy says all about a host, and `fixes.hosts` is not asked

Pros:
- An approval depends on one file.

Cons:
- The repository, the form of the tag and the keys of a host would be described twice, and the two could differ unseen.

### AI. Downloads from other hosts stay with a person

Pros:
- Nothing to build, and no code of an update is downloaded.

Cons:
- Every update of such a tool is held for good, although the project signs what the checksums can be compared with.

A, the tag rule with one `v` removed, H, I and J were chosen for all kinds, L and P for tools of `mise.toml`, V and P for tools that a Dockerfile downloads, AA for those from other hosts, and S for a tool in several places, first for two and then for all three. For the question who writes the checksums of a Dockerfile, AB was chosen where the bot can find them, and AE stays for the rest, with a fix as help. A keeps the trust where it already is and lets the pull request say nothing about it. The tag rule gives one tag for one value under one pattern for all four common ways of writing such an input, where D needs a pattern for most of them and E guesses. H was preferred to F and G because the file is what runs, and because its costs, a false alarm and a longer soak, both end with a person. J is always read because it needs no configuration and cannot weaken anything. I adds what others filed, for the tools whose names the operator gives, and was preferred to K because the operator can check a name and a guess would go wrong unseen. The limits of both are stated wherever their result is shown. AB was preferred to AC and AD because it is the only one that settles updates and leaves both keys, every credential and the comparison as they are. That it covers one tool of five at first was accepted: for the others the result is the same as before. AA was preferred to AF because an approval has to rest on something that the project cannot change unnoticed or did sign, to AG because trust that was given for a proposal is not trust for a merge, and to AH because two descriptions of one host drift apart. Its two costs that weigh most are met: the policy is a switch of its own, and the file is hashed and never run.

## Consequences

An ordinary update of a tool's version can be approved once the operator has named the input and a rule, and a reviewer has read the notes of every release in between. Four steps in two files that carry the same value are one update.

peephole does not verify that the action installs the release it asked about, which file of it is downloaded, or what is in the files. The comment, the facts for the reviewer and the prompts say so in those words. The soak, the fingerprint, the advisories and the reviewer stand in for that.

A project that releases almost daily mostly still reaches a person: its release is replaced within 72 hours, and more releases lie between two updates than notes are read for. Every check that applies to other updates applies unchanged, and there is no switch for a single tool.

An ordinary update of a tool in `mise.toml` and `mise.lock` can be approved in the same way, with an entry of `mise_tools`. For it the address and the checksum of every platform are those of the release. peephole does not see whether the repository installs with the lock file, or which other configuration of mise applies: `mise.local.toml`, files for environments, settings and variables. The attestations that `provenance` speaks of are not verified. A new version of mise that writes a line peephole does not know, or stops writing `checksum_source`, sends such updates to a person until the list follows. The real mise judges the list in the tests, and nowhere else.

An update of a tool that a Dockerfile downloads can be approved with an entry of `dockerfile_args` when the version and all of its checksums move together in the bot's own commit. The settings of the bot of this repository ask for the checksums of uv and Syft. Updates of helm, kustomize and Grype stay with a person. Such an approval rests on the digest that GitHub states, the soak, the fingerprint and the advisories. The signature that a fix would verify is not looked at. peephole does not see how the image is built, whether a build gives the argument another value, or what a program does that reads the argument from its environment. A stage that declares the argument has it there, and so has every stage built on it, although no line names it. What such a program gets is another released version of the same tool, three plain numbers. A name that is put together from pieces would go unseen in the same way. The real BuildKit judges the comparison in the tests, and nowhere else.

For a download from a listed host, peephole downloads the file of every platform from there. The release notes and the files on the host are not in the fingerprint, so a change of them alone is not reported as `tag-moved`. The files of the release are, and with them the signatures. A file that is replaced on the host later fails the build, because its checksum is in the Dockerfile. A signature covers a checksum file and not a version: if a project's file names do not have the version in them, whoever controls both its release and its host can offer an older signed file as the new one. A key that expires, or a release that is signed with a key that is not listed, sends the update to a person. No update of this repository's own helm is settled by this, because no bot writes its checksums.

A tool that is in several kinds of place can be approved when all of them move together. Two inputs, two names in `mise.toml` for one repository, two arguments or Dockerfiles, and different versions in two places stay with a person.

Tool versions anywhere else stay with a person: in `env`, in a script, in other files of version managers, inside a composite action or a reusable workflow, and tools that are not released on GitHub. A value with a suffix, with two numbers or with a word, a value that gains or loses its `v`, and an input of an action that is named by a tag all stay with a person too.

With a rule for `github-releases` and none for `github-actions`, workflows are read, so an action that moves in such a file is refused with `not-allowed` where it was refused with `workflow-change`. It needs a person either way.

A tool without `advisory_packages` is compared only with what its own repository publishes. With them, an entry that GitHub has not reviewed is still not found, because it names no package.

A replica of an older build does not know the datasource, a fingerprint in the ledger, a tool with `advisory_packages`, a tool of `mise.toml`, a tool of a Dockerfile, a download from a listed host or a tool in several places. The last it would describe as a tool of the places it knows, so a review it hands out would be about something else, and it could decide without the evidence of the others. Migrations state these meanings, so that replica stops.
