# 0013: A tool version passed to an action or named in mise.toml is judged by the releases of a repository the policy names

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

## Decision

The policy has a list `tool_inputs`. An entry names an `action`, one `input` of it, the `repository` on GitHub that releases the tool, and optionally `release_tag` and `advisory_packages`. The tie between the input and the repository is believed because the operator wrote it, as a release source is ([0010](0010-release-notes-from-hosts-the-policy-names.md)) and as a download host is ([0008](0008-download-hosts-named-in-configuration-and-in-release-notes.md)). It never comes from the pull request, from a comment for the update bot, from the bot's description or from an answer of a server. The action is a full name and never a pattern.

Such an update has the datasource `github-releases` and the repository as its package. It can be approved only if a rule names that datasource. Without the list, or without such a rule for a repository, nothing changes: the line needs a person.

The reader records one thing: the scalar value of a listed input of a step went from one version to another. Both values are three numbers with or without a `v`, none with a zero in front, both written the same way, in a step whose action is pinned by a full commit and is the same before and after. Whether the file is explained is still decided by putting the recorded edit into the old text and comparing the result with the new text, so a comment, a quote, a space or another input that changed keeps the file with a person. A tool that one change moves in more than one way, to two versions or through two inputs, is not read at all. One input and `mise.toml` together are the only exception, see [below](#one-tool-in-an-input-and-in-misetoml).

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

The policy has a second list, `mise_tools`. An entry names a `tool` as `mise.toml` does, the `repository` that releases it, and optionally `release_tag` and `advisory_packages`, which mean the same as in `tool_inputs`. A repository has one pattern and one list of packages across both lists. The tie is believed because the operator wrote it, and it is neither derived from the `backend` in `mise.lock` nor compared with it. Without an entry, or without a rule for `github-releases`, nothing changes.

The update has the same datasource and the repository as its package, and everything above applies to it: the tag, the fingerprint, the soak and the advisories. The files are judged by the four rules of [0007](0007-lock-files-are-compared-with-the-registry.md). This is the list of differences that are known to be harmless:

1. The version of a listed tool on its line in the table `[tools]` of `mise.toml`, from three plain numbers to three others. Above it stand only the header, comments, empty lines and lines of the form `name = "text"`.
2. In the one entry of that tool in `mise.lock`, the version and the only specifier, from exactly the old version of `mise.toml` to exactly the new one.
3. For each platform there, the values of `checksum` (a SHA-256), `url` and `url_api`. The new `url` is the old one with the new version put in for the old one.
4. The exact line `checksum_source = "mise-versions"` directly below the checksum, if it is gained for all platforms of the tool at once. mise compares such a checksum like any other. Losing the line is not on the list: mise documents that such a checksum never vouches for a file that is already there, so without the line it trusts more.

These values are put into the old texts, only at the recognised lines, and the results must be the new texts byte for byte. An entry with a line that is not known needs a person even if that line did not change.

Then every platform of the new entry is compared with the release that has exactly the tag. `url` must be the address of exactly one of its files, `checksum` the digest that GitHub itself states for this file, and `url_api` the address of the same file, because mise falls back to it. A file without a digest does not pass. Anything else is a `content-mismatch` and needs a person. No file is downloaded, and the checksum files and signatures of [0003](0003-sigstore-for-checksum-files.md), [0008](0008-download-hosts-named-in-configuration-and-in-release-notes.md) and [0011](0011-openpgp-keys-named-in-configuration-by-fingerprint.md) are not used. The digest is stated by GitHub and not by the project that is being checked, and it is part of the fingerprint, so a file that is replaced later shows as `tag-moved`.

Such an update has no `uses`, unless the same change moves the tool through an input as well. Without them, a build that does not know tools of `mise.toml` finds no place that names the version and holds it.

### One tool in an input and in mise.toml

A repository can use one tool in both places, such as a linter that the workflow gets through an action and people install with mise. The bot then moves both in one pull request. Such a tool becomes one update if all of this holds:

1. The change has exactly two updates of the repository: one of an input, in as many steps and workflows as there are, and one of `mise.toml` with `mise.lock`.
2. The old versions are the same, and so are the new ones, apart from one `v` in front in the workflow. This is the rule by which both name the release tag.
3. Everything else that both say about the tool is the same: the repository as the policy writes it, the kind of update, `release_tag` and `advisory_packages`. Nothing is ever chosen between two answers.

Otherwise the two are not joined, and the change needs a person as before.

An unexplained line in one of these files needs a person whether the two are joined or not. It does not undo the joining, because the tool still moves in one way, and the person should read only the line that is the cause.

This accepts no text that was not accepted before. The workflow is still explained by its own comparison alone, and the two files of mise by theirs. The rule compares what the two comparisons recorded, and does not interpret either file. The update carries the evidence of both kinds, `uses` and the locked files, and every check of either kind applies. One release is asked about once, and one answer covers one release.

The update is recorded under the versions as `mise.toml` writes them, without a `v`. They do not depend on how a workflow writes the value, so the key of the update and the row in the ledger are the same for every repository that moves the tool in this way. With another spelling the soak of every release that was seen before would start again.

One rule of the policy must cover every file of the update: the workflows, `mise.toml` and `mise.lock`.

### What stays with a person

None of these was seen as a real update that was held, except for the first, and each lacks something that would have to be decided first:

- **A version in an `ARG` of a Dockerfile, with checksums beside it.** Real updates exist. It needs an entry that ties the argument to a repository, a tested rule for putting its value into the addresses, and a decision about the bot's pull request that moves the version and not the checksums.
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

### S. A tool in an input and in `mise.toml` is one update if both go between the same two versions (chosen)

Pros:
- It adds no accepted difference to either format, and both kinds of evidence are needed.
- Such a tool no longer needs a person at every update.

Cons:
- The policy needs a rule whose paths cover both places.
- Everything that reads an update has to know that a tool can have two kinds of place.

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

A, the tag rule with one `v` removed, H, I and J were chosen for both kinds, L and P for tools of `mise.toml`, and S for a tool in both places. A keeps the trust where it already is and lets the pull request say nothing about it. The tag rule gives one tag for one value under one pattern for all four common ways of writing such an input, where D needs a pattern for most of them and E guesses. H was preferred to F and G because the file is what runs, and because its costs, a false alarm and a longer soak, both end with a person. J is always read because it needs no configuration and cannot weaken anything. I adds what others filed, for the tools whose names the operator gives, and was preferred to K because the operator can check a name and a guess would go wrong unseen. The limits of both are stated wherever their result is shown.

## Consequences

An ordinary update of a tool's version can be approved once the operator has named the input and a rule, and a reviewer has read the notes of every release in between. Four steps in two files that carry the same value are one update.

peephole does not verify that the action installs the release it asked about, which file of it is downloaded, or what is in the files. The comment, the facts for the reviewer and the prompts say so in those words. The soak, the fingerprint, the advisories and the reviewer stand in for that.

A project that releases almost daily mostly still reaches a person: its release is replaced within 72 hours, and more releases lie between two updates than notes are read for. Every check that applies to other updates applies unchanged, and there is no switch for a single tool.

An ordinary update of a tool in `mise.toml` and `mise.lock` can be approved in the same way, with an entry of `mise_tools`. For it the address and the checksum of every platform are those of the release. peephole does not see whether the repository installs with the lock file, or which other configuration of mise applies: `mise.local.toml`, files for environments, settings and variables. The attestations that `provenance` speaks of are not verified. A new version of mise that writes a line peephole does not know, or stops writing `checksum_source`, sends such updates to a person until the list follows. The real mise judges the list in the tests, and nowhere else.

A tool that is in an input and in `mise.toml` can be approved when both move together. Two inputs beside `mise.toml`, two names in `mise.toml` for one repository, and different versions in the two places stay with a person.

Tool versions anywhere else stay with a person: in `env`, in a script, in a Dockerfile, in other files of version managers, inside a composite action or a reusable workflow, and tools that are not released on GitHub. A value with a suffix, with two numbers or with a word, a value that gains or loses its `v`, and an input of an action that is named by a tag all stay with a person too.

With a rule for `github-releases` and none for `github-actions`, workflows are read, so an action that moves in such a file is refused with `not-allowed` where it was refused with `workflow-change`. It needs a person either way.

A tool without `advisory_packages` is compared only with what its own repository publishes. With them, an entry that GitHub has not reviewed is still not found, because it names no package.

A replica of an older build does not know the datasource, a fingerprint in the ledger, a tool with `advisory_packages`, a tool of `mise.toml` or a tool in both places. The last it would describe as a tool of `mise.toml` alone, so a review it hands out would be about something else. Migrations state these meanings, so that replica stops.
