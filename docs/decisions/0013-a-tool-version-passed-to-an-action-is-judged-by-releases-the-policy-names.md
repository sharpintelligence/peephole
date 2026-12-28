# 0013: A tool version passed to an action is judged by the releases of a repository the policy names

- Status: Accepted
- Date: 2026-12-27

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

## Decision

The policy has a list `tool_inputs`. An entry names an `action`, one `input` of it, the `repository` on GitHub that releases the tool, and optionally `release_tag` and `advisory_packages`. The tie between the input and the repository is believed because the operator wrote it, as a release source is ([0010](0010-release-notes-from-hosts-the-policy-names.md)) and as a download host is ([0008](0008-download-hosts-named-in-configuration-and-in-release-notes.md)). It never comes from the pull request, from a comment for the update bot, from the bot's description or from an answer of a server. The action is a full name and never a pattern.

Such an update has the datasource `github-releases` and the repository as its package. It can be approved only if a rule names that datasource. Without the list, or without such a rule for a repository, nothing changes: the line needs a person.

The reader records one thing: the scalar value of a listed input of a step went from one version to another. Both values are three numbers with or without a `v`, none with a zero in front, both written the same way, in a step whose action is pinned by a full commit and is the same before and after. Whether the file is explained is still decided by putting the recorded edit into the old text and comparing the result with the new text, so a comment, a quote, a space or another input that changed keeps the file with a person. A tool that one change moves in more than one way, to two versions or through two inputs, is not read at all.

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

A, the tag rule with one `v` removed, H, I and J were chosen. A keeps the trust where it already is and lets the pull request say nothing about it. The tag rule gives one tag for one value under one pattern for all four common ways of writing such an input, where D needs a pattern for most of them and E guesses. H was preferred to F and G because the file is what runs, and because its costs, a false alarm and a longer soak, both end with a person. J is always read because it needs no configuration and cannot weaken anything. I adds what others filed, for the tools whose names the operator gives, and was preferred to K because the operator can check a name and a guess would go wrong unseen. The limits of both are stated wherever their result is shown.

## Consequences

An ordinary update of a tool's version can be approved once the operator has named the input and a rule, and a reviewer has read the notes of every release in between. Four steps in two files that carry the same value are one update.

peephole does not verify that the action installs the release it asked about, which file of it is downloaded, or what is in the files. The comment, the facts for the reviewer and the prompts say so in those words. The soak, the fingerprint, the advisories and the reviewer stand in for that.

A project that releases almost daily mostly still reaches a person: its release is replaced within 72 hours, and more releases lie between two updates than notes are read for. Every check that applies to other updates applies unchanged, and there is no switch for a single tool.

Tool versions anywhere else stay with a person: in `env`, in a script, in a Dockerfile, in the file of a version manager, inside a composite action or a reusable workflow, and tools that are not released on GitHub. A value with a suffix, with two numbers or with a word, a value that gains or loses its `v`, and an input of an action that is named by a tag all stay with a person too.

With a rule for `github-releases` and none for `github-actions`, workflows are read, so an action that moves in such a file is refused with `not-allowed` where it was refused with `workflow-change`. It needs a person either way.

A tool without `advisory_packages` is compared only with what its own repository publishes. With them, an entry that GitHub has not reviewed is still not found, because it names no package.

A replica of an older build does not know the datasource, a fingerprint in the ledger or a tool with `advisory_packages`. Migrations state these meanings, so that replica stops.
