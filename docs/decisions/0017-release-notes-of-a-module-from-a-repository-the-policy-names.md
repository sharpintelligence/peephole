# 0017: Release notes of a Go module outside github.com come from a repository the policy names

- Status: Accepted
- Date: 2026-12-28

## Context

A reviewer decides on the release notes of every version an update brings, and peephole merges on that verdict ([0001](0001-two-key-approval.md)). For a Go module whose path begins with `github.com/owner/name` the go command itself fetches the code from that repository, so its releases can be read there without asking or guessing.

The paths `go.opentelemetry.io/otel`, `google.golang.org/grpc`, `go.yaml.in/yaml/v3` and `golang.org/x/mod` name no repository. Each update of such a module ended with a person. By 2026-12-28 update bots had opened four pull requests for Go modules in the two repositories that peephole is tried on, and two of them move a module that is not on github.com. Such a module is required directly or comes along with one that is, and it sends the whole pull request to a person, however ordinary the update is.

Somebody has to say which repository publishes the releases of such a module, and whoever says it decides what the reviewer reads. Three questions are expensive to answer differently later, because the answers are part of the public policy format and of whom an approval believes:

- who may say it;
- how far one statement reaches: to other major versions, and to the other modules of the same repository;
- under which tags the releases of a module are, when a repository holds several modules.

The same question arises for the packages of pypi.org that a lock file moves ([0007](0007-lock-files-are-compared-with-the-registry.md)), whose names say nothing about a repository either, so the form of the answer should fit both.

## Decision

The policy has a list `module_sources`. An entry names a `module`, the `repository` on GitHub that publishes its releases, and optionally `release_tag`. The tie between the two is believed because the operator wrote it, as a release source is ([0010](0010-release-notes-from-hosts-the-policy-names.md)) and as the repository of a tool is ([0013](0013-a-tool-version-passed-to-an-action-is-judged-by-releases-the-policy-names.md)). It never comes from a pull request, from the module proxy or from the host in the path. Without the list nothing changes.

`module` is a full path and never a pattern. The major version at its end does not count, in an entry or in an update: `/v2`, or `.v3` on `gopkg.in`. Two entries for the same path without it are an error.

What an entry covers depends on `release_tag`:

- **Without `release_tag`** the entry names the root of a repository. It covers the module there and every module below it, and the tags are those the go command reads: `v{version}` for the root, and `<directory>/v{version}` for a module in a directory. The directory is counted from the entry. On `gopkg.in` nothing is below a module.
- **With `release_tag`** the entry covers that one module, and its releases have exactly the tag that is written. No directory is put in front of it. This is for a module that is released together with others under one tag that has the module's own version number, and for tags of any other form. A module in a directory whose version numbers differ from those of the joint release cannot be expressed. It gets no entry of its own, and its updates need a person.

Of the entries that cover a module, the longest counts. A module below an entry with `release_tag` is therefore covered by a shorter entry without one, or by none. `release_tag` left out and `v{version}` written out do not mean the same.

For a path on `github.com` the list never says which repository or which tags count, because the path does. Such a path can be listed only to name the changelog file of that one module ([0018](0018-lines-a-changelog-gained-between-two-tags-are-release-notes.md)), and `repository` and `release_tag` are refused there.

An update of a listed module is an ordinary update of a Go module. It needs the same rule, and everything that sends a module on github.com to a person does so here as well: a version that is no plain release, a tag without a release, a repository that is private, gone or called something else today, another repository that took over the name, a git tag that moved after its notes were first read. If peephole is set up for another GitHub than github.com, no release notes of modules are read, and the list changes nothing about that.

Changing `module_sources` ends the open reviews, as changing `release_sources` does. A policy without the list has the digest it had before, so the field itself ends none.

A list for another kind of name has the same form: a list of its own, whose entries have the name under the word for its kind, `repository` and an optional `release_tag`, on GitHub only. How far an entry reaches is a question for each kind, because modules and packages are tagged by different rules.

### Packages of pypi.org

For them the list is `package_sources`, whose entries name a `package`. An entry covers that one package, in every spelling pypi.org takes for its name. `release_tag` is `v{version}` if it is left out, and leaving it out means the same as writing it. No rule for packages puts anything in front of a tag, so there is nothing an entry without `release_tag` could cover beyond its package.

`{version}` is the version as pypi.org writes it, and a release counts only if its tag has exactly that text. A tag that writes the version in another way, such as `2025.10.05` for `2025.10.5` or `v2.0.0` for `2.0`, is not taken for it, because that means reading a version grammar. For an image, a release `2.0.1` can stand for the tag `2.0`, which moves. A version of a package does not move, so there it cannot.

Everything else is as for a listed module: the same reasons send an update to a person, the repository must still have the name in the list, another repository that took over the name and a git tag that moved after its notes were first read are noticed, no release notes are read if peephole is set up for another GitHub than github.com, and changing the list ends the open reviews. Without an entry a package still needs a person.

## Options considered

### A. A list that the operator writes, one per kind of name (chosen)

Pros:
- The trust is stated in the file that already holds every other tie between a name and a repository, and one line shows it.
- Existing installations do not change until an entry exists.
- An entry without `release_tag` follows the rule of the go command, so the go command can judge in a test whether the right tags are read.
- Each kind of name has its own checks, and an entry of the wrong kind is refused when the policy is loaded.

Cons:
- Each project outside github.com needs an entry, and each module that is released together with another one needs one of its own.
- Nothing checks that the repository is the source of the module. The operator vouches for it.
- An entry for a module in a directory without `release_tag` is read as the root of a repository, which is easy to write by mistake. Its tags usually do not exist then, or have no release, and the update needs a person.
- `v{version}` written for a module in a directory is wrong if the module has version numbers of its own, and nothing shows it when the root once had a release with the same number. In the repository of `go.opentelemetry.io/otel`, `sdk/trace/x` has a `v0.1.1` of 2026 and the root a release `v0.1.1` of 2019.

### B. Ask the host in the path, as the go command does (`go-import`)

Pros:
- No configuration, and every module is covered.
- It is where a go command without a proxy fetches the code.

Cons:
- Whoever controls the host decides at every request which repository the reviewer believes, and can answer peephole differently from everybody else.
- The builds fetch the code from the proxy and compare it with the checksum database, so the answer of the host today says nothing about the code that is built.
- peephole would connect to hosts that a pull request names.

### C. Believe the `Origin` that the module proxy reports

Pros:
- No configuration and no further host, because the proxy is asked anyway.

Cons:
- It repeats what the host in the path said when the proxy fetched the version, so its publisher writes it.
- It is not part of what the checksum database signs, and not every version has it.

### D. A list of well-known hosts compiled into peephole

Pros:
- The common projects work without configuration.

Cons:
- A project that moves is wrong in every installation until peephole is released again.
- peephole would vouch for other people's repositories, and an operator could not see it in the policy.

### E. One list for all kinds of names, with a field for the kind

Pros:
- One place and one form for images, tools, modules and packages.

Cons:
- A kind that is mistyped gives an entry that does nothing.
- The kinds differ in what a name is, what is below it and which fields make sense, so the common form saves no check.

### F. An entry covers exactly one module path

Pros:
- Nothing is covered that is not written out.

Cons:
- Each major version and each module of a repository needs an entry, for no gain: a module that is not from that repository has no release under the tag that is asked for.

### G. A `release_tag` that also applies below its entry, with the directory in front

Pros:
- One entry would cover a repository whose tags have another form.

Cons:
- The go command reads no such tags, so nothing can judge whether they are the right ones.
- Below an entry for a module that is itself in a directory, the directory would be counted from the wrong place.

### H. Leave these modules with a person

Pros:
- No new trust and no configuration.

Cons:
- Every pull request for Go that moves such a module goes on needing a person for a reason that has nothing to do with their risk.

Option A was chosen, without F and G. The trust stays with the operator, in the form the policy already has. B and C would let the publisher of a module choose what the reviewer reads about it, which peephole refuses for the labels of an image as well. D hides the same decision in a release of peephole. The work of writing entries is the price for that.

For packages of pypi.org, B and C correspond to the addresses that pypi.org shows for a project. The publisher writes them, so they are refused for the same reason. Leaving packages with a person, as in H, would mean that no update of a lock file is ever merged unattended.

## Consequences

A pull request that moves packages of a `uv.lock` file can be reviewed and merged once each of them has an entry, also those that only other packages depend on. A long lock file needs many entries, or its updates go on needing a person.

A pull request that moves modules of other hosts can be reviewed and merged like one that moves modules on github.com, once each of them has an entry.

The operator vouches that the repository belongs to the module or the package. With a wrong entry the reviewer reads the notes of another project, and with a wrong `release_tag` those of another release. Remembering the repository and its tags does not notice that, because it starts with what the entry named. The code that is built is not affected: the checksum database, or for a package the comparison with pypi.org, vouches for that, and the soak and the vulnerability database do not depend on the list.

For a module in a joint release the git tag that is remembered is the tag of that release, not the module's own tag, from which the go command takes the code. If only the module's own tag moves, that is not noticed. For a package nothing ties a tag to the files on pypi.org at all: that the tag stays the same says only that the notes are still those of what was tagged then.

A repository that has tags and publishes no GitHub releases gives no release notes, unless it keeps a changelog file that the entry names ([0018](0018-lines-a-changelog-gained-between-two-tags-are-release-notes.md)). Nearly all modules under `golang.org/x` have neither, so their updates still need a person.

A build of peephole from before the list refuses a policy that has it and does not start, so it cannot pass over the entries in silence.
