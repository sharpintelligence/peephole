# 0018: A file of the source repository counts as release notes only as the lines it gained between two tags

- Status: Accepted
- Date: 2026-12-28

## Context

A reviewer decides on the release notes of every version an update brings, and peephole merges on that verdict ([0001](0001-two-key-approval.md)). Those notes were read from the releases of a repository and from nowhere else. Some projects tag their versions and publish no releases, or publish them for a few versions only, and write what changed into a file of the repository. `github.com/jackc/pgx` and `github.com/ulikunitz/xz` are two of them. Each of their updates went to a person, however ordinary.

A changelog file has no fixed form. It holds every version at once, people edit older entries, and an entry often stands in it before its version exists. Four questions are expensive to answer differently later, because the answers are part of the public policy format or decide which text an approval rests on:

- who says which file it is, and for which modules of a repository it counts;
- which part of the file belongs to an update;
- what happens when the file does not say it plainly;
- whether the file and the releases of a repository can be used together.

The files of the two projects at their tags show how much of this is common. In pgx every version that was looked at adds one run of lines on top. Of nine versions of xz four add one run of lines, two of these runs name their version, and one of these two has text besides the line that does. The other versions also change or remove lines elsewhere in the file, or do not touch it.

## Decision

**The operator names the file.** An entry of `release_sources` or `module_sources` may carry `changelog: <path>`, the path of one file from the root of its repository on GitHub. peephole never looks for a file by itself. `changelog` and `forgejo` exclude each other.

**A module whose path is on github.com can be listed for this alone.** Its entry has `module` and `changelog`, and `repository` and `release_tag` are refused, because the path says both ([0017](0017-release-notes-of-a-module-from-a-repository-the-policy-names.md)). So an entry cannot lead a module on github.com to another repository.

**The file counts only for the module the entry names**, in any major version. A module below it has versions of its own, whose numbers can be the same, and keeps its releases or a person, also when the entry covers it.

**What counts is found by comparison.** The file is read at the object of the tag of the old version and at that of the new one. If the newer text is the older one with one run of lines inserted, these lines are the notes. Lines are compared byte for byte, with their endings. No heading is read. Everything else needs a person: a file that is the same, missing, no text or too large, and one in which a line was changed, removed or added in a second place. The reason says which, and no difference is shown to a reviewer in that case.

**The lines must name every version the update brings**: the new one, and each version with a plain tag between the two. A version is named if its text stands there by itself and is not part of a longer one or the start of a range such as `1.2.3...1.2.4`. Where an image tag can also mean a longer version that has a tag, a person is needed.

**The lines must have text of their own.** At least one of them has a letter, names none of these versions and was not in the older file. Without one it can be that the release only put the heading of its version above entries that were collected before, and a person is needed. This is a comparison too: it does not tell a heading from a sentence, so an entry of a single line that names its version also needs a person.

**The file replaces the releases of its source.** No release is read for a new version of an entry with `changelog`. New content under the same tag has no two tags to compare and is judged as without the field.

**Both tags must stay what they were.** peephole remembers what the tag of the old and that of the new version pointed to when it first compared the file there. This holds for images and for modules, and if a version has two tags, for both. If one of them points elsewhere later or is gone, the update needs a person, as it does when the tag of a release whose notes were read for a module moves.

The reviewer is told, outside the text of strangers, that such a note has the lines a file gained between two tags and that lines from before are not shown.

A policy without the field has the digest it had before, so the field itself ends no open review.

## Options considered

### A. The lines that were added between two tags (chosen)

Pros:
- It is a comparison of two texts, and git can judge in a test whether it is right.
- It works for every form of file, because none is read.
- Nothing that was in the file before can be shown as new, and nothing that was inserted is left out.

Cons:
- A project that edits older entries, or collects changes under "Unreleased" before it tags, needs a person. If such a release also adds a new line in the same place, a reviewer sees that line without the entries from before.
- The lines can be about something else than the versions. The check for their names shows only that somebody wrote about each version.

### B. The sections whose headings name the versions

Pros:
- Older entries can be edited without needing a person.
- Changes that were collected under "Unreleased" are found under their version.

Cons:
- It reads a format that every project invents for itself. A heading in a code block, a version named in two headings or a level that changes would leave something out, and nobody would notice.
- Whoever writes the file could choose which part a reviewer sees.

### C. The whole file at the new tag

Pros:
- Nothing to cut out.

Cons:
- The file has every version ever released and usually does not fit into a prompt.
- A reviewer would have to find the right part, and would object to changes from years ago.

### D. Lines added in several places as well

Pros:
- A project with one file for several release lines would be covered.

Cons:
- No file that was looked at needs it.
- A line that is inserted into an older entry changes what that entry says, and would be shown without it.

### E. Show the reviewer the added lines and say that others changed

Pros:
- Fewer updates need a person.

Cons:
- The most common rewrite turns "Unreleased" into a version. The notes of that version were in the file before, so the added lines are nearly empty, and a reviewer would find nothing against the update.

### F. No check for the names of the versions

Pros:
- Two more versions of xz would be reviewed.

Cons:
- A version that nobody wrote about would look as if nothing had changed in it. For releases, a tag without one needs a person for the same reason.

### G. Releases first, and the file only for versions without one

Pros:
- Projects that publish some releases would lose nothing.

Cons:
- It has to be known which lines are about which version, which is B again.

### H. The file for every module an entry covers

Pros:
- One line for a repository with many modules and one file.

Cons:
- The file gains lines for all modules together. `1.1.0` of the root would then stand for `sub/v1.1.0`, which is another release.

### I. A list of its own for changelog files

Pros:
- `module_sources` would stay without paths on github.com.

Cons:
- What a reviewer believes about one module would be spread over two lists.

### J. Leave these projects with a person

Pros:
- No new source of text.

Cons:
- Updates go on needing a person for a reason that has nothing to do with their risk.

Option A was chosen, without D to I. Comparing has withstood where reading a format was got around, and each of B, C and E lets an update pass whose important lines nobody saw. The price is that projects which do not keep to one inserted run go on needing a person.

## Consequences

An update of a project that adds one entry per version to a file can be reviewed like one with releases, once an entry names the file.

Which lines were added depends on the tag of the old version as much as on that of the new one. A tag that was moved before peephole first used it changes what a reviewer sees, and nothing shows that.

The operator vouches that the file is where the project writes its changes. With a wrong path the update needs a person in nearly every case, because the lines have to name the versions.

A project that stops keeping the file, or starts to publish releases, needs a change of the policy.

A build of peephole from before the field refuses a policy that has it and does not start.
