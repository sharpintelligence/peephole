# 0007: Lock files are compared with their old text and with the registry

- Status: Accepted
- Date: 2026-12-31

## Context

A lock file of a package manager decides which code is installed, and no check reads one apart from `go.sum` ([Go modules](../architecture.md#go-modules)). Every pull request that touches another lock file needs a person, with the reason `package-file`.

In shadow mode, two such pull requests were lock-only updates of a Python project: `pyproject.toml` did not change, and `uv.lock` moved a package the project does not name together with a package that one depends on, because of an advisory. A person judged each in minutes by looking at which packages moved, who depends on them, the advisory and the age of the releases. All of these are facts that code can establish, if it can also establish that the lock file names nothing else.

### What a lock-only change can hide

The columns on the right are what uv 0.13.5 and uv 0.14.0 did with a lock that was changed by hand in that way; where the two differ, the table says so. The first is `uv lock --check` and `uv sync --locked --dry-run`, which download no package. The second is `uv sync --locked`, which installs. The judge in the tests observes both against its [made-up index](#the-judge-in-tests), which it names with `--default-index`. T3 and T8 were also tried by hand against pypi.org with uv 0.13.5, with no index configured. These are observations of the versions named, not statements about uv.

| | What the change hides | Taken for current | Installed |
| --- | --- | --- | --- |
| T1 | A second package moves that the title does not name | yes | yes |
| T2 | A file from another host, or a hash of other content, under a genuine name and version | yes | yes from another host, also changed content if the lock has its hash, from 0.14.0 on only if the lock states no size or one that is not smaller than the file; no if the hash does not fit the file |
| T3 | Another source: a different index, git, a URL, a path, a directory, editable | yes against pypi.org for each of them; against the made-up index yes for a URL and no for a different index | the same |
| T4 | A version that differs from the files the block names | no for a wheel, yes for an sdist | an sdist: yes where a wheel is used instead; where it is built, no if its metadata states another version, yes if only its file name does |
| T5 | An added or removed edge, marker, extra or group, which changes what is installed | yes | yes |
| T6 | A new package, or a second version of a name behind a marker | yes for a new package, no for a second block without a marker | the same |
| T7 | A lower, yanked, young or newly vulnerable version | yes for a lower version | yes |
| T8 | A change at the top of the file: `requires-python`, `resolution-markers`, `[options]`, `[manifest]`, `revision` | no for `requires-python`, `[options]` and `[manifest]`; yes for `resolution-markers` and `revision`; the same against both indexes | the same |
| T9 | A wheel that a platform uses is left out, while the sdist stays, so that the sdist is built there | yes | yes, by building the sdist |
| T10 | An installation that ignores the lock: `uv sync` without `--locked` or `--frozen`, `pip install`, `--upgrade` | cannot be seen in the pull request | |

The different index of T3 depends on the configuration, not on the index. With an index configured, also if it is pypi.org itself, uv refused a lock that names one outside the configuration. Without any, which is the usual case for pypi.org, it accepted the lock. The sdist of T4 that states another version is refused only after it was built, so its code has run by then.

uv did not hold the name in the file name of a wheel against the name of its block. It installed the wheel of a project whose name only looks alike, from another host and with that wheel's hash, under the block of the genuine project (T2). It refused a wheel whose file name states another version (T4), and a lock with a wheel whose file name has hyphens inside the name of the project, which it cannot read as the name of a wheel.

uv checks a file it downloads against the hash in the lock. From 0.14.0 on it also stops a download that is larger than the size in the lock. That is an upper limit only: it installs a file whose size in the lock is too high or missing, and whoever changes the hash can change the size as well. The comparison below does not rely on this limit: the size must be exactly the one pypi.org states, and a line of a file without a size needs a person. uv does not check the lock's URLs, hashes and edges against the index, and a source only against the indexes that are configured: with a removed edge it installs the package without its dependency. In every row from T1 to T9 it accepted at least one change. So running uv on a lock settles none of them. Whoever wants to know that a lock names what the index published has to compare the two.

### What the format gives

- An upgrade of a package and its dependency changed three things in each of the two `[[package]]` blocks: the `version` line, the `sdist` line and the lines inside `wheels = [...]`. Edges are written as `{ name = "x" }` without a version, so they did not change.
- The lock holds only the wheels that fit `requires-python`, so its files are a part of the files the index has for a version, never all of them.
- The file name of a wheel starts with the name of its project, a hyphen, the version and another hyphen. Releases of today write the name in lower case with underscores. Older releases write it as their publisher did, in capital letters or with dots, and uv writes such a file into the lock under the address the index gives. In a small project whose packages were upgraded one at a time against pypi.org, two of eleven upgrades differed from an accepted one only in such a name in the old block.
- pypi.org takes two names for the same project if they differ only in case and in runs of `-`, `_` and `.`, and no two projects there have names that differ only in that.
- The lock writes `upload-time` with milliseconds, cut from the microseconds the index gives.
- pypi.org answers `https://pypi.org/pypi/<name>/<version>/json` with the files of a release (URL, SHA-256, size, upload time, yanked or not) and a list of its known vulnerabilities. Its index API, `https://pypi.org/simple/<name>/` asked for as JSON, answers with the versions of a project. The `releases` key of `https://pypi.org/pypi/<name>/json` lists them too, but PyPI's documentation calls that key deprecated and says it may be removed. The upload time is set by the registry's clock, not by the publisher.

### Constraints

- Code that compares, where the old text plus the recorded change must equal the new text, has held up. Code that interprets what a format could mean has been bypassed.
- peephole never runs or downloads code of a pull request or of a package.
- [0001](0001-two-key-approval.md) requires both keys and counts "no known advisory or bad-release signal" among the code checks.
- A configuration shape is public and expensive to take back.

## Decision

Four rules hold for every lock file format:

1. **A lock file is judged by comparison**: with its old text, and with what the registry states. No package manager runs in production, and no package is downloaded or built.
2. **Each format has a compiled-in list of differences that are known to be harmless.** Everything else needs a person, with a reason that names the block and the line.
3. **Every package that moves is an update of its own**, with its own rule, soak, vulnerability check and bad-release check, whatever the title says and whether or not the project names it. This is the rule for Go modules.
4. **The real package manager is the judge in tests only.** It decides there whether the list is right; it decides nothing in production.

Each format gets its own list and its own judge. A format without one keeps the reason `package-file`. The first format is `uv.lock`; no other is designed here. The second is `mise.lock` together with `mise.toml`, whose list and comparison are in [0013](0013-a-tool-version-passed-to-an-action-is-judged-by-releases-the-policy-names.md).

### uv.lock

**Reading.** Both texts, before and after, must consist only of the line forms uv writes: the top-level keys, `[[package]]`, `name`, `version`, `source`, the lists `dependencies`, `optional-dependencies`, `dev-dependencies` and those of `[package.metadata]`, `sdist`, and the entries of `wheels`. Each form is matched by a strict pattern without escapes and without strings over several lines. Any other line needs a person. This is not a TOML reader, and none is added. A package name is accepted only in the normalised form uv writes (lower case, digits, single hyphens), so no other spelling of a name can reach a rule. A lock of more than 8 MiB, or one that moves more than 20 packages, needs a person.

**Harmless differences.** In a block whose `name` line and whose line `source = { registry = "https://pypi.org/simple" }` are the same before and after:

- the value of `version`,
- the `sdist` line,
- the lines inside `wheels`.

Putting these into the old text must give the new text exactly, character by character.

**Against the index.** For each moved package, peephole asks pypi.org for the old and the new version, and its index API for the list of versions. Only the `versions` list of that answer is used: its files carry no version, and none is read out of a file name. The host is fixed in the code; it is no setting and no environment variable, and tests reach a stand-in through the HTTP client they pass in. The answer about a version must name that package and exactly that version, written as the lock file writes it. Every file the new block names must be a file of exactly that release of that package, with exactly the same URL, SHA-256 and size, and with the upload time the index gives, cut to the lock's precision. The lock may name fewer files than the index, never one the index lacks, and none twice. Which wheels it must name follows from the old block, as described below. A yanked release, or a yanked file among the named ones, holds the update with `release-withdrawn`, as a retracted Go module does. The reason says so in fixed words; the reason a publisher gives for a yank is not repeated.

**Each moved package:**

- The version must be higher, and both versions must be plain numbers separated by dots, at most four of them. Pre-releases, post-releases, development releases, epochs and local versions need a person. `kinds` applies as for other updates.
- **The file name of every wheel, in both blocks, must start with the name of the package, a hyphen, the version and a hyphen.** The name is compared under the rule by which pypi.org takes two names for one project: letters in either case, and any run of `-`, `_` and `.` where the lock writes one hyphen in the name of the block. Nothing else may differ: no other letter, no separator inside a word, in front of the name or behind it. The version is compared as text with the `version` line, so `3.4.1.0` or `03.4.1` is not `3.4.1`. A wheel with any other file name needs a person. The rule decides nothing about where a file comes from: the comparison with the index does that, for the exact address, and a name the rule accepts that pypi.org does not state for that release ends as `content-mismatch`. The rule only says where the tags begin, and it can do no more than that, because a name it accepts is a name of this project and of no other on pypi.org.
- **Every wheel of the old block must have its counterpart in the new block.** The tags of a wheel are what follows the name and the version in its file name, such as `cp313-cp313-win_amd64.whl`. They are compared exactly, also in their case and with a build number in front of them, except for the order of alternatives: in each of the three parts, for the interpreter, its interface and the platform, the names between dots are a set, and a wheel fits if any of them does. So `manylinux_2_17_x86_64.manylinux2014_x86_64` and `manylinux2014_x86_64.manylinux_2_17_x86_64` are the same tags. For every wheel the old block names, the new block must name a wheel with the same tags, and both blocks must name at least one wheel. Otherwise a person is needed, also where the new release has no such wheel. A wheel with tags the old block lacks is accepted, because it is compared with the index like every other file. A block with only an sdist runs build code, with build dependencies no lock names and no check covers. Without this rule a changed lock could keep the sdist and leave out the wheels a platform uses, and uv would build the sdist there (T9).
- A rule must match it: `datasources: [pypi]`, the package, the kind and the path of the lock file. Nothing is allowed without a rule, also for a package that only other packages depend on: it is installed and imported like any other. Python lock files stay off until a rule names `pypi`.
- **The soak starts at the latest upload time the index gives for the files the new block names.** The lock's own `upload-time` never counts. If the time of one named file is missing or unreadable, the soak has not started. A wheel that is added to an old release therefore soaks from its own upload.
- **A release or a named file that was gone and came back soaks from its return**, if that is later than the upload, as [0004](0004-a-pushed-pin-dates-its-digest.md) has it for every other kind. Gone means that pypi.org answered that it did not have the version, or had it without that file, after peephole had seen it there. The return is the first time peephole saw it there again. A version that pypi.org did not have when peephole first asked for it counts as returned at the first sighting, because its upload time can be from before that gap. A file that the lock file does not name changes nothing. An index that does not answer leaves no gap.
- **peephole remembers the version and each named file, not the set of files.** Lock files name different wheels of one version, so the set one of them names is not the content of that version. The memory only says when pypi.org had the version or the file, and when not; whether a file is genuine is decided by the comparison with the index alone.
- **Known vulnerabilities** are the `vulnerabilities` list of the same answers. An entry marked as withdrawn is ignored. One that the new version has and the old one lacks holds the update; one that both have does not, because the update makes nothing worse; no severity is read. An entry about malware, whose name begins with `MAL-`, holds whenever the new version has it: the new version is other hostile code, also if the old one was malware too. A missing or unreadable list holds. If pypi.org does not have the old version, the two lists cannot be compared and a person is needed (`scan-impossible`).
- **A bad release.** Later versions are taken from the index API's list: the post-releases of the new version, matched as the exact text of the version, `.post` and digits, and the higher versions of plain numbers with the same first two numbers. Every other way to write a version is left out, so no version grammar is read. Each is asked about. If one was first uploaded within 72 hours of this one, by the index's times, the update is held while it soaks (`release-superseded`) and needs a person afterwards (`quickly-replaced`), as for Go modules. A post-release counts because it is the usual sign of a broken upload, and counting it can only add a hold. Beyond 30 later versions none is asked about and the update is held (`evidence-missing`). A later version that the list names and that the index then does not have, answers about under another version, or states no file of, is not skipped: the lookup fails, the update is held as for an index that did not answer, and it is asked again at the next poll.

**If pypi.org does not answer**, the pull request is held and tried again at the next poll. **If it says that a version does not exist**, a person is needed, and peephole asks again at the next poll. The lock file then names files the index does not have, which is the failed comparison: the reasons are `release-missing` and `content-mismatch`, the second of which needs a person, and no reason of its own exists for it.

**A person is needed for** an added or removed block; a name with two blocks, in either text; a changed block with any other source, before or after; a link, a submodule or a changed file mode; and for each of these, which stay outside the list for the reason given:

- **Any other file in the same pull request**, and any other change of `pyproject.toml` than the one below.
- **Any other change to an edge, marker, extra, group, `[package.metadata]` or top-level line**, also one that equals what the metadata of the new version states. It changes what is installed (T5), and judging it means reading requirement lines and markers. No such update was seen held.
- **A wheel of the old block without its counterpart in the new one**, also where the new release has no such wheel. On a platform whose wheel is gone, an installation builds the sdist, which runs the build code of the package, or fails, and nothing in the pull request says on which platforms the repository installs.
- **Several `uv.lock` files.** No such update was seen held.
- **A version that the file name of a wheel or the answer of pypi.org writes differently from the lock**, such as zeros at the end or in front of a number of a calendar version. Accepting it means reading a version grammar. No such update was seen held.

**The `pyproject.toml` beside the lock file may raise the versions in its requirements.** Bots raise `"acme-example-glob>=3.4.0",` to `"acme-example-glob>=3.4.1",` together with the lock file. Such a change is accepted only if all of this holds:

- Both texts of `pyproject.toml` have the same number of lines, and a line that differs is one quoted requirement with `>=` or `==` and one version of digits and dots, in which nothing but that version differs: not the name, extras, operator, marker or the space around it. It is compared as text and never read as TOML.
- The line stands below `[project]`, `[project.optional-dependencies]` or `[dependency-groups]`, with no other line that starts with `[` in between. What a build or a tool requires, as in `[build-system]` or `[tool.uv]`, needs a person: it is not installed from the lock file.
- The lock file changes the same requirements in the block of the project itself, whose source is the directory of the lock file: the same packages, operators, old and new versions, each as often. uv repeats the requirements of a dependency group in every group that includes it, so raising one of those needs a person.
- Each new version is the one the lock file moves that package to, and higher than the old one. So the project asks for nothing that the lock file does not install, and every version it names was compared with the index and soaked.

A rule must then match both paths. For a library, a raised lower limit also binds the projects that depend on it. A repository that publishes a library can leave `pyproject.toml` out of the paths of its rule, and a person then decides.

**Names leave peephole** only for blocks whose source is pypi.org before and after. A block from another index is never asked about. If the comparison of the two texts or the files of the pull request speak against the lock file in any way, no package of it becomes an update and nothing is asked.

**Advice that changes no outcome.** The comment says whether a moved package is named by the project itself or only by other packages, and that one moved package depends on another where the unchanged edges say so.

**With `reviews.enabled`**, a reviewer is asked only if the policy names the repository that publishes the releases of every package that moves, in `package_sources` ([0017](0017-release-notes-of-a-module-from-a-repository-the-policy-names.md#packages-of-pypiorg)). Otherwise such a pull request needs a person. This follows from [0001](0001-two-key-approval.md). The addresses pypi.org shows for a project are not read, because its publisher writes them.

**What this does not establish:**

- T10. Whether the repository installs from the lock cannot be seen.
- Which file a platform picks. A platform that had a wheel in the old block has one with the same tags in the new block. A platform that no wheel of the old block fits built the old sdist, and builds the new one.
- Whether the new versions fit each other's requirements. The edges did not change, and the required checks of the repository show whether the result installs and works, as compiling does for Go.
- Whether the code of the repository uses the package or the affected part of it.
- Malware nobody has reported yet. The `vulnerabilities` list does carry reported malware: the entries of OSV.dev whose names begin with `MAL-`. On 2026-12-25, 87 versions that such an entry lists by number and that pypi.org still served were looked up there, and every answer named the entry. pypi.org usually removes such a release, and then its files are no longer in the index, so the comparison fails and a person is needed.

### The judge in tests

The tests run the real uv, pinned like every other tool, against an invented index on a local test server, modelled on the judge for Go modules.

- Every lock that uv writes for an upgrade of existing packages is accepted.
- For every accepted pair, `uv sync --locked` installs the new lock, and `uv export --frozen` before and after differ in exactly the updates peephole lists.
- uv writes a lock for a package whose old files spell its name as the publisher did and whose new files do not, and for the opposite, and both are accepted.
- The names of wheels have a table of their own: every spelling that is accepted names the same project, and a letter that only looks alike, two words written as one, another project, another version and a version written differently are refused. The attack table asks uv about them: a wheel under another accepted spelling that the index does not have, the wheel of a project whose name only looks alike, the wheel of another project, of another version, and tags in capital letters.
- An attack table has at least one case for each of T1 to T9, and each is refused. For the changes that the local servers can judge, the test also asserts whether uv takes the changed lock for current and whether a real `uv sync --locked` installs from it, and, for a source archive that uv has to build, that its code ran, so a change in uv's behaviour is noticed. Where versions of uv differ, the test records what each did.
- Answers that pypi.org gave about versions with an entry about malware are kept, cut down, and read by the client of production.
- For what the index says about a release, a lock file that uv wrote is carried through a stand-in for the answers of pypi.org and through the compiled checks: young, yanked, newly vulnerable and quickly replaced releases.
- The soak has a case of its own: an old release, one named wheel uploaded the day before, held as soaking.
- The synthetic cases of the [replay](../replay.md#python-lock-files) hold lock files that uv wrote and the answers of the index to them, with a changed twin for a young, yanked, vulnerable and quickly replaced release, another hash, another index and a new edge. The replay runs the comparison and the index client of production on them, and the real uv reads each lock file before and after the change.

## Options considered

### How a lock file is judged

#### A. Compare the text with its old version and with the index (chosen)

Pros:
- Every step is an equality: of text, of a URL, of a hash, of a size. Nothing has to be understood about what a line could mean.
- Nothing of the pull request or of a package runs, and nothing is downloaded but answers of the index.
- Covers T1 to T9 without knowing how uv resolves.
- A recorded case can replay it, given the recorded answers.

Cons:
- Narrow. An update that adds, removes or changes an edge needs a person, also when it is routine. So does a release that no longer has a wheel for tags the old one had, such as a dropped Python version or a newer platform tag.
- The line patterns follow one tool's output and must follow its changes; a new uv version that writes a new line form sends every lock to a person until the list is widened.
- pypi.org becomes a party peephole depends on and trusts for hashes, upload times and vulnerabilities.
- The bad-release check costs one request for each later version of the same minor line, because the list of versions carries no upload times.
- Does not show that the new versions fit together.

#### B. Run `uv lock --check` in the sandbox worker

Pros:
- The tool's own judgement, with no format knowledge in peephole.
- Shows that the lock satisfies `pyproject.toml`.

Cons:
- By the observations above it accepts changes of every kind from T1 to T9. What it refuses, such as another `requires-python`, the comparison refuses as well.
- Needs uv in the image, in the version the repository uses, and network access to the index from the sandbox.
- Runs a tool on input the pull request controls.

#### C. Regenerate the lock with uv in the sandbox and compare the bytes

Pros:
- The strongest statement: this is the lock uv writes for this project today.
- Covers edge changes and new packages as well.

Cons:
- Needs exactly the uv version of the update bot and a view of the index frozen at the bot's moment; otherwise a newer release makes the bytes differ and a routine update needs a person.
- Gives the sandbox network access, and may build an sdist to read its metadata, which runs code of a package.
- An equal result says where the bytes come from, not how old or how vulnerable the releases are, so the index comparison is needed anyway.

#### D. Repeat uv's resolution in Go, as for Go modules

Pros:
- Shows that the versions fit together, with nothing running.
- Could cover edge changes.

Cons:
- Go's version selection is a small, specified rule. uv's is a search over version ranges with markers, extras and groups for many platforms at once. Repeating it is interpretation at scale, with every difference from uv a way past the check.
- Needs the metadata of every candidate, and builds for packages without static metadata.

#### E. Leave every lock file to a person

Pros:
- No new code, no new party, nothing to get wrong.

Cons:
- A person repeats, for every such update, a comparison code does better: nobody reads sixty hashes.
- Under routine a person looks at the package the title names and not at the others.

Option A was chosen. It is the only one whose every step is a comparison, it keeps package code and the network away from the sandbox, and B was shown to settle none of the changes. C is stronger where it works but rests on a reproduction that fails for reasons unrelated to safety and opens the sandbox. D interprets where A compares. The narrowness of A is accepted, because the list grows one difference at a time, each judged by the real tool, and E remains the answer for everything not on it.

### How the file name of a wheel is held to its package

#### K. The normalised name of the block, as text

Pros:
- One equality of text.
- The form every release of today uses.

Cons:
- A package whose old release names its wheels as its publisher wrote the name needs a person at its next update, and so does every later one that still does. Two of eleven real upgrades were held for nothing else.

#### L. The name under the rule pypi.org applies: any case, and runs of `-`, `_` and `.` (chosen)

Pros:
- Still a comparison, under the rule of the party that is asked about the file anyway. pypi.org keeps such names apart from every other project, so an accepted name cannot be that of another project there.
- Settles the updates that were seen held.
- Approves no file by itself: the address, hash, size and upload time are compared with the index as before, the version as text, and the tags as text apart from the order of alternatives.
- uv agrees where it can read the name: it takes a wheel in capital letters or with dots for a wheel of that package. A name with hyphens it refuses to read at all, so there the installation fails and installs nothing else.

Cons:
- A rule about names in the code, which has to stay the rule of pypi.org.
- A name with hyphens is accepted although no tool writes it and uv cannot read it. Such a lock is approved only if pypi.org states that very file for the release, and then fails where it is installed.
- Useless for an index with another rule for names; only pypi.org is compared.

#### M. Take the file names from the answer of pypi.org about that release

Pros:
- No rule about names at all: a wheel is one the index states for the release, whatever it is called.

Cons:
- The tags then have to be found in a name of unknown form, by counting hyphens from its end, which is reading a format.
- The comparison of the two texts could no longer say anything about a wheel before the index was asked, so a name would leave peephole for a lock that the texts alone speak against.

Option L was chosen: it widens K by exactly the spellings pypi.org cannot tell apart, and unlike M it leaves the comparison of the texts complete before anything is asked.

### Where the soak of a PyPI release starts

#### F. At the registry's upload time, the latest over the named files (chosen)

Pros:
- The time is set by pypi.org's clock, not by the publisher, and comes from the party already trusted for the hashes.
- A release that has been out for months needs no further wait after the bot proposes it.
- A file added to an old release soaks from its own upload.

Cons:
- pypi.org could misstate a time. It could misstate a hash as well.
- Rests on one request; nothing peephole saw itself confirms it.
- More of a trust that [0004](0004-a-pushed-pin-dates-its-digest.md) keeps narrow. There a registry's date starts a soak only for the official images of Docker Hub, and only together with peephole's own sighting of the content; for every other image it can only delay. Here the registry's date starts the soak of every package, and nothing peephole saw stands beside it.

#### G. At peephole's first sighting, or the registry's time if later

Pros:
- Rests on an answer peephole received, as for Go modules, where the proxy only passes on the publisher's date.

Cons:
- Every lock-only update waits a full soak after it is proposed, however old the release, which is the false wait 0004 removed for digests.
- People learn to ignore `soaking`.

Option F was chosen: the reason Go modules count from the first sighting, a date the publisher writes, does not apply to PyPI. It goes further than 0004, which lets a registry's date start a soak only for the official images of Docker Hub. The reasons 0004 gives against such a date elsewhere are that publishers write the dates of images, that a repository can be private before it is opened, and that most registries report no time for a tag; pypi.org sets the upload time itself and reports it for every file, and a file there is public from its upload.

### What the return of a release or file does to its soak

#### N. The soak starts no earlier than the return (chosen)

Pros:
- One rule for every kind of update.
- pypi.org lets nobody upload a deleted file again, so a return means that the index took the release away and gave it back. That is worth a new soak.
- Only adds holds.

Cons:
- One false "not found" of pypi.org costs a full soak.
- Needs a memory of each named file, because one file can be gone while the version is there.

#### O. The upload time stands, whatever happened since

Pros:
- Nothing to remember, and no false answer can hold an update.

Cons:
- A release that pypi.org took away, for a reason nobody told peephole, merges at the first look after it is back.

Option N was chosen: the soak is there to let others find a problem, and nobody could get the release while it was away.

### What peephole remembers of a package

#### P. The version, and each named file on its own (chosen)

Pros:
- True for every lock file, whichever wheels it names.
- A gap of the version counts for every lock file, and a gap of a file for those that name it.

Cons:
- Several rows for a version, one or two for each file that was there.
- When the comparison fails, peephole cannot say whether it saw the pinned files before.

#### Q. The set of files a lock file names, as the content of the version

Pros:
- One row, as for an image.

Cons:
- Two lock files with different wheels look like a version with two contents, which is false.

#### R. Nothing

Pros:
- Nothing false is stored.

Cons:
- A return cannot be noticed.

Option P was chosen, because it is the only one that is true and that notices a return.

### How an operator allows Python updates

#### H. A rule with `datasources: [pypi]`; every moved package needs one (chosen)

Pros:
- One mechanism for every kind of update, with `packages`, `kinds`, `paths` and `soak` as they are.
- Off until someone turns it on.
- Nothing moves that no rule names.

Cons:
- An operator who wants routine lock updates writes `packages: ["**"]` or keeps a list.

#### I. The same, plus a switch that lets packages the project does not name move without a rule

Pros:
- Shorter configuration for projects with many transitive packages.

Cons:
- The switch for Go modules rests on something `go.sum` proves: code without a content hash is not built. `uv.lock` has nothing like it; every locked package is installed and can be imported.

#### J. A separate top-level section for lock files

Pros:
- Room for settings a rule has no place for.

Cons:
- A second public shape beside rules, for settings that do not exist.

Option H was chosen, because a package nobody named is still code that runs.

## Consequences

- Lock-only updates of existing pypi.org packages can be approved where a rule allows them; a person no longer compares hashes.
- pypi.org becomes an outbound dependency and a trusted party for file hashes, upload times and known vulnerabilities, among them reported malware. No second advisory source is asked. The names of packages whose source is pypi.org are sent there.
- Updates that change edges, add packages, come from another index or come with any other change to `pyproject.toml` than a raised version stay with a person. So do a release that drops a wheel the old one had and a version that is written in two ways.
- A new line form in a later uv version sends every lock to a person until the patterns and the judge follow.
- uv becomes a pinned tool of the test suite.
- A release or a named file that pypi.org took away and gave back waits a full soak again, also after one false "not found". A gap in which peephole did not ask is not noticed. Neither is that of a single file that pypi.org did not state for a version it had before peephole first saw that file: such a file is not recorded as missing, because a lock file can name any number of files that do not exist.
- A stolen publisher token is met by the soak, the bad-release check and the vulnerability list, as for every other update, not by the comparison: the index states what the thief uploaded.
