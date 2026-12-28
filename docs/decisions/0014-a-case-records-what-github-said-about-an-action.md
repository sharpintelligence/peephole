# 0014: A replay case records what GitHub said about an action as facts in its own layout

- Status: Accepted
- Date: 2026-12-27

## Context

`peephole replay` runs recorded updates through the code checks of production and scores a reviewer on them. A case supplies every answer production would get from outside, and the format is strict: what is asked for and not recorded, or recorded and never asked for, is an error.

A change of a workflow under a policy that allows actions could not be replayed. Production asks GitHub several things about an action: which repository its name leads to and what number that has, which commit the tag of a version points to, which tags and releases the repository has, on which branch the pinned commit is, what the files of both commits are, and what the global advisory database lists about actions. The code that decides sits above three small interfaces: the lookup of the release, the comparison of the two definitions with the pins inside a composite action ([0009](0009-a-pin-inside-a-composite-action-is-an-update-of-its-own.md)), and the search of the advisories. Below them one client turns GitHub's REST answers into those facts.

A workflow can also pass the version of a tool to an action ([0013](0013-a-tool-version-passed-to-an-action-is-judged-by-releases-the-policy-names.md)). Production then asks GitHub about the repository of the tool: its number, its tags and releases, the commit and the files of the release, and the advisories the repository publishes about itself. It compares what the release is made of with what peephole saw before.

[0012](0012-a-case-records-what-the-go-services-served.md) records the answers of the Go services in the layout of each service, because the go command can judge such files. No tool judges recorded answers of GitHub's API.

The shape of the case format is public and expensive to change: private cases are recorded in it and kept. Six things had to be settled with it: at which level the answers are recorded, what an entry that is missing from a recorded repository means, where the case keeps the number peephole had seen behind a name before, how the repositories are answered that only the advisory lists name, where a case records the repository of a tool, and what a missing list of its advisories means.

## Decision

A case may have a directory `actions` that states what GitHub said, in a layout of its own:

- `actions/<owner>/<name>/repository.yaml`: the number and the default branch of the repository, its tags with their commits, its branches with their heads and the commits of the case that each contains, its published releases with their dates, newest first, and `full_name` if the name leads to a repository of another name by now;
- `actions/<owner>/<name>/commits/<commit>/…`: the files of the repository at a commit, as plain files;
- `actions/advisories/reviewed.json` and `malware.json`: the two lists of the global advisory database about actions, as JSON lists the way the API serves them.

The repository of a tool is recorded in the same place and form. Its `repository.yaml` has two things more: `files` of a release, with the name, the size and GitHub's checksum of each, and `advisories`, what the repository publishes about itself. For a tool of `mise.toml` each file also has `url` and `api_url`, its address and the one at GitHub's API, because production compares `mise.lock` with them. A file without them is an error there and never one that the lock file does not name. For a tool that a Dockerfile downloads only `url` is needed, because the Dockerfile names no address at the API. It has no `commits` and needs no branches, because production asks for neither. The list of own advisories is a fourth interface of production, which the replay answers from `advisories`.

A replay implements the three interfaces from these files and runs everything above them unchanged: the lookup of the release with its newer tags, pre-releases and quick replacements, the search of the branches, the comparison of the definitions, the pins inside, and the search of the advisories. The client below the interfaces does not run.

A repository, a commit, a file or an advisory list that is asked for and not recorded is an error that names the path, never "not found", as in 0012. Inside a recorded `repository.yaml` the lists are complete: a tag, a branch or a release that is not listed is answered as GitHub answers for one that is not there. That is the one exception to the rule of 0012. It holds for the entries of `advisories` and not for the list itself: a tool whose `repository.yaml` has no `advisories` is an error, and `advisories: []` says that there were none. A repository that `private_sources` names is answered as not found everywhere.

`repository.yaml` also holds `seen_before`: the numbers peephole saw behind the name earlier. It is the one field that GitHub did not say. The replay hands it to the code of production as what the ledger remembered under the name the ledger uses for it, which `internal/controller` exports for that purpose.

Every repository that an entry of the advisory lists names needs an answer in the case: a `repository.yaml`, for which the number and the default branch are enough, or an entry of `private_sources`. Production asks which repository each of those names leads to, and being asked that counts as use.

The release notes of such a repository stay in `release_notes`, and an entry there has to be a release that `repository.yaml` lists with the same date. An entry of `releases` for an action or a tool holds only what peephole remembered of the version: its sightings. For a tool the digest of a sighting is the one the ledger keeps: a SHA-256 of the commit and the files of the release. Under a policy without a rule for actions or tools in the repository, production asks nothing about them, so the directory and those entries are left alone. Under one without a rule for tools the same holds for the entries of tools and for a `repository.yaml` with `advisories` whose repository the policy or such an entry names as that of a tool. A replay under another policy than the one of the case accepts one that neither names.

So a replay shows what peephole concludes from these facts. It does not show how peephole gets them from GitHub: how a commit that only a fork has is told apart from one of the repository, how an annotated tag is followed, or how a repository is found to be public.

## Options considered

### A. Facts in a layout of the case, behind the three interfaces of production (chosen)

Pros:
- Everything that decides about an action runs in a replay as it runs in production. A change to that code shows in the cases.
- No seam is added to production: the interfaces exist, and the only change there is one exported name.
- A person can write and review a case: a YAML file per repository and the files of two commits as files.
- The release notes stay where every other case has them, and the tags and releases of a repository have one place.

Cons:
- The client that reads GitHub is skipped. Whether a branch contains a commit is stated by the case, so the check that tells a fork's commit apart is not exercised, nor are annotated tags and the reading of a repository's visibility. The tests of the client have to carry that.
- The layout is peephole's own, so no outside tool can judge a case. Only the workflow of a case can be read by actionlint.
- A case breaks when production asks one thing more than before, as everywhere in the format.
- The whole repository of an action is recorded at two commits. Files left out of both are invisible to the comparison, and nothing notices.

### B. Recorded REST answers in the layout of GitHub's API, read by the client of production

Pros:
- The client runs too, so a replay would cover the translation of GitHub's answers.
- The pattern of 0012: files as the service serves them.

Cons:
- The answer to "is this commit part of that branch" is still a recorded comparison with a status, a count and a merge base. It is as much a statement of the case as a list of contained commits, so the fork check gains little.
- Files arrive as base64 blobs and trees as JSON with hashes. Nobody can write or review such a case by hand, and synthetic cases would need a generator.
- Release notes would exist twice, in `release_notes` and in recorded release answers.
- No tool exists that judges recorded API answers, which is what made the service layouts of 0012 worth their cost.

### C. Facts for each update in `case.yaml`: branch found, definition differs, advisories introduced

Pros:
- A case stays one short file.
- Changes to what production asks do not break cases.

Cons:
- The lookup, the comparison of the definitions, the pins inside and the advisory search are skipped: the code a replay exists to exercise.
- Whoever writes the case works out by hand what production would conclude.

### D. A missing tag, branch or release in a recorded repository is "not there" (chosen)

Pros:
- Production asks for tags and branches by a prefix, so a list is a closed statement whatever the format says. No explicit form for "absent" could be enforced for them.
- A missing tag, a missing branch or a commit that no branch contains leads to a hold or to a person.
- It is limited to the inside of a file that was recorded and asked for. A repository, a commit or an advisory list is never invented.

Cons:
- A newer tag or release that the author forgot is not seen, which leans towards merge. The author is believed, as for the other tags of an image.
- It is an exception to the rule of 0012, and the two have to be told apart when reading a case.

### E. Every tag, branch and release that is asked for must be stated, with a form for "absent"

Pros:
- One rule for the whole format: nothing is ever "not found".

Cons:
- It cannot be checked for lists that are asked for by prefix.
- A case would list absent releases for every newer tag production might ask about.

### F. The earlier number of the repository in `repository.yaml` as `seen_before` (chosen)

Pros:
- The check of a name that changed hands can be replayed.
- The public format does not contain the name the ledger uses internally.

Cons:
- A file of GitHub's answers holds one thing that is peephole's memory. The documentation has to say so.
- The replay depends on one name exported from the controller.

### G. An entry of `releases` under the ledger's internal version name

Pros:
- All of peephole's memory stays in `releases`.

Cons:
- An implementation detail becomes part of a format that is kept for years.

### H. Every repository an advisory names needs an answer in the case (chosen)

Pros:
- The case gives every answer. An advisory filed under a former name of the repository can be shown, because it is matched by the number.
- The cost is two lines for each name, and the lists are cut down anyway.

Cons:
- A real list that is not cut down names many repositories, and each needs an entry.

### I. The replay answers "not found" for names that only advisories mention

Pros:
- Advisory lists can be copied without more work.

Cons:
- The answer is one the case never gave, and it changes the outcome: an entry under a former name would no longer count.

### J. The repository of a tool in the layout of an action (chosen)

Pros:
- One layout to learn, and the rule that an entry that is not listed was not there already holds in it.
- A repository that is both that of an action and that of a tool has one place, so the case cannot contradict itself.
- The replay answers for both with the same code.

Cons:
- The directory is named after actions, and some fields are only for one of the two.
- A `repository.yaml` does not say by itself whether it is that of a tool. The policy or an entry of `releases` has to name it.

### K. A directory of its own for tools, with a decision record of its own

Pros:
- Each file has only the fields that are asked for.

Cons:
- Tags and releases would have a second description of the same form, in the format, the documentation and the code.
- A repository that is both would be recorded twice.

### L. The list of a tool's own advisories is required (chosen)

Pros:
- A forgotten list is noticed. Otherwise it would read as a repository that publishes nothing, which leans towards merge.
- It follows the rule for the lists of the global database, which also have to be there.

Cons:
- One more line for a tool whose repository publishes none.

### M. A missing list of advisories means that there were none

Pros:
- Shorter cases.

Cons:
- Whoever forgets the list gets an update that merges, and nothing says that it was never looked up.

### N. The digest of a sighting is the one the ledger keeps (chosen)

Pros:
- The form of `releases` stays as it is, and the replay hands to production what the ledger would.
- A wrong digest leads to a person and never to a merge.

Cons:
- Nobody can read from the digest what the release was made of, and whoever writes a case has to compute it.
- The form of the checksum becomes part of the format. It cannot change anyway without every stored sighting looking like a changed release.

### O. A sighting that lists the commit and the files

Pros:
- A person can read what changed.

Cons:
- A second form of a sighting for one kind of update, and the same files written twice in the usual case.

Options A, D, F, H, J, L and N were chosen. A keeps all code that decides inside the replay without a seam in production, at the price of leaving the GitHub client to its own tests. B buys little for that price as long as no tool can judge the recorded answers, and can be added as another directory beside `actions`. D follows from how production asks; the direction in which a forgotten entry leans is stated instead of hidden. J keeps one form for one kind of answer, L closes the one gap in which a forgotten list would lean towards merge, and N leaves the form of `releases` alone. F and H keep the ledger's internals out of the format and every answer in the case.

## Consequences

A change of a workflow can be replayed under a policy that allows actions, and the synthetic cases cover what the code checks do with one: a plain update, a soak, a commit on no branch, a tag that moved, a definition that differs, a new advisory, a name that changed hands and a pin inside a composite action. The same goes for a tool version that a workflow passes to an action: a plain update, a soak, a release that was changed and a new advisory. For a tool of `mise.toml` they cover a plain update, a soak, a checksum that the release does not have, a changed line of the lock file and a tool without an entry in the policy. For a tool that a Dockerfile downloads they cover a plain update, a soak, checksums that were left behind or are of another file, a version that a command uses too, and an argument without an entry in the policy.

A replayed case is evidence about peephole's checks, not about its reading of GitHub. The detection of a commit that only a fork has, the following of annotated tags and the reading of visibility are covered only by the tests of the client.

A case with actions depends on what production asks. When the lookup or the comparison asks for one thing more, the cases have to be extended.

A GitHub that does not answer, a repository with too many files to list, a file that is a link, a submodule or executable, a draft of a release and a tag that moves between two lookups cannot be recorded. What peephole remembered of other tags of an action cannot be recorded either.

Whoever writes a case is believed about the lists in `repository.yaml` and about which commits a branch contains. A case that leaves out a newer release passes the replay.

`replay capture` writes this directory from what GitHub says today. GitHub does not date where a tag without an annotation or a branch pointed, which number a name led to or what the advisory database listed, so a captured case states these as they are today, and `gaps` in `case.yaml` names each of these assumptions. It does not record tool versions: under a policy with a rule for them it stops for a change of a workflow, and such a case is written by hand.
