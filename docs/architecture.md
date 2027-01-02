# How peephole decides

peephole is one process with a Postgres database. Every few minutes it lists the open pull requests of the update bot and, for each one:

1. gathers facts about the exact head commit and base branch,
2. reads the pull request again and starts over later if it moved,
3. applies the compiled checks and the policy,
4. appends the decision and its evidence to the log, if it differs from the last one,
5. offers the change to a reviewer, if only a verdict is missing,
6. updates its comment, if comments are enabled.

There are three outcomes. **merge** means that nothing objects. **hold** can end by itself, for example when the soak is over. **needs-person** cannot. Both the code checks and a reviewer's verdict are required; the log and the comment also show what the code checks alone concluded. [ADR 0001](decisions/0001-two-key-approval.md) explains why.

peephole cannot merge. If you [switch it on](merging.md), it asks doorstep to merge what it approves, and doorstep checks for itself. Missing data is always a reason to refuse. It never writes to the update bot's branches. If you [switch fixes on](fixes.md), it pushes fixes to branches of its own and opens pull requests from them, which only a person merges. It closes or marks a fix that the bot's pull request left behind. It works fixes out beside the polls, so they delay neither a decision nor a merge.

## Packages

| Package | Role |
| --- | --- |
| `controller` | Polls, gathers facts, records, reports |
| `github` | GitHub client and credentials |
| `change` | Reads the changed files: image and chart updates, the pins of actions and the tool versions passed to them, the tool versions in Dockerfiles, and everything else that changed |
| `gomodule` | Works out which Go modules a change moves, and checks their hashes |
| `govulndb` | Compares known vulnerabilities of Go modules |
| `uvlock` | Compares two versions of a `uv.lock` file as text and lists the packages that moved |
| `miselock` | Compares two versions of a `mise.toml` file and the `mise.lock` beside it as text and lists the tools that moved |
| `pypi` | Asks pypi.org about the files, the versions and the known vulnerabilities of a package |
| `action` | Compares two versions of a GitHub Action, finds the branch of its commit, looks up its advisories and those of a tool that an action installs |
| `upstream` | Asks registries about an image, chart, Go module, action, the release of a tool or a package of pypi.org |
| `guardedhttp` | HTTPS client that refuses private addresses, for hosts named in a pull request |
| `advisory` | Compares the packages and vulnerabilities of the old and the new image |
| `imagescan`, `imagescan/anchore` | The scan API, the worker and the scanner it runs |
| `registry` | Downloads images by digest, in the worker |
| `rootfs`, `usage` | Which programs an image has, and where the repository starts one |
| `facts` | The data passed between all of these |
| `chartimage` | Finds images next to a chart that stayed at its old default |
| `rendering` | Finds the charts and kustomizations an update changes and what they need |
| `render`, `renderworker`, `sandbox` | The contract with the render worker, the worker, and how it confines helm and kustomize |
| `manifest` | Compares rendered resources |
| `policy` | Compiled checks, policy file, decisions |
| `review` | Verdict schema, review questions, the bundle a reviewer gets |
| `material` | Collects the diff, release notes and mentions for that bundle |
| `forgejo` | Reads the repository, tags and releases of a [release source on a Forgejo server](configuration.md#sources-on-a-forgejo-server), without credentials |
| `runnerapi` | HTTP interface for runners |
| `reviewjobs` | Has the questions of reviews answered by [agents of a job service](runners.md#reviews-by-a-job-service) |
| `jobs` | Client of that service |
| `merger` | Asks doorstep to [merge](merging.md) and sorts its answers |
| `pinfix` | Finds checksums an update left behind, works out the new ones from the checksum file its project published, and proposes the [fix](fixes.md) |
| `runner` | Reference runner behind `peephole run-reviewer` |
| `replay` | Recorded updates, and the scores of code checks and reviewers on them |
| `store` | Postgres: leases, soak ledger, image scans, snapshots, decision log, runner tokens, reviews and verdicts. All writes go through one function, which refuses when a newer build has [migrated the database](configuration.md#database) |
| `report` | The weekly report built from the decision log, and its one-time publishing |
| `guard` | Catches panics, so that one broken input does not stop everything |
| `comment`, `safetext` | The comment, and escaping for text from strangers |

## Whose work is it

Anyone can write any name and email address into a git commit, and GitHub shows the matching account as its author. peephole therefore uses only what GitHub establishes itself, and needs all of it:

- **The author of the pull request**, by numeric account id.
- **Every push to the branch** since it was created, from the repository activity log. GitHub records the account that authenticated each push, so a push by anyone else is seen even if the commit looks like the bot's. The newest entry must be the head commit, and the log must reach back to the creation of the branch.
- **The signature of every commit.** It must be verified, and made either by GitHub for the bot's account or with a key registered to the bot's account. GitHub signs what an App commits through its API.

If the policy names several bots, all of this must point to the one that opened the pull request.

Signatures alone are not enough: when someone squash merges one of the bot's pull requests into another branch of the bot, GitHub signs the result with the bot as author. The activity log shows who did it.

A bot that pushes unsigned commits never qualifies. For self-hosted Renovate, run it as a GitHub App with `platformCommit` enabled.

The title and description can be edited by others. The description is kept as evidence and never used. The title can only cause a refusal, when it announces a version the diff does not contain.

## What can be approved

Seven kinds of updates: **Go modules**, **GitHub Actions pinned by commit**, **the version of a tool that a workflow passes to an action**, **the version of a tool in `mise.toml` with its files in `mise.lock`**, **the version of a tool in an `ARG` of a Dockerfile with the checksums of its downloads** and **packages of pypi.org in a `uv.lock` file**, each only if a rule names them, as described in [Go modules](#go-modules), [GitHub Actions](#github-actions), [a tool version passed to an action](#a-tool-version-passed-to-an-action), [tools of mise](#tools-of-mise), [tools that a Dockerfile downloads](#tools-that-a-dockerfile-downloads) and [Python lock files](#python-lock-files), and **container images pinned by tag and digest** in files known to deploy or build something:

- Kubernetes workloads (`Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `ReplicaSet`, `ReplicationController`, `PodTemplate`, `Job`, `CronJob`), Argo CD `Application` and `ApplicationSet`, and Flux `HelmRelease`, recognised by `apiVersion` and `kind`
- `kustomization.yaml`, Helm values (`values.yaml`, `values-<name>.yaml`) and Compose files (`compose.yaml`, `docker-compose.<name>.yml`)
- `FROM` lines of Dockerfiles

This is a compiled-in list of what the checks can judge. Everything else goes to a person because no check covers it yet, not because of whose it is, or to a reviewer in a repository under [`reviewers_judge_unread_changes`](configuration.md#changes-that-no-check-covers). peephole and its merger get no special treatment: the running version judges its own update like any other.


- **Every other package manifest and lock file.** They decide what is installed in ways that differ by tool and version, and a small mistake in reading them lets code through unseen. For these pull requests the log holds the files, the reasons and the bot's own description, marked as unverified. Code never reads that description. It is shown to a reviewer who [judges what code cannot](configuration.md#changes-that-no-check-covers). For a lock file the reason says what a person has to see: which packages it moves, also those the title does not name, where each comes from, how old each release is and whether it has known vulnerabilities. Who depends on a moved package tells whether the update follows from another one.
- **Chart versions.** They are recognised and looked up, but a chart version has no content to compare. peephole does [look for images that stayed behind](#images-next-to-a-chart).
- Encrypted secrets, and CI workflows apart from the pins of actions and the tool versions passed to them. Well-known ones are named as such. Pipelines of a CI system peephole does not know are YAML of an unknown kind, so they go to a person too.
- Any other file or line, and added, removed, renamed or copied files.

One such line gets a reason that says more. Where only the values of versions changed in a Dockerfile or a YAML file, and every SHA-256 that the same file pairs with one of them stayed, the `unexpected-change` reason names the version and the lines of those checksums. The update goes to a person all the same. The pairing is the one of a [fix](fixes.md#what-it-fixes).

Support for a lock file format comes one format at a time, each with its own threat analysis and its own list of differences that are known to be harmless ([ADR 0007](decisions/0007-lock-files-are-compared-with-the-registry.md)). There are two: `uv.lock`, see [Python lock files](#python-lock-files), and `mise.lock`, see [tools of mise](#tools-of-mise). Every other lock file apart from `go.sum` needs a person.

## What changed

Both versions of a file are read in full, at the merge base and at the head commit. An update is recorded only where an image is written as:

- one value with tag and digest, such as `image: registry.example/web:1.2.4@sha256:...`,
- `repository`, `image` or `name` with `tag` in the same mapping, optionally with `registry`,
- `newName` or `name` with `newTag` in the same mapping, as in kustomize,
- `FROM image:tag@sha256:...` in a Dockerfile, written literally.

Where name and tag have keys of their own, the digest can stand in the tag, as in `tag: 1.2.4@sha256:...`, or in the key `digest`, with or without `sha256:`.

What a chart does with such keys is not known, so a mapping counts only if it can be read in one way. A person is needed if

- tag and `digest` name different digests,
- `registry` stands beside a name that already starts with a registry, or beside a whole image,
- `repository` and `image` name different things,
- a tag or digest stands beside a whole image, or keys of kustomize beside those of a chart,
- kustomize would get a digest without `sha256:`, or a tag ends in `@`,
- one of these values is not plain text.

`name` counts only if nothing else in the mapping names the image, because it is mostly a label.

An update may change versions and digests, never how they are written: the same keys, the digest in the same place, with or without `sha256:` as before. That holds for whole images too, so pinning a digest for the first time needs a person.

Then peephole puts the recorded pins into the old text. **The result must equal the new text exactly**, character by character. If anything else differs, even a comment or a space, a person is needed. A tag and a digest count together only when they stand in the same value or the same mapping.

YAML must be valid, and every key must be written out and stand once in its mapping. Anchors, aliases and merge keys (`<<`) are fine in other places of the file, such as `port: &port 80`. They need a person where they can make one image mean another, or put it in several places:

- the image, its tag or its digest is anchored or an alias, or so is any mapping or list it stands in, at any depth,
- one of those mappings has a merge key,
- name, tag and digest have keys of their own, and any value in that mapping is anchored or an alias,
- `name`, `registry`, `repository`, `tag` or `digest` beside a whole `image` is an alias.

That holds for the old and the new text, and also if nothing uses the anchor. peephole does not work out what an alias or a merge leads to. A value that YAML does not read as text, such as `tag: 1.10`, is not accepted. Neither is a YAML file with U+2028, U+2029, U+0085 or a lone carriage return: only YAML takes them for line breaks, so its line numbers would point elsewhere.

Each file is judged on its own. Several old versions of one new version are several updates.

The text comes from the git objects the comparison names, not from the path, because a path can be a link to another file. A link, a submodule and a changed file mode need a person.

One limit remains: peephole cannot know whether a chart uses the `digest` in its values.

## Images next to a chart

A bot can move a chart while the values next to it still pin the chart's image at the old release. The new templates then run the old program. So for each updated chart peephole reads the default values and the `appVersion` of the old and the new version, and compares them with the YAML files in the same directory. An image that still has the old default is reported with `pin-left-behind`, its file and its line. Nothing is rendered, and peephole rather reports nothing than something that may belong to another chart.

**A default moved** if both versions of the chart name the same image under the same keys with different tags. If neither names a tag, the `appVersion` of both is compared, or their own version if neither has one. The comment says which of these moved, from what to what.

If the new chart has another image under the same keys, for example from another registry, a tag without a name is compared all the same. If the values name the old image, the comment says which one the chart now has in its place, and no tag is compared.

**A tag is left behind** if it is the old default and not the new one. A `v` in front makes no difference, and neither does a build suffix, such as `17.4-3` for `17.4`. It also has to belong to this image:

- The same image is named with it: the same registry and repository, or only the same repository if the chart names no registry, so a mirror counts.
- Or no image is named with it, as in `image: {tag: 1.2.3}`. Then it has to stand where the chart has it, also below the chart's key in a wrapper chart or the values of an object, and the directory may have only one chart and one `Application` or `HelmRelease`.
- The chart's key in a wrapper chart is its `alias`, if the dependency has one, and its name otherwise. Helm does not pass the values below the name to a dependency with an `alias`, so a tag there without an image name is not reported. The exception is a file that refers to a YAML anchor, where the directory has only one chart: the values below the name can then reach the chart too, and a tag below either key counts.
- If a wrapper chart has several dependencies, such as a chart and the chart of its CRDs, a tag without an image name counts only below the chart's key at the top level of a file, as in `lantern: {image: {tag: 1.2.3}}`. A dependency without a `repository`, whose chart is in `charts/`, counts too. All charts in the directory have to be dependencies in that one `Chart.yaml`, no other dependency may have the same key, and there may be at most one `Application` or `HelmRelease`.

Not reported:

- anything, if more than one application in the directory installs this chart, such as staging beside production, because they can be at different versions,
- items of a list without a name, a digest under a key of its own, tags under other keys such as `imageTag`, `parameters` of an Application,
- images of charts inside the chart, and values in another directory,
- a tag without an image name whose mapping reaches the chart only through a YAML anchor, as in `shared: &all {image: {tag: 1.2.3}}` with `lantern: *all`, unless the mapping itself stands in one of the places above where such a tag counts,
- an image with a tag in the new chart where the old one had none.

Values in a text block are read, but not a text inside such a text.

**The comment says so when nobody looked:** the change does not say where the chart comes from, as with the `sourceRef` of a Flux `HelmRelease`; the chart cannot be downloaded without a login; no image is recognised among its values; a file in the directory, or a text under `values` in it, is not valid YAML; or something is beyond a limit. The limits are 512 KB for a file, 50 levels, 2,000 images in a file and 5,000 in all, 200 files and 8 MB in a directory.

## Go modules

peephole reads `go.mod` and `go.sum` with the Go project's own parser and repeats the version selection of the go command. It does not run the go command, and never runs or downloads code of the pull request or of a module. The only other input is the `go.mod` files on the public module proxy.

**Only versions may change in `go.mod`.** Everything that is not a requirement must be the same before and after: `go`, `toolchain`, `godebug`, `retract`, `tool`, `ignore` and the module name. Then peephole puts the new versions into the old text and takes out the lines of indirect requirements that are gone. The result must be the new text exactly, so a comment, a moved line or an unknown statement needs a person. A new requirement and a missing direct one do too.

**Every module that moves is an update of its own**, with its own soak, rule and vulnerability check, also if `go.mod` does not name it. peephole computes the version of every module in the graph, before and after:

1. Start with the requirements of `go.mod`, and read the `go.mod` file of each.
2. Follow their requirements further only where a module is for a Go version before 1.17, as the go command does (graph pruning).
3. Of all versions required of a module, the highest is selected.

Every `go.mod` file that is read must have the hash `go.sum` names, so the proxy cannot influence the result. `go.mod` must require at least what the others ask for, and a Go version that is new enough for all of them.

| What happens to a module | Result |
| --- | --- |
| Higher version | An update. `kinds` applies. A version without a tag, such as `v0.0.0-20260101000000-abcdefabcdef`, can contain anything and counts as `major`, before or after. |
| Lower version | A person |
| New in the graph, or its code enters the build for the first time | A person |
| Requirement gone, module still in the graph | A person: the requirement may have held its version up |
| Gone from the graph | Recorded in the log and the comment |

**Modules that are not built.** Many modules in the graph only take part in the selection. If `go.sum` has no hash of the content of a module, the go command refuses to use any code of it. Such a module is recorded as not built, and treated like any other.

This is certain only for a build with `-mod=readonly`, the default, that never adds hashes. `go get`, `go mod tidy` and `-mod=mod` add them, and then code is compiled that `go.sum` did not name. peephole cannot see whether a repository does this. If yours does not, list it in [`unbuilt_modules_need_no_rule`](configuration.md#modules-that-are-not-built). A higher version of such a module then needs no rule, and it does not matter if another version followed quickly. It still needs the checksum, the soak and the vulnerability check. The soak is that of the rule that matches, or else the longest of all rules. A lower version or a new module still needs a person.

If `go.sum` has the hash of the content although `go.mod` does not require the module, for example for the tests of a dependency, only the source code could show whether it is compiled. peephole does not read it, so such a module counts as built and needs a rule.

**`go.sum`** may only have lines the go command writes, each once. A new hash must be one the new build uses, and the hash of a version cannot change. Every new hash is compared with the [checksum database](https://sum.golang.org), not only with the proxy. The answer must be in the database's signed log, signed with both keys the go command has built in, and the log must continue the one peephole saw before. Its newest state is kept in the database. Hashes that were there before and are no longer needed may stay or go.

**When the checksum database contradicts itself.** It can do so in two ways, and they hold different things.

A log that does not continue the one peephole saw before means that nothing the database says counts. Every Go update is held, also after a restart, because peephole never replaces or deletes the state it saved. This does not end by itself, and every such update [needs a person after a day](#when-something-keeps-failing). peephole compares the saved signed tree with the one served now, and saves and logs the complete proof for each key: the two signed trees and the hashes that show that one does not continue the other. From then on the proof holds every Go update on every replica, whatever the database says later, until a person sets the key aside with a command ([ADR 0016](decisions/0016-the-proof-of-a-forked-checksum-log-is-kept-and-a-saved-head-is-set-aside-by-command.md)). If the database answers for the saved state with hashes that do not belong to it but no signed tree proves another history, a marker is saved instead. It holds in the same way.

A signed record of another version than the one asked for holds only the updates that need the version asked for. Nothing is saved, so every other version is still accepted from the same database, and the hold ends when the database answers what it was asked. The go command does the same: it fails the one command. peephole logs one error with the record for each key and each version that was asked for, for at most 16 versions since it started; one more error then says that further ones are not logged.

[What to do](configuration.md#when-the-checksum-database-contradicts-itself) in either case is described with the database.

**When** a version was published is known only from its publisher, because the proxy passes on the date of the commit. The soak therefore starts when peephole first saw the version, or at the publisher's date if that is later. A version that was gone after peephole first saw it [soaks from the first time peephole sees it again](#is-the-content-genuine). A version that its author retracted is held. Retractions are read from the `go.mod` file of the version the go command takes as the latest. That file, and every other `go.mod` file that `go.sum` does not name, is compared with the checksum database before it is used: the one that decides whether `+incompatible` versions count, and those of later patch releases, which show a renamed module. If the proxy serves another file, or the checksum database does not have the version, the update is held and asked about again at the next poll. That can last for good: the proxy lists a version of which it has the `go.mod` file, while the checksum database records one only if it can also read the whole content, and a version it refuses never gets there. Such an update [needs a person after a day](#when-something-keeps-failing). The go command fails on such a version in the same way. The proxy could still hide a retraction by leaving that version out of its list.

If another patch release followed within 72 hours by the publisher's dates, the version may have been broken. It is held while it soaks, with the reason `release-superseded`, and needs a person afterwards, with the reason `quickly-replaced`. Waiting longer would change nothing, because an update bot rarely raises an indirect module further. The reason says which version followed and when, whether today's version is older than both, which known vulnerabilities the later one fixes, and why the version was retracted, if it was. If the proxy lists a higher release of the same line, it also names the highest one as the version to take instead, with the command for it if `go.mod` requires the module without `// indirect`. It says when that release is not known to be older than the soak, because it has to soak too. When today's version is older than both, staying there is no better: the fault can be as old as that. peephole does not know what the later release fixed, apart from known vulnerabilities, so this is advice and changes no decision.

**Known vulnerabilities** come from the [Go vulnerability database](https://vuln.go.dev). peephole downloads its list of affected modules and searches it locally. A vulnerability holds the update if the new version has it and the old one does not. For images only critical or exploited ones do that, but this database has no severity, so each could be critical. Fixes do not make up for it. A vulnerability both versions have does not hold, because the update does not make it worse. Whether your code calls the affected function is not considered.

The database is asked at every check, and says when it last changed. That can be weeks ago, because it changes only when an entry does, so no age of it is too old, and `advisories.max_database_age` measures the time since it was asked. What peephole compares instead is whether the answers belong together. The Go updates are left unscanned, which holds them until the next poll, if

- the database gives no time of its last change, or one in the future,
- the newest entry in its list of modules is not of that time, so the list is of another state,
- an entry that is opened is of another time than the list gives for it,
- or the time is earlier than the newest one peephole has used, so an older copy answered. That time is in peephole's own database, so it also counts after a restart and for every replica.

If peephole cannot read or save that time, the updates are left unscanned as well. What to do if the database really went back is described [with peephole's database](configuration.md#when-the-go-vulnerability-database-went-back).

**A reviewer** is asked, with `reviews.enabled`, only if peephole can read the release notes of every module that moves. It reads them for a module whose path begins with `github.com/owner/name`, from the GitHub releases of that repository. On github.com that is where the go command itself fetches such a module, so nothing is looked up or guessed. For a module of any other host it reads them from the repository that [`module_sources`](configuration.md#go-modules-on-other-hosts) names, and that list is the only other source. For a module whose entry there names a [changelog file](configuration.md#a-changelog-file-as-release-notes), it takes the lines that file gained between the two versions in place of the releases. With a `github.api_url` other than `https://api.github.com`, such as GitHub Enterprise Server, `owner/name` is another repository, which anyone on that server could have created, so no release notes of any module are read there. A module in a directory of the repository, such as `github.com/acme/lib/sub`, has its own tags, `sub/v1.2.3`, and only releases on those tags count. A major version at the end of the path (`/v2`) belongs to neither the repository nor the directory.

The pull request needs a person, with the reason `review-impossible`, whatever the code checks say, when one of its modules

- is on any other host, such as `google.golang.org/…` or `gopkg.in/…`, and `module_sources` names no repository for it. peephole asks no host where a module lives and has no list of its own;
- moves from or to a version that is not a plain release: a pre-release, a version without a tag, or one that ends in `+incompatible`;
- is in a repository that publishes no GitHub releases, such as most of those behind `golang.org/x/…`, and `module_sources` names no changelog file for it, or that file [does not show plainly](configuration.md#a-changelog-file-as-release-notes) what is new;
- has a tag without a GitHub release between the two versions, a release without notes, or anything else on the [list for release notes](configuration.md#release-sources);
- is in a repository that is private or gone, or that has another name today. GitHub redirects the old name of a renamed or moved repository, and peephole does not follow that on trust: GitHub must still call the repository what the path or `module_sources` calls it;
- is updated by a peephole that is set up for another GitHub than github.com.

GitHub answers with exactly the name that was asked for when somebody else has registered an old name again. The release notes would then be the newcomer's, while the proxy and the checksum database go on serving the code of the old versions. Two things tie the notes to the module:

- **The repository behind the name.** GitHub numbers repositories. peephole remembers the number of the repository that the path of each module on github.com, or `module_sources` for any other, names, whether or not its notes are needed, and also when that repository has another name by then. Another number later means that the name changed hands, and every update of a module or a [package](#python-lock-files) of that repository needs a person, with the reason `repository-replaced`.
- **The git tags the notes were read under.** peephole remembers what each of them pointed to when its notes were first read, as it does for the [tags that prove a rebuild](runners.md#verdict), and compares them at the same moments. A tag that points elsewhere or is gone needs a person, with the reason `source-tag-moved`. For a module with a [changelog file](configuration.md#a-changelog-file-as-release-notes) these are the tags of the old and of the new version, because both decide which lines are new.

Both begin with what peephole saw first. It cannot notice a name that changed hands before it first asked about the repository, or a tag that moved before its notes were first read. It does not compare the tag with the content of the module either. A repository that is private or gone has no number that peephole can see. If GitHub does not answer, the update is held.

A module that is [never built](configuration.md#modules-that-are-not-built) needs no release notes. The reviewer is told which modules these are and is still asked every question.

Many pull requests of an update bot move at least one module of another host. They need a person until `module_sources` names the repositories of these modules. Most of those that move a module under `golang.org/x` need one also then.

**Private modules.** Nobody is asked about a module that

- matches `go.private_modules`,
- belongs to the owner of the repository (the second part of its path, as in `github.com/acme/lib`),
- is on a host that is an IP address, has no dot, or ends in `.internal`, `.local`, `.lan`, `.corp`, `.home`, `.intranet`, `.localdomain`, `.localhost` or `.private`,
- or is the module of the repository itself.

If one is anywhere in the graph, the pull request needs a person. peephole cannot recognise other private modules, so **list them before a rule names `go`**. Until a rule does, no service is asked about any module, and the `package-file` reason for `go.mod`, `go.sum`, `go.work` and `go.work.sum` says that a rule with `datasources: [go]` turns the check on, and to list private modules first.

These need a person as well: `replace` and `exclude`, also if unchanged; `go.mod` for a Go version before 1.17; more than one `go.mod` in the repository; a graph of more than 10,000 modules; a `go.mod` file of a module of more than 1 MB; a `go.work` file; a `vendor` directory. If the proxy or a database does not answer, the pull request is held and tried again at the next poll. If one says that a version does not exist, a person is needed, and peephole asks again at the next poll, because a very new version can be missing for a while.

peephole does not check that the result compiles. Your required checks do that, and peephole knows only that they passed, not what they run. A reviewer of a module is told that they are expected to build and test the repository and is not asked whether it still compiles. So before you rely on reviews of modules, require a check that builds the code and runs its tests.

## Python lock files

Off until a rule names `pypi`; the `package-file` reason says so. With such a rule peephole compares a changed `uv.lock` with its old text and with what [pypi.org](https://pypi.org) states about the releases it names ([ADR 0007](decisions/0007-lock-files-are-compared-with-the-registry.md)). It runs no package manager, and never downloads, builds or runs a package. The only other input is what pypi.org answers about a release.

**Only the version and the files of a package may change.** Both texts must consist of the lines uv writes; this is no TOML reader, and any other line needs a person. In a `[[package]]` block whose name and whose source, `https://pypi.org/simple`, are the same before and after, the `version` line, the `sdist` line and the lines inside `wheels` may differ. With those taken out, both texts must be equal, character by character, except for a requirement that `pyproject.toml` raises as well, described below.

| What happens in the lock file | Result |
| --- | --- |
| A package of pypi.org moves to a higher version of plain numbers, such as `3.4.0` to `3.4.1` | An update. `kinds` applies. |
| A lower version, or one that is not plain numbers: a pre-release, post-release, development release, epoch or local version | A person |
| A package is added or removed, or a name has two blocks | A person |
| A package from another index, git, a URL or a path changes | A person. Nobody is asked about it. |
| The `pyproject.toml` beside it raises the version in a requirement to the one the package moves to, and the lock file repeats it | Part of the update of that package |
| An edge, marker, extra or group changes otherwise, or a line above the packages such as `requires-python` | A person |
| A wheel of the package is named as an older release names it, with the name of the project in capital letters or with `-`, `_` or `.` between its words, such as `Acme.Example_Glob-3.4.1-py3-none-any.whl` | Accepted: pypi.org takes these names for the same project, and it is asked about that very file |
| A wheel, in either block, whose file name starts with anything else than such a name, a hyphen, the version as the `version` line writes it and a hyphen: `3.4.1.0` is not `3.4.1` | A person |
| The new block has no wheel with the tags of a wheel the old block names, such as `cp313-cp313-win_amd64`, or one of the two names no wheel at all. Tags with a dot between them may come in another order: `manylinux2014_x86_64.manylinux_2_17_x86_64` is `manylinux_2_17_x86_64.manylinux2014_x86_64` | A person: the source archive would be built there, which runs code no check covers |
| More than 20 packages move, or the file is larger than 8 MiB | A person |

The pull request must change nothing but one `uv.lock` and, if it raises requirements, the `pyproject.toml` beside it. In that file only the version in a requirement such as `"acme-example-glob>=3.4.0",` may differ, with `>=` or `==`. The new version must be the one `uv.lock` moves the package to, and `uv.lock` must say the same about the project. The `paths` of the rule must then cover both files. A person is needed for every other change of `pyproject.toml`, among them one in `[build-system]` or `[tool.uv]` and one in a dependency group that another group includes, if any other file changes, if the pull request changes several `uv.lock` files, adds or removes one, or if the file is a link, a submodule or has another mode. The reason names the package and the line.

**Every package that moves is an update of its own**, with its own rule, soak, vulnerability check and bad-release check, whatever the title says and whether the project names the package or only other packages depend on it. A package nobody named is still installed and can be imported.

**The files are compared with pypi.org.** For each package that moved, peephole asks `https://pypi.org/pypi/<name>/<version>/json` about the old and the new version, and `https://pypi.org/simple/<name>/` for the list of versions. The host is fixed in the code. Every file the new block names must be a file of exactly that release, with the same address, SHA-256, size and upload time. The lock file may name fewer files than pypi.org has, never one it lacks. Otherwise a person is needed, with the reason `content-mismatch`. The lock file's own hashes and dates prove nothing; they only have to be the ones pypi.org states.

If pypi.org does not answer, the pull request is held and tried again at the next poll. If it says that the version does not exist, or answers about a version that is written differently, a person is needed, with the reasons `release-missing` and `content-mismatch`, and peephole asks again at every poll.

**The soak starts when pypi.org received the files**: at the latest upload time among the files the new block names. That time comes from pypi.org's clock, not from the publisher, and not from the lock file. So a release that has been out for months does not wait again after the bot proposes it, and a wheel that was added to an old release soaks from its own upload. This differs from Go modules and from images, where the soak never starts before peephole or GitHub saw the content, except for an [official image of Docker Hub](#is-the-content-genuine).

**A release that was gone starts again.** If pypi.org answers that it does not have the version, or no longer states a file the lock file names, after peephole saw it there, the soak starts no earlier than the first time peephole sees it there again. The same holds for a version that pypi.org did not have when peephole first asked for it: the soak starts no earlier than the first time peephole sees it. For a single file only a gap after peephole saw it counts. pypi.org lets nobody upload a deleted file again, so it took the release away and gave it back. A file that the lock file does not name changes nothing, and neither does a pypi.org that does not answer. See [below](#is-the-content-genuine) for what the comment says and what one wrong answer costs. peephole remembers of a package only when the version and each file were there, because lock files name different files of one version. So `content-mismatch` does not say for a package whether peephole saw the pinned content before.

**A yanked release** is held, with the reason `release-withdrawn`, also if only one of the named files was yanked.

**A release that was replaced quickly** may have been broken. Later versions are the post-releases of the new version, written as `3.4.1.post1`, and the higher versions of plain numbers with the same first two numbers. peephole asks about each of them. If one was first uploaded within 72 hours of the new version, the update is held while it soaks, with the reason `release-superseded`, and needs a person afterwards, with the reason `quickly-replaced`. If pypi.org lists more than 30 such versions, they are not asked about and the update is held, with the reason `evidence-missing`. If pypi.org lists such a version and then does not have it, answers about another one, or states no file of it, nobody can tell how soon it followed: the update is held as if pypi.org had not answered, and peephole asks again at the next poll. If that lasts, the update [needs a person after a day](#when-something-keeps-failing).

**Known vulnerabilities** are the `vulnerabilities` list in the same answers of pypi.org. One that the new version has and the old one lacks holds the update, whatever its severity, because none is read. One that both have does not hold, unless it reports malware: a new version that is malware always holds. An entry marked as withdrawn is ignored. A missing or unreadable list holds the update. If pypi.org no longer has the old version, the two cannot be compared and a person is needed, with the reason `scan-impossible`.

**A reviewer** is asked, with `reviews.enabled`, only if peephole can read the release notes of every package that moves. Their names say nothing about a repository, and the addresses of a project on pypi.org are written by its publisher, so peephole reads the GitHub releases of the repository that you name in [`package_sources`](configuration.md#packages-of-pypiorg) and of no other. Without an entry nothing changes for a package.

The pull request needs a person, with the reason `review-impossible`, whatever the code checks say, when one of its packages

- has no entry in `package_sources`, which is so for all of them until you write one;
- is in a repository that publishes no GitHub releases, or none under the tag you wrote. The version in the tag must be written as pypi.org writes it: the tag `2025.10.05` is not the version `2025.10.5`, and `v2.0.0` is not `2.0`;
- has a tag without a GitHub release between the two versions, a release without notes, or anything else on the [list for release notes](configuration.md#release-sources);
- is in a repository that is private or gone, or that has another name today than in `package_sources`;
- is updated by a peephole that is set up for another GitHub than github.com.

Two things tie the notes to the package, as they do for [a Go module](#go-modules). peephole remembers the number of the repository behind the name in `package_sources`, also if reviews are off. Another number later means that the name changed hands, and every update of a package or a module of that repository needs a person, with the reason `repository-replaced`. It also remembers what each git tag pointed to when its notes were first read. A tag that points elsewhere or is gone needs a person, with the reason `source-tag-moved`. Both begin with what peephole saw first, and neither compares the tag with the files on pypi.org. If GitHub does not answer, the update is held. It is also held, and no notes are read, while the repository that has them is not the one whose number was just compared.

[Merging](merging.md) needs reviews, so peephole merges a lock file update only if every package that moves has an entry. For the others you get the report: the comment and the log say which packages moved, that their files are the ones pypi.org published, how old they are and what is known against them.

The reviewer sees the whole diff and, of `uv.lock` and every other file, the lines at or near the name of the package, written with hyphens, underscores or dots, or its old version. A package that code imports under another name than the one on pypi.org is not found by it, and neither is a line that uses a part of a package under that part's own name, such as `glob(names)` after `from acme_example_glob import glob`. The reviewer is told so.

**The comment** also says for each package whether the project names it itself or only other packages do, and which other moved package it depends on. This is read from the edges that did not change. It is advice and changes no outcome.

**What is sent to pypi.org** are the names and versions of the packages that moved, and only of those whose source is pypi.org before and after. Nothing is sent for a lock file that failed the comparison with its old text, and nothing until a rule names `pypi`.

**What peephole cannot see:**

- Whether the repository installs from the lock file. `uv sync` without `--locked` or `--frozen`, `pip install` and `--upgrade` ignore it.
- Which file a platform picks. A platform that had a wheel before has one with the same tags afterwards. A platform that no wheel of the old block fits built the old source archive and builds the new one.
- Whether the new versions fit each other's requirements, and whether the result installs and works. The edges did not change; your required checks have to install the packages and run the tests.
- Whether your code uses the package or the vulnerable part of it.
- Whether the repository in `package_sources` is the source of the package, and whether a version was published on pypi.org without a tag there. Nobody notices that the release notes of such a version are missing.
- Malware nobody has reported yet. Reported malware is in the `vulnerabilities` list, under a name that begins with `MAL-`, and holds the update, also if today's version has the same entry. pypi.org usually removes such a release, and then the comparison fails and a person is needed.

A new uv version that writes a line peephole does not know sends every lock file to a person until peephole follows.

## GitHub Actions

A workflow runs with the token and the secrets of the repository, and an action is code that runs in it. So only two changes of a workflow can be approved. One is [the version of a tool in an input that the policy names](#a-tool-version-passed-to-an-action). The other is described here: in a `uses:` of a step, **another full commit hash of the action that already stands there, together with the version in the comment behind it**.

```yaml
- uses: acme/tools@138657d3802327733c2c415677eb495ff96a46ca # v1.2.4
```

The same rule as for images applies: both versions of the file are read in full, and the old text with the new hashes and versions put in must be the new text exactly. A changed permission, input, trigger, script or space needs a person. This covers the files directly in `.github/workflows`. A workflow may have no anchor, alias or merge key at all, also not where other files may. These need a person: reusable workflows, local actions (`./`), `docker://` images, a tag or branch in place of a hash, a comment that holds more than the version, a step with a key peephole does not know, a `with` that is not a list of names with values, `action.yml` files in your repository, and any other file in `.github`.

**The version must be a full one**, such as `v1.2.4`. Tags such as `v4` or `v4.1` are moved to each new release by design, so they say nothing about order.

**What is asked about the commit.** Everything comes from the action's own repository, which must be public and still have the name the workflow uses.

| Check | Otherwise |
| --- | --- |
| The tag in the comment points to the pinned commit, also through annotated tags | `content-mismatch`, a person |
| The commit is on the default branch or a release branch (`releases/v1`, `release-1.2`, `v4`, `4.x` and the like; up to 30 are searched) | `commit-not-on-branch`, a person |
| The old tag points to the commit that runs today. If the old comment is wrong, nobody knows which version is newer | `old-version-wrong`, a person |
| peephole never saw the tag on another commit, before or after | `tag-moved`, a person |
| The name never belonged to another repository while peephole looked. GitHub numbers repositories, so one that takes over a name given up by somebody else is recognised | `repository-replaced`, a person |
| The release is not marked as a pre-release | `release-withdrawn`, hold |

The branch matters because **GitHub shows a commit that exists only in a fork as if it were in the original**: its page, its files and its tree are all served under the original's name, and a workflow can use it. Only the comparison with a branch tells them apart. A moved image tag is usually a rebuild. A moved tag of an action is how actions have been taken over, so here it is never accepted.

The soak starts when the commit was first known, or at the date of the GitHub release if that is later. The commit is known from the first time peephole saw the tag point to it. If it was earlier, it is known from the moment GitHub recorded the first push of the pull request's head commit by the account that opened it ([ADR 0004](decisions/0004-a-pushed-pin-dates-its-digest.md)). A commit hash cannot be written before the commit exists, so the push dates the commit. The date in a commit does not count, and neither does an earlier commit that a rebase replaced: a bot that rebases the pull request starts the date again. The push does not show that the tag pointed to the commit then, so the checks in the table still apply, and without a tag that points to the commit today the soak has not started. If peephole saw the tag gone or on another commit at or after the push, the push does not count and the soak starts at the first sighting, also once the tag is back. A repository that was private or gone then, or had another name, counts as the tag gone, and so does a tag that pointed to something that is no commit. A lookup that GitHub did not answer counts for nothing. If peephole saw the tag on the pinned commit, then gone, and then on that commit again, neither the first sighting nor the push counts: the soak starts [the first time peephole sees the tag again](#is-the-content-genuine), and the comment says `gone and seen again` with that date. A tag that was on another commit in between needs a person, as the table says. While peephole does not look, nothing shows that: a publisher who removes a tag and sets it again later can have that time counted for an action without a GitHub release. So action updates that were open when peephole starts with a new database soak from the bot's push, not from peephole's first look. An action that only [another action pins inside](#pins-inside-a-composite-action) soaks from the first sighting, because the bot never named it. A release that was replaced within 72 hours by another patch release is treated as for every other update.

**What changed in the action.** peephole compares its definition, `action.yml`, at both commits, value by value. It does not ask what a difference means, because the text of a definition can say one thing in many ways. Any difference needs a person and is listed with the reason `action-differs`: an input, a default, an output, the runtime, a step, a name, and an action inside that is not pinned as described [below](#pins-inside-a-composite-action). Only this may differ:

- the description of the action, or of an input or output that both versions declare,
- new inputs of an action that runs on Node.js before and after, if nothing else differs. Such an input must be optional and have a plain name (letters, digits, `-` and `_`). The variable a runner makes of its name must not be the one of another input, or of anything your workflow sets. Its default has no `${{`, or it is one the old version was handed already, as described below,
- the default of an input of such an action, if it was the token and became one of two listed texts, as described below,
- the version of the action where `runs.main`, `pre`, `post` or `image` names its own file, or its own image on `ghcr.io` under the same owner,
- the commit of an action that a composite action pins in one of its own steps, if that pin is checked as an update of its own.

A new input of a Docker or composite action always needs a person, because the image or a step may already read it. An image that is built from a Dockerfile needs the same Dockerfile. The reason is `action-unreadable` if the definition is missing, not a plain file or not plain YAML, if there is an `action.yml` as well as an `action.yaml`, or if a `.gitattributes` uses `export-ignore` or `export-subst`. A runner downloads an archive, which can then have other files than the commit.

As a consequence, actions that name the version of the tool they install as a default always need a person.

**A default that a runner computes.** A default with `${{` is computed by the runner from what it knows about the workflow, and `${{ github.token }}` is the token itself. A new input with such a default would take something from your workflow without a line of it changing. peephole does not read what such a text means. It compares it with what the old version was handed:

- **The same text as before.** A new input may have exactly the default that the old version had for another input, if no step of your workflow sets that other input. A runner computes all defaults of one step from the same things, so the program gets a second copy of a value it had already.
- **The token, or nothing.** Where the old default was exactly `${{ github.token }}`, two texts count as no more than it, because a runner makes the token or an empty text of each:

  ```text
  ${{ github.server_url == 'https://github.com' && github.token || '' }}
  ${{ github.server_url != 'https://github.com' && github.token || '' }}
  ```

  A new input may have one of them under the same conditions. An input that both versions declare may change its own default from `${{ github.token }}` to one of them, whether or not your workflow sets it. The texts are compared letter by letter. Another space, quote, host or operator needs a person, and so does the way back to `${{ github.token }}`. What the program does with an empty value is not looked at.

For a new input, the other input must be one that both versions declare, with a plain name and a variable that no other input of the old version shares, so that it is known what the old version got. The change must name at least one step that uses the action, and no such step may set that input. **A workflow that sets it, also to the same token, needs a person**: peephole knows which names a step sets and not their values. All conditions for a new input above still hold. An input with a changed default needs a plain name and a variable of its own in both versions. A Docker, composite or inner action never gets any of this, and if anything else differs, these inputs are differences too. Why texts are compared and not read is recorded in [ADR 0015](decisions/0015-a-computed-default-is-accepted-as-the-same-text-or-a-listed-text.md).

### Pins inside a composite action

A composite action often runs other actions, and a new version of it often does nothing but move one of them:

```yaml
runs:
  using: composite
  steps:
    - uses: acme/attest@89abcdef0123456789abcdef0123456789abcdef # v2.0.1
```

peephole reads the steps of such a definition as it reads the steps of a workflow. A moved pin counts under the same conditions: the same action before and after, a full commit hash, a full version and nothing else in the comment behind it, and no step key peephole does not know. That list is the one for workflows, so a step with `shell` or `working-directory` beside `uses` does not count. The definition may have no anchor, alias or merge key.

**Each such pin becomes an update of its own**, listed as `acme/attest inside acme/tools`. Every check on this page that looks at an action looks at it too: its tag, its branch, the old version, a moved tag, the repository behind the name, the soak, the advisories and its own definition. It needs [a rule of its own](configuration.md#policyyaml), and `never_approve_packages` applies to it. The action around it is then compared with these pins put into its old definition, and everything else must still be the same. So the change can be approved only if the action around it and every pin inside pass.

Still for a person, with the reason `action-differs` for the action around it:

- a pin that does not meet the conditions above, such as a tag, a branch, a `docker://` image, a missing version comment or another action in its place,
- a step that was added or removed, and anything else that differs beside the pin,
- more than 10 moved pins in one action,
- a pin that an inner action moves in turn. Only one level is followed.

An inner action is never allowed a new input: any difference in its own definition apart from descriptions and its own version needs a person, because it is the action around it that sets its inputs, not your workflow. That also holds for an action that a step of your workflow names and another updated action runs inside.

If two updated actions move the same inner pin, it is one update, listed inside the first of them. If a step of your workflow moves it too, it is the update of that step. Either way the update counts for every workflow that reaches the pin: its rule must allow the workflows of each action that moves it, together with the workflows that name it. No file of your repository names an inner action, so nothing is searched for its old version, and a merge of it is not remembered as [a merge of that update](merging.md): another action can bring the same pin again.

A reviewer gets as facts: the new inputs, apart from them the new inputs whose default repeats what another input was handed before or is the token or nothing, the inputs whose default became the token or nothing, what each workflow sets, for an action inside another the step that runs it, permissions the documentation did not name before, the files that differ, and the other actions and images the definition names, with those that are not pinned to their content and can change at any time. Release notes come from the action's own repository.

**Known vulnerabilities** come from GitHub's global advisory database. peephole downloads all its entries about actions and searches them locally, so GitHub is not told which ones you use. It also asks which repository each listed name leads to today, so an entry under an earlier name of an action counts. A new entry of any severity holds the update, because an action is one program that runs with a token. A version listed as malware always does. An entry about both versions does not hold, because the update does not make it worse. An entry whose versions cannot be read counts as new. Without an answer the update is held.

**What peephole cannot see.** It does not read the program itself, and compiled code such as `dist/index.js` does not have to match its source. What an action downloads while it runs is unknown too. The soak, the branch, the advisories and the reviewer stand in for that.

### A tool version passed to an action

Many actions install a program and take its version as an input:

```yaml
- uses: sigstore/cosign-installer@7e8b541eb2e61bf99390e1afd4be13a184e9ebc5 # v4.1.2
  with:
    cosign-release: v3.1.7
```

The value is text and pins nothing, and the workflow does not say whose releases it means. So this is read only for an input that [`tool_inputs`](configuration.md#tool-versions-passed-to-actions) in the policy names for exactly this action, together with the repository that releases the tool, and only in a repository for which a rule names the datasource `github-releases`. The update then has that repository as its package, listed as `sigstore/cosign v3.1.7, passed to sigstore/cosign-installer as cosign-release`. Without both, the line is a change that no check reads.

**What counts as such an update.** In one step, the value of a listed input goes from one version to another. Everything else must hold, or the line needs a person:

- the step names the action by a full commit hash before and after, and it is the same action. Its commit may move in the same change, which is [the update of the action](#github-actions) and is checked as that;
- both values are three numbers, such as `v3.1.7` or `2026.12.17`: no suffix, no range, no word such as `latest`, no `${{ }}`, and no number with a zero in front, as in `2026.05.2`, because peephole cannot tell which releases are newer than such a version;
- both have a `v` or neither has, and both are written the same way: plain, in single quotes or in double quotes;
- the inputs of the step are the same ones in the same order, and no two of them differ only by case;
- the step has no key peephole does not know, as for an action.

As everywhere, the old text with the new value put in must be the new text exactly. A comment behind the value that changed, a space, another input or another line keeps the file with a person. A version in `env`, in a script, in a job that calls a reusable workflow or inside a composite action is not read. One in `mise.toml` has [a comparison of its own](#tools-of-mise), and so has one in an [`ARG` of a Dockerfile](#tools-that-a-dockerfile-downloads).

Several steps and files that carry the same change are one update. **A tool that one pull request moves in more than one way is not read at all**: to two versions, from two versions, or through two different inputs. Each would be asked about alone, and one answer would be taken for all. The one exception is a tool that moves in [several kinds of place](#one-tool-in-several-places) between the same two versions.

**What is asked.** Everything comes from the repository that the policy names, which must be public and still have that name.

| Check | Otherwise |
| --- | --- |
| The repository has a published release with exactly the tag that [the pattern](configuration.md#tool-versions-passed-to-actions) gives for the value. No other spelling is tried, and a release that answers under another tag is none | `release-missing`, hold |
| The release is not a draft and not marked as a pre-release | `release-withdrawn`, hold |
| The commit of the tag and the files of the release are what peephole saw when it first looked | `tag-moved`, a person |
| The name never belonged to another repository while peephole looked | `repository-replaced`, a person |
| No newer release of the same line is out for long enough, and the list of tags can be read | `newer-release` or `tags-unlisted`, hold |
| The release was not followed by another patch release within 72 hours | `quickly-replaced`, a person |

**What stands in for content.** At every look peephole notes the commit that the tag points to and the name, the size and GitHub's own checksum of every file of the release. The notes of the release, its dates and its download counts are not part of this. If any of it differs from an earlier look at the same version, the release was changed after it was published, and the update needs a person. That stays so for this version, also if the release changes back. A project that adds files to a release after publishing it causes this as well, if peephole looked in between.

The same version means the same release: `v1.2.4` and `1.2.4` count as one, whether an input, `mise.toml` or a Dockerfile names it, and in whichever repository. A release that changed between a look under one spelling and a look under the other therefore needs a person, and one that has soaked does not soak again under the other.

The soak starts when peephole first saw the release as it is, or at the date GitHub gives for its publication if that is later. So a release that is a month old still soaks in full when peephole sees it for the first time, and after a new database every open update does. A version that was gone after peephole first saw it [soaks from the first time peephole sees it again](#is-the-content-genuine). The push of the pull request never dates a tool, as it can [date a digest](#is-the-content-genuine): a version in text is no hash.

**Known vulnerabilities** come from the advisories that the repository of the tool publishes about itself on GitHub and, if the policy names [packages for the tool](configuration.md#known-vulnerabilities-of-a-tool), from the entries of GitHub's global advisory database about them. A new entry of any severity holds the update, an entry about both versions does not, and an entry whose versions cannot be read counts as new. Each range of an advisory of the repository is compared with the two versions, whatever package it is written for, and of an entry of the global database each range for the named package. A range for the path of a Go module that ends in a major version, such as `/v3`, says nothing about an old version of another major version. An update from 2.x to a 3.x version in that range is therefore new, also if the range has no lower bound. Maintainers write a comma both between the two ends of one range and between the limits of several release lines. For `<= 2.6.1, <= 3.0.3` peephole does not guess which versions in between are affected: 2.6.1 and older are, 3.0.4 and newer are not, and any version from 2.6.2 to 3.0.3 may be. An update from 2.6.2 to 2.6.3 is therefore held, and one to 3.0.4 is not. An advisory that several lists have counts once, with the worst that one of them says. A version that the database lists as malware always holds. **A repository that publishes no advisories has an empty list, and that says nothing about the tool.** The same is true of a package without entries, and a name that the database does not have looks no different. Entries that GitHub has not reviewed name no package and are not found. Without packages in the policy the global database is not asked. If a list cannot be read, the update is held.

**What peephole cannot see.** It does not check that the action downloads this release, which file of it the action takes, or what is in any file. It never runs or reads the tool. That the input means a release of this repository is your statement in the policy. The soak, the watched release, the advisories and the reviewer stand in for the rest. The comment and the reviewer's prompts say the same.

A reviewer gets the release notes of every release between the two versions, the steps that use the action with their jobs, every line of the repository near the name of the tool's repository or its old version, and as facts the places of the input, what was compared and what the advisories say. A line of a workflow that only gives a key a version is not accepted as proof of how anything is used.

A tool that releases almost daily mostly still reaches a person, because its release is replaced within 72 hours and more than 12 releases lie between two updates. [A minimum release age in the update bot](configuration.md#tool-versions-passed-to-actions) helps with the first. [ADR 0013](decisions/0013-a-tool-version-passed-to-an-action-is-judged-by-releases-the-policy-names.md) records why it is built this way.

## Tools of mise

[mise](https://mise.jdx.dev) installs the tools that `mise.toml` names. With a `mise.lock` beside it, it takes the address and the checksum of each tool from there:

```toml
[tools]
quill = "1.2.4"
```

```toml
[[tools.quill]]
version = "1.2.4"
backend = "aqua:acme/quill"
specifiers = ["1.2.4"]

[tools.quill."platforms.linux-x64"]
checksum = "sha256:9f2c…"
url = "https://github.com/acme/quill/releases/download/v1.2.4/quill-1.2.4-linux-x64.tar.gz"
url_api = "https://api.github.com/repos/acme/quill/releases/assets/446027912"
```

Off until a rule names `github-releases` and [`mise_tools`](configuration.md#tools-of-mise) in the policy says which repository releases the tool; the `package-file` reason says so. The update has that repository as its package, listed as `acme/quill 1.2.4, which is quill in mise.toml`. It is judged like [a tool version passed to an action](#a-tool-version-passed-to-an-action), with every check, the soak, the watched release and the advisories described there. In addition every line of the lock file about the new version is compared with the release.

**What may differ.** Exactly one `mise.toml` and the `mise.lock` in the same directory must change. Both exist before and after as plain files with the same mode. peephole reads no TOML. It compares lines, puts the new values into the old texts, and the results must be the new texts exactly:

- In `mise.toml`, the version on the line of a tool that `mise_tools` lists, `name = "1.2.3"`: three plain numbers in double quotes, without a `v` and without a zero in front. The line stands in the table `[tools]`, with nothing above it but that header, comments, empty lines and other tools written as `name = "text"`.
- In `mise.lock`, in the one entry of that tool, the version and the only specifier, which must be the versions of `mise.toml`, and for each platform the values of `checksum`, `url` and `url_api`. The new `url` must be the old one with the new version in place of the old one.
- The line `checksum_source = "mise-versions"` directly below the checksum may be new, for all platforms of the tool at once. It says that `mise lock` took the checksum from a list and did not download the file. mise compares the checksum all the same when it installs.

**Everything else needs a person**, with the reason `unexpected-change` and the line:

- another `backend`, `provenance` that is gone or new, a platform that is added, removed or moved, any change to another tool or at the top of the file;
- the line `checksum_source` when it is gone, has another value or is new for some platforms only;
- an entry with anything that is not shown above, apart from `provenance = "github-attestations"`: a checksum that is no SHA-256, an address outside github.com, options, or a field such as `additional_artifacts`, `install`, `tree` or `signer`, also if it did not change;
- a tool with several entries, one with options or a backend in its name in `mise.toml`, and a version that is a word, a range or a part such as `1.2`;
- a tool that `mise_tools` does not list, one that moves in only one of the two files, more than 10 tools, or a file of more than 1 MiB.

**The lock file is compared with the release.**

| Check for every platform | Otherwise |
| --- | --- |
| `url` is the address of exactly one file of the release with the tag that the policy's pattern gives | `content-mismatch`, a person |
| `checksum` is the SHA-256 that GitHub itself states for that file. A file for which GitHub states none, as for old releases, does not pass | `content-mismatch`, a person |
| `url_api`, if there is one, is the address of the same file at GitHub's API. mise downloads from there if `url` does not answer | `content-mismatch`, a person |

peephole downloads no file. The checksum files and signatures that a [fix](fixes.md) relies on are not used here: GitHub's own checksum is stated by GitHub and not by the project, and it is part of what peephole [watches of a release](#a-tool-version-passed-to-an-action), so a file that is replaced later is `tag-moved`.

Every tool that moves is an update of its own. A tool that is listed under two names needs a person if both move. Other files of the pull request are read by their own checks.

### What peephole cannot see of a tool of mise

- Whether your repository installs with the lock file. With the setting `locked` (`MISE_LOCKED=1`) mise installs nothing that the lock file does not name. Without it, mise was seen to use the checksum and the address too, but to look for a file of its own choice where the name of the locked one is not what it expects.
- Other configuration of mise: `.mise.toml`, `mise.local.toml`, `mise.<environment>.toml` and their lock files, files in other directories, settings and environment variables. A change of one that is no `mise.toml` or `mise.lock` is a file that no check reads and needs a person. That an unchanged one overrides the version is not noticed.
- That a file is the right one for its platform. It has the same name as before apart from the version, and it belongs to the release.
- What is in any file. The attestations that `provenance` speaks of are not verified, neither by peephole nor, as far as was seen, by mise when it installs from the lock file.
- That the release belongs to the tool: that is your statement in the policy, and it is not compared with `backend`.

Tools that are not released on GitHub, such as Go from its own host, need a person.

A reviewer gets the release notes between the two versions, the lines of `mise.toml`, and of `mise.lock` only those near the name of the repository or the old version. No line of `mise.lock` is accepted as proof of how anything is used, and neither is one of `mise.toml` that only gives a tool a version. [ADR 0013](decisions/0013-a-tool-version-passed-to-an-action-is-judged-by-releases-the-policy-names.md) records why it is built this way, and what real mise did with changed lock files.

## Tools that a Dockerfile downloads

A Dockerfile can name the version of a tool once and download the files of its release with their checksums:

```dockerfile
ARG QUILL_VERSION=1.2.4

FROM scratch AS quill-amd64
ARG QUILL_VERSION
ADD --checksum=sha256:57ef9d9c... https://github.com/acme/quill/releases/download/v${QUILL_VERSION}/quill_${QUILL_VERSION}_linux_amd64.tar.gz /quill.tar.gz
```

Off until a rule names `github-releases` and [`dockerfile_args`](configuration.md#tools-that-a-dockerfile-downloads) in the policy says which repository releases the tool. The update has that repository as its package, listed as `acme/quill 1.2.4, which is the argument QUILL_VERSION of Dockerfile`. It is judged like [a tool version passed to an action](#a-tool-version-passed-to-an-action), with every check, the soak, the watched release and the advisories described there. In addition every checksum is compared with the release.

**The version and every checksum must move together.** A pull request that moves the version alone, as an update bot does that cannot compute checksums, stays an `unexpected-change` for a person, with the lines that were left behind and the link to a [fix](fixes.md) if there is one. peephole never approves its own fix.

**What may differ.** peephole does not work out what a Dockerfile does. It puts the new values into the old text, and the result must be the new text exactly:

- the value of the one line `ARG NAME=1.2.3` above the first `FROM`: three plain numbers, without a `v`, quotes, a suffix or a zero in front;
- the 64 digits of the checksum on every line of the form `ADD --checksum=sha256:<digits> https://github.com/<path with ${NAME}> /<path>`, or with a host that [the policy lists for the tool](configuration.md#downloads-from-other-hosts), with no other option, no other argument in the address and nothing behind it. All of them must differ from before, and there are at most 20.

**What must stand around them.** A line can look like one of these and be a part of something longer, so the lines around it must have a known form too:

- The name of the argument stands nowhere else in the file but on lines `ARG NAME` without a value. Any other use needs a person: `$NAME`, `${NAME:-1.0.0}`, a label, a command, `ENV`, another argument, a comment, and a longer name that contains it.
- Above the first `FROM` there are only empty lines, comments and lines with one `ARG`, with or without a plain value.
- Between such a download and the `FROM` above it there are only empty lines, lines with one `ARG` without a value, among them `ARG NAME`, and lines `ADD --checksum=sha256:<digits> https://<address> /<path>`, which may be of other tools and hosts.
- The instruction above that `FROM` has no backslash in its last line, no line of the file has `<<`, and no comment sets `escape` or `syntax`.

If the version moves with a checksum and one of these does not hold, the `unexpected-change` reason names the line. Other arguments, base images and tools of the same file can move in the same pull request, each as an update of its own.

**The downloads are compared with the release.**

| Check for every download from `github.com` | Otherwise |
| --- | --- |
| The address with the version put in is that of exactly one file of the release with the tag that the policy's pattern gives, letter for letter | `content-mismatch`, a person |
| The checksum is the SHA-256 that GitHub itself states for that file. A file for which GitHub states none, as for old releases, does not pass | `content-mismatch`, a person |

For these peephole downloads no file, and uses [no checksum file and no signature](#tools-of-mise), as for tools of mise. BuildKit refuses content that does not have the checksum, whatever address it comes from.

### Downloads from other hosts than github.com

GitHub states no checksum of a file on another host. A download from one needs a person unless the policy [lists the host for the tool](configuration.md#downloads-from-other-hosts). Then peephole works out the checksum as it does [for a fix](fixes.md#downloads-outside-github-releases), and the update passes only if the Dockerfile has exactly this one. All of these must agree:

- the notes of the new release, on a line with the whole address, and the notes of the old release with the old address and the old checksum;
- every checksum file beside the download, each signed in the GitHub release with an OpenPGP key that `fixes.keys` lists for the project;
- the file itself, which peephole downloads to compute its SHA-256. It is neither kept, nor unpacked, nor run.

| What happens | Result |
| --- | --- |
| Something differs, is missing, is not signed or cannot be verified, also a download that answers 404 or a key that is not listed | `content-mismatch`, a person. The reason names the line and the cause |
| The host or GitHub does not answer, answers with 408, 429 or 500 and above, or breaks off | The update is held and asked about again |

The address on the line must be plain: no port, user or escape, and in its path only letters, digits, dots, dashes, underscores, plus signs and tildes. Otherwise the reason is `unexpected-change`. One argument can have downloads from `github.com` and from such a host. Each is compared in its own way, and all must pass.

A confirmed file is not downloaded again for 24 hours, unless one of the two releases changes or peephole restarts. The fingerprint that peephole [watches](#a-tool-version-passed-to-an-action) covers the files of the GitHub release, among them the signatures, and neither its notes nor the files on the host. If the host replaces the file later, BuildKit refuses it, because the checksum is in the Dockerfile.

### What peephole cannot see of a tool in a Dockerfile

- How the image is built. `--build-arg` can give the argument another value. BuildKit then asks for another address, and the checksum does not fit what it gets.
- What a program does with the value. In a stage that declares the argument, and in every stage built on it, a command can read it from its environment without naming it in the Dockerfile. The value it gets is another released version of the same tool, three plain numbers.
- That a file is the right one for its platform. Its address is the same as before apart from the version.
- What is in any file, and that the release belongs to the tool: the second is your statement in the policy.
- That a signed file on another host is the one of this version, if its name does not have the version in it. Whoever can change the release and the host could then offer an older file that the project signed.

These need a person: downloads from hosts that the policy does not list for the tool, an address with two arguments, `ADD` with another option such as `--chown` or `--unpack`, a version in `ENV` or in a command, a value that a stage sets itself, one tool in two Dockerfiles or under two arguments, and every change of the version without its checksums.

A reviewer gets the release notes between the two versions and the lines of the Dockerfile. A line that only declares an argument, gives one a version or a number, or adds one address with a checksum is not accepted as proof of how anything is used. [ADR 0013](decisions/0013-a-tool-version-passed-to-an-action-is-judged-by-releases-the-policy-names.md) records why it is built this way, and what the real BuildKit did with other forms.

## One tool in several places

A pull request can move one tool in up to three kinds of place: an input of an action, an `ARG` of a Dockerfile, and `mise.toml` with `mise.lock`. **That is one update if all of them go from the same version to the same version**, listed for example as `acme/quill 1.2.4, which is quill in mise.toml and is passed to acme/setup-quill as version`. A `v` in the workflow and none elsewhere is no difference. The input can stand in several steps and workflows.

Nothing is checked less than for one place alone. Each file must be explained by its own comparison, every address and checksum of `mise.lock` and of the Dockerfile must be that of the release, and the comment and the reviewer are told what was not checked in each place. The policy needs [one rule that covers all of these files](configuration.md#policyyaml).

The pull request needs a person, with the reason `unexpected-change`, if the versions differ, if the tool also moves through a second input, under a second name in `mise.toml` or in a second Dockerfile or argument, if the lists of the policy spell the repository differently, or if anything else in one of these files changes that peephole cannot explain.

## Evidence for every kind

Each kind of update has a compiled-in list of what must be known about it, for example an answer of its registry and a lookup of its vulnerabilities. If something on the list is missing, the update is held with `evidence-missing`. A check that found nothing to look at therefore never counts as a check that found nothing wrong. An update of a kind without a list is refused with `not-covered`.

## Is it newer

A Go module must have a higher version, in the order the go command uses. A package in a `uv.lock` file must have a higher version of plain numbers. Any other update must be provably newer, or be new content under the same tag (`digest`). Versions are ordered by their numbers. If these are equal, the numbers in the suffix decide, so `-r5` to `-r4` and `-rc.2` to `-rc.1` are not updates. When the version number rises, the words of the suffix must stay the same and their numbers must not fall, except for a build revision (`-r0`, `-k3s1`) or the number of a pre-release, which may start again. If another number of the suffix rises with the version, the update is at least `minor`: `1.2.3-alpine3.22` to `1.2.4-alpine3.23` also changes the base, as `1.2.3-alpine3.22` to `1.2.3-alpine3.23` does, so a rule that allows only `patch` does not cover it. A tag does not say what a number in its suffix stands for, so this goes for every such number that is not a build revision (`-r0`, `-k3s1`, `-rke2r1`) or the number of a pre-release: `1.2.3-ls43` to `1.2.4-ls50` and `1.2.3-20240101` to `1.2.4-20240301` are `minor` too, while `1.2.3-r4` to `1.2.4-r5` is `patch`. A rule for an image that counts its builds or writes a date in the suffix needs `minor` to cover its patch releases. What cannot be ordered needs a person: another flavour, a commit hash, build metadata after `+`, or a tag with more or fewer numbers than before, such as `1.2` to `1.2.1`.

## Is there a newer release already

A bot can pin a new build of `1.2.3` while `1.2.4`, maybe a security release, has been out for weeks. Merging it restarts the service and looks like being up to date. So for every image whose tag names a release, such as `1.2.3`, `v1.2.3-alpine` or `18.6`, peephole also reads the registry's list of tags. For an action it reads the tags of the action's repository, and for a Go module the module proxy's list of versions; the same rules apply to all three, with the differences [below](#actions-and-go-modules). A higher release of the same line holds the update, with the reason `newer-release` and its version, **once it is there for two soaks**. This applies to rebuilds and to new versions alike.

- **The line of three numbers** or more, as in `1.2.3`, is the major and minor version: `1.2.4` is newer, `1.3.0` is not.
- **The line of two numbers**, as in `18.6`, is the major version: `18.7` is newer, `19.0` is not. But for many images such a tag moves with its releases, and then nothing is newer. The list can show that in one way only: a tag that ends in it behind another version and a dash, such as `2.0.1-3.12`. An architecture or a word there, as in `amd64-18.6`, shows nothing. A longer tag that is written differently shows nothing either: `v3.10.2`, `3.10.2-rc1` or `3.10.x` for `3.10`, and `3.12.2024.11.22.17-x86_64` for `3.12`. For PostgreSQL there is no such sign and no longer tag, so `18.6` is taken for a release.
- **A tag with numbers added,** written the same way, such as `3.22.1` for `3.22`, is no proof by itself: `registry.k8s.io/pause:3.10` stays as it is while `3.10.1` and `3.10.2` follow. The `v` in front and the suffix must be the same character by character. If the list has such tags and no tag behind another version, only content counts. peephole asks the registry what one of them serves and compares it with what the tag of two numbers has just served. That one is the highest tag with exactly one number more. If there is none, it is the highest with two numbers more or more, such as `3.12.2026.09.29.02` for `3.12` or `9.8.20260525.0-minimal` for `9.8-minimal`: their added numbers are compared one by one, and a tag with a number of more than 18 digits, which has no order, comes before all others.
  - **It moves, and nothing is newer,** if both serve the same digest, or if both are indexes and the tag of two numbers has every platform manifest of the longer one. It may have more platforms. Entries without a platform, such as attestations, are not compared.
  - **Anything else means that it does not move with it:** other content for a platform, a platform that only the longer tag has, or an image for a single platform on either side. Then the tags with one number more are newer, and so are the higher releases of the line, such as `3.11`. Where the compared tag has two numbers more or more, it is newer together with the tags of its own line, those with as many numbers and the same suffix; one with a zero in front of a number, such as `3.12.2026.09.29.02`, has no line, and then no tag with numbers added is newer. The reason names the tag whose content differs.
  - **A publisher who pushes `3.22.9` a while before `3.22` follows** makes the two differ for that time, and the update can be held at once, because the older releases beside it are there for long. The hold ends at the first poll that finds the same content. The same goes for a publisher who pushes `9.8.20260525.0` a while before `9.8` follows.
  - **It costs one request more** for each such update, and two more if the digests differ.
- **The rest must be the same:** as many numbers, the same suffix character by character, and a `v` in front of both or of neither. What cannot be read as a version is never newer, and neither is anything with a leading zero, such as `22.04`, which is a date. A pin that is written so, such as `22.04` or `2026.05.2`, is not checked for a newer release at all: its tags are not listed, and neither `newer-release` nor `tags-unlisted` holds it.
- **A suffix with other numbers** counts for an image whose own suffix gets no more releases. `1.2.4-alpine3.23` is newer than `1.2.3-alpine3.22` if no tag that ends in exactly `-alpine3.22` is as high as `1.2.4`. Then the reason says that the suffix has other numbers, because an update bot that keeps the suffix will not propose that release.
  - **Only the numbers may differ.** The words of the suffix and the signs between them must be the same, and [no number in it may be lower](#is-it-newer), except for a build revision, which may start again: `1.2.4-r0` is newer than `1.2.3-r5`.
  - **A later build of the same release** counts where a build revision names it: `1.2.3-r6` is newer than `1.2.3-r5`, `v1.30.2-k3s2` than `v1.30.2-k3s1`, and `v1.30.2-rke2r2` than `v1.30.2-rke2r1`. Only the number behind `r`, `k3s` or `rke2r` may differ, and it must be higher. Every other character of the tag must be the same, and no tag with exactly the pinned suffix may be a higher release. The reason then says that it is a later build of the same release.
  - **The same release with any other number changed,** such as `1.2.3-alpine3.23`, is not newer. So a pin on a base that still gets every release is left alone, whatever newer bases exist.
  - **Nothing follows** a pre-release in this way, or a tag of two numbers that the list shows to move or that stands beside tags with numbers added, written the same way.
  - **A higher tag of two numbers that moves is not newer.** The same signs are asked of it as of the pinned tag: for `3.12-alpine3.22`, `3.13-alpine3.23` does not count if the list has `3.13.1-alpine3.23` or `2.0.1-3.13-alpine3.23`. Its content is not compared, so one tag with numbers added is enough.
  - **A release with the same suffix comes first.** Where `1.2.4-alpine3.22` and `1.2.5-alpine3.23` both exist, the comment and the advice name the first, which the bot can propose. The other one still holds once it is old enough.
  - **No advice names a tag with other numbers.** Where a reason would name the version to take instead, it says for such a tag only that the registry lists it. A number in a suffix can also name another variant of the image, and the tag does not say which it is.
- **Two soaks,** because an update bot that waits before it proposes a release could not do better. If it waits as long as the soak, nearly every release of a busy project has a successor that is older than one soak by the time it has soaked. A bot that waits longer or not at all needs [`update_bot_waits`](configuration.md#policyyaml): the release holds once it is there for that time and the soak.
- **Its age** counts from the date of its publisher if there is one, for [actions and Go modules](#actions-and-go-modules). Images have none, but the registries of Google (`gcr.io`, `*.pkg.dev`, and `registry.k8s.io`, which sends the list there) say in their list of tags when they received the content of each tag, by their own clock. That time counts like a publisher's date. It dates the content the tag has now, so a tag that got new content counts from that, as a bot that waits counts it. Other registries can send the same field, but their times are not read. Otherwise the age counts from the last time peephole saw a list of this line without it. peephole remembers the whole line of an image, so the next update of the same line profits from it. The tags with one number more beside a tag of two numbers are remembered as their own line, the one that an update to one of them has, and so are the releases with other numbers in the suffix. The line of a tag with more numbers that the tag of two numbers is apart from is remembered in the same way. The line of the tags with one number more is listed only while the tag of two numbers is apart from it, so the last list without one of its releases can be older than the release. That makes the release look older, which can only hold sooner. It forgets a line that it did not list for 90 days, because no open pull request had an image of it, and it does not remember one with more than 2,000 tags. If the release was there when peephole first looked at the line and has no date, nobody knows its age, and it is taken to be old. That also goes for the first update to a new suffix, such as `-alpine3.23` after `-alpine3.22`, if its line is listed for the first time: a higher release with that suffix holds at once and not after two soaks, and the reason says that it was there when peephole first looked.
- **The age of a release or a later build with other numbers in its suffix** counts from the first time peephole saw it, unless one of Google's registries dates it earlier, and the reason says `which peephole first saw at`. peephole lists the line of such a suffix only while it has a release that the pinned suffix lacks, so no list says when the release was last missing. So when peephole first looks at an image, a release that exists only with another suffix holds after two soaks and not at once, however old it is. The same goes for a later build: an update to `1.2.3-r5` that peephole sees for the first time can merge although `1.2.3-r6` is a year old. It holds once peephole has seen the later build for two soaks, which a pull request that stays open that long reaches, and so does a later update of the digest of the same tag. This also keeps an image that counts its builds in the suffix, such as `4.0.5-ls250` beside `4.0.6-ls251`, from being held at every release.
- **A younger release** does not hold. The comment and the `should_exist` prompt name it. One with other numbers in the suffix is named in the comment only.
- **Without a complete list,** nobody would see a newer release. That holds the update with the reason `tags-unlisted`, and the reason says what was wrong: the registry gives no list, its answer has errors, the list lacks the tag that was just served, it names the tag with numbers added whose content is to be compared and the registry does not serve it or its content cannot be compared (no digest, no access, or more than 100 platforms), it took more than a minute or a quarter of the time left for the pull request, or it has more than 400 pages, 100,000 tags or 16 MB. It is asked again after half an hour, and a list that [cannot be read for a day](#when-something-keeps-failing) sends the update to a person. One list serves all tags of an image for five minutes, so a pull request that moves several of them needs it once.
- **Mirrors** that fetch on demand list only what they happen to have. peephole knows `mirror.gcr.io` and `docker.m.daocloud.io` and holds all their updates with a release tag. Name the original registry in your files and let your container runtime use the mirror.

**The list and the content cannot settle every case.** Name an image in [`two_number_tags_move`](configuration.md#policyyaml) if its tag of two numbers gets every fix and its updates are still held for good:

- **It moves and nothing shows it.** That is the case where its longer tags are written differently. `v1.31-latest` moves with `v1.31.0`, `v1.31.1` and so on. They lack its suffix, so their content is not compared, and `v1.32-latest` counts as newer. The same goes for `3.10` that moves with `v3.10.2`. peephole does not compare content across two spellings to end such a hold. An earlier build of peephole took every longer tag for a sign that the tag moves. After an upgrade from it, such an image is held from the first poll if the higher release is old.
- **Its publisher builds it apart** from the tags with numbers added, so that the two never serve the same content.
- **It does not follow the highest tag.** Content is compared with one tag only. A tag of two numbers that serves a lower one of the tags with numbers added is apart from the highest for good.
- **The tag to compare with is not served or cannot be compared,** so that `tags-unlisted` holds every update.

One more case holds where nothing is newer:

- **A number in the suffix that names a variant.** `1.2.4-armv8` counts as newer than `1.2.3-armv7` if there is no `1.2.4-armv7`, although it is an image for another architecture. So the reason only says that the registry lists such a tag, and the advice for a version that was replaced quickly does not name it as the version to take instead.

In the other direction, some newer releases still go unnoticed:

- **A release whose tag serves a build with numbers added.** `rockylinux:9.3` serves the content of `9.3.20231119`, and `9.8` that of `9.8.20260525.0`. So each counts as moving, and `9.4` or `9.9` is not seen as newer. The same content is exactly what a tag that moves has, and peephole does not read a number as a date to tell the two apart. No setting adds this hold: `two_number_tags_move` only takes holds away.
- **Tags with more numbers beside tags with one number more.** Only the highest tag with one number more is compared. If `18.3` serves the content of `18.3.4`, it counts as moving, whatever `18.3.4.11` contains.
- **A tag with numbers added that has a zero in front of a number is never named as newer.** If `3.12` does not serve the content of `3.12.2026.09.29.02`, a `3.13` holds the update. Without a higher release of two numbers nothing does. Of the tags with two numbers more or more, only those in the line of the compared one are newer, so a `3.25.1.4.5` beside the compared `3.25.2.1` is not.
- **A longer tag or a higher release that is written differently.** For `3.10`, neither `v3.10.2` nor `v3.11` is ever newer, whatever they contain. Beside `v3.10.2` a `3.11` is seen. Without one, nothing holds, and such a pin is not sent to a person either: an old pin of a pre-release, such as `3.10-rc` beside `3.10.0`, would then be held for good.
- **A pin with a zero in front of a number,** such as `2026.05.2`. It has no line, so `2026.05.3` is not seen, and a list that cannot be read does not hold it.
- **A partial list** that has the served tag looks complete, for example that of a cache that fetches on demand and is not one of the two known mirrors.
- **A later build that no build revision names,** such as `4.4-cli-ls49` beside `4.4-cli-ls43` or `1.2.3-2` beside `1.2.3-1`. The version is the same, and the list cannot tell a later build from the same release on another base, such as `1.2.3-alpine3.23`. Only `r`, `k3s` and `rke2r` are read as build revisions. A number without such a word may not start again either, so `1.2.4-0` is not seen as newer than `1.2.3-1`.
- **A later build on another base,** such as `1.2.3-debian-13-r0` beside `1.2.3-debian-12-r9`, because a number that is no build revision differs.
- **Another word in the suffix.** `1.2.4-trixie` is not newer than `1.2.3-bookworm`, also if no more releases come with `-bookworm`. peephole does not read the names of distributions, and the policy has no list of them.
- **Other numbers in the suffix of a tag of two numbers** that stands beside tags with numbers added. `3.13-alpine3.23` is not seen as newer than `3.12-alpine3.22` if `3.12.4-alpine3.22` exists, whether `3.12-alpine3.22` moves with it or is apart from it.
- **A higher tag of two numbers that stays as it is beside tags with numbers added.** `3.13-alpine3.23` is not seen as newer than `3.12-alpine3.22` if `3.13.1-alpine3.23` exists, also if the two never serve the same content.

`newer-release` is a hold, because the bot usually moves on to the newer release. It does not end if the bot leaves the open pull request alone, as with [`stop-updating`](configuration.md#keep-the-digest-through-the-soak): refresh or close it by hand then. If you stay behind a release on purpose, merge such updates yourself or tell the bot not to propose them. A bot that keeps the suffix of a tag does not move on to a release with other numbers in it. That hold comes back with every rebuild until a person changes the tag to the new suffix, or merges the rebuild by hand.

**What two soaks change** was simulated with 1,299 real releases of 60 actions, a bot that waits 7 days and a soak of 7 days. With one soak, 510 of 2,337 updates were held for good, for busy projects all of them. With two soaks and known dates it was none. With remembered lists and no dates, as for images, it was 297. For 223 of them peephole saw the line for the first time with a newer release in it, so nobody knew its age. In the other 74 the line had no open pull request for a while, so the release counts from the last list before that gap.

### Actions and Go modules

- **An action** is compared by the version in its comment, such as `v5.6.0`. Tags such as `v5` and `v5.6` move and are no release. A tag that its publisher marks as a pre-release on GitHub is none either. If the line has any release on GitHub, a tag without one is no release: often its release failed, and the next number replaced it. A `v` in front does not matter, so `1.2.5` is newer than `v1.2.4`. [`two_number_tags_move`](configuration.md#policyyaml) is never needed for an action, because a comment such as `# v4.1` [needs a person](#github-actions) anyway. Its age counts from the date of the release on GitHub. A tag without a release has none.
- **A suffix with other numbers** never counts for an action or a Go module. Only a release with exactly the same suffix is newer.
- **An action inside another** is never held for a newer release, and a missing list of its tags does not hold either. The action around it chose the version, and an update bot cannot change that. A release that was replaced quickly, a pre-release and a new advisory hold it as they hold every action.
- **A tool version** is compared with the tags of the tool's repository that have the form the policy gives and are nothing but a version. A tag without a published release is no release, and neither is a pre-release. Its age counts from the date of the release on GitHub. A value with or without a `v` is the same line.
- **A Go module** is held only if `go.mod` requires it without `// indirect` and no other module of the same change requires exactly the new version. Otherwise that module, or the others in the build, chose the version. It is the lowest they accept, so it is nearly always behind the newest one, and an update bot cannot change that. Modules that require each other do not count as chosen by one another. A module that [is never built](configuration.md#modules-that-are-not-built) does not count either, and a version that its author retracted is not newer. Neither is one whose own `go.mod` names another path, because the module was renamed and the go command refuses it. A version without a tag has no line. The age of a newer version counts from the date its publisher gives it.

Such a date is only a claim. For a Go module it is the date of the commit, which can be months before its tag. The time a registry received the content is no claim, but a tag can be older or younger than its content. So what peephole saw limits both: a release is never older than the last list without it, and never younger than the first list with it. At the first look at a line only the second limit exists, so a release dated in the future counts as new then and holds after two soaks. For the advice which version to take instead it does not count: that release has to soak first.

## Is the content genuine

A compromised bot could pin a digest that has nothing to do with the tag next to it, so the digest is compared with what the registry serves for that tag. A missing digest or tag, or a registry that cannot be asked anonymously, means there is nothing to compare, and a person is needed.

Tags of base images are often rebuilt before a soak is over. peephole therefore records every answer a registry gives it: this image and tag served this digest at this time. If the tag serves something else today but peephole saw it serve the pinned digest before, the content is genuine. Only these observations count as proof, never the pull request, the bot, a label of the image or a date its publisher wrote. If peephole first looked after the tag had moved, there is no observation and a person is needed.

The soak starts the first time the content was known, and never before the time Docker Hub reports for the last push of the tag. The content was known at the earliest of three moments ([ADR 0004](decisions/0004-a-pushed-pin-dates-its-digest.md)):

- The first time peephole saw the registry serve exactly this content for this tag.
- When GitHub recorded the first push of the pull request's head commit by the account that opened it. A digest cannot be written before its content exists, so the push dates the content. The date in a commit does not count, and neither does an earlier commit that a rebase replaced. So updates that were already open when peephole starts for the first time soak from the bot's push, not from peephole's first look.
- For an official image of Docker Hub, such as `golang` or `docker.io/library/alpine`: the time Docker Hub reports for the last push of the tag. It counts only while Docker Hub names exactly the pinned digest for the tag and the registry serves that digest. So a base image that was rebuilt a week before the bot proposed it has soaked for that week. The comment then says `its registry received it` with the date, next to the dates of the pin and of the first look.

Neither the bot's push nor Docker Hub's time counts if peephole was answered at or after it that the content was gone: that the registry did not have the tag or refused access to it, or that the pinned digest could not be pulled. The soak then starts at the first look that found the pinned digest under the tag. Another digest under the tag changes nothing, because tags are rebuilt as a matter of course and the pin names the content.

For every other image Docker Hub's time can only delay the soak. The owner of a repository can push to it while it is private and open it later, so the time says nothing about when anybody could pull the content. Other registries report no time. The commit of an [action](#github-actions) is dated by the push in the same way, as described above. For [Go modules](#go-modules), [Python lock files](#python-lock-files), [tool versions](#a-tool-version-passed-to-an-action), [tools of mise](#tools-of-mise) and [tools that a Dockerfile downloads](#tools-that-a-dockerfile-downloads) see above.

A version the registry does not have yet, or serves with other content, has not started to soak. New content starts again, and so does a new push of the same content to Docker Hub. A tag that moves on does not stop the soak of the content it served before. The time of its last push is kept and still delays the soak then, but it no longer starts it: the soak of an official image whose tag moved on counts from the pin or the first look.

**A version that was gone starts again.** If the registry answers that it does not have a version after peephole saw it serve the pinned content, none of the three moments counts any more. A registry that refuses access to the tag of an image (401 or 403) is such an answer too: many registries answer so for a repository that was deleted or made private. So is the repository of an action or of a tool that is private or gone or has another name, and a tag there that points to something that is no commit. The pinned digest of an image can also be gone while its tag serves other content, if it or the manifest of one of its platforms was deleted. The soak then starts the first time peephole itself sees the version serve that content again, or at a later date of the registry as before. For a pinned digest that could not be pulled it starts the first time peephole can pull it again with all its platforms; that the tag is back on it is not enough. Neither the bot's push nor Docker Hub's time of the tag counts before that. The time the version was away does not count, and neither does the time between the last such answer and the next sighting, when nobody looked. This holds for images, actions, Go modules, tool versions and [packages of pypi.org](#python-lock-files) alike. For a package the upload time does not count before the return either. The update is held with `soaking`, and the comment says `gone for a time` and the date before which nothing counts. Nobody has to do anything.

One "not found" answer or one refusal of access is enough, also a wrong one: peephole cannot tell the two apart. So a registry that once answers "not found" for a tag it has, or for the pinned digest under a tag that moved on, costs the update one more soak, and a registry that keeps alternating between the two answers never lets a soak end. Merge such an update yourself if you want it. A tag that moves on to a rebuild and comes back to the pinned digest changes nothing as long as the pinned digest can be pulled. Other content in between for anything but an image tag still needs a person. peephole notices a gap only when it asks during it, and it asks only while a pull request pins the version. It asks for the platforms of a pinned digest only while the tag serves other content, and after a gap until all of them are back. A platform that is deleted while the tag stays on the pinned digest is not noticed.

A registry that does not answer, or answers with an error, leaves no gap, whatever the version. An error does not say that the version is gone, and an outage would otherwise restart every soak. The update is held with `registry-unreachable` while it lasts, and after a day it needs a person ([`keeps-failing`](#when-something-keeps-failing)). So whoever runs the registry can hide a gap by letting it fail. A lookup that peephole refuses before it asks anybody, such as that of a Go module that [may be private](#go-modules), leaves no gap either: your configuration decides about it, and no publisher can cause it.

A version is also held when the registry no longer has it.

## When a tag has moved on

A moved tag usually means a routine rebuild, and sometimes a withdrawal. The decision and the comment say since when the tag serves something else, and from when to when peephole saw it serve the pinned content. The update is refused in these cases:

| What peephole sees | Result | Why |
| --- | --- | --- |
| The tag is gone | hold | The publisher withdrew the version |
| The tag was gone after it served the pinned digest, and exists again | needs a person | Deleting a tag and pushing it again is a common way to correct a release. It ends if the tag serves the pinned digest again. |
| The pinned digest is gone, or the manifest of one of its platforms | hold | It can no longer be deployed everywhere. Attestations may be missing. Once it can be pulled again, [the soak starts again](#is-the-content-genuine). |
| After the pinned digest the tag served older content again, or the digest the update replaces | hold, also after the tag moves on from there | The publisher rolled the version back |
| The pinned digest was replaced within 24 hours of its first sighting, or peephole did not see it under the tag for that long | needs a person | It may have been broken |

A registry does not say why a tag moved, so peephole looks at the time. A publisher who notices a broken build replaces it within hours, while a rebuild follows the schedule of its base image. Only sightings prove that a build stayed: the first and the last one must be at least 24 hours apart. A time in which peephole did not look, or the registry did not answer, never counts in favour of an update. A quick replacement can be a coincidence, and the reason names the times so that a person can judge. **A tag that is rebuilt every day always needs a person**, because each of its digests is replaced within 24 hours.

The newer digest is not compared with the pinned one. What counts is whether the update improves on what runs today, which the [image scan](scanning.md) checks. The newer digest arrives as the next update.

Some things stay unseen. peephole asks about a tag only while a pull request pins it, so it does not know what happened before. A tag that goes back to content peephole has never seen looks like a move forward. A correction that takes longer than a day looks like a rebuild. If only the digest changes and peephole never saw the tag serve the one that runs today, it cannot tell which of the two is newer. Such an update is not held, because it follows what the publisher served under the tag, and almost every first update after an installation looks like this. The comment says so. Layers are not checked, only manifests.

The bot can also replace the digest in the pull request while it soaks. See [how to prevent that](configuration.md#keep-the-digest-through-the-soak).

## Known vulnerabilities

Every image update needs a comparison of the old and the new image, made with recent data. It can hold an update and never speeds one up. See [image scans](scanning.md). Go modules are compared with the [Go vulnerability database](#go-modules) instead, packages of a `uv.lock` file with the [list pypi.org gives](#python-lock-files), actions with [GitHub's advisory database](#github-actions), and a tool that an action or mise installs or a Dockerfile downloads with [the advisories of its own repository](#a-tool-version-passed-to-an-action) and those about the packages that the policy names for it.

Images are read by a separate worker, because an image can attack the program that parses it. The worker holds a scan token that can do two things: fetch a scan and return its result. A result counts only for the exact digests that were asked for. The worker delivers findings and peephole draws the conclusions.

## Checks

All check runs, commit statuses and workflow runs of the head commit must be finished, and none may have failed or been cancelled. Workflow runs are read as well because a run that is queued or waits for permission has no check run yet. At least one check must have passed, and at least one required check must apply to the changed files. An App that has not reported anything is invisible, so name every check that matters in `required_checks`.

Where the update bot's own status or check run failed, for example because it could not update a lock file, the comment shows why: the description of the status, or the title and summary of the check run, cut to 300 characters and marked as not verified. It is text of the bot and changes no decision. It is shown only if GitHub names the account that opened the pull request as the one that set the status, or as the bot account of the App that reported the check run. For every other failed check the comment has only the name. This includes every failure if the update bot runs in a workflow as `github-actions[bot]`: all workflows share that account, so GitHub does not say which failure is the bot's own. If peephole cannot find out who set a failed status, it logs the warning `failed checks are not explained` and leaves the explanation out. Comments of the bot are never read.

One exception can be configured: a pending commit status that the policy names in `ignored_statuses`, with its exact context and the account that must have set it. Renovate sets `renovate/stability-days` and leaves it pending on pull requests with the `stop-updating` label, which this documentation asks for so that a digest is kept through the soak; peephole measures the soak itself, so the status adds nothing. Only pending is ignored: a failed status still holds, and so does the same context set by anyone else, or by an account GitHub does not name, or a status that changed to something else while peephole looked. GitHub names the account that created each status in the list of a commit's statuses (the combined status does not); an App appears as its bot account, so the entry is that account's numeric id. A required check can never be listed, and the policy file is refused if one is. The decision lists what it ignored under "Also good to know"; the log keeps the statuses and who set them.

CI runs the update's code before any of this. Give pull requests of the bot no secrets worth stealing.

## Can it be rolled back

peephole renders what an update changes before and after, in a separate worker without credentials, and looks for changes that stay after a rollback. The result is the `rollback` field of the facts. It does not decide whether an update may merge. Whoever requests or performs the merge must treat everything except `reversible`, including a missing result, as not reversible. See [Which updates cannot be rolled back](rollback.md).

## When something keeps failing

A service that does not answer is asked again at the next poll, and the update is held until then. If something fails at every poll for more than 24 hours, the update needs a person, with the reason `keeps-failing`. The reason says since when it has not worked, which step fails now and with what error. It comes on top of the other reasons and can never approve anything. The first poll at which everything works takes it away, and the update is decided as if nothing had happened: a soak goes on from where it started.

What counts as a failure:

- a service or registry that does not answer, or whose answer cannot be used: GitHub, a registry, the Go proxy or checksum database, pypi.org, a Forgejo server or a vulnerability database,
- [an image scan](scanning.md#what-is-not-scanned) that failed or did not finish, unless it can never work, which needs a person at once,
- a scan result whose vulnerability data is older than the policy allows, for example because the scan worker no longer runs,
- a list of tags that could not be read, if the update needs one. A registry that says it gives no list, or a list that lacks what it should have, is an answer and stays a hold,
- facts that peephole does not gather in full, such as those of a pull request with more than 200 updates,
- material for the reviewer that could not be collected or compared again,
- an examination that ends without any decision, for example because it takes more than five minutes. The comment then has no facts about the update.

GitHub's rate limit, or credentials that GitHub does not accept, stop the poll for every pull request. They count as a failure of an update only where they stopped the collection of material for its reviewer. See [the alert for that](#alert-when-polling-stops). A failure inside peephole itself has [the reason `internal-error`](#what-the-merge-will-contain) and stays a hold.

The time counts for one commit on one base branch, from the first failure in a row. A new commit starts it again, so a pull request that the bot rebases more than once a day does not get there. Closing the pull request ends it as well. The limit of 24 hours cannot be changed.

The error is shown in a code span, shortened, and without the query of an address, which can hold a signature. **It can still name addresses that your configuration names**, in the comment, in the decision log and in the [weekly report](report.md). While the same steps fail, the text is renewed once a day, so that an error with a new wording at every poll is not a new decision each time.

## When a reviewer is asked

A change is offered for review only if nothing but the soak and the verdict itself stands in its way. A failed or running check, a conflict, an update no rule allows or anything else on the list of reasons, unless [a reviewer may settle it](configuration.md#changes-that-no-check-covers), means that no reviewer is asked: the verdict could not change the outcome, and reviews cost time. A change that soaks is offered at once, so the verdict is usually there when the soak ends.

Code answers a question only when it can prove the answer. If something still pins the old digest or tag of an updated image, the change goes to a person with the reason `pin-left-behind`. The search reads the files as they will be after the merge into the current base branch, and is repeated when that branch moves, before an approval counts. If a git tag that proved that an image stays at its release, or under which release notes of a module or a package were read, or between which a [changelog file](configuration.md#a-changelog-file-as-release-notes) was compared, has moved or is gone, the reason is `source-tag-moved`. [Runners](runners.md#verdict) lists the questions that remain and why.

### What the merge will contain

GitHub keeps a trial merge of every pull request, but does not renew it when the base branch moves. peephole therefore works the merge out itself, from the files of three commits: the newest one of the base branch, the head of the pull request, and the commit both started from. A file only one side changed is taken from that side. For a branch of one ordinary commit, merging, squashing and rebasing all do that.

If it cannot be known this way, the update is held with the reason `base-changed`. That ends when the bot rebases the branch:

- a file the pull request changes was changed, removed or got another mode on the base branch as well. Git might join the lines of both, and nobody has judged the result,
- the base branch moved and the pull request adds or removes files,
- the base branch moved and the pull request has more than one commit. A rebase repeats every commit, so a change that a later commit takes back can still undo something on the base branch,
- the pull request contains a merge commit, which a rebase leaves out,
- the base branch already has a part of the pull request.

Every file is compared with its hash, also one that is read on its own. If one differs, or a name in the repository is not valid text or stands there twice, the update needs a person.

The files are read once as an archive and then kept in memory for up to 8 repositories, at most 32 MB packed each. When the base branch moves, only files with new content are read, or a new archive if more than 50 have to be. Measured on a repository with 6,500 files over 25 moves of its base branch, that was about five requests for each pull request and move, with the archive read four times in all. While nothing moves, nothing is read.

The search is repeated right before an approval counts, against the base branch of that moment. **One gap remains:** an approval names the commit of the base branch that was searched, as `searched_base`, but nothing checks it when the pull request is merged. If someone pushes to the base between the last search and the merge, the merge contains that commit too, and it can bring an old pin or a change to the same file that nobody compared. The gap is as long as the time from the decision to the merge, at most the 15 minutes an approval lives. Only the merger can close it, by refusing when the base branch is not at that commit.

**Other facts belong to an older base.** Required checks ran for the head commit, perhaps against the base of that day, and what a rollback would change is rendered from the commit the branch started from. Neither is repeated when the base branch moves. If your checks depend on what else is on the base branch, require branches to be up to date before merging.

A tag that names no full version has no release notes when it gets new content. The two images are compared instead, and if [newer packages of the same distribution release explain every difference](scanning.md#new-content-under-the-same-tag), code settles the questions that release notes would answer and says what stays unknown. A reviewer still has to agree. If something a reviewer needs can never be complete, such as release notes nobody publishes, the change goes to a person with the reason `review-impossible` instead. A hold is final, so it should come from what a reviewer found and not from what was missing.

[Long release notes](runners.md#reviews-in-parts), and many lines of the repository that use a common word an image is named after, are reviewed in parts, each with a verdict of its own. An objection to one part holds the update, and only an approval of every part approves it.

If peephole itself fails (a panic) while it examines a pull request, that one is held with the reason `internal-error`, and the others are examined as usual. The order of the steps makes sure that no approval outlives a failure:

- An approval is recorded last. Everything that can fail comes before it, also writing the text of the comment. Only publishing the comment comes after it. If that fails, the decision stands, and the next poll publishes again.
- After a failure the hold is recorded first, with what the list of pull requests says. Then the review is withdrawn, then the stored facts are replaced, then the comment is published. Each step is tried even if another one failed, with one exception: the facts stay if the review could not be withdrawn, so that nobody reviews a change without its facts.
- The poll after a failure approves nothing. An approval becomes a hold with the reason `recovering`, and the poll after that can approve. This also holds after a restart, because it is read from the decision log. The exception is a hold that could not be recorded, for example because the database was away: an earlier approval then lasts until it expires, at most 15 minutes, and after a restart or a change of replica the next complete examination can approve at once.

The log has the message `panic` with the stack, and the cause cut to 300 characters. If the same commit fails again with the same cause, the log only says `panic again`. The comment does not name the cause, because it can hold text of the change. The poll counts as `failed` until it is repaired.

The offer is withdrawn when another reason appears and returns when it is gone. A push, a new base branch or closing the pull request voids the review, its token and its approval. That includes a push that puts an earlier commit back. An approval that expired leads to a new review.

A hold is different: it is final for its commit, in every pull request of the repository. The database refuses to open a review or record an approval for a commit that a reviewer has held, and a hold is always read before any approval.

A verdict can only add a reason to refuse: `verdict-holds`, or `verdict-high-risk` when the reviewer recommends a merge and still calls the risk high, which needs a person. The approvals of a runner whose token was revoked no longer count; its holds do. [Runners](runners.md) describes the interface.

## How long facts last

Registry answers are reused for up to 30 minutes between polls, and each one records when it was asked for. An approval expires 15 minutes after the oldest fact it rests on: the moment before the pull request was first read, or the oldest registry answer. It also ends when the data of an image scan becomes older than `advisories.max_database_age`. One that rests on an older answer has expired from the start. Before a merge is requested, every registry must be asked again (`upstream.MergeAnswerAge`). Every approval is logged, also when nothing changed since the last one.

## The comment

peephole stores the identifier of the comment it created and edits only that one. It never reads or searches comments, so a look-alike has no effect. If the database is lost, it writes a new comment. Text from the pull request, a registry or a reviewer is shortened and placed in a code span, where mentions, links and HTML do nothing.

## Metrics

| Metric | Meaning |
| --- | --- |
| `peephole_last_successful_poll_timestamp_seconds` | When a `repository` was last polled without an error. [Alert](#alert-when-polling-stops) when the newest value stops moving. |
| `peephole_polls_total` | Polls by `repository` and `result` |
| `peephole_pull_requests` | Open pull requests of the bot by `outcome` |
| `peephole_decisions_recorded_total` | Entries added to the log by `outcome` |
| `peephole_reviews_without_verdict` | Updates in a `repository` that wait for a verdict although runners [claimed their review again and again](runners.md#claims-without-a-verdict). Alert when this is above 0. |
| `peephole_verdicts_total` | Verdicts submitted by runners by `result`: `recorded` or the code of the refusal |
| `peephole_review_jobs_total` | Reviews by a [job service](runners.md#reviews-by-a-job-service) by `result`: `recorded`, `fault` if no verdict came of it, or `error` each time a review could not be moved on. Only with `reviews.jobs`. |
| `peephole_image_scans_total` | Answers of scan workers by `result` |
| `peephole_last_successful_image_scan_timestamp_seconds` | When a scan worker last delivered a result |
| `peephole_fixes_waiting` | [Fixes](fixes.md) that wait to be proposed, closed or marked. Only with fixes on. They are worked off one at a time, so it rises with each poll and falls to 0 again. Alert when it stays above 0 for hours. |
| `peephole_fix_proposals_total` | Proposals of fixes by `result`, as below |
| `peephole_repairs_total` | [Repairs by coding agents](fixes.md#repairs-by-coding-agents) by `result`: `proposed`, `failed` for a job that came to nothing, `gave-up` if the agent says that it cannot be done, `outdated` if the bot's pull request moved on meanwhile. Only with `fixes.agents`. |
| `peephole_github_requests_remaining` | Requests left before GitHub's rate limit |

The results of `peephole_fix_proposals_total`:

| `result` | Meaning |
| --- | --- |
| `opened` | A pull request with a fix was opened |
| `pushed` | An open fix was rebuilt on the bot's new commit |
| `nothing_to_fix` | The commit leaves no checksum behind, or changes a file in a way that gets no fix |
| `refused` | No fix could be made, or it failed in a way that is not known to pass by itself. The log says why. |
| `temporary_failure` | It failed in a way that can pass by itself, and is [tried again soon](fixes.md#the-pull-request) |
| `too_old` | Left out, because no poll confirmed the pull request for as long as a lease lasts |

A poll that finds a fix up to date, or a commit that is left alone until its next try, counts as none of them.

With several replicas, only the one that works on a repository exports `peephole_pull_requests` and `peephole_reviews_without_verdict` for it. When a repository moves to another replica, the series of the first one end, so an alert on them does not stay behind.

### Alert when polling stops

With several replicas, one at a time works on a repository. A replica that did so before keeps its last value of `peephole_last_successful_poll_timestamp_seconds`, so take the newest one for each repository:

```promql
time() - max by (repository) (peephole_last_successful_poll_timestamp_seconds) > 1800
```

Choose a time well above `poll_interval` plus the ten minutes after which another replica takes over from one that crashed. The old values are kept on purpose: if nobody polls successfully any more, they are what the alert still sees. A repository that no running replica has polled successfully since it started has no value at all. For that, add an alert for each repository you watch:

```promql
absent(peephole_last_successful_poll_timestamp_seconds{repository="acme/shop"})
```

Give both alerts a `for:` that is longer than a takeover, for example 15 minutes plus `poll_interval`. When the working replica crashes, its series ends at once, and until another one has taken over, the alerts only see that one's old value or none.
