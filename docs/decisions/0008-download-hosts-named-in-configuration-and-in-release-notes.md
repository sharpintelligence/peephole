# 0008: A download host belongs to a project when configuration names it and the project's release notes name the file

- Status: Accepted
- Date: 2026-12-28

## Context

A fix for a checksum that an update left behind writes a new SHA-256 into the repository ([ADR 0002](0002-fixes-on-own-branches.md)). For a file of a GitHub release, the address itself says which project it belongs to, and the release holds the checksum file and perhaps a signature ([ADR 0003](0003-sigstore-for-checksum-files.md)).

Some projects publish their downloads on a host of their own. helm does: the files and a checksum file for each are on `get.helm.sh`, and the GitHub release of `helm/helm` holds only GPG signatures and notes. Nothing in such an address says which project stands behind the host. The checksum file beside the download comes from the same party as the download, so the two agreeing proves only that the host is consistent with itself.

helm's release notes carry one line for each file, with the address of the file and its SHA-256. That is a second place, kept by the project on GitHub, that states the same fact in a form that can be compared without reading Markdown.

Whatever names a host must not come from the repository peephole watches: a pull request could then choose where peephole fetches from. The configuration format is public, and so is the trust it states.

## Decision

peephole fixes the checksum of a download outside GitHub only on a host that `fixes.hosts` lists, and only when the release notes of the repository named there state the same sum for the same address.

- `fixes.hosts` is one list for the installation. Its key is the host, matched exactly, and its value the GitHub repository and the tag of a version, with `{version}` as the only variable.
- The notes of the release for the new version must name the exact address on a line with exactly one SHA-256, and the notes of the release for the old version the old address with the pinned sum. A line counts only when the address stands there whole, between brackets, quotes or blanks. The address inside a longer address is passed over, and the address written in any other way means no fix, as does another address or a character outside plain ASCII on a line that names it. Markdown and HTML are not read, and lines are not joined.
- The sum from the notes must be the one in every checksum file beside the download (`<address>.sha256`, `<address>.sha256sum`), of which one must exist, and the SHA-256 of the downloaded file.
- The old and the new address are on the same host and differ only by the version that moved.
- OpenPGP signatures in the release of the new version are verified under the keys that `fixes.keys` lists for the repository, by the rules of [ADR 0011](0011-openpgp-keys-named-in-configuration-by-fingerprint.md). With keys listed, the release must have one for each checksum file beside the download, and every one for these files and for the download itself must verify. At least one of the checksum files must name the download, because a signed sum alone could be the one of an older release. The download is read once, for its SHA-256 and its signatures.
- Every other signature means no fix, because one that is found is not passed over: any signature without listed keys, any that is not OpenPGP, one for a checksum file that the host does not have, one on the host, and one in the old release that the new release lacks. The signatures of the old release are not verified.
- A signature is looked for under the names a signature usually has, for the old and the new version: for the file and its checksum files in each release and beside the download on the host, and for a checksum file for all downloads in each release. A signature anywhere else is not found.
- A checksum file for all downloads in either release means no fix, because it is not compared.
- The same comparison also judges a checksum that an update wrote into a Dockerfile, if the policy lists the host as well and `fixes.keys` has keys of the project ([ADR 0013](0013-a-tool-version-passed-to-an-action-is-judged-by-releases-the-policy-names.md)). `fixes.hosts` alone never carries an approval.
- The pull request names each verified signature and its key. Without one it says that no signature was found, and where peephole looked.

## Options considered

### A. A host listed in configuration, and the project's release notes compared (chosen)

Pros:
- The tie between host and project is stated by the operator and then compared with what the project itself publishes on GitHub. It is not taken from the host.
- Two places that different credentials guard, the host and the GitHub release, must agree on the address and the sum.
- Every check is a comparison of text: an address, a line, a sum.
- The watched repository cannot choose a host: only listed hosts are fetched from.
- The release is already read with the credential and the cache that GitHub downloads use.

Cons:
- Only projects whose release notes name each file with its sum get a fix.
- Release notes can be edited by everyone who can edit the release, and they are not signed. Only a project that also signs its checksum files gives more than that. Generated notes also carry the titles of merged changes, so whoever writes such a title can put a line with an address and a sum into them.
- A host that several projects share can be listed for one of them only.
- A new section of configuration that later shapes have to fit.
- A project that changes how it writes its notes gets no fix until the comparison is widened.

### B. A host listed in configuration, and nothing more

Pros:
- Works for every project that puts a checksum file beside its download.
- No dependence on how release notes are written.

Cons:
- The host vouches for itself: whoever can replace the download can replace the checksum file beside it, and both agree. [ADR 0003](0003-sigstore-for-checksum-files.md) keeps that comparison only as a second key.
- The repository in the configuration would be a label that nothing checks.

### C. A table of hosts built into peephole

Pros:
- No configuration for the well-known cases.

Cons:
- Trust in the hosts of other parties ships with the binary, and changing it needs a release of peephole.
- A host that changes hands stays trusted in every installation until that release is installed.
- The table would name a few projects, and every other one would need configuration anyway.

### D. Any host, compared only with itself

Pros:
- No configuration and no list to keep.

Cons:
- A pull request in a watched repository chooses where peephole fetches from.
- Nothing ties the host to a project, and the cons of option B apply to every host on the internet.

### E. One list of hosts per watched repository

Pros:
- The same place and shape as `fixes.pins`.

Cons:
- Which project publishes on a host is a fact about the host. A list per repository repeats it and lets two repositories disagree.

Option A was chosen: it is the only one in which the tie to the project is compared and does not come from the party being checked. The list is global, against option E, because the fact it states is about the host. One host names one repository, so the downloads of a second project on a shared host get no fix.

## Consequences

- A project whose notes do not name its downloads with their sums gets no fix, and neither does one whose downloads sit behind one checksum file for a whole directory.
- helm, the case this was made for, gets a fix once the operator lists the keys of the maintainers who sign its releases. A release signed with another key gets none until that key is listed.
- For a project that signs, the fix rests on verified signatures and on the host and the notes agreeing. For one that does not, it rests on the two places alone, and the person who merges it is told so.
- A project that begins to sign gets no fix until its keys are listed, and one that signs on its host or with something other than OpenPGP gets none.
- A host that answers something else than 404 for a file it does not have gets no fix, because peephole cannot tell there that a signature is absent.
- Each download costs a request to the host for every name a signature could have.
- peephole fetches from hosts that the operator names, and from wherever they redirect, through the client that refuses private addresses and plain http.
- Changing the shape of `fixes.hosts`, or accepting a host without the comparison with the notes, needs this ADR amended.
