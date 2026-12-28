# 0011: OpenPGP signatures are trusted through keys that configuration names by fingerprint, verified with go-crypto

- Status: Accepted
- Date: 2026-12-28

## Context

A fix for a checksum that an update left behind writes a new SHA-256 into the repository ([ADR 0002](0002-fixes-on-own-branches.md)). The sum comes from the checksum file of the project's release, and a Sigstore bundle beside that file ties it to a workflow of the project's own repository ([ADR 0003](0003-sigstore-for-checksum-files.md)).

Many projects sign the checksum file with OpenPGP instead: a detached signature beside it, named `<checksum file>.asc`, `.sig` or `.gpg`. A Sigstore bundle names its signer in a certificate that a public log records, so the repository in the download address is enough to say who may sign. An OpenPGP signature names only a key. Nothing in the release says whether that key is the project's: whoever can replace the files of a release can replace the signature with one from a key of their own.

So two things have to be decided: which keys count for a project, and what verifies the signature. A key's user ID is text its creator chose, and the time in a signature is written by the signer.

## Decision

peephole verifies a detached OpenPGP signature of a checksum file, or of the download itself, against keys that `fixes.keys` names for the upstream repository, with the `openpgp` package of [go-crypto](https://github.com/ProtonMail/go-crypto).

- `fixes.keys` is one list for the installation. Its key is the GitHub repository of the project that publishes the download. Its value is a local file of public keys in ASCII armor and the full fingerprints of the primary keys in that file that count. The files are read once, when `serve` starts with fixes switched on or with a policy that lists a download host. A file that cannot be read, or that lacks a listed primary key, stops that start, and `config validate` reports the same error.
- Nothing about the keys is fetched from the network, and nothing comes from the watched repository, the release or the host.
- One shape of signature is accepted, and everything else means no fix: a file that is exactly one detached version 4 signature packet over binary data, with or without ASCII armor, hashed with SHA-256, SHA-384 or SHA-512, made by a version 4 key that is RSA of at least 2048 bits or Ed25519. That key is a listed primary key or a signing subkey bound to one, and the primary key is of an accepted kind too. Widening this list is a change of this decision.
- A key is judged at the time of the fix, whenever the signature was made: a signing key or its primary key that is expired or revoked now means no fix. So does a signature that is expired, dated in the future or older than its key.
- With keys listed for a repository, the checksum file must have an OpenPGP signature, and every one found for it must verify, also when a Sigstore bundle beside it verifies. A release without an OpenPGP signature for its checksum file means no fix, with or without a bundle.
- With keys listed, every OpenPGP signature of the download itself must verify too. The file is read once, for its SHA-256 and for all its signatures, and is not kept. Such a signature does not stand in for one of the checksum file.
- A `.sig` that cosign made is set aside, for the checksum file and for the download. That takes its certificate (`.pem`) beside it, a Sigstore bundle of the same file that verifies, and content that is one ECDSA signature in base64 and nothing else, which no OpenPGP signature is. Every other `.sig` must verify as OpenPGP.
- The signature of the old release's checksum file is not verified. That file only says which download the merged sum belongs to.
- Without keys for a repository nothing is verified: an OpenPGP signature means no fix, unless a Sigstore bundle is beside it, which then decides alone.
- A verified signature is one more key. The sum must still be the one in the downloaded file and in GitHub's digest where GitHub has one.
- The pull request names the fingerprint of the listed primary key and the repository it is listed for, and never the key's user ID.
- The same keys and the same accepted signatures count for a download outside GitHub, whose signatures are in the release of the repository that its host is listed for. Each checksum file beside such a download needs one, no signature of cosign is set aside, and [ADR 0008](0008-download-hosts-named-in-configuration-and-in-release-notes.md) says which other signatures mean no fix.
- The same comparison also judges a checksum that an update wrote into a Dockerfile for such a download, if the policy lists the host ([ADR 0013](0013-a-tool-version-passed-to-an-action-is-judged-by-releases-the-policy-names.md)). Keys are then required, and the key files are read at the start also when fixes are off. A confirmed checksum counts for a day, so a key that expires meanwhile stops approvals up to a day later.

## Options considered

### Where trusted keys come from

#### A. A key file and fingerprints in the operator's configuration, per upstream repository (chosen)

Pros:
- No part of the trust comes from the network or from the party being checked.
- The fingerprints are a short statement that a person can review and compare with what the project publishes.
- The same shape as `fixes.hosts`: one list for the installation, stated by the operator.
- A key file with more keys than are wanted, such as a project's whole key file, can be used, because only listed primary keys count.

Cons:
- The operator has to obtain each key, check its fingerprint and keep the file current.
- A key that expires or is revoked stops the fixes of that project until the file is refreshed and peephole restarted.
- A project that rotates its key gets no fix until the configuration follows.
- peephole learns of a revocation only when the operator puts it into the file.

#### B. A KEYS file in the upstream repository, pinned by commit SHA in configuration

Pros:
- No key material to distribute to peephole.
- The commit pins the exact bytes.

Cons:
- Every key in a file that the upstream controls counts, unless fingerprints are listed as well, which makes it option A with a fetch added.
- A fetch at start, or for each fix, from the party being checked.
- A new key needs a new commit SHA in the configuration, so rotation is no easier than in option A.

#### C. Fingerprints in configuration, keys fetched from the project's default branch or a keyserver

Pros:
- Only fingerprints to configure.
- An extended expiry reaches peephole without the operator.

Cons:
- Whoever serves the key can withhold a revocation or serve an old copy.
- A network dependency on a keyserver or on the upstream for every start or fix.
- Key material from the network is parsed before anything about it is trusted.

#### D. Trust the key that signed the old release

Pros:
- No configuration at all.

Cons:
- The trust comes from the party being checked: whoever could sign the old release with a key of their own is trusted from then on.
- The first fix for a project has nothing to compare with.

### What verifies the signature

#### A. go-crypto's `openpgp` package in the peephole binary (chosen)

Pros:
- A maintained implementation that verifies RSA and Ed25519 signatures and checks the binding of subkeys.
- Its module was already in peephole's module graph through sigstore-go, at a version that the lock file pins.
- A typed result and no subprocess, as for Sigstore bundles.
- Tests can let real `gpg` sign and real `gpgv` judge, so that what peephole accepts is a subset of what GnuPG accepts.

Cons:
- Two modules that were only in the module graph are now compiled in, go-crypto and cloudflare/circl, with about seventy packages. The linux/amd64 binary grows from 28.2 to 29.9 MB.
- The library parses far more of OpenPGP than is accepted, so the accepted shape has to be enforced around it.
- It reads a key file leniently: a key it cannot read is passed over, which shows only as a listed fingerprint that is missing.

#### B. `golang.org/x/crypto/openpgp`

Pros:
- Part of a module of the Go project that is already in the build.

Cons:
- Deprecated and frozen.
- It cannot verify Ed25519 keys, which projects use.

#### C. Run `gpgv` as a program

Pros:
- The reference implementation, and the tool people verify with by hand.
- No new Go packages in the build.

Cons:
- One more binary to pin and ship in the image.
- Status lines and exit codes are a looser contract than a typed result, and its acceptance cannot be narrowed to the accepted shape without reading its output.
- A subprocess and a keyring directory for each fix.
- It judges a key at its own notion of time and validity.

#### D. Verification code written for peephole

Pros:
- Only the accepted shape exists in code.
- No dependency.

Cons:
- Packet parsing, hashing of signature trailers and subkey bindings are easy to get subtly wrong, and a mistake there is a forged checksum that passes.

### How the accepted signatures and keys are stated

#### A. A list of what is accepted (chosen)

Pros:
- A kind of signature or key that the library learns to parse later is refused until it is added here with a test that GnuPG judges.
- The whole trust statement fits in one paragraph.

Cons:
- A project with an ECDSA key, a version 6 key or a clearsigned checksum file gets no fix until the list is widened.

#### B. A list of what is refused, such as MD5, SHA-1 and text signatures

Pros:
- Works at once for every kind the library supports.

Cons:
- Accepts whatever the library accepts next.
- Nothing states what was tested against GnuPG.

### Which time decides whether a key is valid

#### A. The time of the fix (chosen)

Pros:
- A leaked or expired key cannot be used by dating a signature into the period when it was valid.
- One clock, peephole's own, decides.

Cons:
- A signature that was made while its key was valid is refused after the key expires, until the operator has a key file with the extended expiry.
- A project whose key lapses loses its fixes for every release, old ones included.

#### B. The time written in the signature

Pros:
- The usual reading of GnuPG: an old signature stays good.

Cons:
- The signer writes that time, so whoever holds the key chooses it.

### What a `.sig` beside a Sigstore bundle is, when keys are listed

#### A. Set aside only with its certificate, a bundle that verifies and the shape cosign writes (chosen)

Pros:
- A project that publishes an OpenPGP signature, a bundle and cosign's older pair of files gets its fix.
- Nothing unverified is relied on: the bundle proves what the `.sig` would, and an OpenPGP signature is still required.
- A damaged OpenPGP signature is not taken for one of cosign.

Cons:
- One more shape to recognise.
- A signature of cosign without a certificate, or with a key that is not ECDSA, still means no fix.

#### B. Every `.sig` is OpenPGP

Pros:
- Nothing to tell apart.

Cons:
- Stops the fixes of a project that publishes both, although each of its signatures is good.

#### C. A `.sig` with a `.pem` beside it is never OpenPGP

Pros:
- Decided by names alone.

Cons:
- Whoever can add a file to the release can have a bad OpenPGP signature passed over.

### Whether a signature of the download itself counts

#### A. It must verify when keys are listed (chosen)

Pros:
- A signature that does not verify is a warning, and it is no longer passed over.
- One download serves the sum and the signatures.

Cons:
- A project whose signature of a download is of a kind that is not accepted gets no fix, although its checksum file verifies.

#### B. Pass it over

Pros:
- No code, and no fix is lost.

Cons:
- The operator listed keys for the project, and a signature that contradicts them goes unseen.

### Whether the old release's checksum file needs a verified signature

#### A. No (chosen)

Pros:
- Releases from before a project began to sign can still be updated from.
- The new sum does not rest on that file: it comes from the new release and is verified there.

Cons:
- Whoever can change the old release can make a wrong pairing look right. The fix then carries a genuine, verified sum of the new release for the wrong file, which breaks a build and installs nothing.

#### B. Yes, when keys are listed

Pros:
- The pairing of sum and download would be proven too.

Cons:
- No fix for the first update after a project began to sign or changed its key.
- Guards against nothing that could be installed.

For the source of keys, option A was chosen: it is the only one in which no part of the trust comes from the network or from the party being checked, and its cost is work for the operator. For the verification, option A was chosen for the reasons of [ADR 0003](0003-sigstore-for-checksum-files.md), which rejected a subprocess and own code for signatures, and because the frozen package cannot verify Ed25519. An accept list and the time of the fix were chosen because both fail towards a person. For a `.sig` and for a signature of the download, the options chosen pass over nothing that a listed key could contradict. The old release was left alone because its signature would cost real fixes and prevent no harm.

## Consequences

- Projects that sign their checksum file with OpenPGP get a fix once the operator lists their keys, and the fix rests on a verified signature and on the comparison with the download.
- Listing keys for a project is a statement that it signs with them: from then on a release of that project without an OpenPGP signature gets no fix, also when a Sigstore bundle verifies. Whether the old release had such a signature is not asked, because whoever publishes a release can also change the files of an older one. A project that moves from OpenPGP to Sigstore gets no fix until its entry is removed.
- A detached signature covers the bytes of the checksum file and nothing else, so it does not say which release it is for. Where a project's file names carry no version, whoever can change its releases can put the checksum file, signature and download of an older signed release into a new one, and the fix pins the older file under the new version. File names with the version in them prevent this, because the older checksum file then lists no sum for the download. A Sigstore bundle is tied to the release's tag unless it was signed on the default branch.
- `config validate` has to run where the key files are when fixes are switched on or the policy lists a download host. Otherwise neither it nor `serve` reads the files, so a missing file or fingerprint does not show then.
- Whoever can change the configuration or the key files decides whose signatures count, as they already decide which hosts belong to which project.
- An expired or revoked key, a rotated key and a kind of key or signature outside the list all show as fixes that stop, with the reason in the log.
- Keys change only with a restart.
- The build is larger, and updates of go-crypto and circl go through the same review as every other module.
- Changing the shape of `fixes.keys`, the accepted signatures and keys, or the time that decides, needs this ADR amended.
