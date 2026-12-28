# 0003: Checksum files are trusted through Sigstore bundles, verified with sigstore-go

- Status: Accepted
- Date: 2026-12-25

## Context

A fix for a checksum that an update left behind ([ADR 0002](0002-fixes-on-own-branches.md)) writes a new SHA-256 into the repository, and every build after that trusts it. For a file of a GitHub release, the sum comes from the checksum file the project released with the new version. For a download on a host of the project's own, it comes from the project's release notes and the checksum file beside the download ([ADR 0008](0008-download-hosts-named-in-configuration-and-in-release-notes.md)), and this ADR applies to it only in what it says about a signature that cannot be verified. If the project signs that file, the signature is what ties it to the project rather than to whoever could change the release. Projects that build with GoReleaser and GitHub Actions, such as Syft and Grype, publish a Sigstore bundle next to the checksum file. Others sign with OpenPGP (GPG), which is trusted in another way ([ADR 0011](0011-openpgp-keys-named-in-configuration-by-fingerprint.md)), or not at all.

peephole uses the standard library wherever it can and had five direct dependencies when this was decided. Verifying a Sigstore bundle means checking a certificate chain against Fulcio's roots, signed certificate timestamps, an inclusion proof in the Rekor transparency log, the time of signing, the certificate's identity, and the signature over the file, with the trust roots kept current through TUF.

## Decision

peephole verifies Sigstore bundles with the [sigstore-go](https://github.com/sigstore/sigstore-go) library against Sigstore's public-good instance, whose trust root it fetches through TUF and keeps for a day.

- A bundle is accepted only if it signs the checksum file, carries a transparency log entry, a signed certificate timestamp and an observed time, and was made by a GitHub Actions workflow of the same repository as the download, for the release's tag or on the repository's default branch.
- Every sum must also match the downloaded file's own SHA-256, and GitHub's digest of it where GitHub has one.
- A checksum file without any signature is used, and the pull request says that it is not signed, unless the release of the old version had a signed one: a signature that disappears is refused.
- A checksum file with an OpenPGP signature and no bundle gets a fix only under the keys that the configuration lists for its project ([ADR 0011](0011-openpgp-keys-named-in-configuration-by-fingerprint.md)). Beside a bundle, such a signature is passed over unless keys are listed, and then both must verify. With keys listed, a bundle without an OpenPGP signature gets no fix. Any other kind of signature without a bundle, such as a certificate or minisign, gets no fix.
- For a download outside GitHub no Sigstore bundle is verified: one for the file or its checksum files, in the release of the new version or of the old one or beside the download, means no fix. OpenPGP signatures are verified there under listed keys ([ADR 0008](0008-download-hosts-named-in-configuration-and-in-release-notes.md)).

## Options considered

### A. sigstore-go in the peephole binary (chosen)

Pros:
- The verification is the reference implementation in Go, maintained by the Sigstore project and used by cosign.
- No program to install or pin next to peephole, and no subprocess.
- TUF keeps the trust roots current without a release of peephole.
- Tests can verify recorded real bundles offline against a recorded trust root.

Cons:
- About ninety modules more in the build, including protobuf and the TUF client, and a binary that grows from 18 to 27 MB.
- Every vulnerability in that tree reaches peephole's own scan in CI.
- The trust root is fetched from the network, from a fixed address that peephole's address guard does not cover.

### B. Run cosign as a program

Pros:
- No new Go dependencies.
- cosign is the tool people already use to verify these bundles by hand.

Cons:
- One more binary to pin by checksum and ship in the image, larger than the growth of option A.
- Output and exit codes of a command line are a looser contract than a typed result, and the identity check has to be passed as flags.
- A subprocess for each fix, with its own cache directory to provide.

### C. Verify bundles with code written for peephole

Pros:
- No dependency beyond the standard library.
- Only the parts these bundles use.

Cons:
- Certificate chains, timestamps and transparency proofs are easy to get subtly wrong, and a mistake there is a forged checksum that passes.
- Keeping up with changes to the bundle format and to the trust roots is work that the Sigstore project already does.

### D. Do not verify signatures; compare the checksum file with the download

Pros:
- No dependency and no network beyond GitHub.
- Works the same for every project.

Cons:
- Whoever can replace release files can replace the checksum file and the download together, and both agree.
- Throws away the evidence that projects publish for exactly this.

Option A was chosen: it verifies what projects publish with the implementation the Sigstore project stands behind, and its cost is the size of the build, which a security-critical check earns. Option D's comparison is kept as a second key for every sum, signed or not.

## Consequences

- Fixes for projects that sign with Sigstore rest on a verified identity: a workflow of the project's own repository.
- Projects that sign only with OpenPGP get no fix until the configuration lists their keys. Projects that publish their downloads on a host of their own, such as helm, still get no fix while they sign at all.
- A workflow that signs from a branch other than the default branch, or from another repository through a reusable workflow, is refused.
- peephole's dependency tree is much larger, and updates of sigstore-go and its modules go through the same review as every other module.
