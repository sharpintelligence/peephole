package pinfix

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/github"
)

const (
	maxChecksumFileBytes = 1 << 20
	maxBundleBytes       = 1 << 20
	maxArtifactBytes     = 2 << 30
	digestPrefix         = "sha256:"
)

var (
	// ErrMismatch means that two sources disagree about the SHA-256 of a download.
	ErrMismatch = errors.New("the sources disagree about the checksum")
	// ErrAbsent means that an address has no file.
	ErrAbsent = errors.New("answered 404")
)

// Releases reads releases and repositories that others publish.
type Releases interface {
	Release(ctx context.Context, credentialRepository, upstream, tag string) (github.Release, error)
	DefaultBranch(ctx context.Context, credentialRepository, upstream string) (string, error)
}

// Downloads fetches files from public addresses.
type Downloads interface {
	Fetch(ctx context.Context, address string, limit int64) ([]byte, error)
	Digest(ctx context.Context, address string, limit int64) (string, error)
}

// Signatures verify a Sigstore bundle for a checksum file.
type Signatures interface {
	Verify(file, signature []byte, repository, tag, branch string) (Signer, error)
}

// KeySignatures verify a detached OpenPGP signature for a checksum file under
// the keys of its project, and name the primary key that it verifies against.
type KeySignatures interface {
	Verify(file, signature []byte, keys Keyring) (string, error)
}

// Resolver works out the checksums that belong to the new version. Hosts
// names, by host, the projects that publish their downloads outside GitHub.
// Keys holds, by GitHub repository in lowercase, the OpenPGP keys that sign
// the checksum files of a project's releases. Now tells how old a release is.
type Resolver struct {
	Releases   Releases
	Downloads  Downloads
	Signatures Signatures
	OpenPGP    KeySignatures
	Hosts      map[string]Host
	Keys       map[string]Keyring
	Now        func() time.Time
}

// Evidence is where the new SHA-256 of one pin comes from. Signer is nil if
// the checksum file has no Sigstore bundle, and Keys is empty if no OpenPGP
// signature was verified. GitHubDigest says whether
// GitHub's own digest of the file was compared as well. Host is set for a
// download outside GitHub: Download then names the release whose notes state
// the sum, Notes is the address of those notes, and Checksums is a file on
// the host.
type Evidence struct {
	Pin          Pin
	Download     Download
	New          string
	Checksums    github.Asset
	Signer       *Signer
	Keys         []KeySignature
	GitHubDigest bool
	Host         string
	Notes        string
}

// Resolution is a stale version with the evidence for each of its pins.
type Resolution struct {
	Stale    Stale
	Evidence []Evidence
}

// Sums maps each line to its new SHA-256.
func (r Resolution) Sums() map[int]string {
	sums := map[int]string{}
	for _, evidence := range r.Evidence {
		sums[evidence.Pin.Line] = evidence.New
	}
	return sums
}

// Resolve finds the new SHA-256 of every pin. The new download must come from
// a release of the same repository as the old one. Its sum must be the same in
// the release's checksum file, in GitHub's digest of the file where GitHub
// has one, and in the SHA-256 of the downloaded file itself. A Sigstore bundle
// for the checksum file must verify. So must every OpenPGP signature for it
// if Keys lists keys for the repository; without keys such a signature means
// no fix, unless a bundle is beside it. The pinned sum must be the old
// release's for the old download. A download outside GitHub must come from a host in Hosts, and its
// sum must be the same in the checksum files beside it, in the notes of the
// project's release and in the downloaded file. No signature may be
// found for it in the releases or on the host. credentialRepository is the
// watched repository whose credential reads the release.
func (r Resolver) Resolve(ctx context.Context, credentialRepository string, stale Stale) (Resolution, error) {
	resolution := Resolution{Stale: stale}
	releases := map[Download]github.Release{}
	for _, pin := range stale.Pins {
		evidence, err := r.resolvePin(ctx, credentialRepository, stale, pin, releases)
		if err != nil {
			return Resolution{}, fmt.Errorf("%s line %d: %w", stale.Path, pin.Line, err)
		}
		resolution.Evidence = append(resolution.Evidence, evidence)
	}
	return resolution, nil
}

func (r Resolver) resolvePin(ctx context.Context, credentialRepository string, stale Stale, pin Pin, releases map[Download]github.Release) (Evidence, error) {
	download, err := ParseDownload(pin.URL)
	if err != nil {
		if host, file, hosted := ParseHosted(pin.URL); hosted == nil {
			if project, known := r.Hosts[host]; known {
				return r.resolveHosted(ctx, credentialRepository, stale, pin, hostedFile{host: host, name: file, project: project}, releases)
			}
		}
		return Evidence{}, err
	}
	previous, err := ParseDownload(pin.Previous)
	if err != nil {
		return Evidence{}, err
	}
	if !strings.EqualFold(previous.Repository, download.Repository) {
		return Evidence{}, refuse("the download moved from %s to %s", previous.Repository, download.Repository)
	}
	if err := r.oldSumBelongs(ctx, credentialRepository, pin.Sum, previous, releases); err != nil {
		return Evidence{}, err
	}
	release, err := r.release(ctx, credentialRepository, download, releases)
	if err != nil {
		return Evidence{}, err
	}
	asset, found := findAsset(release.Assets, download.Asset)
	sources, err := FindSources(release.Assets, download.Asset)
	if !found {
		err = refuse("release %s of %s has no file %s", download.Tag, download.Repository, download.Asset)
	}
	if err != nil {
		return Evidence{}, r.notYet(ctx, credentialRepository, pin.Sum, previous, download, releases, err)
	}
	keys, listed := r.Keys[strings.ToLower(download.Repository)]
	switch {
	case listed && len(sources.Signatures) == 0:
		err = fmt.Errorf("%w: fixes.keys lists keys for %s, and release %s has no OpenPGP signature for %s", ErrSignature, download.Repository, download.Tag, sources.Checksums.Name)
	case !listed && sources.Bundle == nil && len(sources.Signatures) > 0:
		err = fmt.Errorf("%w: %s, and fixes.keys lists no keys for %s", ErrUnverifiable, sources.Signatures[0].Name, download.Repository)
	default:
		err = r.signedAsBefore(ctx, credentialRepository, previous, sources, releases)
	}
	if err != nil {
		return Evidence{}, r.notYet(ctx, credentialRepository, pin.Sum, previous, download, releases, err)
	}
	if !listed {
		sources.Signatures = nil
	}
	file, err := r.Downloads.Fetch(ctx, sources.Checksums.URL, maxChecksumFileBytes)
	if err != nil {
		return Evidence{}, fmt.Errorf("download %s: %w", sources.Checksums.Name, err)
	}
	evidence := Evidence{Pin: pin, Download: download, Checksums: sources.Checksums}
	if evidence.Keys, err = r.verifyKeys(ctx, file, sources.Signatures, keys); err != nil {
		return Evidence{}, err
	}
	if sources.Bundle != nil {
		if evidence.Signer, err = r.verify(ctx, credentialRepository, download, file, *sources.Bundle); err != nil {
			return Evidence{}, err
		}
	}
	if evidence.New, err = SumFor(file, download.Asset, sources.Own); err != nil {
		return Evidence{}, err
	}
	if evidence.New == pin.Sum {
		return Evidence{}, fmt.Errorf("%w: the checksum file names the old sum for %s", ErrMismatch, download.Asset)
	}
	if asset.Digest != "" {
		if asset.Digest != digestPrefix+evidence.New {
			return Evidence{}, fmt.Errorf("%w: GitHub has %s for %s, the checksum file %s", ErrMismatch, asset.Digest, download.Asset, evidence.New)
		}
		evidence.GitHubDigest = true
	}
	actual, err := r.Downloads.Digest(ctx, pin.URL, maxArtifactBytes)
	if err != nil {
		return Evidence{}, fmt.Errorf("download %s: %w", download.Asset, err)
	}
	if actual != evidence.New {
		return Evidence{}, fmt.Errorf("%w: %s downloads as %s, the checksum file has %s", ErrMismatch, download.Asset, actual, evidence.New)
	}
	return evidence, nil
}

type hostedFile struct {
	host    string
	name    string
	project Host
}

// resolveHosted finds the new SHA-256 of a download on a host that
// configuration ties to a GitHub repository. Nothing here is signed, so every
// source is compared with every other: the notes of the project's releases
// must name the old address with the pinned sum and the new address with the
// new one, and the checksum files beside the download and the downloaded file
// must agree with them. A signature for the file or its checksum files, in
// either release or beside the download of either version, means no fix,
// because none can be verified here. So does a checksum file for all
// downloads in either release, which is not compared.
func (r Resolver) resolveHosted(ctx context.Context, credentialRepository string, stale Stale, pin Pin, file hostedFile, releases map[Download]github.Release) (Evidence, error) {
	previousHost, previousName, err := ParseHosted(pin.Previous)
	if err != nil {
		return Evidence{}, err
	}
	if previousHost != file.host {
		return Evidence{}, refuse("the download moved from %s to %s", previousHost, file.host)
	}
	if stale.From == stale.To || !strings.Contains(pin.URL, stale.To) || strings.ReplaceAll(pin.URL, stale.To, stale.From) != pin.Previous {
		return Evidence{}, refuse("%s differs from the old address by more than %s", pin.URL, stale.Variable)
	}
	current, before := Download{Repository: file.project.Repository, Asset: file.name}, Download{Repository: file.project.Repository, Asset: previousName}
	if current.Tag, err = file.project.tagFor(stale.To); err != nil {
		return Evidence{}, err
	}
	if before.Tag, err = file.project.tagFor(stale.From); err != nil {
		return Evidence{}, err
	}
	old, err := r.release(ctx, credentialRepository, before, releases)
	if err != nil {
		return Evidence{}, fmt.Errorf("the release of the old version cannot be compared: %w", err)
	}
	if noted, err := NotesSum(old.Body, pin.Previous); err != nil || noted != pin.Sum {
		return Evidence{}, fmt.Errorf("%w: the pinned sum is not the one the notes of release %s of %s name for %s", ErrMismatch, before.Tag, before.Repository, pin.Previous)
	}
	release, err := r.release(ctx, credentialRepository, current, releases)
	if err != nil {
		return Evidence{}, err
	}
	for _, published := range []struct {
		release  github.Release
		download Download
	}{{release, current}, {old, before}} {
		if combined, found := combinedChecksums(published.release.Assets); found {
			return Evidence{}, fmt.Errorf("%w: release %s of %s has %s", ErrCombined, published.download.Tag, published.download.Repository, combined)
		}
	}
	if signature, signed := signatureFor(release.Assets, current.Asset); signed {
		return Evidence{}, fmt.Errorf("the project publishes the signature %s, and %w", signature, ErrHostedSignature)
	}
	if signature, signed := signatureFor(old.Assets, before.Asset); signed {
		return Evidence{}, fmt.Errorf("%w: release %s has no signature for %s, and the release of the old version has %s", ErrSignature, current.Tag, current.Asset, signature)
	}
	evidence := Evidence{Pin: pin, Download: current, Host: file.host, Notes: release.URL}
	if evidence.New, err = NotesSum(release.Body, pin.URL); err != nil {
		return Evidence{}, err
	}
	if evidence.Checksums, err = r.hostedChecksums(ctx, pin.URL, current.Asset, evidence.New); err != nil {
		return Evidence{}, err
	}
	if evidence.New == pin.Sum {
		return Evidence{}, fmt.Errorf("%w: the release notes name the old sum for %s", ErrMismatch, current.Asset)
	}
	signature, err := r.hostedSignature(ctx, pin.URL)
	if err != nil {
		return Evidence{}, err
	}
	if signature != "" {
		return Evidence{}, fmt.Errorf("the project publishes the signature %s, and %w", signature, ErrHostedSignature)
	}
	if signature, err = r.hostedSignature(ctx, pin.Previous); err != nil {
		return Evidence{}, err
	}
	if signature != "" {
		return Evidence{}, fmt.Errorf("%w: %s has no signature beside it, and the old version has %s", ErrSignature, pin.URL, signature)
	}
	actual, err := r.Downloads.Digest(ctx, pin.URL, maxArtifactBytes)
	if err != nil {
		return Evidence{}, fmt.Errorf("download %s: %w", current.Asset, err)
	}
	if actual != evidence.New {
		return Evidence{}, fmt.Errorf("%w: %s downloads as %s, the release notes have %s", ErrMismatch, current.Asset, actual, evidence.New)
	}
	return evidence, nil
}

// hostedChecksums reads the checksum files beside a download. A file the host
// does not have is passed over, but one must exist, and each must hold the
// sum that is wanted. It returns the first.
func (r Resolver) hostedChecksums(ctx context.Context, address, name, want string) (github.Asset, error) {
	var found []github.Asset
	for _, suffix := range ownSuffixes {
		content, err := r.Downloads.Fetch(ctx, address+suffix, maxChecksumFileBytes)
		if errors.Is(err, ErrAbsent) {
			continue
		}
		if err != nil {
			return github.Asset{}, fmt.Errorf("download %s%s: %w", name, suffix, err)
		}
		listed, err := SumFor(content, name, true)
		if err != nil {
			return github.Asset{}, err
		}
		if listed != want {
			return github.Asset{}, fmt.Errorf("%w: %s%s has %s, the release notes %s", ErrMismatch, name, suffix, listed, want)
		}
		found = append(found, github.Asset{Name: name + suffix, URL: address + suffix})
	}
	if len(found) == 0 {
		return github.Asset{}, fmt.Errorf("%w beside %s", ErrNoChecksums, address)
	}
	return found[0], nil
}

// hostedSignature looks beside a download for a signature of it or of one of
// its checksum files, whatever the kind, and returns the address of the first
// it finds. A file the host does not have is passed over, and any other
// failure is an error.
func (r Resolver) hostedSignature(ctx context.Context, address string) (string, error) {
	for _, target := range signedNames(address) {
		_, err := r.Downloads.Fetch(ctx, target, maxBundleBytes)
		if errors.Is(err, ErrAbsent) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("download %s: %w", target, err)
		}
		return target, nil
	}
	return "", nil
}

func signedNames(name string) []string {
	var names []string
	for _, target := range append([]string{""}, ownSuffixes...) {
		for _, suffix := range signatureSuffixes {
			names = append(names, name+target+suffix)
		}
	}
	return names
}

// signatureFor finds a file of a release that signs a download, one of its
// checksum files or a checksum file for all downloads, whatever the kind of
// signature.
func signatureFor(assets []github.Asset, name string) (string, bool) {
	signed := signedNames(name)
	for _, asset := range assets {
		lower := strings.ToLower(asset.Name)
		for _, suffix := range signatureSuffixes {
			if strings.HasSuffix(lower, suffix) && hasSuffix(strings.TrimSuffix(lower, suffix), combinedSuffixes) {
				return asset.Name, true
			}
		}
		if slices.ContainsFunc(signed, func(candidate string) bool { return strings.EqualFold(asset.Name, candidate) }) {
			return asset.Name, true
		}
	}
	return "", false
}

func combinedChecksums(assets []github.Asset) (string, bool) {
	for _, asset := range assets {
		if hasSuffix(strings.ToLower(asset.Name), combinedSuffixes) {
			return asset.Name, true
		}
	}
	return "", false
}

// oldSumBelongs checks that the pinned sum is the one the old release has for
// the old download, by GitHub's digest or else by its checksum file, so that
// a checksum paired with the wrong download is never replaced.
func (r Resolver) oldSumBelongs(ctx context.Context, credentialRepository, sum string, previous Download, releases map[Download]github.Release) error {
	release, err := r.release(ctx, credentialRepository, previous, releases)
	if err != nil {
		return fmt.Errorf("the release of the old version cannot be compared: %w", err)
	}
	asset, found := findAsset(release.Assets, previous.Asset)
	if !found {
		return refuse("release %s of %s has no file %s", previous.Tag, previous.Repository, previous.Asset)
	}
	if asset.Digest != "" {
		if asset.Digest != digestPrefix+sum {
			return fmt.Errorf("%w: the pinned sum is not GitHub's digest of %s", ErrMismatch, previous.Asset)
		}
		return nil
	}
	sources, err := FindSources(release.Assets, previous.Asset)
	if err != nil {
		return err
	}
	file, err := r.Downloads.Fetch(ctx, sources.Checksums.URL, maxChecksumFileBytes)
	if err != nil {
		return fmt.Errorf("download %s: %w", sources.Checksums.Name, err)
	}
	if listed, err := SumFor(file, previous.Asset, sources.Own); err != nil || listed != sum {
		return fmt.Errorf("%w: the pinned sum is not the one %s lists for %s", ErrMismatch, sources.Checksums.Name, previous.Asset)
	}
	return nil
}

// notYet returns cause, which says why a download, its checksum file or the
// signature of that file was not found in its release, or ErrNotUploaded in its
// place if the file is likely to follow: the release has no such file, it is
// younger than RetryAfter, and the old release makes the file likely. For a
// download or a checksum file it does if the pinned sum is in its one checksum
// file, and for a signature if its one checksum file has one of that kind. A
// project that never publishes such a file is not waited for.
func (r Resolver) notYet(ctx context.Context, credentialRepository, sum string, previous, download Download, releases map[Download]github.Release, cause error) error {
	release, err := r.release(ctx, credentialRepository, download, releases)
	if err != nil {
		return err
	}
	before, err := r.release(ctx, credentialRepository, previous, releases)
	if err != nil {
		return err
	}
	_, uploaded := findAsset(release.Assets, download.Asset)
	files, _ := checksumFiles(release.Assets, download.Asset)
	known, own := checksumFiles(before.Assets, previous.Asset)
	if len(files) > 1 || len(known) != 1 || release.PublishedAt == nil || r.Now().Sub(*release.PublishedAt) >= RetryAfter {
		return cause
	}
	if uploaded && len(files) == 1 {
		if !lacksSignature(release.Assets, files[0].Name, before.Assets, known[0].Name) {
			return cause
		}
		return fmt.Errorf("%w: %s", ErrNotUploaded, cause.Error())
	}
	content, err := r.Downloads.Fetch(ctx, known[0].URL, maxChecksumFileBytes)
	switch {
	case Transient(err):
		return fmt.Errorf("download %s of release %s: %w", known[0].Name, previous.Tag, err)
	case err != nil:
		return cause
	}
	if listed, err := SumFor(content, previous.Asset, own); err != nil || listed != sum {
		return cause
	}
	return fmt.Errorf("%w: %s", ErrNotUploaded, cause.Error())
}

// lacksSignature reports whether the old checksum file has a Sigstore bundle or
// an OpenPGP signature beside it and the new one has none of that kind.
func lacksSignature(assets []github.Asset, name string, before []github.Asset, previous string) bool {
	return slices.ContainsFunc([][]string{bundleSuffixes, openPGPSuffixes}, func(kind []string) bool {
		return hasBeside(before, previous, kind) && !hasBeside(assets, name, kind)
	})
}

func hasBeside(assets []github.Asset, name string, suffixes []string) bool {
	return slices.ContainsFunc(suffixes, func(suffix string) bool {
		_, found := findAsset(assets, name+suffix)
		return found
	})
}

// signedAsBefore refuses a checksum file without a signature when the
// release of the old version had one for its own, so that removing a
// signature cannot pass for a project that never signs. A signed checksum
// file is not compared.
func (r Resolver) signedAsBefore(ctx context.Context, credentialRepository string, previous Download, sources Sources, releases map[Download]github.Release) error {
	if sources.Signed() {
		return nil
	}
	release, err := r.release(ctx, credentialRepository, previous, releases)
	if err != nil {
		return fmt.Errorf("the signatures of the release of the old version cannot be compared: %w", err)
	}
	before, err := FindSources(release.Assets, previous.Asset)
	switch {
	case err != nil:
		return fmt.Errorf("%w: the release of the old version %s cannot be compared: %w", ErrSignature, previous.Tag, err)
	case len(before.Signatures) > 0:
		return fmt.Errorf("%w: the checksum file is not signed, and the release of the old version %s has %s", ErrSignature, previous.Tag, before.Signatures[0].Name)
	case before.Bundle != nil:
		return fmt.Errorf("%w: the checksum file is not signed, and the release of the old version %s has %s", ErrSignature, previous.Tag, before.Bundle.Name)
	}
	return nil
}

// verifyKeys checks every OpenPGP signature of a checksum file and reports
// the key behind each.
func (r Resolver) verifyKeys(ctx context.Context, file []byte, signatures []github.Asset, keys Keyring) ([]KeySignature, error) {
	var verified []KeySignature
	for _, asset := range signatures {
		signature, err := r.Downloads.Fetch(ctx, asset.URL, maxBundleBytes)
		if err != nil {
			return nil, fmt.Errorf("download %s: %w", asset.Name, err)
		}
		fingerprint, err := r.OpenPGP.Verify(file, signature, keys)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", asset.Name, err)
		}
		verified = append(verified, KeySignature{Asset: asset, Fingerprint: fingerprint})
	}
	return verified, nil
}

func (r Resolver) release(ctx context.Context, credentialRepository string, download Download, releases map[Download]github.Release) (github.Release, error) {
	key := Download{Repository: download.Repository, Tag: download.Tag}
	if release, known := releases[key]; known {
		return release, nil
	}
	release, err := r.Releases.Release(ctx, credentialRepository, download.Repository, download.Tag)
	if errors.Is(err, github.ErrNotFound) {
		return github.Release{}, judgementError{cause: err}
	}
	if err != nil {
		return github.Release{}, err
	}
	if release.Draft || release.Tag != download.Tag {
		return github.Release{}, refuse("%s has no published release %s", download.Repository, download.Tag)
	}
	releases[key] = release
	return release, nil
}

func (r Resolver) verify(ctx context.Context, credentialRepository string, download Download, file []byte, bundle github.Asset) (*Signer, error) {
	signature, err := r.Downloads.Fetch(ctx, bundle.URL, maxBundleBytes)
	if err != nil {
		return nil, fmt.Errorf("download %s: %w", bundle.Name, err)
	}
	branch, err := r.Releases.DefaultBranch(ctx, credentialRepository, download.Repository)
	if err != nil {
		return nil, err
	}
	signer, err := r.Signatures.Verify(file, signature, download.Repository, download.Tag, branch)
	if err != nil {
		return nil, err
	}
	return &signer, nil
}

func findAsset(assets []github.Asset, name string) (github.Asset, bool) {
	for _, asset := range assets {
		if asset.Name == name {
			return asset, true
		}
	}
	return github.Asset{}, false
}

// HTTPDownloads fetches files with a client that must refuse private addresses.
type HTTPDownloads struct {
	Client *http.Client
}

// Fetch returns a file of at most limit bytes.
func (d HTTPDownloads) Fetch(ctx context.Context, address string, limit int64) ([]byte, error) {
	var content []byte
	err := d.read(ctx, address, func(body io.Reader) error {
		var err error
		content, err = readAtMost(body, limit)
		return err
	})
	return content, err
}

// Digest returns the SHA-256 of a file of at most limit bytes, in hex.
func (d HTTPDownloads) Digest(ctx context.Context, address string, limit int64) (string, error) {
	hash := sha256.New()
	err := d.read(ctx, address, func(body io.Reader) error {
		copied, err := io.Copy(hash, io.LimitReader(body, limit+1))
		if err == nil && copied > limit {
			err = fmt.Errorf("larger than %d bytes", limit)
		}
		return err
	})
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func (d HTTPDownloads) read(ctx context.Context, address string, consume func(io.Reader) error) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, http.NoBody)
	if err != nil {
		return err
	}
	response, err := d.Client.Do(request)
	if err != nil {
		return err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return &DownloadStatusError{Status: response.StatusCode}
	}
	return consume(response.Body)
}

func readAtMost(body io.Reader, limit int64) ([]byte, error) {
	content, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(content)) > limit {
		return nil, fmt.Errorf("larger than %d bytes", limit)
	}
	return content, nil
}
