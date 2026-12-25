package pinfix

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/sharpintelligence/peephole/internal/github"
)

const (
	maxChecksumFileBytes = 1 << 20
	maxBundleBytes       = 1 << 20
	maxArtifactBytes     = 2 << 30
	digestPrefix         = "sha256:"
)

// ErrMismatch means that two sources disagree about the SHA-256 of a download.
var ErrMismatch = errors.New("the sources disagree about the checksum")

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

// Resolver works out the checksums that belong to the new version.
type Resolver struct {
	Releases   Releases
	Downloads  Downloads
	Signatures Signatures
}

// Evidence is where the new SHA-256 of one pin comes from. Signer is nil if
// the project does not sign its checksum file. GitHubDigest says whether
// GitHub's own digest of the file was compared as well.
type Evidence struct {
	Pin          Pin
	Download     Download
	New          string
	Checksums    github.Asset
	Signer       *Signer
	GitHubDigest bool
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
// has one, and in the SHA-256 of the downloaded file itself. A signed checksum
// file must verify, and the pinned sum must be the old release's for the old
// download. credentialRepository is the watched repository whose
// credential reads the release.
func (r Resolver) Resolve(ctx context.Context, credentialRepository string, stale Stale) (Resolution, error) {
	resolution := Resolution{Stale: stale}
	releases := map[Download]github.Release{}
	for _, pin := range stale.Pins {
		evidence, err := r.resolvePin(ctx, credentialRepository, pin, releases)
		if err != nil {
			return Resolution{}, fmt.Errorf("%s line %d: %w", stale.Path, pin.Line, err)
		}
		resolution.Evidence = append(resolution.Evidence, evidence)
	}
	return resolution, nil
}

func (r Resolver) resolvePin(ctx context.Context, credentialRepository string, pin Pin, releases map[Download]github.Release) (Evidence, error) {
	download, err := ParseDownload(pin.URL)
	if err != nil {
		return Evidence{}, err
	}
	previous, err := ParseDownload(pin.Previous)
	if err != nil {
		return Evidence{}, err
	}
	if !strings.EqualFold(previous.Repository, download.Repository) {
		return Evidence{}, fmt.Errorf("the download moved from %s to %s", previous.Repository, download.Repository)
	}
	if err := r.oldSumBelongs(ctx, credentialRepository, pin.Sum, previous, releases); err != nil {
		return Evidence{}, err
	}
	release, err := r.release(ctx, credentialRepository, download, releases)
	if err != nil {
		return Evidence{}, err
	}
	asset, found := findAsset(release.Assets, download.Asset)
	if !found {
		return Evidence{}, fmt.Errorf("release %s of %s has no file %s", download.Tag, download.Repository, download.Asset)
	}
	sources, err := FindSources(release.Assets, download.Asset)
	if err != nil {
		return Evidence{}, err
	}
	file, err := r.Downloads.Fetch(ctx, sources.Checksums.URL, maxChecksumFileBytes)
	if err != nil {
		return Evidence{}, fmt.Errorf("download %s: %w", sources.Checksums.Name, err)
	}
	evidence := Evidence{Pin: pin, Download: download, Checksums: sources.Checksums}
	if sources.Bundle != nil {
		if evidence.Signer, err = r.verify(ctx, credentialRepository, download, file, *sources.Bundle); err != nil {
			return Evidence{}, err
		}
	} else if err := r.unsignedBefore(ctx, credentialRepository, previous, releases); err != nil {
		return Evidence{}, err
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
		return fmt.Errorf("release %s of %s has no file %s", previous.Tag, previous.Repository, previous.Asset)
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

// unsignedBefore refuses an unsigned checksum file if the release of the old
// version signed its own, so that removing a bundle cannot pass for a project
// that never signs.
func (r Resolver) unsignedBefore(ctx context.Context, credentialRepository string, previous Download, releases map[Download]github.Release) error {
	release, err := r.release(ctx, credentialRepository, previous, releases)
	if err != nil {
		return fmt.Errorf("the checksum file is not signed, and the release of the old version cannot be compared: %w", err)
	}
	if before, err := FindSources(release.Assets, previous.Asset); err != nil || before.Bundle != nil {
		return fmt.Errorf("%w: the checksum file is not signed, and the release of the old version %s is signed or has no single checksum file", ErrSignature, previous.Tag)
	}
	return nil
}

func (r Resolver) release(ctx context.Context, credentialRepository string, download Download, releases map[Download]github.Release) (github.Release, error) {
	key := Download{Repository: download.Repository, Tag: download.Tag}
	if release, known := releases[key]; known {
		return release, nil
	}
	release, err := r.Releases.Release(ctx, credentialRepository, download.Repository, download.Tag)
	if err != nil {
		return github.Release{}, err
	}
	if release.Draft || release.Tag != download.Tag {
		return github.Release{}, fmt.Errorf("%s has no published release %s", download.Repository, download.Tag)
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
