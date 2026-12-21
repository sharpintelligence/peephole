package pinfix

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/sharpintelligence/peephole/internal/github"
)

const (
	gitHubHost    = "github.com"
	downloadParts = 7
)

var (
	sha256Hex     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	checksumEntry = regexp.MustCompile(`^([0-9a-fA-F]{64})(?:\s+\*?(\S.*))?$`)

	combinedSuffixes = []string{"checksums.txt", "sha256sums", "sha256sums.txt"}
	ownSuffixes      = []string{".sha256", ".sha256sum"}
	bundleSuffixes   = []string{".sigstore.json", ".sigstore"}
	unverifiable     = []string{".sig", ".asc", ".gpg", ".pem", ".minisig"}

	// ErrNoChecksums means that the release has no single checksum file for the download.
	ErrNoChecksums = errors.New("no checksum file")
	// ErrUnverifiable means that the checksum file is signed in a way peephole cannot check.
	ErrUnverifiable = errors.New("the checksum file has a signature peephole cannot verify")
)

// Download is a file attached to a GitHub release.
type Download struct {
	Repository string
	Tag        string
	Asset      string
}

// ParseDownload reads an address of the form
// https://github.com/<owner>/<name>/releases/download/<tag>/<file>.
func ParseDownload(address string) (Download, error) {
	parsed, err := url.Parse(address)
	if err != nil || parsed.Scheme != "https" || parsed.Host != gitHubHost || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return Download{}, fmt.Errorf("%s is not a download from a GitHub release", address)
	}
	parts := strings.Split(parsed.EscapedPath(), "/")
	if len(parts) != downloadParts || parts[3] != "releases" || parts[4] != "download" {
		return Download{}, fmt.Errorf("%s is not a download from a GitHub release", address)
	}
	segments := make([]string, len(parts))
	for index, part := range parts {
		if segments[index], err = url.PathUnescape(part); err != nil {
			return Download{}, fmt.Errorf("%s is not a download from a GitHub release", address)
		}
	}
	download := Download{Repository: segments[1] + "/" + segments[2], Tag: segments[5], Asset: segments[6]}
	if !github.ValidRepository(download.Repository) || download.Tag == "" || download.Asset == "" {
		return Download{}, fmt.Errorf("%s is not a download from a GitHub release", address)
	}
	return download, nil
}

// Sources are the files of a release that vouch for one download: its
// checksum file and, if the project signs it, a Sigstore bundle for that file.
// Own says that the checksum file is for this download alone.
type Sources struct {
	Checksums github.Asset
	Bundle    *github.Asset
	Own       bool
}

// FindSources picks the checksum file for asset among the files of its release.
// A file for all downloads, such as checksums.txt, comes first; a file for
// this download alone counts only if there is none. More than one candidate
// is refused, and so is a signature that is not a Sigstore bundle.
func FindSources(assets []github.Asset, asset string) (Sources, error) {
	var combined, own []github.Asset
	byName := map[string]github.Asset{}
	for _, candidate := range assets {
		byName[candidate.Name] = candidate
		lower := strings.ToLower(candidate.Name)
		switch {
		case hasSuffix(lower, combinedSuffixes):
			combined = append(combined, candidate)
		case hasSuffix(lower, ownSuffixes) && strings.EqualFold(strings.TrimSuffix(strings.TrimSuffix(candidate.Name, ".sha256sum"), ".sha256"), asset):
			own = append(own, candidate)
		}
	}
	chosen := combined
	if len(chosen) == 0 {
		chosen = own
	}
	if len(chosen) != 1 {
		return Sources{}, fmt.Errorf("%w for %s: %d candidates", ErrNoChecksums, asset, len(chosen))
	}
	sources := Sources{Checksums: chosen[0], Own: len(combined) == 0}
	for _, suffix := range bundleSuffixes {
		if bundle, found := byName[sources.Checksums.Name+suffix]; found {
			sources.Bundle = &bundle
			return sources, nil
		}
	}
	for _, suffix := range unverifiable {
		if _, found := byName[sources.Checksums.Name+suffix]; found {
			return Sources{}, fmt.Errorf("%w: %s%s", ErrUnverifiable, sources.Checksums.Name, suffix)
		}
	}
	return sources, nil
}

func hasSuffix(name string, suffixes []string) bool {
	for _, suffix := range suffixes {
		if strings.HasSuffix(name, suffix) {
			return true
		}
	}
	return false
}

// SumFor finds the SHA-256 of asset in a checksum file. A file for one
// download may hold only the sum. Two different sums for the same name are
// refused.
func SumFor(file []byte, asset string, own bool) (string, error) {
	found := ""
	for line := range strings.SplitSeq(string(file), lineBreak) {
		match := checksumEntry.FindStringSubmatch(strings.TrimSpace(line))
		if match == nil {
			continue
		}
		name := strings.TrimPrefix(match[2], "./")
		if name != asset && (!own || name != "") {
			continue
		}
		sum := strings.ToLower(match[1])
		if found != "" && found != sum {
			return "", fmt.Errorf("the checksum file names %s twice with different sums", asset)
		}
		found = sum
	}
	if found == "" {
		return "", fmt.Errorf("the checksum file has no sum for %s", asset)
	}
	return found, nil
}
