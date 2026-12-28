package pinfix

import (
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/github"
)

const (
	gitHubHost  = "github.com"
	releasePath = 5

	cosignSuffix      = ".sig"
	certificateSuffix = ".pem"
)

var (
	sha256Hex     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	checksumEntry = regexp.MustCompile(`^([0-9a-fA-F]{64})(?:\s+\*?(\S.*))?$`)

	combinedSuffixes  = []string{"checksums.txt", "sha256sums", "sha256sums.txt"}
	ownSuffixes       = []string{".sha256", ".sha256sum"}
	bundleSuffixes    = []string{".sigstore.json", ".sigstore"}
	openPGPSuffixes   = []string{cosignSuffix, ".asc", ".gpg"}
	otherSignatures   = []string{certificateSuffix, ".minisig"}
	signatureSuffixes = slices.Concat(openPGPSuffixes, otherSignatures, bundleSuffixes)

	hostName      = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z](?:[a-z0-9-]*[a-z0-9])?$`)
	hostedPath    = regexp.MustCompile(`^(?:/[A-Za-z0-9_+~-][A-Za-z0-9._+~-]*)+$`)
	plainVersion  = regexp.MustCompile(`^[A-Za-z0-9._+-]+$`)
	words         = regexp.MustCompile(`[0-9A-Za-z]+`)
	anyCaseSHA256 = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	anyAddress    = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://[^\s()<>"]*`)

	// ErrNoChecksums means that the release has no single checksum file for the download.
	ErrNoChecksums = errors.New("no checksum file")
	// ErrUnverifiable means that the checksum file is signed in a way peephole
	// cannot check, or with keys that the configuration does not list.
	ErrUnverifiable = errors.New("the checksum file has a signature peephole cannot verify")
	// ErrHostedSignature means that a download outside GitHub has a signature
	// peephole cannot check, or one without keys that the configuration lists.
	ErrHostedSignature = errors.New("the download outside GitHub has a signature peephole cannot verify")
	// ErrCombined means that a release of a project with a download host has a
	// checksum file for all its downloads.
	ErrCombined = errors.New("a checksum file for all downloads is not compared for a download outside GitHub")
	// ErrHost means that a configured download host cannot be used.
	ErrHost = errors.New("invalid download host")
	// ErrNotes means that release notes do not state one SHA-256 for a download.
	ErrNotes = errors.New("the release notes do not state the checksum")
)

// Download is a file attached to a GitHub release.
type Download struct {
	Repository string
	Tag        string
	Asset      string
}

// ParseDownload reads an address of the form
// https://github.com/<owner>/<name>/releases/download/<tag>/<file>. The tag can
// have slashes, plain or as %2F, because the name of a file has none.
func ParseDownload(address string) (Download, error) {
	parsed, err := url.Parse(address)
	if err != nil || parsed.Scheme != "https" || parsed.Host != gitHubHost || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return Download{}, refuse("%s is not a download from a GitHub release", address)
	}
	parts := strings.Split(parsed.EscapedPath(), "/")
	if len(parts) < releasePath+2 || parts[3] != "releases" || parts[4] != "download" || path.Clean(parsed.Path) != parsed.Path {
		return Download{}, refuse("%s is not a download from a GitHub release", address)
	}
	segments := make([]string, len(parts))
	for index, part := range parts {
		if segments[index], err = url.PathUnescape(part); err != nil {
			return Download{}, refuse("%s is not a download from a GitHub release", address)
		}
	}
	download := Download{Repository: segments[1] + "/" + segments[2], Tag: strings.Join(segments[releasePath:len(segments)-1], "/"), Asset: segments[len(segments)-1]}
	if !github.ValidRepository(download.Repository) || download.Tag == "" || download.Asset == "" {
		return Download{}, refuse("%s is not a download from a GitHub release", address)
	}
	return download, nil
}

// Beside are the signatures that a release holds beside one of its files: a
// Sigstore bundle, every file that is named like an OpenPGP signature, and
// whether there is a certificate, which cosign writes with a signature of its
// own.
type Beside struct {
	Bundle      *github.Asset
	Signatures  []github.Asset
	Certificate bool
}

// Signed reports whether there is a bundle or an OpenPGP signature.
func (b Beside) Signed() bool {
	return b.Bundle != nil || len(b.Signatures) > 0
}

func besideFile(assets []github.Asset, name string) Beside {
	var beside Beside
	for _, suffix := range openPGPSuffixes {
		if signature, found := findAsset(assets, name+suffix); found {
			beside.Signatures = append(beside.Signatures, signature)
		}
	}
	for _, suffix := range bundleSuffixes {
		if bundle, found := findAsset(assets, name+suffix); found {
			beside.Bundle = &bundle
			break
		}
	}
	_, beside.Certificate = findAsset(assets, name+certificateSuffix)
	return beside
}

// Sources are the files of a release that vouch for one download: its
// checksum file with what is beside it, and what is beside the download
// itself. Own says that the checksum file is for this download alone.
type Sources struct {
	Beside
	Checksums github.Asset
	Download  Beside
	Own       bool
}

// FindSources picks the checksum file for asset among the files of its release.
// A file for all downloads, such as checksums.txt, comes first; a file for
// this download alone counts only if there is none. More than one candidate
// is refused. Without a Sigstore bundle, so is a signature of a kind that is
// neither a bundle nor OpenPGP.
func FindSources(assets []github.Asset, asset string) (Sources, error) {
	chosen, own := checksumFiles(assets, asset)
	if len(chosen) != 1 {
		return Sources{}, fmt.Errorf("%w for %s: %d candidates", ErrNoChecksums, asset, len(chosen))
	}
	sources := Sources{Checksums: chosen[0], Own: own, Beside: besideFile(assets, chosen[0].Name), Download: besideFile(assets, asset)}
	if sources.Bundle != nil {
		return sources, nil
	}
	for _, suffix := range otherSignatures {
		if other, found := findAsset(assets, sources.Checksums.Name+suffix); found {
			return Sources{}, fmt.Errorf("%w: %s", ErrUnverifiable, other.Name)
		}
	}
	return sources, nil
}

// checksumFiles lists the files for all downloads of a release, or if there is
// none those for asset alone, which own says.
func checksumFiles(assets []github.Asset, asset string) (chosen []github.Asset, own bool) {
	var combined, single []github.Asset
	for _, candidate := range assets {
		lower := strings.ToLower(candidate.Name)
		switch {
		case hasSuffix(lower, combinedSuffixes):
			combined = append(combined, candidate)
		case hasSuffix(lower, ownSuffixes) && strings.EqualFold(strings.TrimSuffix(strings.TrimSuffix(candidate.Name, ".sha256sum"), ".sha256"), asset):
			single = append(single, candidate)
		}
	}
	if len(combined) > 0 {
		return combined, false
	}
	return single, true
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
			return "", refuse("the checksum file names %s twice with different sums", asset)
		}
		found = sum
	}
	if found == "" {
		return "", refuse("the checksum file has no sum for %s", asset)
	}
	return found, nil
}

// Host says which GitHub repository publishes its downloads on a host of its
// own, and how the tag of a release is written for a version: Tag names
// {version} and nothing else that varies.
type Host struct {
	Repository string `yaml:"repository"`
	Tag        string `yaml:"tag"`
}

// Validate refuses a host without a GitHub repository or without a tag that
// names {version} as its only variable.
func (h Host) Validate() error {
	switch {
	case !github.ValidRepository(h.Repository):
		return fmt.Errorf("%w: repository %q must be <owner>/<name>", ErrHost, h.Repository)
	case !strings.Contains(h.Tag, versionPlaceholder):
		return fmt.Errorf("%w: tag %q does not name {version}", ErrHost, h.Tag)
	case !plainVersion.MatchString(strings.ReplaceAll(h.Tag, versionPlaceholder, "0")):
		return fmt.Errorf("%w: tag %q must be {version} with letters, digits, dots, dashes, underscores and plus signs around it", ErrHost, h.Tag)
	}
	return nil
}

func (h Host) tagFor(version string) (string, error) {
	if !plainVersion.MatchString(version) {
		return "", refuse("version %q cannot name a release of %s", version, h.Repository)
	}
	return strings.ReplaceAll(h.Tag, versionPlaceholder, version), nil
}

// ValidHost reports whether name is a lowercase DNS name that a download
// outside GitHub may come from: no address in numbers, no port, no dot at the
// end, and not github.com, whose releases are read directly.
func ValidHost(name string) bool {
	return name != gitHubHost && hostName.MatchString(name)
}

// ParseHosted reads the address of a download outside GitHub,
// https://<host>/<path>/<file>, and returns its host and file name. Only the
// plainest form is read: no user, port, query, fragment or escape, and a path
// of letters, digits, dots, dashes, underscores, plus signs and tildes in
// which no segment begins with a dot.
func ParseHosted(address string) (host, file string, err error) {
	parsed, err := url.Parse(address)
	if err != nil || !ValidHost(parsed.Host) || !hostedPath.MatchString(parsed.Path) || address != "https://"+parsed.Host+parsed.Path {
		return "", "", refuse("%s is not a plain https address of a file", address)
	}
	return parsed.Host, parsed.Path[strings.LastIndex(parsed.Path, "/")+1:], nil
}

// NotesSum finds the SHA-256 that release notes state for a download. A line
// names the download when it holds the exact address between brackets, quotes
// or blanks. Such a line must be plain ASCII, name no other address than a
// checksum file of the download, and hold one SHA-256 in lowercase hex that
// stands apart from letters and digits; all such lines must hold the same.
// The address inside a longer address is passed over, and the address written
// in any other way is refused.
func NotesSum(body, address string) (string, error) {
	found := ""
	for line := range strings.SplitSeq(strings.NewReplacer("\r\n", lineBreak, "\r", lineBreak).Replace(body), lineBreak) {
		named, err := namesAddress(line, address)
		if err != nil {
			return "", err
		}
		if !named {
			continue
		}
		if err := onlyNames(line, address); err != nil {
			return "", err
		}
		sums := map[string]bool{}
		for _, word := range words.FindAllString(line, -1) {
			if anyCaseSHA256.MatchString(word) {
				sums[word] = true
			}
		}
		if len(sums) != 1 {
			return "", fmt.Errorf("%w: a line names %s with %d sums", ErrNotes, address, len(sums))
		}
		for sum := range sums {
			if !sha256Hex.MatchString(sum) || found != "" && found != sum {
				return "", fmt.Errorf("%w: the lines that name %s do not hold one sum in lowercase", ErrNotes, address)
			}
			found = sum
		}
	}
	if found == "" {
		return "", fmt.Errorf("%w: no line names %s", ErrNotes, address)
	}
	return found, nil
}

func namesAddress(line, address string) (bool, error) {
	const before, after = "(<\" \t", ")>\" \t"
	named := false
	for offset := 0; ; {
		index := strings.Index(line[offset:], address)
		if index < 0 {
			return named, nil
		}
		start := offset + index
		end := start + len(address)
		offset = start + 1
		if start > 0 && continuesAddress(line[start-1], "?#") || end < len(line) && continuesAddress(line[end], "") && (letterOrDigit(line[end]) || end+1 < len(line) && continuesAddress(line[end+1], "")) {
			continue
		}
		if (start > 0 && strings.IndexByte(before, line[start-1]) < 0) || (end < len(line) && strings.IndexByte(after, line[end]) < 0) {
			return false, fmt.Errorf("%w: a line holds %s in a form that is not compared", ErrNotes, address)
		}
		named = true
	}
}

func continuesAddress(char byte, more string) bool {
	return letterOrDigit(char) || strings.IndexByte("/._+~-%=&@"+more, char) >= 0
}

func letterOrDigit(char byte) bool {
	return char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9'
}

func onlyNames(line, address string) error {
	for index := range len(line) {
		if char := line[index]; char != '\t' && char < ' ' || char >= 0x7f {
			return fmt.Errorf("%w: a line that names %s holds a character that is not plain text", ErrNotes, address)
		}
	}
	for _, other := range anyAddress.FindAllString(line, -1) {
		if other != address && !slices.Contains(ownSuffixes, strings.TrimPrefix(other, address)) {
			return fmt.Errorf("%w: a line names %s together with another address", ErrNotes, address)
		}
	}
	return nil
}
