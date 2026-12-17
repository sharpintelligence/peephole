// Package imagescan compares the vulnerabilities of two container images. The
// images are read by a separate worker, which asks peephole for work over
// HTTP and holds nothing but a scan token.
package imagescan

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/sharpintelligence/peephole/internal/advisory"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/rootfs"
)

const (
	maxFindings      = 10_000
	maxAliases       = 500
	maxNameLength    = 500
	maxPackages      = 20_000
	maxImages        = 8
	maxPrograms      = 50_000
	maxSettings      = 2000
	maxSettingDepth  = 4
	maxFiles         = 2000
	maxAddressLength = 2000
	maxScannerLength = 100
	clockTolerance   = 10 * time.Minute
	webScheme        = "https"
)

// Platforms that can be scanned.
var Platforms = []string{"linux/amd64", "linux/arm64"}

// ErrInvalid means that a result does not follow the contract.
var ErrInvalid = errors.New("invalid scan result")

var (
	digestPattern     = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	platformPattern   = regexp.MustCompile(`^(linux/(?:amd64|arm64))(?:/v\d(?:\.\d)?)?$`)
	identifierPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:._-]{0,99}$`)
	packagePattern    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]*:.`)
	fixStates         = []facts.FixState{facts.FixAvailable, facts.NoFix, facts.WillNotFix, facts.FixUnknown}
	severities        = []facts.Severity{facts.Critical, facts.High, facts.Moderate, facts.Low, facts.Unrated}
)

// Failure says why an image was not scanned. It is one of a fixed set, so
// that a worker cannot put its own text in front of people.
type Failure string

// Failures a worker can report.
const (
	PullFailed        Failure = "pull-failed"
	TimedOut          Failure = "timed-out"
	TooLarge          Failure = "too-large"
	UnknownFormat     Failure = "unknown-format"
	NoPackages        Failure = "no-packages"
	ExpiredSystem     Failure = "expired-system"
	UnsupportedSystem Failure = "unsupported-system"
	PlatformsDiffer   Failure = "platforms-differ"
	DatabaseOutdated  Failure = "database-outdated"
	ScannerFailed     Failure = "scanner-failed"
	ResultNotAccepted Failure = "result-not-accepted"
)

// finalFailures do not end by themselves.
var finalFailures = []Failure{NoPackages, UnsupportedSystem, ExpiredSystem}

var failureTexts = map[Failure]string{
	PullFailed:        "the image could not be pulled",
	TimedOut:          "the image scan took too long",
	TooLarge:          "the image is too large to scan",
	UnknownFormat:     "the image is in a format that cannot be read, or it is unclear which image would run",
	NoPackages:        "the scanner finds no package in the old or the new image, so there is nothing to compare; this does not end by itself",
	UnsupportedSystem: "there is no vulnerability data for the distribution in the new image; this does not end by itself",
	ExpiredSystem:     "the distribution in the new image is out of support, so its vulnerability data is incomplete; this does not end by itself",
	PlatformsDiffer:   "the old and the new image are not available for the same platforms",
	DatabaseOutdated:  "the vulnerability database is too old",
	ScannerFailed:     "the scanner failed",
	ResultNotAccepted: "the scan result was not accepted",
}

// Target is a pair of images to compare, named by their exact digests.
type Target struct {
	Image     string   `json:"image"`
	OldDigest string   `json:"old_digest"`
	NewDigest string   `json:"new_digest"`
	Platforms []string `json:"platforms"`
}

// Job asks a worker to scan a target. The result must repeat ID, Claim and
// Target, and must arrive before ExpiresAt. A vulnerability database built
// before DatabaseNotBefore must not be used.
type Job struct {
	ID    int64  `json:"id"`
	Claim string `json:"claim"`
	Target
	DatabaseNotBefore time.Time `json:"database_not_before"`
	ExpiresAt         time.Time `json:"expires_at"`
}

// Result answers a Job: either Failure, or what was found.
type Result struct {
	ID    int64  `json:"id"`
	Claim string `json:"claim"`
	Target
	Failure Failure `json:"failure,omitempty"`
	*Report
}

// Report is what a scanner found, with one database, in the old and the new
// image for each platform they offer. NotOffered names the platforms asked
// for that neither image has.
type Report struct {
	Scanner         string           `json:"scanner"`
	DatabaseBuiltAt time.Time        `json:"database_built_at"`
	Images          []advisory.Image `json:"images"`
	NotOffered      []string         `json:"not_offered,omitempty"`
}

func (r Result) validate(now time.Time) error {
	if r.ID <= 0 || r.Claim == "" {
		return fmt.Errorf("%w: it names no job", ErrInvalid)
	}
	if (r.Failure == "") == (r.Report == nil) {
		return fmt.Errorf("%w: it needs either a failure or a report", ErrInvalid)
	}
	if r.Report == nil {
		if _, known := failureTexts[r.Failure]; !known {
			return fmt.Errorf("%w: unknown failure", ErrInvalid)
		}
		return nil
	}
	return r.Validate(now, r.Platforms)
}

// Validate refuses a report that does not follow the contract for a target on
// these platforms.
func (r *Report) Validate(now time.Time, platforms []string) error {
	switch {
	case !printable(r.Scanner, maxScannerLength):
		return fmt.Errorf("%w: scanner", ErrInvalid)
	case r.DatabaseBuiltAt.IsZero() || r.DatabaseBuiltAt.After(now.Add(clockTolerance)):
		return fmt.Errorf("%w: database_built_at", ErrInvalid)
	case len(r.Images) == 0 || len(r.Images) > maxImages:
		return fmt.Errorf("%w: %d images", ErrInvalid, len(r.Images))
	}
	if !r.covers(platforms) {
		return fmt.Errorf("%w: each platform must be scanned or not offered", ErrInvalid)
	}
	seen := map[string]bool{}
	for _, image := range r.Images {
		match := platformPattern.FindStringSubmatch(image.Platform)
		if match == nil || !slices.Contains(platforms, match[1]) || seen[image.Platform] {
			return fmt.Errorf("%w: platform", ErrInvalid)
		}
		seen[image.Platform] = true
		for _, contents := range []advisory.Contents{image.Old, image.New} {
			if err := validateContents(contents); err != nil {
				return err
			}
		}
		if image.New.SystemUnsupported {
			return fmt.Errorf("%w: the new image has no vulnerability data", ErrInvalid)
		}
		if image.Programs != nil && !validPrograms(*image.Programs) {
			return fmt.Errorf("%w: programs", ErrInvalid)
		}
		if image.Files != nil && !validFiles(*image.Files) {
			return fmt.Errorf("%w: files", ErrInvalid)
		}
	}
	return nil
}

func (r *Report) covers(platforms []string) bool {
	if slices.ContainsFunc(r.NotOffered, func(missing string) bool { return !slices.Contains(platforms, missing) }) {
		return false
	}
	return !slices.ContainsFunc(platforms, func(wanted string) bool { return scans(r.Images, wanted) == slices.Contains(r.NotOffered, wanted) })
}

// scans reports whether the images include a platform in any variant.
func scans(images []advisory.Image, wanted string) bool {
	return slices.ContainsFunc(images, func(image advisory.Image) bool {
		return image.Platform == wanted || strings.HasPrefix(image.Platform, wanted+"/")
	})
}

func validPrograms(programs advisory.Programs) bool {
	return len(programs.Gone) <= maxPrograms && optional(programs.MissingAtStart) &&
		!slices.ContainsFunc(programs.Gone, func(program string) bool { return !printable(program, maxNameLength) })
}

func validFiles(files advisory.ChangedFiles) bool {
	return len(files.Changed) <= maxFiles && files.Total >= len(files.Changed) && files.Replaced >= 0 && len(files.Kept) <= maxPackages &&
		!slices.ContainsFunc(files.Kept, func(name string) bool { return !printable(name, maxNameLength) }) &&
		!slices.ContainsFunc(files.Changed, func(change rootfs.FileChange) bool {
			return !printable(change.Path, maxNameLength) || !slices.Contains(rootfs.ChangeKinds, change.How)
		})
}

func validateContents(contents advisory.Contents) error {
	if len(contents.Packages) == 0 || len(contents.Packages) > maxPackages || contents.Findings == nil || len(contents.Findings) > maxFindings {
		return fmt.Errorf("%w: %d packages and %d findings", ErrInvalid, len(contents.Packages), len(contents.Findings))
	}
	if !optional(contents.System) {
		return fmt.Errorf("%w: distribution", ErrInvalid)
	}
	if len(contents.Settings) > maxSettings {
		return fmt.Errorf("%w: %d settings", ErrInvalid, len(contents.Settings))
	}
	for _, setting := range contents.Settings {
		if !validPath(setting.Path) || !printable(setting.Value, maxNameLength) {
			return fmt.Errorf("%w: setting", ErrInvalid)
		}
	}
	listed := map[string]bool{}
	for index, entry := range contents.Packages {
		if !packagePattern.MatchString(entry.Name) || !printable(entry.Name, maxNameLength) || !optional(entry.Version) || !optional(entry.Origin) {
			return fmt.Errorf("%w: package %d", ErrInvalid, index+1)
		}
		listed[entry.Name] = true
	}
	for index, finding := range contents.Findings {
		if !validFinding(finding) || !listed[finding.Package] {
			return fmt.Errorf("%w: finding %d", ErrInvalid, index+1)
		}
	}
	return nil
}

func validPath(path []string) bool {
	return len(path) > 0 && len(path) <= maxSettingDepth && !slices.ContainsFunc(path, func(name string) bool { return !optional(name) })
}

func optional(text string) bool {
	return text == "" || printable(text, maxNameLength)
}

func validFinding(finding advisory.Finding) bool {
	return identifierPattern.MatchString(finding.ID) && len(finding.Aliases) <= maxAliases &&
		!slices.ContainsFunc(finding.Aliases, func(alias string) bool { return !identifierPattern.MatchString(alias) }) &&
		slices.Contains(severities, finding.Severity) && slices.Contains(fixStates, finding.Fix) &&
		(finding.URL == "" || validAddress(finding.URL))
}

func validAddress(address string) bool {
	parsed, err := url.Parse(address)
	return err == nil && parsed.Scheme == webScheme && parsed.Host != "" && parsed.User == nil && printable(address, maxAddressLength)
}

func printable(text string, limit int) bool {
	return text != "" && len(text) <= limit && !strings.ContainsFunc(text, func(character rune) bool {
		return !unicode.IsPrint(character) || character == unicode.ReplacementChar
	})
}
