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
)

const (
	maxFindings      = 10_000
	maxAliases       = 500
	maxNameLength    = 200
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
	identifierPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:._-]{0,99}$`)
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
	UnsupportedSystem Failure = "unsupported-system"
	PlatformsDiffer   Failure = "platforms-differ"
	DatabaseOutdated  Failure = "database-outdated"
	ScannerFailed     Failure = "scanner-failed"
	ResultNotAccepted Failure = "result-not-accepted"
)

var failureTexts = map[Failure]string{
	PullFailed:        "the image could not be pulled",
	TimedOut:          "the image scan took too long",
	TooLarge:          "the image is too large to scan",
	UnknownFormat:     "the content of the image is not in a format the scanner knows",
	UnsupportedSystem: "the scanner has no vulnerability data for the operating system in the image",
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

// Report is what a scanner found in both images, with the same database.
type Report struct {
	Scanner         string             `json:"scanner"`
	DatabaseBuiltAt time.Time          `json:"database_built_at"`
	Old             []advisory.Finding `json:"old"`
	New             []advisory.Finding `json:"new"`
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
	return r.Report.validate(now)
}

func (r *Report) validate(now time.Time) error {
	switch {
	case !printable(r.Scanner, maxScannerLength):
		return fmt.Errorf("%w: scanner", ErrInvalid)
	case r.DatabaseBuiltAt.IsZero() || r.DatabaseBuiltAt.After(now.Add(clockTolerance)):
		return fmt.Errorf("%w: database_built_at", ErrInvalid)
	case r.Old == nil || r.New == nil:
		return fmt.Errorf("%w: both images need a list of findings", ErrInvalid)
	}
	for _, findings := range [][]advisory.Finding{r.Old, r.New} {
		if len(findings) > maxFindings {
			return fmt.Errorf("%w: more than %d findings", ErrInvalid, maxFindings)
		}
		for index, finding := range findings {
			if !validFinding(finding) {
				return fmt.Errorf("%w: finding %d", ErrInvalid, index+1)
			}
		}
	}
	return nil
}

func validFinding(finding advisory.Finding) bool {
	return identifierPattern.MatchString(finding.ID) && len(finding.Aliases) <= maxAliases &&
		!slices.ContainsFunc(finding.Aliases, func(alias string) bool { return !identifierPattern.MatchString(alias) }) &&
		slices.Contains(severities, finding.Severity) && printable(finding.Package, maxNameLength) &&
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
