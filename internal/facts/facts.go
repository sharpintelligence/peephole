// Package facts holds what peephole established about one pull request at one
// commit. Everything here is data; no value is a judgement.
package facts

import (
	"time"

	"github.com/sharpintelligence/peephole/internal/version"
)

// Subject names the exact change a decision or verdict is about. A push or a
// new base branch makes a different subject.
type Subject struct {
	Repository string `json:"repository"`
	Number     int    `json:"number"`
	HeadSHA    string `json:"head_sha"`
	BaseBranch string `json:"base_branch"`
}

// Account is a GitHub account. ID never changes; Login can.
type Account struct {
	ID    int64  `json:"id"`
	Login string `json:"login"`
}

// Snapshot is everything known about a Subject when it was examined.
// CollectedAt is the time before the first of these facts was read.
// Description is the bot's own text: evidence for people, never a fact.
type Snapshot struct {
	Subject        Subject         `json:"subject"`
	CollectedAt    time.Time       `json:"collected_at"`
	Title          string          `json:"title"`
	Description    string          `json:"unverified_description,omitempty"`
	URL            string          `json:"url"`
	BaseSHA        string          `json:"base_sha"`
	DefaultBranch  string          `json:"default_branch"`
	HeadBranch     string          `json:"head_branch"`
	HeadRepository string          `json:"head_repository"`
	Open           bool            `json:"open"`
	Draft          bool            `json:"draft"`
	Mergeable      *bool           `json:"mergeable"`
	Author         Account         `json:"author"`
	Commits        []Commit        `json:"commits"`
	Pushes         []Push          `json:"pushes"`
	Files          []string        `json:"files"`
	SecretFiles    []string        `json:"secret_files,omitempty"`
	Unexpected     []Line          `json:"unexpected,omitempty"`
	TitleMismatch  string          `json:"title_mismatch,omitempty"`
	Updates        []Update        `json:"updates"`
	Checks         []Check         `json:"checks"`
	Advisories     *AdvisoryReport `json:"advisories,omitempty"`
	Incomplete     []string        `json:"incomplete,omitempty"`
}

// Commit is one commit on the branch, with the identity GitHub verified.
type Commit struct {
	SHA      string `json:"sha"`
	Verified bool   `json:"verified"`
	Origin   Origin `json:"origin"`
	Author   int64  `json:"author_id"`
}

// Origin says whose key signed a commit.
type Origin string

// Origins of a commit signature.
const (
	OriginForge   Origin = "github"
	OriginAccount Origin = "committer"
	OriginNone    Origin = "none"
)

// Push is one change to the branch and the account that authenticated it.
type Push struct {
	Actor  Account   `json:"actor"`
	Action string    `json:"action"`
	After  string    `json:"after"`
	At     time.Time `json:"at"`
}

// Line is a change that is not an image or chart pin.
type Line struct {
	Path string `json:"path"`
	Text string `json:"text"`
}

// CheckState is the normalised state of a check.
type CheckState string

// States of a check. Skipped is finished and not failed, but never satisfies a required check.
const (
	CheckPassed  CheckState = "passed"
	CheckSkipped CheckState = "skipped"
	CheckPending CheckState = "pending"
	CheckFailed  CheckState = "failed"
)

// Check is a check run, commit status or workflow run. AppID is 0 when GitHub
// does not say which application reported it.
type Check struct {
	Name  string     `json:"name"`
	AppID int64      `json:"app_id,omitempty"`
	State CheckState `json:"state"`
	URL   string     `json:"url,omitempty"`
}

// Datasource names where a package is published.
type Datasource string

// Datasources. Only images and charts are read from a change. The others
// name the ecosystems of packages inside an image, for advisories.
const (
	Container    Datasource = "docker"
	GitHub       Datasource = "github"
	Go           Datasource = "go"
	Helm         Datasource = "helm"
	NPM          Datasource = "npm"
	PyPI         Datasource = "pypi"
	Crates       Datasource = "crate"
	Unrecognised Datasource = "unknown"
)

// Update is one image or chart version the change moves to.
type Update struct {
	Datasource Datasource   `json:"datasource"`
	Package    string       `json:"package"`
	Registry   string       `json:"registry,omitempty"`
	OldVersion string       `json:"old_version,omitempty"`
	NewVersion string       `json:"new_version,omitempty"`
	OldDigest  string       `json:"old_digest,omitempty"`
	NewDigest  string       `json:"new_digest,omitempty"`
	Kind       version.Kind `json:"kind"`
	Files      []string     `json:"files"`
	Release    Release      `json:"release"`
}

// Availability says what the registry answered about a version.
type Availability string

// Availabilities of a release.
const (
	Available   Availability = "available"
	Missing     Availability = "missing"
	Unreachable Availability = "unreachable"
	Unsupported Availability = "unsupported"
)

// ContentState compares what the change pins with what the version published.
type ContentState string

// Results of the comparison. ContentMoved means that the registry now serves
// something else for the version, and that peephole itself saw it serve the
// pinned content before.
const (
	ContentMatches    ContentState = "matches"
	ContentMoved      ContentState = "moved"
	ContentDiffers    ContentState = "differs"
	ContentUnverified ContentState = "unverified"
)

// Release is what the registry says about the new version. PublishedAt is set
// only when the registry's own clock produced it; a date the publisher could
// have chosen is kept in ClaimedAt and never counts towards the soak.
// CheckedAt is when the registry was asked, and ServedDigest what it served
// for the version then. Gone says what can no longer be pulled of pinned
// content that the version no longer serves.
type Release struct {
	Availability Availability `json:"availability"`
	Source       string       `json:"source,omitempty"`
	PublishedAt  *time.Time   `json:"published_at,omitempty"`
	ClaimedAt    *time.Time   `json:"claimed_at,omitempty"`
	Sightings
	CheckedAt    time.Time    `json:"checked_at"`
	Withdrawn    string       `json:"withdrawn,omitempty"`
	SupersededBy string       `json:"superseded_by,omitempty"`
	Content      ContentState `json:"content"`
	ServedDigest string       `json:"served_digest,omitempty"`
	Gone         string       `json:"gone,omitempty"`
	Successor    Comparison   `json:"successor,omitzero"`
}

// Sightings is what peephole itself saw a registry serve for a version.
// FirstSeenAt and LastSeenAt are about the pinned content, and zero if it was
// never seen there. The others are set only for ContentMoved: MovedAt is when
// content that was new at the time was first seen in its place, and WentBack
// means that content from before it returned.
type Sightings struct {
	FirstSeenAt time.Time `json:"first_seen_at"`
	LastSeenAt  time.Time `json:"last_seen_at,omitzero"`
	MovedAt     time.Time `json:"moved_at,omitzero"`
	WentBack    bool      `json:"went_back,omitempty"`
}

// ComparisonState says how far a comparison got. It is empty if nothing is configured that compares.
type ComparisonState string

// States of a comparison.
const (
	ComparisonPending ComparisonState = "pending"
	ComparisonDone    ComparisonState = "done"
)

// Comparison holds the advisories that the content a version serves now fixes
// and the pinned content still has.
type Comparison struct {
	State ComparisonState `json:"state"`
	Fixed []Advisory      `json:"fixed,omitempty"`
}

// SoakStart is when the soak began: the later of the registry's publish date
// and the first time it was seen to serve this content. It keeps running
// when the version moves on to other content. It reports false until the
// content is confirmed, which only a registry that has it can do.
func (r Release) SoakStart() (start time.Time, started bool) {
	if r.FirstSeenAt.IsZero() || r.Content != ContentMatches && r.Content != ContentMoved {
		return time.Time{}, false
	}
	if r.PublishedAt != nil && r.PublishedAt.After(r.FirstSeenAt) {
		return *r.PublishedAt, true
	}
	return r.FirstSeenAt, true
}

// Severity of an advisory.
type Severity string

// Severities, as advisory databases name them.
const (
	Critical Severity = "critical"
	High     Severity = "high"
	Moderate Severity = "moderate"
	Low      Severity = "low"
)

// Advisory is one published vulnerability.
type Advisory struct {
	ID       string   `json:"id"`
	Severity Severity `json:"severity"`
	Package  string   `json:"package"`
	URL      string   `json:"url"`
}

// AdvisoryReport is the result of a finished scan. A nil report means nothing was scanned.
type AdvisoryReport struct {
	Scanner    string     `json:"scanner"`
	ScannedAt  time.Time  `json:"scanned_at"`
	Fixed      []Advisory `json:"fixed"`
	Introduced []Advisory `json:"introduced"`
}
