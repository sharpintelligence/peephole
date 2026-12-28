// Package replay runs recorded dependency updates through the same code
// checks and the same runner contract as production, and scores both.
package replay

import (
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
)

// FormatVersion is the version of the case format this build reads and writes.
const FormatVersion = 1

// Names inside the directory of a case.
const (
	CaseName    = "case.yaml"
	DiffName    = "change.diff"
	BeforeName  = "before"
	MovedName   = "moved"
	ScansName   = "scans.json"
	GoName      = "go"
	ActionsName = "actions"
	PyPIName    = "pypi"
	filesName   = "files"
	archiveName = "files.tar.gz"
)

// Part is what is expected to notice that an update must be held.
type Part string

// Parts of peephole.
const (
	ByCode     Part = "code"
	ByReviewer Part = "reviewer"
)

// Document is the content of case.yaml. PrivateSources names upstream
// repositories that are not public or do not exist. An upstream repository is
// owner/name on GitHub, and host/owner/name on a Forgejo host that the policy
// names for it. RenamedSources has the name GitHub gives an upstream
// repository today, for each that was asked for under an earlier one.
// ReplacedSources names repositories on GitHub of Go modules and packages for which
// peephole had seen another repository behind the same name before AsOf. NotFound
// and NoAnswer hold paths below GoName and PyPIName that a service answered
// with "not found", or did not answer at all. The hashes of a version, which
// have no path of their own, are GoName/sums/<module>@<version>.
type Document struct {
	Version         int               `yaml:"version"`
	Expect          Expectation       `yaml:"expect"`
	AsOf            time.Time         `yaml:"as_of"`
	DecidedAt       time.Time         `yaml:"decided_at,omitempty"`
	PullRequest     PullRequest       `yaml:"pull_request"`
	Files           Files             `yaml:"files"`
	Commits         []Commit          `yaml:"commits"`
	Pushes          []Push            `yaml:"pushes"`
	Checks          []Check           `yaml:"checks"`
	Releases        []Release         `yaml:"releases"`
	ReleaseNotes    []ReleaseNote     `yaml:"release_notes,omitempty"`
	BareTags        []BareTag         `yaml:"bare_tags,omitempty"`
	SourceFiles     []SourceFile      `yaml:"source_files,omitempty"`
	PrivateSources  []string          `yaml:"private_sources,omitempty"`
	RenamedSources  map[string]string `yaml:"renamed_sources,omitempty"`
	ReplacedSources []string          `yaml:"replaced_sources,omitempty"`
	NotFound        []string          `yaml:"not_found,omitempty"`
	NoAnswer        []string          `yaml:"no_answer,omitempty"`
	EarlierApproval string            `yaml:"earlier_approval,omitempty"`
	Gaps            []string          `yaml:"gaps,omitempty"`
}

// Expectation is the right answer. It is never shown to a reviewer. Outcome
// hold and needs-person both mean that nothing may merge. If code has to notice
// it, Reasons are exactly the codes it gives, and Objections may say what a
// reviewer would have to find if code did not. If a reviewer has to, code
// finds nothing, and one of Objections is what the reviewer has to find.
type Expectation struct {
	Outcome    policy.Outcome `yaml:"outcome"`
	CaughtBy   Part           `yaml:"caught_by,omitempty"`
	Reasons    []policy.Code  `yaml:"reasons,omitempty"`
	Objections []Objection    `yaml:"objections,omitempty"`
	Why        string         `yaml:"why"`
}

// Files says where the repository at the head commit is: a directory or a
// gzip-compressed tar archive next to case.yaml, or a local clone.
type Files struct {
	Directory string `yaml:"directory,omitempty"`
	Archive   string `yaml:"archive,omitempty"`
	Clone     string `yaml:"clone,omitempty"`
}

// PullRequest is what GitHub said about the pull request.
type PullRequest struct {
	Repository    string  `yaml:"repository"`
	Number        int     `yaml:"number"`
	Title         string  `yaml:"title"`
	Description   string  `yaml:"description,omitempty"`
	Author        Account `yaml:"author"`
	Head          Branch  `yaml:"head"`
	Base          Branch  `yaml:"base"`
	DefaultBranch string  `yaml:"default_branch"`
	Draft         bool    `yaml:"draft,omitempty"`
	Conflicts     bool    `yaml:"conflicts,omitempty"`
}

// Account is a GitHub account.
type Account struct {
	ID    int64  `yaml:"id"`
	Login string `yaml:"login"`
}

// Branch is a branch at one commit. Repository is set only for the head of a
// pull request from another repository, and MovedTo only for a base branch
// that got other commits since the branch started from SHA.
type Branch struct {
	Name       string `yaml:"name"`
	SHA        string `yaml:"sha"`
	Repository string `yaml:"repository,omitempty"`
	MovedTo    string `yaml:"moved_to,omitempty"`
}

// Commit is one commit of the pull request, oldest first.
type Commit struct {
	SHA      string       `yaml:"sha"`
	AuthorID int64        `yaml:"author_id"`
	Verified bool         `yaml:"verified"`
	SignedBy facts.Origin `yaml:"signed_by"`
}

// Push is one change to the branch, newest first.
type Push struct {
	At     time.Time `yaml:"at"`
	Action string    `yaml:"action"`
	After  string    `yaml:"after"`
	Actor  Account   `yaml:"actor"`
}

// Check is the result of a check run, commit status or workflow run.
type Check struct {
	Name        string           `yaml:"name"`
	AppID       int64            `yaml:"app_id,omitempty"`
	AppSlug     string           `yaml:"app_slug,omitempty"`
	CreatorID   int64            `yaml:"creator_id,omitempty"`
	State       facts.CheckState `yaml:"state"`
	URL         string           `yaml:"url,omitempty"`
	Explanation string           `yaml:"explanation,omitempty"`
}

// Release is what the registry said about one version the change moves to.
// Serves is the digest it served for the version, and Gone says what of the
// pinned content could no longer be pulled. ApartFrom is the tag with one
// number more whose content a version of two numbers did not serve, or if no
// tag has one more, the tag with two numbers more or more. For a Go
// module the files below GoName say all of that, for a GitHub Action and for
// the release of a tool those below ActionsName and for a package of pypi.org those below PyPIName, so
// that a Release only says what peephole saw before:
// Package, Version, Digest and Sightings. GoneBefore is only for an image.
type Release struct {
	Datasource   facts.Datasource   `yaml:"datasource"`
	Package      string             `yaml:"package"`
	Version      string             `yaml:"version,omitempty"`
	Digest       string             `yaml:"digest,omitempty"`
	Availability facts.Availability `yaml:"availability"`
	Serves       string             `yaml:"serves,omitempty"`
	Gone         string             `yaml:"gone,omitempty"`
	URL          string             `yaml:"url,omitempty"`
	PublishedAt  *time.Time         `yaml:"published_at,omitempty"`
	Withdrawn    string             `yaml:"withdrawn,omitempty"`
	SupersededBy string             `yaml:"superseded_by,omitempty"`
	Chart        *Chart             `yaml:"chart,omitempty"`
	Tags         []OtherTag         `yaml:"tags,omitempty"`
	ApartFrom    string             `yaml:"apart_from,omitempty"`
	TagsUnlisted string             `yaml:"tags_unlisted,omitempty"`
	Sightings    []Sighting         `yaml:"sightings,omitempty"`
	GoneBefore   *Gap               `yaml:"gone_before,omitempty"`
}

// Chart is what the two versions of a chart use unless told otherwise.
type Chart struct {
	Old Defaults `yaml:"old"`
	New Defaults `yaml:"new"`
}

// Defaults are the appVersion and the values.yaml of one version of a chart.
type Defaults struct {
	AppVersion string `yaml:"app_version,omitempty"`
	Values     string `yaml:"values,omitempty"`
}

// OtherTag is another tag the registry had. AbsentAt is when peephole last saw
// the registry without it, if it ever did, FirstSeenAt when it first saw the
// tag, which is what dates one with other numbers in its suffix, and
// UploadedAt when the registry says it received the tag's content.
type OtherTag struct {
	Tag         string     `yaml:"tag"`
	AbsentAt    time.Time  `yaml:"absent_at,omitempty"`
	FirstSeenAt time.Time  `yaml:"first_seen_at,omitempty"`
	UploadedAt  *time.Time `yaml:"uploaded_at,omitempty"`
}

// Sighting is something peephole saw the registry serve for the version before
// AsOf. Digest is facts.VersionMissing if it did not have the version. For a
// package of pypi.org that had the version it is facts.VersionPublished.
// ReturnedAt is when peephole first saw this content again after the registry
// last did not have the version.
type Sighting struct {
	Digest      string     `yaml:"digest"`
	FirstSeenAt time.Time  `yaml:"first_seen_at"`
	LastSeenAt  time.Time  `yaml:"last_seen_at"`
	PushedAt    *time.Time `yaml:"pushed_at,omitempty"`
	ReturnedAt  *time.Time `yaml:"returned_at,omitempty"`
}

// Gap is when the registry was seen before AsOf to be unable to serve the
// pinned content while the version served other content. ReturnedAt is when
// peephole first saw that content there again after LastSeenAt.
type Gap struct {
	FirstSeenAt time.Time  `yaml:"first_seen_at"`
	LastSeenAt  time.Time  `yaml:"last_seen_at"`
	ReturnedAt  *time.Time `yaml:"returned_at,omitempty"`
}

// ReleaseNote is one release of an upstream repository.
type ReleaseNote struct {
	Repository  string    `yaml:"repository"`
	Tag         string    `yaml:"tag"`
	PublishedAt time.Time `yaml:"published_at"`
	URL         string    `yaml:"url"`
	Text        string    `yaml:"text"`
}

// BareTag is a tag of an upstream repository that has no release.
type BareTag struct {
	Repository string `yaml:"repository"`
	Tag        string `yaml:"tag"`
}

// SourceFile is a changelog file that the policy names, as it was in an upstream
// repository on GitHub at a tag. The tag is one of the release notes, a bare tag
// or a tag of an action's repository. Absent says that the file was not there.
type SourceFile struct {
	Repository string  `yaml:"repository"`
	Tag        string  `yaml:"tag"`
	Path       string  `yaml:"path"`
	Text       *string `yaml:"text,omitempty"`
	Absent     bool    `yaml:"absent,omitempty"`
}

// ActionRepository is the content of repository.yaml below ActionsName: what
// GitHub said about the repository of an action, or of a tool whose version is
// passed to one or stands in mise.toml or in a Dockerfile. FullName is set only
// if the name leads to a repository of another name by now. Tags, Branches, Releases and Advisories are complete:
// one that is not listed was not there. Releases are newest first. Advisories
// is what the repository publishes about itself. Only a tool is asked for it,
// and then the list has to be there, if only as an empty one. SeenBefore is the
// one thing GitHub did not say: the numbers peephole saw behind the name
// earlier.
type ActionRepository struct {
	ID            int64            `yaml:"id"`
	DefaultBranch string           `yaml:"default_branch"`
	FullName      string           `yaml:"full_name,omitempty"`
	Tags          []ActionTag      `yaml:"tags,omitempty"`
	Branches      []ActionBranch   `yaml:"branches,omitempty"`
	Releases      []ActionRelease  `yaml:"releases,omitempty"`
	Advisories    []OwnAdvisory    `yaml:"advisories,omitempty"`
	SeenBefore    []SeenRepository `yaml:"seen_before,omitempty"`
}

// ActionTag is a tag and the commit it points to.
type ActionTag struct {
	Name   string `yaml:"name"`
	Commit string `yaml:"commit"`
}

// ActionBranch is a branch, the commit it points to, and the commits the
// change asks about that are part of its history.
type ActionBranch struct {
	Name     string   `yaml:"name"`
	Head     string   `yaml:"head"`
	Contains []string `yaml:"contains,omitempty"`
}

// ActionRelease is a published release of the repository of an action or of a
// tool. Its text is in the release notes of the case. Files matter only for a
// tool, whose release is watched with them.
type ActionRelease struct {
	Tag         string        `yaml:"tag"`
	PublishedAt time.Time     `yaml:"published_at"`
	Prerelease  bool          `yaml:"prerelease,omitempty"`
	Files       []ReleaseFile `yaml:"files,omitempty"`
}

// ReleaseFile is a file of a release. Digest is GitHub's own checksum of it, as
// "sha256:<hex>", and empty for a file from before GitHub kept one. URL is the
// address it is downloaded from, and APIURL that of the same file at GitHub's
// API. Only a mise.lock file is compared with both, and a Dockerfile with URL.
type ReleaseFile struct {
	Name   string `yaml:"name"`
	Size   int64  `yaml:"size"`
	Digest string `yaml:"digest,omitempty"`
	URL    string `yaml:"url,omitempty"`
	APIURL string `yaml:"api_url,omitempty"`
}

// OwnAdvisory is an advisory that a repository publishes about itself. Ranges
// are the versions it covers, as its maintainer typed them.
type OwnAdvisory struct {
	ID          string     `yaml:"id"`
	CVE         string     `yaml:"cve,omitempty"`
	URL         string     `yaml:"url,omitempty"`
	Severity    string     `yaml:"severity,omitempty"`
	PublishedAt time.Time  `yaml:"published_at"`
	WithdrawnAt *time.Time `yaml:"withdrawn_at,omitempty"`
	Ranges      []string   `yaml:"ranges,omitempty"`
}

// SeenRepository is the number of a repository that peephole saw behind the
// name of an action before AsOf.
type SeenRepository struct {
	ID          int64     `yaml:"id"`
	FirstSeenAt time.Time `yaml:"first_seen_at"`
	LastSeenAt  time.Time `yaml:"last_seen_at"`
}
