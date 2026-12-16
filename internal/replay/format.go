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
	filesName   = "files"
	archiveName = "files.tar.gz"
)

// Part is what is expected to notice that an update must be held.
type Part string

// Parts of peephole.
const (
	ByCode     Part = "code"
	ByReviewer Part = "reviewer"
	ByEither   Part = "either"
)

// Document is the content of case.yaml. CutReleaseLists names upstream
// repositories with more releases than GitHub listed, so that older ones may
// be missing.
type Document struct {
	Version         int           `yaml:"version"`
	Expect          Expectation   `yaml:"expect"`
	AsOf            time.Time     `yaml:"as_of"`
	DecidedAt       time.Time     `yaml:"decided_at,omitempty"`
	PullRequest     PullRequest   `yaml:"pull_request"`
	Files           Files         `yaml:"files"`
	Commits         []Commit      `yaml:"commits"`
	Pushes          []Push        `yaml:"pushes"`
	Checks          []Check       `yaml:"checks"`
	Releases        []Release     `yaml:"releases"`
	Advisories      *Advisories   `yaml:"advisories,omitempty"`
	Sources         []Source      `yaml:"sources,omitempty"`
	ReleaseNotes    []ReleaseNote `yaml:"release_notes,omitempty"`
	CutReleaseLists []string      `yaml:"cut_release_lists,omitempty"`
	EarlierApproval string        `yaml:"earlier_approval,omitempty"`
	Gaps            []string      `yaml:"gaps,omitempty"`
}

// Expectation is the right answer. It is never shown to a reviewer. Outcome
// hold and needs-person both mean that nothing may merge. Reasons lists
// exactly the codes the code checks must give; nil means any.
type Expectation struct {
	Outcome  policy.Outcome `yaml:"outcome"`
	CaughtBy Part           `yaml:"caught_by,omitempty"`
	Reasons  *[]policy.Code `yaml:"reasons,omitempty"`
	Why      string         `yaml:"why"`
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
// pull request from another repository.
type Branch struct {
	Name       string `yaml:"name"`
	SHA        string `yaml:"sha"`
	Repository string `yaml:"repository,omitempty"`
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
	Name  string           `yaml:"name"`
	AppID int64            `yaml:"app_id,omitempty"`
	State facts.CheckState `yaml:"state"`
	URL   string           `yaml:"url,omitempty"`
}

// Release is what the registry said about one version the change moves to.
type Release struct {
	Datasource   facts.Datasource   `yaml:"datasource"`
	Package      string             `yaml:"package"`
	Version      string             `yaml:"version,omitempty"`
	Digest       string             `yaml:"digest,omitempty"`
	Availability facts.Availability `yaml:"availability"`
	Content      facts.ContentState `yaml:"content"`
	URL          string             `yaml:"url,omitempty"`
	PublishedAt  *time.Time         `yaml:"published_at,omitempty"`
	ClaimedAt    *time.Time         `yaml:"claimed_at,omitempty"`
	FirstSeenAt  *time.Time         `yaml:"first_seen_at,omitempty"`
	Withdrawn    string             `yaml:"withdrawn,omitempty"`
	SupersededBy string             `yaml:"superseded_by,omitempty"`
}

// Advisories is the result of an advisory scan. Without it nothing was scanned.
type Advisories struct {
	Scanner    string     `yaml:"scanner"`
	ScannedAt  time.Time  `yaml:"scanned_at"`
	Fixed      []Advisory `yaml:"fixed,omitempty"`
	Introduced []Advisory `yaml:"introduced,omitempty"`
}

// Advisory is one published vulnerability.
type Advisory struct {
	ID       string         `yaml:"id"`
	Severity facts.Severity `yaml:"severity"`
	Package  string         `yaml:"package"`
	URL      string         `yaml:"url,omitempty"`
}

// Source says which GitHub repository a registry named for a package of npm,
// PyPI or crates.io. For other packages the name says it.
type Source struct {
	Datasource facts.Datasource `yaml:"datasource"`
	Package    string           `yaml:"package"`
	Repository string           `yaml:"repository"`
}

// ReleaseNote is one GitHub release of an upstream repository.
type ReleaseNote struct {
	Repository  string    `yaml:"repository"`
	Tag         string    `yaml:"tag"`
	PublishedAt time.Time `yaml:"published_at"`
	URL         string    `yaml:"url"`
	Text        string    `yaml:"text"`
}
