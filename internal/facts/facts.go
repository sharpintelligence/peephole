// Package facts holds what peephole established about one pull request at one
// commit. Everything here is data; no value is a judgement.
package facts

import (
	"strings"
	"time"

	"golang.org/x/mod/module"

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

// MaxDescription is how many bytes of the text of a pull request are kept.
const MaxDescription = 16 << 10

// Snapshot is everything known about a Subject when it was examined.
// SearchedBase is set in the log of an approval: the commit of the base branch
// whose merge was searched. BaseSHA is the one the pull request names.
// CollectedAt is the time before the first of these facts was read.
// Description is the bot's own text: evidence for people, never a fact.
// WorkflowFiles are the workflows whose actions a check has read in full.
// PackageFiles are the manifests and lock files a check has read in full, and
// Removed names the packages that are gone from the build. LeftBehind only
// words the reason for a line in Unexpected and decides nothing.
type Snapshot struct {
	Subject        Subject         `json:"subject"`
	CollectedAt    time.Time       `json:"collected_at"`
	Title          string          `json:"title"`
	Description    string          `json:"unverified_description,omitempty"`
	URL            string          `json:"url"`
	BaseSHA        string          `json:"base_sha"`
	SearchedBase   string          `json:"searched_base,omitempty"`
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
	LeftBehind     []LeftBehind    `json:"checksums_left_behind,omitempty"`
	TitleMismatch  string          `json:"title_mismatch,omitempty"`
	WorkflowFiles  []string        `json:"read_workflow_files,omitempty"`
	PackageFiles   []string        `json:"read_package_files,omitempty"`
	Updates        []Update        `json:"updates"`
	Removed        []string        `json:"removed,omitempty"`
	Checks         []Check         `json:"checks"`
	Advisories     *AdvisoryReport `json:"advisories,omitempty"`
	Labels         []string        `json:"labels,omitempty"`
	Rollback       *RollbackReport `json:"rollback,omitempty"`
	Incomplete     []string        `json:"incomplete,omitempty"`
	Repair         *Repair         `json:"repair,omitempty"`

	// FailedSteps are the failures behind what is missing. They are not kept with the facts.
	FailedSteps []FailedStep `json:"-"`
}

// Repair says that peephole's own record has the head of this pull request as
// the commit it made from the work of a coding agent. Number is the update
// bot's pull request which that commit carries, and HeadSHA the commit it was
// made from. Current tells whether the bot still has it open.
type Repair struct {
	Number  int    `json:"number"`
	HeadSHA string `json:"head_sha"`
	Current bool   `json:"current"`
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

// Line is a change that is not a pin peephole can read.
type Line struct {
	Path string `json:"path"`
	Text string `json:"text"`
}

// LeftBehind is a version whose value changed in a file while every SHA-256
// paired with it in the same file did not. Lines are those of the checksums
// and count from 1. It says what was compared, not that a checksum is wrong.
type LeftBehind struct {
	Path     string `json:"path"`
	Variable string `json:"variable"`
	From     string `json:"from"`
	To       string `json:"to"`
	Lines    []int  `json:"lines"`
}

const (
	botSuffix = "[bot]"
	// sharedBot is the account of every workflow that uses its GITHUB_TOKEN.
	sharedBot = "github-actions" + botSuffix
)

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
// does not say which application reported it. CreatorID is the account that
// set a commit status, as GitHub reports it, and 0 for anything else or when
// GitHub does not say; an App that sets a status appears as its bot account.
// AppSlug and Explanation are set for a failed check only: the name GitHub
// gives the application of a check run, and what whoever reported the failure
// wrote about it. That text is evidence for people, never a fact.
type Check struct {
	Name        string     `json:"name"`
	AppID       int64      `json:"app_id,omitempty"`
	AppSlug     string     `json:"app_slug,omitempty"`
	CreatorID   int64      `json:"creator_id,omitempty"`
	State       CheckState `json:"state"`
	URL         string     `json:"url,omitempty"`
	Explanation string     `json:"unverified_explanation,omitempty"`
}

// ReportedBy reports whether GitHub names the account as the one that set the
// commit status, or as the bot account of the application of the check run.
// It is false for the account that all workflows share, because GitHub does
// not say which of them reported a check.
func (c Check) ReportedBy(account Account) bool {
	if account.Login == sharedBot {
		return false
	}
	return c.CreatorID != 0 && c.CreatorID == account.ID || c.AppSlug != "" && c.AppSlug+botSuffix == account.Login
}

// Datasource names where a package is published.
type Datasource string

// Datasources. Only images, charts, Go modules, actions, the releases of a
// tool that a workflow passes to an action or a mise.toml file names, and the packages of pypi.org that a
// uv.lock file names are read from a change. The others name the ecosystems of
// packages inside an image, for advisories, and so does PyPI.
const (
	Container      Datasource = "docker"
	GitHub         Datasource = "github"
	GitHubActions  Datasource = "github-actions"
	GitHubReleases Datasource = "github-releases"
	Go             Datasource = "go"
	Helm           Datasource = "helm"
	NPM            Datasource = "npm"
	PyPI           Datasource = "pypi"
	Crates         Datasource = "crate"
	Unrecognised   Datasource = "unknown"
)

// Update is one image, chart, module, action or tool version the change moves to. NotBuilt
// means that go.sum has no hash of its content, so that a build that does not
// add hashes cannot use any code of it. Indirect means that go.mod does not
// require the module for the repository's own code, so that other modules choose
// its version. Raised means that another module of the change requires exactly
// this version. For a package of pypi.org, Indirect means that only other
// packages name it and the project itself does not, Requires names the other
// packages of the change that it depends on, and both are advice that decides
// nothing; LockedFiles are the addresses of the files the lock file names for
// the new version, and NewDigest stands for everything the lock file says
// about them. Uses and Action are set for GitHub
// Actions: where the change uses it, and what its repository says about
// the two commits. Tool is set for the version of a tool that a workflow passes
// to an action as an input; its Package is the repository that releases the
// tool, and its Uses are the lines of the input. Tool is also set for a tool
// of a mise.toml file. Such an update has no Uses, so that a build that does
// not know LockedArtifacts finds no place that names the version and holds,
// unless the same change also moves the tool through an input: then it is one
// update with the Uses of the input and the versions as mise.toml writes them.
// The same holds for a tool whose version is an argument of a Dockerfile.
// LockedArtifacts is what the mise.lock file beside mise.toml says about the new
// version, and what the lines of the Dockerfile that download the tool say. Inside is set for an action that no file of the repository
// names: an updated action pins it in one of its own steps and moved that pin.
// Such an update has no Uses, and its Files are those of the action around it.
// AlsoInside are the steps of further updated actions that move the same pin,
// for an update of the repository's own files every such step; Files has the
// files of those actions too.
// StaleImages and NotCompared are set for charts only;
// NotCompared says why nobody looked for such images, and ChartRemarks what else
// a person may want to know about them.
// WasGone is set only for a lookup of an image whose pinned content could not
// be pulled and is not known to be back: the registry is then asked for all of
// it, also if the tag serves it.
type Update struct {
	Datasource Datasource    `json:"datasource"`
	Package    string        `json:"package"`
	Registry   string        `json:"registry,omitempty"`
	OldVersion string        `json:"old_version,omitempty"`
	NewVersion string        `json:"new_version,omitempty"`
	OldDigest  string        `json:"old_digest,omitempty"`
	NewDigest  string        `json:"new_digest,omitempty"`
	Kind       version.Kind  `json:"kind"`
	Files      []string      `json:"files"`
	NotBuilt   bool          `json:"not_built,omitempty"`
	Indirect   bool          `json:"indirect,omitempty"`
	Raised     bool          `json:"raised,omitempty"`
	Requires   []string      `json:"requires,omitempty"`
	Release    Release       `json:"release"`
	Uses       []ActionUse   `json:"uses,omitempty"`
	Inside     *InnerUse     `json:"inside,omitempty"`
	AlsoInside []InnerUse    `json:"also_inside,omitempty"`
	Action     *ActionChange `json:"action,omitempty"`
	Tool       *ToolInput    `json:"tool_input,omitempty"`

	LockedFiles     []string         `json:"locked_files,omitempty"`
	LockedArtifacts []LockedArtifact `json:"locked_artifacts,omitempty"`

	StaleImages  []StaleImage `json:"stale_images,omitempty"`
	NotCompared  []string     `json:"not_compared,omitempty"`
	ChartRemarks []string     `json:"chart_remarks,omitempty"`

	WasGone bool `json:"-"`
}

// Line names the line of the new version. For an action and for a tool a v in
// front is an accident of the publisher or of the input and makes no other line.
func (u Update) Line() string {
	if u.Datasource == GitHubActions || u.Datasource == GitHubReleases {
		return version.LineName(version.WithoutMark(u.NewVersion))
	}
	return version.LineName(u.NewVersion)
}

// ChosenByOthers reports whether somebody else decides about the new version:
// other modules, or the action that pins this one inside. Then it nearly always
// is behind the newest, which says nothing about the update, and the update bot
// cannot move it.
func (u Update) ChosenByOthers() bool {
	return u.Indirect || u.Raised || u.Inside != nil
}

// NamesRelease reports whether the new version names one release of a line, so
// that a higher one of the same line is a newer release. Charts are not looked
// at, and a Go module without a tag has no line.
func (u Update) NamesRelease() bool {
	tagged := u.Datasource == Container || u.Datasource == GitHubActions || u.Datasource == GitHubReleases || u.Datasource == Go && !module.IsPseudoVersion(u.NewVersion)
	return tagged && version.HasLine(u.NewVersion)
}

// DatedByItsRegistry reports whether the registry's own date of the tag may
// start the soak of the pinned digest: only for an official image of Docker
// Hub. Docker Hub alone publishes its library, and what is there is public. A
// publisher of any other repository could push to it while it is private and
// open it later, so that the date says nothing about when anybody could pull
// the content.
func (u Update) DatedByItsRegistry() bool {
	return u.Datasource == Container && u.NewDigest != "" && strings.HasPrefix(Container.Canonical(u.Package), dockerHub+pathSeparator+officialImages+pathSeparator)
}

// DefaultOf says what a chart takes for the tag of an image it names.
type DefaultOf string

// What a default can be. The last two stand for an image without a tag.
const (
	DefaultTag        DefaultOf = "tag"
	DefaultAppVersion DefaultOf = "appVersion"
	DefaultVersion    DefaultOf = "version"
)

// StaleImage is an image that the repository pins beside an updated chart to
// the default of the old chart, while the default moved from Old to New.
type StaleImage struct {
	Path string    `json:"path"`
	Line int       `json:"line"`
	Tag  string    `json:"tag"`
	Of   DefaultOf `json:"of"`
	Old  string    `json:"old"`
	New  string    `json:"new"`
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
// have chosen is kept in ClaimedAt, which can delay the soak and never shorten it.
// UploadedAt is set for a package of pypi.org only: the latest time at which
// the index received one of the files the lock file names, by the index's
// clock. The soak starts there.
// SupersededBy is a version that followed quickly, at SupersededAt.
// CheckedAt is when the registry was asked, and ServedDigest what it served
// for the version then. Gone says what can no longer be pulled of pinned
// content that the version no longer serves. TagsListed says that the registry
// listed its tags, or the versions of a module, TagsUnlisted why not, and Newer which of them follow the
// version: first the releases of its line, the highest first, then for an image
// those with other numbers in the suffix, which are higher than all of the
// line or later builds of the version itself. TagsListedAt is when the list was made, which can
// be before CheckedAt. TagMoves says that the policy names the image as
// one whose tags of two numbers move, so that nothing follows it. ApartFrom is
// set for an image tag of two numbers, such as 3.10, that does not serve the
// content of the highest tag with one number more: that tag, such as 3.10.2.
// If no tag has one number more, it is the highest with two numbers more or
// more, such as 9.8.20260525.0 for 9.8. So the version does not move with it,
// and Newer has the higher releases of its line and the tags in the line of that tag.
// RepositoryID is GitHub's number for the repository of an action or a tool, or
// of a Go module or a package of pypi.org, if the path of the module on
// github.com or the policy names one. AnotherRepository says that its name belonged to another number
// before.
// PinnedAt is set only for content that the change itself pins, an image
// digest or the commit of an action that one of its workflows uses: when
// GitHub recorded the first push of exactly the head commit by the author of
// the pull request. For an action it says that the commit existed and that the
// author named it then, not that the tag pointed to it, and it is left out
// when the tag was seen without this commit at or after that push. For an
// image it is left out only when GoneAnswerAt is at or after that push: other
// content under the tag is a rebuild and says nothing about the pinned one.
// NotServed says that the registry answered and served nothing for the version without
// saying that it does not have it. For an action GitHub named no commit: the
// repository was not public under its name, or the tag pointed to something
// that is no commit. The same two answers count for the repository and the
// release tag of a tool. For an image the registry refused to say what the tag
// serves to somebody without an account. For a package of pypi.org the version
// has no file at all. The ledger keeps that as the version missing.
// ReceivedAt is set for the digest of an image that is DatedByItsRegistry
// only: when the registry says, by its own clock, that the tag last received
// content, asked while it named exactly the pinned digest for the tag and
// served it. It is left out when GoneAnswerAt is at or after it.
// Lock is set for a tool with LockedArtifacts only: whether every address and
// checksum of the lock file and the Dockerfile is one that the release has for that file.
// LockProblem says for the first that is not what differs.
type Release struct {
	Availability      Availability `json:"availability"`
	RepositoryID      int64        `json:"repository_id,omitempty"`
	AnotherRepository bool         `json:"another_repository,omitempty"`
	Source            string       `json:"source,omitempty"`
	PublishedAt       *time.Time   `json:"published_at,omitempty"`
	ClaimedAt         *time.Time   `json:"claimed_at,omitempty"`
	UploadedAt        *time.Time   `json:"uploaded_at,omitempty"`
	PinnedAt          time.Time    `json:"pinned_at,omitzero"`
	ReceivedAt        *time.Time   `json:"received_at,omitempty"`
	Sightings
	CheckedAt    time.Time    `json:"checked_at"`
	Withdrawn    string       `json:"withdrawn,omitempty"`
	SupersededBy string       `json:"superseded_by,omitempty"`
	SupersededAt *time.Time   `json:"superseded_at,omitempty"`
	Content      ContentState `json:"content"`
	ServedDigest string       `json:"served_digest,omitempty"`
	Lock         ContentState `json:"lock,omitempty"`
	LockProblem  string       `json:"lock_problem,omitempty"`
	Gone         string       `json:"gone,omitempty"`
	TagsListed   bool         `json:"tags_listed,omitempty"`
	TagsListedAt time.Time    `json:"tags_listed_at,omitzero"`
	TagsUnlisted string       `json:"tags_unlisted,omitempty"`
	TagMoves     bool         `json:"tag_moves,omitempty"`
	ApartFrom    string       `json:"apart_from,omitempty"`
	Newer        []NewerTag   `json:"newer,omitempty"`

	// LineTags is the whole line on the list, that of ApartFrom, and those of the newer tags with other
	// numbers in the suffix, for the memory of when each was there.
	LineTags  []string `json:"-"`
	NotServed bool     `json:"-"`

	// Files says of the address of each file that a lock file names whether
	// pypi.org states that file for the version. It is nil if the version was
	// not found.
	Files map[string]bool `json:"-"`

	// ListFailure is the error behind TagsUnlisted, if there is one.
	ListFailure string `json:"-"`
}

// NewerTag is a higher release in the same line as the version of an update,
// the same major and minor version with the same suffix. With OtherSuffix it
// is a tag of an image whose suffix has the same words and other numbers, such
// as 1.2.4-alpine3.23 for 1.2.3-alpine3.22, and no release of the line is as
// high, or a later build of the same release, such as 1.2.3-r6 for 1.2.3-r5.
// The line of such a tag is listed only while it holds one, so nothing
// says when the tag was last missing, and its AbsentAt says nothing.
// PublishedAt is the date that its publisher or GitHub gives, if there is one. UploadedAt is when the registry received the content the tag has
// now, by its own clock, for the registries whose list of tags says so.
type NewerTag struct {
	Version     string     `json:"version"`
	OtherSuffix bool       `json:"other_suffix,omitempty"`
	PublishedAt *time.Time `json:"published_at,omitempty"`
	UploadedAt  *time.Time `json:"uploaded_at,omitempty"`
	TagDates
}

// TagDates is what peephole itself saw of a tag. AbsentAt is the last list
// without it, and zero if there never was one. FirstSeenAt is the first with it.
type TagDates struct {
	AbsentAt    time.Time `json:"absent_at,omitzero"`
	FirstSeenAt time.Time `json:"first_seen_at,omitzero"`
}

// Since returns since when the tag counts as being there. It is zero if
// nobody knows. The date of a publisher is only a claim, and the content of a
// tag can be older than the tag, so what peephole saw limits both on both
// sides: the tag was not there before the last list without it, and it was
// there when peephole first saw it. A tag with OtherSuffix that has no other
// date counts from when peephole first saw it.
func (n NewerTag) Since() time.Time {
	var since time.Time
	if !n.OtherSuffix {
		since = n.AbsentAt
	}
	for _, date := range []*time.Time{n.PublishedAt, n.UploadedAt} {
		if date != nil && date.After(since) {
			since = *date
		}
	}
	if n.OtherSuffix && since.IsZero() || !n.FirstSeenAt.IsZero() && since.After(n.FirstSeenAt) {
		since = n.FirstSeenAt
	}
	return since
}

// SeenSince returns since when the tag is there by what peephole saw alone:
// the last list without it, or for a tag with OtherSuffix the first list with
// it. It is zero if peephole saw neither.
func (n NewerTag) SeenSince() time.Time {
	if n.OtherSuffix {
		return n.FirstSeenAt
	}
	return n.AbsentAt
}

// Sightings is what peephole itself saw a registry serve for a version.
// FirstSeenAt and LastSeenAt are about the pinned content, and zero if it was
// never seen there. PushedAt is the latest push of it the registry reported.
// ReplacedUnseen means that the content the update replaces was never seen for
// this version, and OtherContent that the version was also seen with content
// that is not the pinned one. OtherAnswerAt is the last time the registry
// answered for this version with anything but the pinned content, also that it
// did not have the version, whether before or after it served the pinned
// content. GoneAnswerAt is the last time it answered that it did not have the
// version, or that the pinned content could not be pulled while the version
// served other content, whether before or after it served the pinned content.
// ReturnedAt is set if the registry gave such an answer after it first served
// the pinned content, and had that content again later: the first time
// peephole saw it there after the last such answer, under the version or, if
// that serves other content by now, when asked for the content itself. It is
// never before the last answer that the content could not be pulled, and at
// that very time if no return is known yet. The others are set only for ContentMoved: MovedAt is when
// content that was new at the time was first seen in its place, MissingAt when
// the registry last did not have the version although it had served the pinned
// content before, and WentBack means that content from before it returned.
//
// For a package of pypi.org all of this is about the version and not about the
// files that one lock file names, except that ReturnedAt is also when one of
// these files was there again after pypi.org had stopped to state it, and is
// FirstSeenAt if pypi.org did not have the version when it was asked before.
type Sightings struct {
	FirstSeenAt    time.Time  `json:"first_seen_at"`
	LastSeenAt     time.Time  `json:"last_seen_at,omitzero"`
	PushedAt       *time.Time `json:"pushed_at,omitempty"`
	MovedAt        time.Time  `json:"moved_at,omitzero"`
	MissingAt      time.Time  `json:"missing_at,omitzero"`
	WentBack       bool       `json:"went_back,omitempty"`
	ReplacedUnseen bool       `json:"replaced_unseen,omitempty"`
	OtherContent   bool       `json:"other_content,omitempty"`
	OtherAnswerAt  time.Time  `json:"other_answer_at,omitzero"`
	GoneAnswerAt   time.Time  `json:"gone_answer_at,omitzero"`
	ReturnedAt     time.Time  `json:"returned_at,omitzero"`
}

// Observation is one answer of a registry about a version. Digest is what it
// served and empty if it does not have the version. PushedAt is set only if
// the registry reported when this content was pushed. Age is how long ago it answered.
// The other two are about content that an image pins, whatever its tag serves:
// Unpullable is what the registry said it no longer has in full, and Pullable
// what it had in full when it was asked for it by its digest. Neither is a
// sighting of the version, and both are empty if the registry was not asked or
// the lookup was not complete. Files is what Release says of the files of a
// package.
type Observation struct {
	Digest     string
	PushedAt   *time.Time
	Age        time.Duration
	Unpullable string
	Pullable   string
	Files      map[string]bool
}

// OldestAnswer is when the oldest of the registry's answers was given.
func (r Release) OldestAnswer() time.Time {
	if !r.TagsListedAt.IsZero() && r.TagsListedAt.Before(r.CheckedAt) {
		return r.TagsListedAt
	}
	return r.CheckedAt
}

// SoakStart is when the soak began: the first time the content was known, and
// never before a date the registry reports or the publisher claims. The
// content was known when the registry was seen to serve it or, if that was
// earlier, when the change pinned the digest of the image or the commit of
// the action, or when the registry received it. Where the registry says by
// its own clock when it received the files of a package, in UploadedAt, that
// time alone stands for the first time the content was known. None of these counts
// before ReturnedAt: a version that the registry did not have after it first
// served the content, or content that could not be pulled for a time, is known
// again only from the first time it was seen back. The same holds for a package
// that pypi.org did not have before it was first seen there.
// The soak keeps running when the version moves on to other content, but then
// no longer from the date of the registry in ReceivedAt, which is about what
// the tag serves now. It reports false until the content is confirmed, which
// only a registry that has it can do, and while it is Gone: the soak then
// starts once the content is back.
func (r Release) SoakStart() (start time.Time, started bool) {
	if r.Gone != "" || r.Content != ContentMatches && r.Content != ContentMoved {
		return time.Time{}, false
	}
	switch {
	case r.UploadedAt != nil:
		start = *r.UploadedAt
	case r.FirstSeenAt.IsZero():
		return time.Time{}, false
	default:
		start = r.FirstSeenAt
		if !r.PinnedAt.IsZero() && r.PinnedAt.Before(start) {
			start = r.PinnedAt
		}
		if r.Content == ContentMatches && r.ReceivedAt != nil && !r.ReceivedAt.IsZero() && r.ReceivedAt.Before(start) {
			start = *r.ReceivedAt
		}
	}
	if r.ReturnedAt.After(start) {
		start = r.ReturnedAt
	}
	for _, date := range []*time.Time{r.PublishedAt, r.PushedAt, r.ClaimedAt} {
		if date != nil && date.After(start) {
			start = *date
		}
	}
	return start, true
}

// SoaksFromReceipt reports whether the soak starts exactly at the date of the
// registry in ReceivedAt: nothing dates the content later, and the version did
// not return after that date. A pin or a sighting before that date does not
// change it.
func (r Release) SoaksFromReceipt() bool {
	start, started := r.SoakStart()
	return started && r.Content == ContentMatches && r.ReceivedAt != nil && !r.ReceivedAt.IsZero() && start.Equal(*r.ReceivedAt)
}

// SoaksFromReturn reports whether the soak starts exactly at ReturnedAt: the
// version or its pinned content was gone for a time, and nothing dates the
// content later than the first time it was seen back.
func (r Release) SoaksFromReturn() bool {
	start, started := r.SoakStart()
	return started && !r.ReturnedAt.IsZero() && start.Equal(r.ReturnedAt)
}
