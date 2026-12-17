package controller

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/upstream"
)

const (
	maxDescription     = 4000
	maxUpdates         = 200
	maxRememberedDiffs = 1000
)

// errMoved means the pull request changed while it was examined, so the facts belong to nothing.
var errMoved = errors.New("the pull request changed while it was examined")

// GitHub is what the controller needs from the GitHub client.
type GitHub interface {
	OpenPullRequests(ctx context.Context, repository string) ([]github.PullRequest, error)
	PullRequest(ctx context.Context, repository string, number int) (github.PullRequest, error)
	Compare(ctx context.Context, repository, base, head string) (github.Comparison, error)
	Tree(ctx context.Context, repository, commit string) ([]github.TreeEntry, error)
	Blob(ctx context.Context, repository, sha string) ([]byte, error)
	Pushes(ctx context.Context, repository, branch string) ([]facts.Push, error)
	Checks(ctx context.Context, repository, sha string) ([]facts.Check, error)
	CreateComment(ctx context.Context, repository string, number int, text string) (int64, error)
	UpdateComment(ctx context.Context, repository string, id int64, text string) error
	Remaining() int
}

// Releases looks up what a registry says about an update.
type Releases interface {
	Resolve(ctx context.Context, update facts.Update, maxAge time.Duration) (facts.Release, error)
}

// Ledger remembers what registries were seen to serve for a version.
type Ledger interface {
	Observe(ctx context.Context, update facts.Update, content string, age time.Duration) error
	Sightings(ctx context.Context, update facts.Update) (facts.Sightings, error)
}

// Comparer says which advisories the content with the digest newer fixes that
// the content an update pins still has. It is asked when the tag has moved on
// to newer. While answered is false, or after an error, the update is held.
type Comparer interface {
	FixedBy(ctx context.Context, update facts.Update, newer string) (fixed []facts.Advisory, answered bool, err error)
}

// Enricher adds facts another component established, such as an advisory
// scan. When it fails, the snapshot is marked incomplete and holds.
type Enricher interface {
	Name() string
	Enrich(ctx context.Context, snapshot *facts.Snapshot) error
}

type gatherer struct {
	gitHub    GitHub
	releases  Releases
	ledger    Ledger
	comparer  Comparer
	enrichers []Enricher
	logger    *slog.Logger
	now       func() time.Time
	diffs     map[string]change.Result
}

func (g gatherer) gather(ctx context.Context, repository string, number int) (facts.Snapshot, error) {
	started := g.now()
	pull, err := g.gitHub.PullRequest(ctx, repository, number)
	if err != nil {
		return facts.Snapshot{}, err
	}
	snapshot := describePull(repository, pull)
	snapshot.CollectedAt = started
	for _, step := range []struct {
		name string
		run  func(context.Context, github.PullRequest, *facts.Snapshot) error
	}{
		{"commits and files", g.addChange},
		{"push history", g.addPushes},
		{"checks", g.addChecks},
	} {
		if err := step.run(ctx, pull, &snapshot); err != nil {
			if mustStop(ctx, err) {
				return facts.Snapshot{}, err
			}
			g.markIncomplete(ctx, &snapshot, step.name, err)
		}
	}
	if err := g.addReleases(ctx, &snapshot); err != nil {
		return facts.Snapshot{}, err
	}
	for _, enricher := range g.enrichers {
		if err := enricher.Enrich(ctx, &snapshot); err != nil {
			if mustStop(ctx, err) {
				return facts.Snapshot{}, err
			}
			g.markIncomplete(ctx, &snapshot, enricher.Name(), err)
		}
	}
	latest, err := g.gitHub.PullRequest(ctx, repository, number)
	if err != nil {
		return facts.Snapshot{}, err
	}
	if latest.HeadSHA != pull.HeadSHA || latest.BaseBranch != pull.BaseBranch || latest.BaseSHA != pull.BaseSHA {
		return facts.Snapshot{}, errMoved
	}
	snapshot.Open, snapshot.Draft, snapshot.Mergeable = latest.Open, latest.Draft, latest.Mergeable
	return snapshot, nil
}

func mustStop(ctx context.Context, err error) bool {
	var limited *github.RateLimitError
	return ctx.Err() != nil || errors.As(err, &limited) || errors.Is(err, github.ErrCredentials)
}

func (g gatherer) markIncomplete(ctx context.Context, snapshot *facts.Snapshot, name string, err error) {
	g.logger.WarnContext(ctx, "facts are incomplete", "repository", snapshot.Subject.Repository, "number", snapshot.Subject.Number, "missing", name, "error", err)
	snapshot.Incomplete = append(snapshot.Incomplete, name+" could not be read in full")
}

func describePull(repository string, pull github.PullRequest) facts.Snapshot {
	return facts.Snapshot{
		Subject: facts.Subject{Repository: repository, Number: pull.Number, HeadSHA: pull.HeadSHA, BaseBranch: pull.BaseBranch},
		Title:   pull.Title, Description: shorten(pull.Description), URL: pull.URL, BaseSHA: pull.BaseSHA, DefaultBranch: pull.DefaultBranch,
		HeadBranch: pull.HeadBranch, HeadRepository: pull.HeadRepository, Author: pull.Author,
	}
}

func (g gatherer) addChange(ctx context.Context, pull github.PullRequest, snapshot *facts.Snapshot) error {
	comparison, err := g.gitHub.Compare(ctx, snapshot.Subject.Repository, pull.BaseSHA, pull.HeadSHA)
	if err != nil {
		return err
	}
	snapshot.Commits = comparison.Commits
	for _, file := range comparison.Files {
		snapshot.Files = append(snapshot.Files, file.Path)
	}
	found, err := g.analyze(ctx, snapshot.Subject, comparison)
	if err != nil {
		return err
	}
	snapshot.Updates, snapshot.Unexpected, snapshot.SecretFiles = slices.Clone(found.Updates), found.Unexpected, found.SecretFiles
	snapshot.Incomplete = append(snapshot.Incomplete, found.Incomplete...)
	if len(found.Updates) > 0 && !change.VersionsAgree(pull.Title, found.Updates) {
		snapshot.TitleMismatch = "the diff does not move to the version the title announces: " + pull.Title
	}
	if len(comparison.Commits) != pull.Commits || len(comparison.Files) != pull.ChangedFiles {
		return fmt.Errorf("%w: the pull request has %d commits and %d files, the comparison %d and %d",
			github.ErrIncomplete, pull.Commits, pull.ChangedFiles, len(comparison.Commits), len(comparison.Files))
	}
	return nil
}

// analyze reads the files that must be read in full and works out the
// updates. The result depends only on two commits, so it is remembered.
func (g gatherer) analyze(ctx context.Context, subject facts.Subject, comparison github.Comparison) (change.Result, error) {
	key := strings.Join([]string{subject.Repository, comparison.MergeBase, subject.HeadSHA}, " ")
	if known, found := g.diffs[key]; found {
		return known, nil
	}
	files := slices.Clone(comparison.Files)
	if slices.ContainsFunc(files, change.NeedsContent) {
		if err := g.readFiles(ctx, subject, comparison.MergeBase, files); err != nil {
			return change.Result{}, err
		}
	}
	result := change.Analyze(files)
	if len(g.diffs) >= maxRememberedDiffs {
		clear(g.diffs)
	}
	g.diffs[key] = result
	return result, nil
}

// readFiles reads git objects by their identifier. Asking for a path instead
// would follow links and return the text of another file.
func (g gatherer) readFiles(ctx context.Context, subject facts.Subject, mergeBase string, files []change.File) error {
	before, err := g.gitHub.Tree(ctx, subject.Repository, mergeBase)
	if err != nil {
		return err
	}
	after, err := g.gitHub.Tree(ctx, subject.Repository, subject.HeadSHA)
	if err != nil {
		return err
	}
	for index := range files {
		file := &files[index]
		if !change.NeedsContent(*file) {
			continue
		}
		old, next := entryAt(before, file.Path), entryAt(after, file.Path)
		if next.SHA != file.SHA {
			return fmt.Errorf("%w: %s is not the file the comparison names", github.ErrIncomplete, file.Path)
		}
		file.Regular = old.Regular() && old.Mode == next.Mode
		if !file.Regular {
			continue
		}
		if file.Before, err = g.gitHub.Blob(ctx, subject.Repository, old.SHA); err != nil {
			return err
		}
		if file.After, err = g.gitHub.Blob(ctx, subject.Repository, next.SHA); err != nil {
			return err
		}
	}
	return nil
}

// entryAt returns the entry of a path, or one without a mode when there is none.
func entryAt(tree []github.TreeEntry, path string) github.TreeEntry {
	index := slices.IndexFunc(tree, func(entry github.TreeEntry) bool { return entry.Path == path })
	if index < 0 {
		return github.TreeEntry{}
	}
	return tree[index]
}

func (g gatherer) addPushes(ctx context.Context, pull github.PullRequest, snapshot *facts.Snapshot) error {
	if !strings.EqualFold(pull.HeadRepository, snapshot.Subject.Repository) {
		return nil
	}
	pushes, err := g.gitHub.Pushes(ctx, snapshot.Subject.Repository, pull.HeadBranch)
	snapshot.Pushes = pushes
	return err
}

func (g gatherer) addChecks(ctx context.Context, pull github.PullRequest, snapshot *facts.Snapshot) error {
	checks, err := g.gitHub.Checks(ctx, snapshot.Subject.Repository, pull.HeadSHA)
	snapshot.Checks = checks
	return err
}

func (g gatherer) addReleases(ctx context.Context, snapshot *facts.Snapshot) error {
	if len(snapshot.Updates) > maxUpdates {
		snapshot.Incomplete = append(snapshot.Incomplete, fmt.Sprintf("the change has %d updates, more than the %d that are looked up", len(snapshot.Updates), maxUpdates))
		return nil
	}
	for index := range snapshot.Updates {
		update := &snapshot.Updates[index]
		release, err := g.releases.Resolve(ctx, *update, upstream.PollAnswerAge)
		if err != nil {
			if mustStop(ctx, err) {
				return err
			}
			g.logger.WarnContext(ctx, "registry lookup failed", "package", update.Package, "error", err)
		}
		update.Release = release
		if err := g.addSightings(ctx, update); err != nil {
			return err
		}
		if err := g.addComparison(ctx, update); err != nil {
			return err
		}
	}
	return nil
}

// addSightings records what the registry answered before it looks for the
// pinned content. Only the registry's own answers get into the ledger, so
// finding the pinned content there proves that the version once served it.
func (g gatherer) addSightings(ctx context.Context, update *facts.Update) error {
	release := &update.Release
	if release.ServedDigest == "" {
		return nil
	}
	age := min(max(g.now().Sub(release.CheckedAt), 0), upstream.PollAnswerAge)
	if err := g.ledger.Observe(ctx, *update, release.ServedDigest, age); err != nil {
		return err
	}
	if release.Content != facts.ContentMatches && release.Content != facts.ContentDiffers {
		return nil
	}
	seen, err := g.ledger.Sightings(ctx, *update)
	if err != nil {
		return err
	}
	if release.Content == facts.ContentMatches {
		release.FirstSeenAt, release.LastSeenAt = seen.FirstSeenAt, seen.LastSeenAt
		return nil
	}
	if !seen.FirstSeenAt.IsZero() {
		release.Content, release.Sightings = facts.ContentMoved, seen
	}
	return nil
}

func (g gatherer) addComparison(ctx context.Context, update *facts.Update) error {
	if g.comparer == nil || update.Release.Content != facts.ContentMoved {
		return nil
	}
	fixed, answered, err := g.comparer.FixedBy(ctx, *update, update.Release.ServedDigest)
	if err != nil {
		if mustStop(ctx, err) {
			return err
		}
		g.logger.WarnContext(ctx, "comparison with the newer content failed", "package", update.Package, "error", err)
	}
	update.Release.Successor.State = facts.ComparisonPending
	if answered && err == nil {
		update.Release.Successor = facts.Comparison{State: facts.ComparisonDone, Fixed: fixed}
	}
	return nil
}

// shorten keeps the beginning of a text.
func shorten(text string) string {
	return strings.ToValidUTF8(text[:min(len(text), maxDescription)], "")
}
