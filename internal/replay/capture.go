package replay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/sharpintelligence/peephole/internal/controller"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/material"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/upstream"
	"github.com/sharpintelligence/peephole/internal/version"
)

const (
	caseDirectoryMode = 0o700
	caseFileMode      = 0o600
	assumedScanner    = "none, assumed clean"
)

// ErrCapture means a pull request cannot be recorded as it was.
var ErrCapture = errors.New("cannot record this pull request")

// CaptureRequest names the pull request, the commit and the right answer.
// Commit defaults to the current head, and At to the last moment at which
// that commit was the head of the open pull request.
type CaptureRequest struct {
	Repository         string
	Number             int
	Commit             string
	At                 time.Time
	Expect             Expectation
	AssumeNoAdvisories bool
	Output             string
}

// Complete reports whether the request says everything a case needs.
func (r CaptureRequest) Complete() bool {
	var found problemList
	r.Expect.problems(&found)
	return len(found) == 0 && github.ValidRepository(r.Repository) && r.Number > 0 && r.Output != "" && (r.Commit == "" || commitHash.MatchString(r.Commit))
}

// Origin is where a case is recorded from. HTTP must be safe to use with
// addresses taken from a pull request.
type Origin struct {
	GitHub    *github.Client
	HTTP      *http.Client
	Endpoints upstream.Endpoints
	Now       func() time.Time
}

// recorder stands between production code and the network. It passes on only
// what was known at asOf and keeps what it passed on.
type recorder struct {
	origin     Origin
	resolver   *upstream.Resolver
	document   Document
	headPushed time.Time
	comparison github.Comparison
	archive    []byte
	before     map[string]string
	published  map[string][]github.Release
	failures   []error
}

// Capture records a pull request in a new directory, reads it back and checks
// that the replay sees exactly what was recorded.
func Capture(ctx context.Context, origin Origin, request CaptureRequest) (*Case, error) {
	r := &recorder{origin: origin, before: map[string]string{}, published: map[string][]github.Release{}}
	r.document = Document{Version: FormatVersion, Expect: request.Expect, Files: Files{Archive: archiveName}}
	for _, step := range []func(context.Context, CaptureRequest) error{r.recordPull, r.recordTitle, r.recordCommits, r.recordChecks} {
		if err := step(ctx, request); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrCapture, err)
		}
	}
	r.resolver = upstream.New(origin.HTTP, origin.GitHub, origin.Endpoints, r.moment)
	r.recordAdvisories(request)
	seen, err := r.observe(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCapture, err)
	}
	if err := r.write(request.Output); err != nil {
		return nil, err
	}
	recorded, err := Load(ctx, request.Output)
	if err == nil {
		err = sameView(ctx, recorded, seen)
	}
	if err != nil {
		_ = os.RemoveAll(request.Output)
		return nil, fmt.Errorf("%w: %w", ErrCapture, err)
	}
	return recorded, nil
}

type view struct {
	Snapshot facts.Snapshot
	Material review.Material
}

func sameView(ctx context.Context, recorded *Case, seen view) error {
	answers := newPlayback(recorded)
	snapshot, collected, err := establish(ctx, recorded, answers)
	if err == nil {
		err = answers.complaint()
	}
	if err != nil {
		return err
	}
	before, beforeErr := json.Marshal(seen)
	after, afterErr := json.Marshal(view{Snapshot: snapshot, Material: collected})
	if err := errors.Join(beforeErr, afterErr); err != nil {
		return err
	}
	if string(before) != string(after) {
		return errors.New("the replay does not show what was recorded")
	}
	return nil
}

func (r *recorder) moment() time.Time {
	return r.document.AsOf
}

func (r *recorder) gap(format string, values ...any) {
	if text := fmt.Sprintf(format, values...); !slices.Contains(r.document.Gaps, text) {
		r.document.Gaps = append(r.document.Gaps, text)
	}
}

func (r *recorder) recordPull(ctx context.Context, request CaptureRequest) error {
	pull, err := r.origin.GitHub.PullRequest(ctx, request.Repository, request.Number)
	if err != nil {
		return err
	}
	if !strings.EqualFold(pull.HeadRepository, request.Repository) {
		return errors.New("its branch is in another repository, whose history cannot be read")
	}
	commit := request.Commit
	if commit == "" {
		commit = pull.HeadSHA
	}
	history, err := r.origin.GitHub.BranchHistory(ctx, request.Repository, pull.HeadBranch)
	if err != nil {
		return err
	}
	if err := r.recordPushes(history, commit, request.At, pull.ClosedAt); err != nil {
		return err
	}
	r.document.PullRequest = PullRequest{
		Repository: request.Repository, Number: pull.Number, Title: pull.Title, Author: Account(pull.Author), Draft: pull.Draft,
		Head: Branch{Name: pull.HeadBranch, SHA: commit}, Base: Branch{Name: pull.BaseBranch, SHA: pull.BaseSHA}, DefaultBranch: pull.DefaultBranch,
	}
	return nil
}

// recordPushes finds the time in which the commit was the head of the open
// pull request and keeps the pushes up to then, back to the creation of the
// branch. A later branch of the same name is left out.
func (r *recorder) recordPushes(history []facts.Push, commit string, at time.Time, closed *time.Time) error {
	end := r.origin.Now()
	if closed != nil {
		end = closed.Add(-time.Second)
	}
	if !at.IsZero() {
		if at.After(end) {
			return fmt.Errorf("at %s it was closed already", at.Format(time.RFC3339))
		}
		end = at
	}
	index := slices.IndexFunc(history, func(push facts.Push) bool { return push.After == commit && !push.At.After(end) })
	if index < 0 {
		return fmt.Errorf("GitHub has no record of a push of %s to its branch before %s", commit, end.Format(time.RFC3339))
	}
	if index > 0 && !history[index-1].At.After(end) {
		if !at.IsZero() {
			return fmt.Errorf("at %s the branch was at another commit", at.Format(time.RFC3339))
		}
		end = history[index-1].At.Add(-time.Second)
	}
	r.headPushed = history[index].At
	r.document.AsOf = end.UTC().Truncate(time.Second)
	if r.document.AsOf.Before(r.headPushed) {
		r.document.AsOf = r.headPushed.UTC()
	}
	for _, push := range history[index:] {
		r.document.Pushes = append(r.document.Pushes, Push{At: push.At.UTC(), Action: push.Action, After: push.After, Actor: Account(push.Actor)})
		if push.Action == github.BranchCreated {
			return nil
		}
	}
	return errors.New("the creation of its branch is not recorded")
}

// recordTitle undoes every change of the title after asOf.
func (r *recorder) recordTitle(ctx context.Context, request CaptureRequest) error {
	events, err := r.origin.GitHub.PullEvents(ctx, request.Repository, request.Number)
	if err != nil {
		return err
	}
	renamed := false
	for _, event := range events {
		if !event.At.After(r.document.AsOf) {
			continue
		}
		if event.Name == github.EventRenamed && !renamed {
			r.document.PullRequest.Title, renamed = event.OldTitle, true
		}
		if event.Name == github.EventBaseChanged {
			r.gap("the base branch changed later, and GitHub does not say what it was")
		}
	}
	return nil
}

func (r *recorder) recordCommits(ctx context.Context, request CaptureRequest) error {
	pull := &r.document.PullRequest
	comparison, err := r.origin.GitHub.Compare(ctx, request.Repository, pull.Base.SHA, pull.Head.SHA)
	if err != nil {
		return err
	}
	r.comparison = comparison
	pull.Base.SHA = comparison.MergeBase
	for _, commit := range comparison.Commits {
		r.document.Commits = append(r.document.Commits, Commit{SHA: commit.SHA, AuthorID: commit.Author, Verified: commit.Verified, SignedBy: commit.Origin})
	}
	r.archive, err = r.origin.GitHub.Archive(ctx, request.Repository, pull.Head.SHA)
	return err
}

func (r *recorder) recordChecks(ctx context.Context, request CaptureRequest) error {
	checks, err := r.origin.GitHub.TimedChecks(ctx, request.Repository, r.document.PullRequest.Head.SHA)
	if err != nil {
		return err
	}
	for _, check := range checks {
		switch {
		case check.StartedAt.After(r.document.AsOf):
			r.gap("the check %s ran later, and GitHub does not say whether it had run before", check.Name)
			continue
		case check.FinishedAt.After(r.document.AsOf):
			r.gap("the check %s finished later, so it is recorded as pending", check.Name)
			check.State = facts.CheckPending
		}
		r.document.Checks = append(r.document.Checks, Check(check.Check))
	}
	return nil
}

func (r *recorder) recordAdvisories(request CaptureRequest) {
	if request.AssumeNoAdvisories {
		r.document.Advisories = &Advisories{Scanner: assumedScanner, ScannedAt: r.document.AsOf}
		return
	}
	r.gap("no advisory scan is recorded, so the code checks hold with %s; add advisories to %s", policy.AdvisoriesUnscanned, CaseName)
}

// observe lets production code look at the pull request through the recorder.
func (r *recorder) observe(ctx context.Context) (view, error) {
	pull := r.document.PullRequest
	snapshot, err := controller.Gather(ctx, controller.Sources{
		PullRequests: r, Releases: r, Ledger: r, Enrichers: []controller.Enricher{newPlayback(&Case{Document: r.document})},
		Logger: slog.New(slog.DiscardHandler), Now: r.moment,
	}, pull.Repository, pull.Number)
	if err = errors.Join(append(r.failures, err)...); err != nil {
		return view{}, err
	}
	desk := &material.Desk{
		GitHub: r, HTTP: r.origin.HTTP,
		Endpoints: material.Endpoints{NPM: r.origin.Endpoints.NPM, PyPI: r.origin.Endpoints.PyPI, Crates: r.origin.Endpoints.Crates},
	}
	collected, err := desk.Collect(ctx, snapshot)
	if err = errors.Join(append(r.failures, err)...); err != nil {
		return view{}, err
	}
	for _, update := range snapshot.Updates {
		if !update.Indirect {
			r.keepNotes(ctx, desk, update, collected)
		}
	}
	return view{Snapshot: snapshot, Material: collected}, nil
}

// keepNotes keeps the releases between the two versions, including those that
// did not fit into the material, and the one before them, which shows that
// none is missing. The replay then says the same about them.
func (r *recorder) keepNotes(ctx context.Context, desk *material.Desk, update facts.Update, collected review.Material) {
	repository, err := desk.Source(ctx, update)
	if err != nil {
		return
	}
	if source := (Source{Datasource: update.Datasource, Package: update.Package, Repository: repository}); oneOf(update.Datasource, facts.NPM, facts.PyPI, facts.Crates) && !slices.Contains(r.document.Sources, source) {
		r.document.Sources = append(r.document.Sources, source)
	}
	foundOld := false
	for _, release := range r.published[repository] {
		shown := slices.ContainsFunc(collected.ReleaseNotes, func(note review.ReleaseNote) bool { return note.URL == release.URL })
		kept := slices.ContainsFunc(r.document.ReleaseNotes, func(note ReleaseNote) bool { return note.URL == release.URL })
		between, reached := isBetween(release.Tag, update)
		if !kept && (shown || between || reached && !foundOld) {
			r.document.ReleaseNotes = append(r.document.ReleaseNotes, ReleaseNote{
				Repository: repository, Tag: release.Tag, PublishedAt: release.PublishedAt.UTC(), URL: release.URL, Text: release.Body,
			})
		}
		foundOld = foundOld || reached
	}
}

func isBetween(tag string, update facts.Update) (between, reachedOld bool) {
	before, hasBefore := version.Parse(update.OldVersion)
	after, hasAfter := version.Parse(update.NewVersion)
	current, comparable := version.Parse(tag)
	if !hasBefore || !comparable {
		return false, false
	}
	return hasAfter && current.Compare(before) > 0 && current.Compare(after) <= 0, current.Compare(before) <= 0
}

func (r *recorder) write(directory string) error {
	if err := os.MkdirAll(filepath.Dir(directory), caseDirectoryMode); err != nil {
		return err
	}
	if err := os.Mkdir(directory, caseDirectoryMode); err != nil {
		return err
	}
	diff, err := formatDiff(r.comparison.Files)
	if err != nil {
		return errors.Join(err, os.Remove(directory))
	}
	document, err := yaml.Marshal(r.document)
	if err != nil {
		return errors.Join(err, os.Remove(directory))
	}
	contents := map[string][]byte{CaseName: document, DiffName: []byte(diff), archiveName: r.archive}
	for path, content := range r.before {
		contents[filepath.Join(BeforeName, filepath.FromSlash(path))] = []byte(content)
	}
	for name, content := range contents {
		path := filepath.Join(directory, name)
		if err := os.MkdirAll(filepath.Dir(path), caseDirectoryMode); err != nil {
			return err
		}
		if err := os.WriteFile(path, content, caseFileMode); err != nil {
			return err
		}
	}
	return nil
}

// PullRequest answers like the replay will, from what is recorded so far.
func (r *recorder) PullRequest(ctx context.Context, repository string, number int) (github.PullRequest, error) {
	pull, err := newPlayback(&Case{Document: r.document}).PullRequest(ctx, repository, number)
	pull.ChangedFiles = len(r.comparison.Files)
	return pull, err
}

// Pushes implements controller.PullRequests.
func (r *recorder) Pushes(ctx context.Context, repository, branch string) ([]facts.Push, error) {
	return newPlayback(&Case{Document: r.document}).Pushes(ctx, repository, branch)
}

// Checks implements controller.PullRequests.
func (r *recorder) Checks(ctx context.Context, repository, sha string) ([]facts.Check, error) {
	return newPlayback(&Case{Document: r.document}).Checks(ctx, repository, sha)
}

// Compare implements controller.PullRequests and material.GitHub.
func (r *recorder) Compare(context.Context, string, string, string) (github.Comparison, error) {
	return r.comparison, nil
}

// Archive implements material.GitHub.
func (r *recorder) Archive(context.Context, string, string) ([]byte, error) {
	return r.archive, nil
}

// FileContent keeps the earlier content of files whose diff GitHub left out.
func (r *recorder) FileContent(ctx context.Context, repository, path, commit string) ([]byte, error) {
	content, err := r.origin.GitHub.FileContent(ctx, repository, path, commit)
	if err != nil {
		r.failures = append(r.failures, err)
		return nil, err
	}
	for _, file := range r.comparison.Files {
		if file.Path == path && file.Patch == "" && commit == r.comparison.MergeBase {
			r.before[path] = string(content)
		}
	}
	return content, nil
}

// Resolve asks the registry and takes back what it can only have said later.
func (r *recorder) Resolve(ctx context.Context, repository string, update facts.Update, maxAge time.Duration) (facts.Release, error) {
	release, err := r.resolver.Resolve(ctx, repository, update, maxAge)
	if err != nil {
		r.failures = append(r.failures, err)
		return release, err
	}
	name := strings.TrimSpace(update.Package + " " + update.NewVersion)
	if release.Withdrawn != "" {
		r.gap("%s is withdrawn today (%s), and the registry does not say since when; add withdrawn if it was then", name, release.Withdrawn)
		release.Withdrawn = ""
	}
	if release.SupersededBy != "" && !r.existed(ctx, repository, update, release.SupersededBy, maxAge) {
		r.gap("%s followed %s, but only later or at an unknown time; add superseded_by if it was there", release.SupersededBy, name)
		release.SupersededBy = ""
	}
	if release.Content == facts.ContentDiffers {
		r.gap("what the registry serves for %s today is not what the change pins; that may have been different then", name)
	}
	for _, at := range []**time.Time{&release.PublishedAt, &release.ClaimedAt} {
		if *at != nil && (*at).After(r.document.AsOf) {
			r.gap("%s was published again later, and the registry does not say when it was first", name)
			*at = nil
		}
	}
	recorded := Release{
		Datasource: update.Datasource, Package: update.Package, Version: update.NewVersion, Digest: update.NewDigest, Availability: release.Availability,
		Content: release.Content, URL: release.Source, PublishedAt: release.PublishedAt, ClaimedAt: release.ClaimedAt, SupersededBy: release.SupersededBy,
	}
	if release.Content == facts.ContentMatches {
		recorded.FirstSeenAt = &r.headPushed
	}
	r.document.Releases = append(r.document.Releases, recorded)
	return release, nil
}

func (r *recorder) existed(ctx context.Context, repository string, update facts.Update, successor string, maxAge time.Duration) bool {
	update.NewVersion, update.NewDigest, update.Hashes = successor, "", nil
	release, err := r.resolver.Resolve(ctx, repository, update, maxAge)
	for _, at := range []*time.Time{release.PublishedAt, release.ClaimedAt} {
		if err == nil && at != nil {
			return !at.After(r.document.AsOf)
		}
	}
	return false
}

// FirstSeen is when the head commit was pushed: peephole would have seen it
// within minutes.
func (r *recorder) FirstSeen(context.Context, facts.Update, string) (time.Time, error) {
	return r.headPushed, nil
}

// Releases implements material.GitHub.
func (r *recorder) Releases(ctx context.Context, repository, source string) ([]github.Release, error) {
	published, err := r.origin.GitHub.ReleasesBefore(ctx, repository, source, r.document.AsOf)
	if err != nil {
		return nil, err
	}
	known := r.known(source, published)
	if len(published) < github.ReleasesListed {
		return known, nil
	}
	if !slices.Contains(r.document.CutReleaseLists, source) {
		r.document.CutReleaseLists = append(r.document.CutReleaseLists, source)
	}
	for len(known) < github.ReleasesListed {
		known = append(known, github.Release{Tag: notListed})
	}
	return known, nil
}

// Public implements material.GitHub.
func (r *recorder) Public(ctx context.Context, repository, source string) (bool, error) {
	return r.origin.GitHub.Public(ctx, repository, source)
}

// Release implements material.GitHub.
func (r *recorder) Release(ctx context.Context, repository, source, tag string) (github.Release, error) {
	release, err := r.origin.GitHub.Release(ctx, repository, source, tag)
	if err != nil {
		return release, err
	}
	if known := r.known(source, []github.Release{release}); len(known) > 0 {
		return known[0], nil
	}
	return github.Release{}, github.ErrNotFound
}

// known leaves out releases from after asOf and those whose text may have
// been changed after it.
func (r *recorder) known(source string, published []github.Release) []github.Release {
	var known []github.Release
	for _, release := range published {
		if release.Draft || release.PublishedAt == nil || release.PublishedAt.After(r.document.AsOf) {
			continue
		}
		if release.UpdatedAt != nil && release.UpdatedAt.After(r.document.AsOf) {
			r.gap("the release notes %s of %s were touched later and are left out; add them if they say nothing new", release.Tag, source)
			continue
		}
		known = append(known, release)
		if !slices.ContainsFunc(r.published[source], func(other github.Release) bool { return other.URL == release.URL }) {
			r.published[source] = append(r.published[source], release)
		}
	}
	return known
}
