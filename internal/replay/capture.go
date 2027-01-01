package replay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
	"golang.org/x/mod/module"

	"github.com/sharpintelligence/peephole/internal/action"
	"github.com/sharpintelligence/peephole/internal/advisory"
	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/chartimage"
	"github.com/sharpintelligence/peephole/internal/controller"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/imagescan"
	"github.com/sharpintelligence/peephole/internal/material"
	"github.com/sharpintelligence/peephole/internal/miselock"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/pypi"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/upstream"
)

const (
	caseDirectoryMode = 0o700
	caseFileMode      = 0o600
)

// ErrCapture means a pull request cannot be recorded as it was.
var ErrCapture = errors.New("cannot record this pull request")

// CaptureRequest names the pull request, the commit and the right answer.
// Commit defaults to the current head, and At to the last moment at which
// that commit was the head of the open pull request. Policy says where the
// releases of images are published, and Scans names a file with the image scans.
// PrivateModules holds patterns as in GOPRIVATE of modules nobody is asked about.
type CaptureRequest struct {
	Repository     string
	Number         int
	Commit         string
	At             time.Time
	Expect         Expectation
	Scans          string
	Policy         *policy.Policy
	Output         string
	PrivateModules []string
}

// Complete reports whether the request says everything a case needs.
func (r CaptureRequest) Complete() bool {
	var found problemList
	r.Expect.problems(&found)
	return len(found) == 0 && github.ValidRepository(r.Repository) && r.Number > 0 && r.Output != "" && (r.Commit == "" || commitHash.MatchString(r.Commit))
}

// Origin is where a case is recorded from. HTTP must be safe to use with
// addresses taken from a pull request. ChecksumKeys are the keys that must
// have signed what the checksum database of Go says.
type Origin struct {
	GitHub       *github.Client
	HTTP         *http.Client
	DockerHub    string
	ChecksumKeys []string
	Now          func() time.Time
}

// recorder stands between production code and the network. It passes on only
// what was known at asOf and keeps what it passed on.
type recorder struct {
	origin     Origin
	resolver   *upstream.Resolver
	modules    *moduleRecorder
	services   map[string][]byte
	document   Document
	headPushed time.Time
	comparison github.Comparison
	archive    []byte
	before     map[string]string
	observed   map[facts.UpdateKey]facts.Observation
	baseTree   []github.TreeEntry
	policy     *policy.Policy
	upstream   map[string]*releaseHistory
	scans      []Scan
	packages   *packageRecorder
	pypi       *pypi.Client
	actions    *actionRecorder
	failures   []error
}

// releaseHistory is what production asked about one upstream repository.
// Production sees each tag point to the object that the replay will make up for
// it, and pointed has the tag with its own object by that one.
type releaseHistory struct {
	later  []github.Release
	tags   []string
	asked  bool
	absent []string

	compared bool
	pointed  map[string]github.Tag
}

// Capture records a pull request in a new directory, reads it back and checks
// that the replay sees exactly what was recorded.
func Capture(ctx context.Context, origin Origin, request CaptureRequest) (*Case, error) {
	r := &recorder{origin: origin, policy: request.Policy, before: map[string]string{}, observed: map[facts.UpdateKey]facts.Observation{}, upstream: map[string]*releaseHistory{}}
	r.document = Document{Version: FormatVersion, Expect: request.Expect, Files: Files{Archive: archiveName}}
	for _, step := range []func(context.Context, CaptureRequest) error{r.recordPull, r.recordTitle, r.recordCommits, r.recordChecks} {
		if err := step(ctx, request); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrCapture, err)
		}
	}
	r.modules = newModuleRecorder(origin, request.PrivateModules, r.moment, r.gap)
	r.packages = r.newPackageRecorder()
	r.pypi = pypi.NewClient(&http.Client{Transport: r.packages})
	r.actions = newActionRecorder(origin.GitHub, request.Repository, r.moment, r.gap, func(err error) { r.failures = append(r.failures, err) })
	if err := r.recordScans(request.Scans); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCapture, err)
	}
	seen, err := r.look(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCapture, err)
	}
	if err := r.write(request.Output); err != nil {
		return nil, err
	}
	recorded, err := Load(ctx, request.Output)
	if err == nil {
		err = errors.Join(r.actions.keptIn(recorded), sameView(ctx, recorded, request.Policy, seen))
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

func sameView(ctx context.Context, recorded *Case, rules *policy.Policy, seen view) error {
	answers := newPlayback(recorded)
	snapshot, prepared, err := establish(ctx, recorded, rules, answers)
	if err == nil {
		err = answers.complaint(func(string) bool { return false }, func(SourceFile) bool { return false })
	}
	if err != nil {
		return err
	}
	before, beforeErr := json.Marshal(seen)
	after, afterErr := json.Marshal(view{Snapshot: snapshot, Material: prepared.Material})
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
	if pull.Description != "" {
		r.gap("the description is left out, because GitHub does not say what it was then")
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

// recordTitle undoes every later change of the title and of being a draft.
func (r *recorder) recordTitle(ctx context.Context, request CaptureRequest) error {
	events, err := r.origin.GitHub.PullEvents(ctx, request.Repository, request.Number)
	if err != nil {
		return err
	}
	pull := &r.document.PullRequest
	renamed, switched := false, false
	for _, event := range events {
		if !event.At.After(r.document.AsOf) {
			continue
		}
		switch event.Name {
		case github.EventRenamed:
			if !renamed {
				pull.Title, renamed = event.OldTitle, true
			}
		case github.EventReady, github.EventDraft:
			if !switched {
				pull.Draft, switched = event.Name == github.EventReady, true
			}
		case github.EventBaseChanged:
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
	if !comparison.Linear {
		return errors.New("its branch contains a merge, which a case cannot show and production always holds")
	}
	if err := refuseTools(request.Policy, request.Repository, comparison.Files); err != nil {
		return err
	}
	r.comparison = comparison
	if comparison.MergeBase != pull.Base.SHA {
		r.gap("the base branch has moved since the branch started from it; production searches the merge of both, and the replay only the head commit, unless you add moved_to and the files")
	}
	pull.Base.SHA = comparison.MergeBase
	for _, commit := range comparison.Commits {
		r.document.Commits = append(r.document.Commits, Commit{SHA: commit.SHA, AuthorID: commit.Author, Verified: commit.Verified, SignedBy: commit.Origin})
	}
	r.archive, err = r.origin.GitHub.Archive(ctx, request.Repository, pull.Head.SHA)
	return err
}

// refuseTools refuses a change that can move a tool whose versions the policy
// allows, in a workflow, the files of mise or a Dockerfile, because what GitHub says about
// the release of a tool is not recorded.
func refuseTools(rules *policy.Policy, repository string, files []change.File) error {
	if !rules.Names(repository, facts.GitHubReleases) {
		return nil
	}
	if slices.ContainsFunc(files, func(file change.File) bool { return change.IsWorkflow(file.Path) }) {
		return errors.New("it changes a workflow, whose tool versions the policy allows and capture does not record; write the case by hand")
	}
	if len(rules.MiseTools) > 0 && slices.ContainsFunc(files, func(file change.File) bool { return miselock.Reads(file.Path) }) {
		return errors.New("it changes mise.toml or mise.lock, whose tool versions the policy allows and capture does not record; write the case by hand")
	}
	if len(rules.DockerfileArgs) > 0 && slices.ContainsFunc(files, func(file change.File) bool { return change.IsDockerfile(file.Path) }) {
		return errors.New("it changes a Dockerfile, whose tool versions the policy allows and capture does not record; write the case by hand")
	}
	return nil
}

func (r *recorder) recordChecks(ctx context.Context, request CaptureRequest) error {
	checks, err := r.origin.GitHub.TimedChecks(ctx, request.Repository, r.document.PullRequest.Head.SHA)
	if errors.Is(err, github.ErrUnexplained) {
		r.gap("GitHub did not say who set the failed statuses, so no explanation of them counts as the bot's own")
	} else if err != nil {
		return err
	}
	for _, check := range checks {
		switch {
		case check.StartedAt.After(r.document.AsOf):
			r.gap("the check %s ran later, and GitHub does not say whether it had run before", check.Name)
			continue
		case check.FinishedAt.After(r.document.AsOf):
			r.gap("the check %s finished later, so it is recorded as pending", check.Name)
			check.State, check.AppSlug, check.Explanation = facts.CheckPending, "", ""
		}
		r.document.Checks = append(r.document.Checks, Check(check.Check))
	}
	return nil
}

// recordScans takes over finished scans. A scan made today knows more than one
// made then, so its data gets the date of asOf and the difference is a gap.
func (r *recorder) recordScans(path string) error {
	if path == "" {
		return nil
	}
	scans, err := ReadScans(path, r.origin.Now())
	if err != nil {
		return err
	}
	for _, scan := range scans {
		if scan.Report != nil && scan.DatabaseBuiltAt.After(r.document.AsOf) {
			r.gap("the scan of %s used vulnerability data from %s, so it can report what nobody knew then", scan.Image, scan.DatabaseBuiltAt.UTC().Format(time.RFC3339))
			scan.DatabaseBuiltAt = r.document.AsOf
		}
	}
	r.scans = scans
	return nil
}

// missScans says that no scan is recorded, if an update needs one. Go modules
// are looked up in the vulnerability database instead, the packages of a lock
// file on pypi.org and actions in GitHub's advisory database.
func (r *recorder) missScans(snapshot facts.Snapshot) {
	needed := slices.ContainsFunc(snapshot.Updates, func(update facts.Update) bool {
		_, inFiles := recordedInFiles[update.Datasource]
		return !inFiles
	})
	if len(r.scans) == 0 && needed {
		r.gap("no image scan is recorded, so the code checks hold with %s; add %s", policy.AdvisoriesUnscanned, ScansName)
	}
}

// look lets production code look at the pull request through the recorder. It
// looks again if a release of an action had to be taken back only when its
// notes were asked for, because production had judged by that release before.
func (r *recorder) look(ctx context.Context) (view, error) {
	for {
		seen, err := r.lookOnce(ctx)
		if err != nil {
			return view{}, err
		}
		if !r.actions.tookBack {
			r.recordBareTags()
			r.actions.missTouchedReleases()
			return seen, nil
		}
	}
}

func (r *recorder) lookOnce(ctx context.Context) (view, error) {
	r.actions.startOver()
	r.document.ReleaseNotes, r.upstream = nil, map[string]*releaseHistory{}
	r.resolver = upstream.New(r.origin.HTTP, r.origin.DockerHub, r.moment).WithModules(r.modules.modules).WithMovingTags(r.policy.TagMoves).WithPackages(r.pypi).WithActions(r.actions)
	if r.origin.GitHub.IsGitHubCom() {
		r.resolver = r.resolver.WithReleaseRepositories(releaseRepositories{sources: r, credentialRepository: r.document.PullRequest.Repository}, r.policy.ReleaseRepository)
	}
	pull := r.document.PullRequest
	logger := slog.New(slog.DiscardHandler)
	scanner := &advisory.Enricher{Images: &imagescan.Source{Scans: r.sofar()}, Files: r, Logger: logger}
	packages := &pypi.Enricher{Client: r.pypi, Now: r.moment}
	charts := &chartimage.Enricher{Files: r, Charts: r.sofar(), Logger: logger}
	definitions := &action.Enricher{GitHub: r.actions}
	advisories := &action.Advisories{Database: advisoryRecorder{r.actions}, Now: r.moment}
	snapshot, err := controller.Gather(ctx, controller.Sources{
		PullRequests: r, Releases: r, Modules: r.modules.modules, Policy: r.policy, Ledger: r, Inner: definitions,
		Enrichers: []controller.Enricher{r.modules.vulnerabilities, packages, definitions, advisories, scanner, charts}, Logger: logger, Now: r.moment,
	}, pull.Repository, pull.Number)
	if err = errors.Join(slices.Concat(r.modules.failures, r.failures, []error{err})...); err != nil {
		return view{}, err
	}
	if r.services, err = r.modules.record(ctx, snapshot); err != nil {
		return view{}, err
	}
	r.missScans(snapshot)
	r.policy.SettleTags(&snapshot)
	r.policy.SettleRollback(&snapshot)
	if err := r.refuseOtherSources(snapshot); err != nil {
		return view{}, err
	}
	if err := r.actions.settle(ctx, snapshot, &r.document); err != nil {
		return view{}, err
	}
	prepared, err := (&material.Desk{GitHub: r, Forge: forge{answers: r.sofar()}, Policy: r.policy, GitHubCom: true}).Prepare(ctx, snapshot)
	if err = errors.Join(append(r.failures, err)...); err != nil {
		return view{}, err
	}
	r.missForgejoSources(snapshot)
	return view{Snapshot: snapshot, Material: prepared.Material}, nil
}

// refuseOtherSources refuses an update whose source the replay takes from its
// name, or for a module or a package from the policy, which counts for nothing on a GitHub
// that is not github.com. A case does not say which GitHub it is from, and is
// replayed as one from github.com.
func (r *recorder) refuseOtherSources(snapshot facts.Snapshot) error {
	if r.origin.GitHub.IsGitHubCom() {
		return nil
	}
	replayed, here := &material.Desk{Policy: r.policy, GitHubCom: true}, &material.Desk{Policy: r.policy}
	for _, update := range snapshot.Updates {
		if update.Datasource == facts.GitHubActions {
			return fmt.Errorf("a case takes %s for an action of github.com, and it is recorded from another GitHub", update.Package)
		}
		_, there := replayed.SourceOf(update)
		if _, known := here.SourceOf(update); there && !known {
			if noun, onlyThere := map[facts.Datasource]string{facts.Go: "module", facts.PyPI: "package"}[update.Datasource]; onlyThere {
				return fmt.Errorf("the releases of the %s %s are read only from github.com, and it is recorded from another GitHub", noun, update.Package)
			}
			return fmt.Errorf("the name of %s says where its releases are only on github.com, and it is recorded from another GitHub: name its repository in release_sources", update.Package)
		}
	}
	return nil
}

// missForgejoSources says which sources were not read. A Forgejo host does not
// say when the notes of a release were last changed, so none of them is known
// to be from before asOf. No such host is asked, and production code sees
// what the replay will: a repository without tags.
func (r *recorder) missForgejoSources(snapshot facts.Snapshot) {
	var missed []string
	for _, update := range snapshot.Updates {
		source, mapped := r.policy.ReleaseSource(update.Package)
		if update.Datasource != facts.Container || !mapped || source.Forgejo == "" || slices.Contains(missed, source.Key()) {
			continue
		}
		missed = append(missed, source.Key())
		r.gap("the releases of %s are on a Forgejo host, which does not say when their notes were last changed, so they are left out; add them to release_notes and bare_tags as they were then", source.Key())
	}
}

// sofar is the case as far as it is recorded.
func (r *recorder) sofar() *playback {
	return newPlayback(&Case{Document: r.document, scans: r.scans, actions: r.actions.records})
}

// recordBareTags keeps the tags production found no release for. If it did not
// look for any release, or also compared a file at two tags, then the tags
// themselves decided, so all that have no release notes are kept.
func (r *recorder) recordBareTags() {
	for _, source := range slices.Sorted(maps.Keys(r.upstream)) {
		history := r.upstream[source]
		tags := history.absent
		if !history.asked || history.compared {
			tags = slices.DeleteFunc(slices.Clone(history.tags), func(tag string) bool {
				return slices.ContainsFunc(r.document.ReleaseNotes, func(note ReleaseNote) bool { return note.Repository == source && note.Tag == tag })
			})
		}
		for _, tag := range slices.Compact(slices.Sorted(slices.Values(tags))) {
			r.document.BareTags = append(r.document.BareTags, BareTag{Repository: source, Tag: tag})
		}
	}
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
	recorded, err := r.actions.files()
	if err != nil {
		return errors.Join(err, os.Remove(directory))
	}
	contents := map[string][]byte{CaseName: document, DiffName: []byte(diff), archiveName: r.archive}
	if len(r.scans) > 0 {
		if contents[ScansName], err = json.Marshal(r.scans); err != nil {
			return errors.Join(err, os.Remove(directory))
		}
	}
	for path, content := range r.services {
		contents[filepath.Join(GoName, filepath.FromSlash(path))] = content
	}
	for path, content := range r.before {
		contents[filepath.Join(BeforeName, filepath.FromSlash(path))] = []byte(content)
	}
	maps.Copy(contents, r.packages.files())
	for path, content := range recorded {
		contents[filepath.Join(ActionsName, filepath.FromSlash(path))] = []byte(content)
	}
	if err := writeBelow(directory, contents); err != nil {
		return errors.Join(err, os.RemoveAll(directory))
	}
	return nil
}

// writeBelow writes files whose paths others chose, and none outside the
// directory.
func writeBelow(directory string, contents map[string][]byte) error {
	root, err := os.OpenRoot(directory)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	for path, content := range contents {
		if err := root.MkdirAll(filepath.Dir(path), caseDirectoryMode); err != nil {
			return err
		}
		if err := root.WriteFile(path, content, caseFileMode); err != nil {
			return err
		}
	}
	return nil
}

// PullRequest answers like the replay will, from what is recorded so far.
func (r *recorder) PullRequest(ctx context.Context, repository string, number int) (github.PullRequest, error) {
	pull, err := r.sofar().PullRequest(ctx, repository, number)
	pull.ChangedFiles = len(r.comparison.Files)
	return pull, err
}

// Pushes implements controller.PullRequests.
func (r *recorder) Pushes(ctx context.Context, repository, branch string) ([]facts.Push, error) {
	return r.sofar().Pushes(ctx, repository, branch)
}

// Checks implements controller.PullRequests.
func (r *recorder) Checks(ctx context.Context, repository, sha string) ([]facts.Check, error) {
	return r.sofar().Checks(ctx, repository, sha)
}

// Compare implements controller.PullRequests and material.GitHub.
func (r *recorder) Compare(context.Context, string, string, string) (github.Comparison, error) {
	return r.comparison, nil
}

// Archive implements material.GitHub.
func (r *recorder) Archive(context.Context, string, string) ([]byte, error) {
	return r.archive, nil
}

// Tree implements controller.PullRequests.
func (r *recorder) Tree(ctx context.Context, repository, commit string) ([]github.TreeEntry, error) {
	tree, err := r.origin.GitHub.Tree(ctx, repository, commit)
	if err != nil {
		r.failures = append(r.failures, err)
	}
	if commit == r.comparison.MergeBase {
		r.baseTree = tree
	}
	return tree, err
}

// Blob keeps the earlier content of files whose diff GitHub left out.
func (r *recorder) Blob(ctx context.Context, repository, sha string) ([]byte, error) {
	content, err := r.origin.GitHub.Blob(ctx, repository, sha)
	if err != nil {
		r.failures = append(r.failures, err)
		return nil, err
	}
	for _, file := range r.comparison.Files {
		if file.Patch == "" && slices.ContainsFunc(r.baseTree, func(entry github.TreeEntry) bool { return entry.Path == file.Path && entry.SHA == sha }) {
			r.before[file.Path] = string(content)
		}
	}
	return content, nil
}

// BranchHead implements material.GitHub.
func (r *recorder) BranchHead(ctx context.Context, repository, branch string) (string, error) {
	return r.sofar().BranchHead(ctx, repository, branch)
}

// recordSighting assumes that peephole saw a version serve the pinned content
// since the push, if it still does.
func (r *recorder) recordSighting(update facts.Update, content facts.ContentState) []Sighting {
	if content != facts.ContentMatches {
		return nil
	}
	r.gap("what peephole itself saw the registries serve is not known; it is recorded as if each version had served the pinned digest from the push until then")
	return []Sighting{{Digest: update.NewDigest, FirstSeenAt: r.headPushed, LastSeenAt: r.document.AsOf}}
}

// recordRelease keeps one entry for each version and digest.
func (r *recorder) recordRelease(recorded Release) {
	if !slices.ContainsFunc(r.document.Releases, func(known Release) bool {
		return known.Package == recorded.Package && known.Version == recorded.Version && known.Digest == recorded.Digest
	}) {
		r.document.Releases = append(r.document.Releases, recorded)
	}
}

// resolveFromFiles looks a Go module or an action up in what the services or
// GitHub said then. The files of the case say all of it, except what peephole
// saw before.
func (r *recorder) resolveFromFiles(ctx context.Context, update facts.Update, maxAge time.Duration) (facts.Release, error) {
	release, err := r.resolver.Resolve(ctx, update, maxAge)
	if seen := r.recordSighting(update, release.Content); len(seen) > 0 {
		r.recordRelease(Release{Datasource: update.Datasource, Package: update.Package, Version: update.NewVersion, Digest: update.NewDigest, Sightings: seen})
	}
	return release, err
}

// Resolve asks the registry and takes back what it can only have said later.
// The answers of pypi.org are files of the case, and the packageRecorder has
// taken back what was later before the resolver reads them.
func (r *recorder) Resolve(ctx context.Context, update facts.Update, maxAge time.Duration) (facts.Release, error) {
	if update.Datasource == facts.Go {
		r.modules.moving = module.Version{Path: update.Package, Version: update.NewVersion}
	}
	if update.Datasource == facts.Go || update.Datasource == facts.GitHubActions {
		return r.resolveFromFiles(ctx, update, maxAge)
	}
	r.packages.moves[update.Package] = update.NewVersion
	release, err := r.resolver.Resolve(ctx, update, maxAge)
	if err != nil {
		r.failures = append(r.failures, err)
		return release, err
	}
	name := strings.TrimSpace(update.Package + " " + update.NewVersion)
	if update.Datasource == facts.PyPI {
		if release.Content == facts.ContentDiffers {
			r.gap("the files pypi.org states for %s are not those the lock file names, and it does not say whether they were then; if they were, add them and the list of versions to %s", name, PyPIName)
		}
		return release, nil
	}
	if release.Content == facts.ContentDiffers {
		r.gap("%s serves something else today than the change pins, and when that began is not known; add what it served then and when", name)
	}
	if release.Gone != "" {
		r.gap("%s: %s today; add gone if it was so then", name, release.Gone)
		release.Gone = ""
	}
	if release.Availability == facts.Missing {
		r.gap("the registry does not have %s today; it may have had it then", name)
	}
	if release.PublishedAt != nil && release.PublishedAt.After(r.document.AsOf) {
		r.gap("%s was pushed again later, and the registry does not say when it was before", name)
		release.PublishedAt = nil
	}
	if release.Withdrawn != "" {
		r.gap("%s is withdrawn today (%s); add withdrawn if it was then", name, release.Withdrawn)
		release.Withdrawn = ""
	}
	if release.SupersededBy != "" {
		r.gap("%s followed soon after %s; add superseded_by if it was there", release.SupersededBy, name)
		release.SupersededBy = ""
	}
	if update.Datasource == facts.Helm {
		r.gap("the default images of the chart %s are not recorded; add chart with those of the old and the new version", name)
	}
	if release.ApartFrom != "" {
		r.gap("%s does not serve the content of %s today; add that to tags and as apart_from if it was so then", name, release.ApartFrom)
		release.ApartFrom = ""
	}
	if len(release.Newer) > 0 {
		r.gap("the registry has %s today, which is newer than %s; add it to tags if it was there", release.Newer[0].Version, name)
		release.Newer = nil
	}
	release.ClaimedAt, release.TagsListedAt = nil, time.Time{}
	recorded := Release{
		TagsUnlisted: release.TagsUnlisted,
		Datasource:   update.Datasource, Package: update.Package, Version: update.NewVersion, Digest: update.NewDigest,
		Availability: release.Availability, Serves: release.ServedDigest, URL: release.Source, PublishedAt: release.PublishedAt,
	}
	recorded.Sightings = r.recordSighting(update, release.Content)
	r.recordRelease(recorded)
	return release, nil
}

// DateTags implements controller.Ledger. Newer tags are taken back before.
func (r *recorder) DateTags(context.Context, facts.Update, []string, time.Duration) (map[string]facts.TagDates, error) {
	return map[string]facts.TagDates{}, nil
}

// Observe implements controller.Ledger.
func (r *recorder) Observe(_ context.Context, update facts.Update, answer facts.Observation) error {
	r.observed[update.Key()] = answer
	return nil
}

// StillGone implements controller.Ledger. A capture knows of no gap.
func (r *recorder) StillGone(context.Context, facts.Update) (bool, error) {
	return false, nil
}

// FilesReturnedAt implements controller.Ledger. A capture knows of no gap.
func (r *recorder) FilesReturnedAt(context.Context, facts.Update) (time.Time, error) {
	return time.Time{}, nil
}

// Sightings answers like the replay will.
func (r *recorder) Sightings(ctx context.Context, update facts.Update) (facts.Sightings, error) {
	ledger := r.sofar()
	if err := ledger.Observe(ctx, update, r.observed[update.Key()]); err != nil {
		return facts.Sightings{}, err
	}
	return ledger.Sightings(ctx, update)
}

// Repository implements material.GitHub. Of the answer a case keeps whether
// the source is public, and its name if that is another one than was asked for.
// The repository of an action has more, in a file of its own.
func (r *recorder) Repository(ctx context.Context, repository, source string) (github.Repository, error) {
	if r.actions.holds(source) {
		return r.actions.Repository(ctx, source)
	}
	found, err := r.origin.GitHub.Repository(ctx, repository, source)
	if err != nil && !errors.Is(err, github.ErrNotFound) {
		r.failures = append(r.failures, err)
		return github.Repository{}, err
	}
	if !found.Public && !slices.Contains(r.document.PrivateSources, source) {
		r.document.PrivateSources = append(r.document.PrivateSources, source)
	}
	if found.Public && !strings.EqualFold(found.FullName, source) {
		if r.document.RenamedSources == nil {
			r.document.RenamedSources = map[string]string{}
		}
		r.document.RenamedSources[source] = found.FullName
	}
	return r.sofar().Repository(ctx, repository, source)
}

// Tags leaves out the tags whose release came later.
func (r *recorder) Tags(ctx context.Context, repository, source, prefix string) ([]github.Tag, error) {
	if r.actions.holds(source) {
		return r.actions.Tags(ctx, source, prefix)
	}
	history, known := r.upstream[source]
	if !known {
		later, err := r.origin.GitHub.ReleasesAfter(ctx, repository, source, r.document.AsOf)
		if err != nil {
			r.failures = append(r.failures, err)
			return nil, err
		}
		history = &releaseHistory{later: later, pointed: map[string]github.Tag{}}
		r.upstream[source] = history
	}
	tags, err := r.origin.GitHub.Tags(ctx, repository, source, prefix)
	if err != nil {
		r.failures = append(r.failures, err)
		return nil, err
	}
	tags = slices.DeleteFunc(tags, func(tag github.Tag) bool {
		return slices.ContainsFunc(history.later, func(release github.Release) bool { return release.Tag == tag.Name })
	})
	for index, tag := range tags {
		history.tags = append(history.tags, tag.Name)
		tags[index].Object = r.sofar().objectOf(source, tag.Name)
		history.pointed[tags[index].Object] = tag
	}
	return tags, nil
}

// Release leaves out a release whose text may have been changed after asOf.
func (r *recorder) Release(ctx context.Context, repository, source, tag string) (github.Release, error) {
	if r.actions.holds(source) {
		release, err := r.actions.notesOf(ctx, source, tag)
		if err == nil {
			r.recordNote(source, release)
		}
		return release, err
	}
	history := r.upstream[source]
	history.asked = true
	release, err := r.origin.GitHub.Release(ctx, repository, source, tag)
	if err == nil && (release.UpdatedAt == nil || release.UpdatedAt.After(r.document.AsOf)) {
		r.gap("the release notes %s of %s may have been touched later and are left out; move them from bare_tags to release_notes if they say nothing new", tag, source)
		err = github.ErrNotFound
	}
	if err == nil && release.PublishedAt == nil {
		err = fmt.Errorf("%w: the release %s of %s has no date", github.ErrIncomplete, tag, source)
	}
	if err != nil {
		history.absent = append(history.absent, tag)
		return github.Release{}, err
	}
	r.recordNote(source, release)
	return release, nil
}

func (r *recorder) recordNote(source string, release github.Release) {
	note := ReleaseNote{Repository: source, Tag: release.Tag, PublishedAt: release.PublishedAt.UTC(), URL: release.URL, Text: release.Body}
	if !slices.Contains(r.document.ReleaseNotes, note) {
		r.document.ReleaseNotes = append(r.document.ReleaseNotes, note)
	}
}
