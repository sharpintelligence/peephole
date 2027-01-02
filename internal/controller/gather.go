package controller

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/gomodule"
	"github.com/sharpintelligence/peephole/internal/miselock"
	"github.com/sharpintelligence/peephole/internal/pinfix"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/upstream"
	"github.com/sharpintelligence/peephole/internal/uvlock"
)

const (
	maxUpdates         = 200
	maxRememberedDiffs = 1000
	maxLeftBehindLines = 100
)

// RepositoryVersion is the name under which the ledger keeps the number of the
// repository of an action, a tool, a Go module or a package of pypi.org, next to
// the versions. No version can have it.
const RepositoryVersion = "(repository)"

// errMoved means the pull request changed while it was examined, so the facts belong to nothing.
var errMoved = errors.New("the pull request changed while it was examined")

// PullRequests reads one pull request, its commits and their files.
type PullRequests interface {
	PullRequest(ctx context.Context, repository string, number int) (github.PullRequest, error)
	Compare(ctx context.Context, repository, base, head string) (github.Comparison, error)
	Tree(ctx context.Context, repository, commit string) ([]github.TreeEntry, error)
	Blob(ctx context.Context, repository, sha string) ([]byte, error)
	Pushes(ctx context.Context, repository, branch string) ([]facts.Push, error)
	Checks(ctx context.Context, repository, sha string) ([]facts.Check, error)
}

// GitHub is what the controller needs from the GitHub client.
type GitHub interface {
	PullRequests
	OpenPullRequests(ctx context.Context, repository string) ([]github.PullRequest, error)
	CreateComment(ctx context.Context, repository string, number int, text string) (int64, error)
	UpdateComment(ctx context.Context, repository string, id int64, text string) error
	Remaining() int
}

// Releases looks up what a registry says about an update.
type Releases interface {
	Resolve(ctx context.Context, update facts.Update, maxAge time.Duration) (facts.Release, error)
}

// Modules works out which Go modules a change moves.
type Modules interface {
	Analyze(ctx context.Context, change gomodule.Change) (gomodule.Result, error)
}

// Ledger remembers what registries were seen to serve for a version, and
// whether the content an update pins could not be pulled and is not known to
// be back.
type Ledger interface {
	Observe(ctx context.Context, update facts.Update, answer facts.Observation) error
	Sightings(ctx context.Context, update facts.Update) (facts.Sightings, error)
	StillGone(ctx context.Context, update facts.Update) (bool, error)
	FilesReturnedAt(ctx context.Context, update facts.Update) (time.Time, error)
	DateTags(ctx context.Context, update facts.Update, line []string, age time.Duration) (map[string]facts.TagDates, error)
}

// Enricher adds facts another component established, such as an advisory
// scan. When it fails, the snapshot is marked incomplete and holds.
type Enricher interface {
	Name() string
	Enrich(ctx context.Context, snapshot *facts.Snapshot) error
}

// Inner finds the actions that an updated action pins in its own steps and
// moves with the update. Each one becomes an update of the change.
type Inner interface {
	Inner(ctx context.Context, update facts.Update) ([]facts.Update, error)
}

// Sources are where the facts about a pull request come from. Modules are
// asked about a change of go.mod or go.sum where Policy has a rule for Go
// modules in the repository; without either, such a change is a file nobody
// reads. A uv.lock file is compared where Policy has a rule for pypi,
// and mise.toml with mise.lock where it has one for the releases of tools and
// names tools of mise. Without Inner, a pin that an action moves inside stays a difference
// of its definition. PinRules are, by repository, the pairings of versions and
// checksums that a file cannot show by itself; they only word a reason.
type Sources struct {
	PullRequests PullRequests
	Releases     Releases
	Modules      Modules
	Policy       *policy.Policy
	Ledger       Ledger
	Inner        Inner
	Enrichers    []Enricher
	PinRules     map[string][]pinfix.Rule
	Logger       *slog.Logger
	Now          func() time.Time
}

// Gather collects the facts about one pull request the way a poll does. It
// records and reports nothing.
func Gather(ctx context.Context, sources Sources, repository string, number int) (facts.Snapshot, error) {
	return gatherer{
		gitHub: sources.PullRequests, releases: sources.Releases, modules: sources.Modules, policy: sources.Policy, ledger: sources.Ledger, inner: sources.Inner, enrichers: sources.Enrichers,
		pinRules: sources.PinRules, logger: sources.Logger, now: sources.Now, maxAge: upstream.PollAnswerAge, diffs: map[string]reading{},
	}.gather(ctx, repository, number)
}

type gatherer struct {
	gitHub    PullRequests
	releases  Releases
	modules   Modules
	policy    *policy.Policy
	ledger    Ledger
	inner     Inner
	enrichers []Enricher
	pinRules  map[string][]pinfix.Rule
	logger    *slog.Logger
	now       func() time.Time
	maxAge    time.Duration
	diffs     map[string]reading
	repairs   Repairs
}

// reading is what the changed files say.
type reading struct {
	change.Result
	packageFiles []string
	removed      []string
	leftBehind   []facts.LeftBehind
	askAgain     bool
}

// trees are the files of the two commits that are compared.
type trees struct {
	before []github.TreeEntry
	after  []github.TreeEntry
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
		{"what it repairs", g.addRepair},
		{"commits and files", g.addChange},
		{"pins inside the actions", g.addInner},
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
	addPinDates(&snapshot, g.now())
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
	snapshot.FailedSteps = append(snapshot.FailedSteps, facts.FailedStep{Step: name, Cause: err.Error()})
}

func describePull(repository string, pull github.PullRequest) facts.Snapshot {
	return facts.Snapshot{
		Subject: facts.Subject{Repository: repository, Number: pull.Number, HeadSHA: pull.HeadSHA, BaseBranch: pull.BaseBranch},
		Title:   pull.Title, Description: shorten(pull.Description), URL: pull.URL, BaseSHA: pull.BaseSHA, DefaultBranch: pull.DefaultBranch,
		HeadBranch: pull.HeadBranch, HeadRepository: pull.HeadRepository, Author: pull.Author, Labels: pull.Labels,
	}
}

// addRepair says which update a pull request repairs, if peephole made its head.
// What the bot wrote about that update takes the place of the description, in
// which the agent that made the repair speaks for it.
func (g gatherer) addRepair(ctx context.Context, pull github.PullRequest, snapshot *facts.Snapshot) error {
	if g.repairs == nil || g.policy.IsBot(pull.Author.ID) {
		return nil
	}
	recorded, known, err := g.repairs.RepairAt(ctx, snapshot.Subject.Repository, pull.Number, pull.HeadSHA)
	if err != nil || !known {
		return err
	}
	snapshot.Repair = &facts.Repair{Number: recorded.Carried, HeadSHA: recorded.CarriedSHA}
	snapshot.Description = ""
	carried, err := g.gitHub.PullRequest(ctx, snapshot.Subject.Repository, recorded.Carried)
	if err != nil {
		return err
	}
	snapshot.Repair.Current, snapshot.Description = carried.Open, shorten(carried.Description)
	return nil
}

func (g gatherer) addChange(ctx context.Context, pull github.PullRequest, snapshot *facts.Snapshot) error {
	comparison, err := g.gitHub.Compare(ctx, snapshot.Subject.Repository, pull.BaseSHA, pull.HeadSHA)
	if err != nil {
		return err
	}
	snapshot.Commits = comparison.Commits
	for _, file := range comparison.Files {
		snapshot.Files = append(snapshot.Files, file.Path)
		if file.Previous != "" && file.Previous != file.Path {
			snapshot.Files = append(snapshot.Files, file.Previous)
		}
	}
	found, err := g.analyze(ctx, snapshot.Subject, comparison)
	snapshot.PackageFiles, snapshot.Removed = found.packageFiles, found.removed
	if err != nil {
		return err
	}
	snapshot.Updates, snapshot.Unexpected, snapshot.SecretFiles = slices.Clone(found.Updates), found.Unexpected, found.SecretFiles
	snapshot.LeftBehind = found.leftBehind
	for _, missing := range found.Incomplete {
		snapshot.Incomplete = append(snapshot.Incomplete, missing)
		snapshot.FailedSteps = append(snapshot.FailedSteps, facts.FailedStep{Step: missing, Cause: "there is none before or after the change"})
	}
	snapshot.WorkflowFiles = found.Workflows
	if len(found.Updates) > 0 && !change.VersionsAgree(pull.Title, found.Updates) {
		snapshot.TitleMismatch = "the diff does not move to the version the title announces: " + pull.Title
	}
	if len(comparison.Commits) != pull.Commits || len(comparison.Files) != pull.ChangedFiles {
		return fmt.Errorf("%w: the pull request has %d commits and %d files, the comparison %d and %d",
			github.ErrIncomplete, pull.Commits, pull.ChangedFiles, len(comparison.Commits), len(comparison.Files))
	}
	return nil
}

// addInner adds the actions that the updated actions pin inside. One that the
// change updates anyway stays that update, and so does the first of two that
// are the same: it gets the files of the action around the other one and the
// step there, so that rules are matched against every workflow that runs it.
// Nothing is added beyond the number of updates that are looked up: a pin
// without an update stays a difference of the action around it.
func (g gatherer) addInner(ctx context.Context, _ github.PullRequest, snapshot *facts.Snapshot) error {
	if g.inner == nil || len(snapshot.Updates) > maxUpdates {
		return nil
	}
	for _, update := range slices.Clone(snapshot.Updates) {
		if update.Datasource != facts.GitHubActions {
			continue
		}
		found, err := g.inner.Inner(ctx, update)
		if err != nil {
			return fmt.Errorf("read the pins inside %s: %w", update.Package, err)
		}
		for _, inner := range found {
			known := slices.IndexFunc(snapshot.Updates, func(other facts.Update) bool { return other.Key() == inner.Key() })
			switch {
			case known >= 0:
				alsoInside(&snapshot.Updates[known], inner)
			case len(snapshot.Updates) < maxUpdates:
				snapshot.Updates = append(snapshot.Updates, inner)
			}
		}
	}
	return nil
}

// alsoInside notes on a known update that one more action moves the same pin.
func alsoInside(known *facts.Update, inner facts.Update) {
	files := slices.Clone(known.Files)
	for _, file := range inner.Files {
		if !slices.Contains(files, file) {
			files = append(files, file)
		}
	}
	known.Files = files
	if inner.Inside != nil {
		known.AlsoInside = append(slices.Clone(known.AlsoInside), *inner.Inside)
	}
}

// analyze reads the files that must be read in full and works out the
// updates. Go modules, uv.lock files and the files of mise are read only where
// a rule names their datasource, and are then no business of the other checks. The result depends only on two commits, so it is remembered, unless
// it says that something does not exist yet.
func (g gatherer) analyze(ctx context.Context, subject facts.Subject, comparison github.Comparison) (reading, error) {
	key := strings.Join([]string{subject.Repository, comparison.MergeBase, subject.HeadSHA}, " ")
	if known, found := g.diffs[key]; found {
		return known, nil
	}
	files := slices.Clone(comparison.Files)
	tools := g.toolInputs(subject.Repository)
	if g.policy != nil && (g.policy.Names(subject.Repository, facts.GitHubActions) || g.policy.Names(subject.Repository, facts.GitHubReleases)) {
		for index := range files {
			if files[index].Workflow = change.IsWorkflow(files[index].Path); files[index].Workflow {
				files[index].Tools = tools
			}
		}
	}
	arguments := g.toolArguments(subject.Repository)
	for index := range files {
		if change.IsDockerfile(files[index].Path) {
			files[index].Arguments = arguments
		}
	}
	var moduleFiles []change.File
	var result reading
	if g.modules != nil && g.policy != nil && g.policy.Names(subject.Repository, facts.Go) {
		isModuleFile := func(file change.File) bool { return gomodule.Reads(file.Path) }
		moduleFiles = slices.DeleteFunc(slices.Clone(files), func(file change.File) bool { return !isModuleFile(file) })
		files = slices.DeleteFunc(files, isModuleFile)
		for _, file := range moduleFiles {
			result.packageFiles = append(result.packageFiles, file.Path)
		}
	}
	var lockFiles []change.File
	var project *change.File
	if g.policy != nil && g.policy.Names(subject.Repository, facts.PyPI) {
		isLockFile := func(file change.File) bool { return uvlock.Reads(file.Path) }
		lockFiles = slices.DeleteFunc(slices.Clone(files), func(file change.File) bool { return !isLockFile(file) })
		files, project = takeProject(slices.DeleteFunc(files, isLockFile), lockFiles)
		if project != nil {
			result.packageFiles = append(result.packageFiles, project.Path)
		}
		for _, file := range lockFiles {
			result.packageFiles = append(result.packageFiles, file.Path)
		}
	}
	var toolFiles []change.File
	if g.policy != nil && len(g.policy.MiseTools) > 0 && g.policy.Names(subject.Repository, facts.GitHubReleases) {
		isToolFile := func(file change.File) bool { return miselock.Reads(file.Path) }
		toolFiles = slices.DeleteFunc(slices.Clone(files), func(file change.File) bool { return !isToolFile(file) })
		files = slices.DeleteFunc(files, isToolFile)
		for _, file := range toolFiles {
			result.packageFiles = append(result.packageFiles, file.Path)
		}
	}
	var known trees
	judged := g.policy != nil && g.policy.ReviewersJudge(subject.Repository)
	if judged || len(moduleFiles)+len(lockFiles)+len(toolFiles) > 0 || slices.ContainsFunc(files, change.NeedsContent) {
		var err error
		if known, err = g.readTrees(ctx, subject, comparison.MergeBase); err != nil {
			return result, err
		}
	}
	for index := range files {
		if judged {
			files[index].Mode = modeOf(known, files[index])
		}
		if change.NeedsContent(files[index]) {
			if err := g.readFile(ctx, subject.Repository, known, &files[index]); err != nil {
				return result, err
			}
		}
	}
	result.Result = change.Analyze(files)
	result.leftBehind = leftBehind(files, result.Unexpected, pinfix.RulesFor(g.pinRules, subject.Repository))
	if len(moduleFiles) > 0 {
		if err := g.addModules(ctx, subject, known, moduleFiles, &result); err != nil {
			return result, err
		}
	}
	if len(lockFiles) > 0 {
		if err := g.addLocks(ctx, subject, known, lockFiles, project, len(files) == 0 && len(moduleFiles)+len(toolFiles) == 0, &result); err != nil {
			return result, err
		}
	}
	if len(toolFiles) > 0 {
		if err := g.addToolFiles(ctx, subject, known, toolFiles, &result); err != nil {
			return result, err
		}
	}
	if result.askAgain {
		return result, nil
	}
	if len(g.diffs) >= maxRememberedDiffs {
		clear(g.diffs)
	}
	g.diffs[key] = result
	return result, nil
}

// toolInputs returns the inputs that name the version of a tool, for a
// repository in which a rule could allow such an update. In any other one the
// line of such an input stays a change that nobody reads.
func (g gatherer) toolInputs(repository string) []change.ToolInput {
	if g.policy == nil || !g.policy.Names(repository, facts.GitHubReleases) {
		return nil
	}
	var tools []change.ToolInput
	for _, tool := range g.policy.Tools() {
		tools = append(tools, change.ToolInput(tool))
	}
	return tools
}

// toolArguments returns the arguments of Dockerfiles that name the version of a
// tool, under the same condition as toolInputs.
func (g gatherer) toolArguments(repository string) []change.ToolArgument {
	if g.policy == nil || !g.policy.Names(repository, facts.GitHubReleases) {
		return nil
	}
	var arguments []change.ToolArgument
	for _, listed := range g.policy.ArgumentsOfDockerfiles() {
		arguments = append(arguments, change.ToolArgument{Argument: listed.Arg, Repository: listed.Repository, ReleaseTag: listed.ReleaseTag, AdvisoryPackages: listed.AdvisoryPackages, Hosts: listed.Hosts})
	}
	return arguments
}

// leftBehind names the versions that moved while the checksums paired with
// them stayed, in files with a line that no check covers. It reads only what
// was read already. A file that pinfix refuses, such as one of more than 256
// KiB, has none, and so has a version with more than 100 checksums.
func leftBehind(files []change.File, unexpected []facts.Line, rules []pinfix.Rule) []facts.LeftBehind {
	var found []facts.LeftBehind
	for _, file := range files {
		if !change.NeedsContent(file) || !file.Regular || len(file.Before) == 0 || len(file.After) == 0 {
			continue
		}
		if !slices.ContainsFunc(unexpected, func(line facts.Line) bool { return line.Path == file.Path }) {
			continue
		}
		moved, err := pinfix.LeftBehind(file.Path, file.Patch, file.Before, file.After, rules)
		if err != nil {
			continue
		}
		for _, stale := range moved {
			if len(stale.Pins) > maxLeftBehindLines {
				continue
			}
			left := facts.LeftBehind{Path: stale.Path, Variable: stale.Variable, From: stale.From, To: stale.To}
			for _, pin := range stale.Pins {
				left.Lines = append(left.Lines, pin.Line)
			}
			slices.Sort(left.Lines)
			found = append(found, left)
		}
	}
	return found
}

func (g gatherer) readTrees(ctx context.Context, subject facts.Subject, mergeBase string) (trees, error) {
	before, err := g.gitHub.Tree(ctx, subject.Repository, mergeBase)
	if err != nil {
		return trees{}, err
	}
	after, err := g.gitHub.Tree(ctx, subject.Repository, subject.HeadSHA)
	return trees{before: before, after: after}, err
}

// readFile reads git objects by their identifier. Asking for a path instead
// would follow links and return the text of another file.
func (g gatherer) readFile(ctx context.Context, repository string, known trees, file *change.File) error {
	old, next := entryAt(known.before, file.Path), entryAt(known.after, file.Path)
	if next.SHA != file.SHA {
		return fmt.Errorf("%w: %s is not the file the comparison names", github.ErrIncomplete, file.Path)
	}
	file.Regular = old.Regular() && old.Mode == next.Mode
	if !file.Regular {
		return nil
	}
	var err error
	if file.Before, err = g.gitHub.Blob(ctx, repository, old.SHA); err != nil {
		return err
	}
	file.After, err = g.gitHub.Blob(ctx, repository, next.SHA)
	return err
}

// modeOf says what a diff does not show: that a file is no plain file, or that
// it is or was a program.
func modeOf(known trees, file change.File) string {
	before, after := entryAt(known.before, cmp.Or(file.Previous, file.Path)).Mode, entryAt(known.after, file.Path).Mode
	if after == "" || after == github.ModeFile && (before == "" || before == after) {
		return ""
	}
	if before == "" {
		return "new with the git mode " + after
	}
	return "git mode " + before + " before and " + after + " now"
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

// addPinDates dates what the change itself pins by content, an image digest or
// the commit of an action that one of its workflows uses, by the first push of
// the head commit by the author of the pull request. Only GitHub's record of
// the push counts, never a date in a commit. A commit pushed before a rebase
// counts for nothing, because it is not the head. An action that only another
// action pins inside is not dated: the bot never named it. Neither is an
// action whose tag was seen without the pinned commit, gone or on another
// commit, at or after that push: the commit was named then, but the version
// was seen not to be out. For an image only an answer that the version or the
// pinned content was gone does that. Another digest under its tag does not:
// tags are rebuilt as a matter of course, and the pin names the content.
func addPinDates(snapshot *facts.Snapshot, now time.Time) {
	var pinnedAt time.Time
	for _, push := range snapshot.Pushes {
		if push.After == snapshot.Subject.HeadSHA && push.Actor.ID == snapshot.Author.ID && !push.At.After(now) && (pinnedAt.IsZero() || push.At.Before(pinnedAt)) {
			pinnedAt = push.At
		}
	}
	for index := range snapshot.Updates {
		if update := snapshot.Updates[index]; pinsContent(update) && !withdrawnSince(update, pinnedAt) {
			snapshot.Updates[index].Release.PinnedAt = pinnedAt
		}
	}
}

func pinsContent(update facts.Update) bool {
	if update.NewDigest == "" {
		return false
	}
	usedByTheChange := update.Datasource == facts.GitHubActions && update.Inside == nil && len(update.Uses) > 0
	return update.Datasource == facts.Container || usedByTheChange
}

func withdrawnSince(update facts.Update, pinnedAt time.Time) bool {
	answer := update.Release.GoneAnswerAt
	if update.Datasource == facts.GitHubActions {
		answer = update.Release.OtherAnswerAt
	}
	return answeredSince(answer, pinnedAt)
}

func answeredSince(answer, moment time.Time) bool {
	return !answer.IsZero() && !answer.Before(moment)
}

func (g gatherer) addChecks(ctx context.Context, pull github.PullRequest, snapshot *facts.Snapshot) error {
	checks, err := g.gitHub.Checks(ctx, snapshot.Subject.Repository, pull.HeadSHA)
	snapshot.Checks = checks
	if errors.Is(err, github.ErrUnexplained) && !mustStop(ctx, err) {
		g.logger.WarnContext(ctx, "failed checks are not explained", "repository", snapshot.Subject.Repository, "number", snapshot.Subject.Number, "error", err)
		return nil
	}
	return err
}

func (g gatherer) addReleases(ctx context.Context, snapshot *facts.Snapshot) error {
	if len(snapshot.Updates) > maxUpdates {
		tooMany := fmt.Sprintf("the change has %d updates, more than the %d that are looked up", len(snapshot.Updates), maxUpdates)
		snapshot.Incomplete = append(snapshot.Incomplete, tooMany)
		snapshot.FailedSteps = append(snapshot.FailedSteps, facts.FailedStep{Step: "registry lookups", Cause: tooMany})
		return nil
	}
	for index := range snapshot.Updates {
		update := &snapshot.Updates[index]
		asked := *update
		if update.Datasource == facts.Container && update.NewDigest != "" {
			gone, err := g.ledger.StillGone(ctx, *update)
			if err != nil {
				return err
			}
			asked.WasGone = gone
		}
		release, err := g.releases.Resolve(ctx, asked, g.maxAge)
		if err != nil {
			if mustStop(ctx, err) {
				return err
			}
			g.logger.WarnContext(ctx, "registry lookup failed", "package", update.Package, "error", err)
			if release.Availability == facts.Unreachable {
				snapshot.FailedSteps = append(snapshot.FailedSteps, facts.FailedStep{Step: strings.TrimSpace("registry lookup of " + update.Package + " " + update.NewVersion), Cause: err.Error()})
			}
		}
		update.Release = release
		if err := g.addSightings(ctx, update, asked.WasGone); err != nil {
			return err
		}
		addReceipt(update)
		if err := g.dateNewer(ctx, update); err != nil {
			return err
		}
	}
	return nil
}

// addSightings records what the registry answered before it looks for the
// pinned content. Only the registry's own answers get into the ledger, so
// finding the pinned content there proves that the version once served it.
// Only the tag of an image may move: other content for any other version means
// that somebody is lying.
//
// The version of a tool pins no content. What its release was made of when it
// was asked stands in for it, and counts as confirmed once it is in the ledger,
// which it is from the first answer on. That says only that the release is as
// peephole saw it, and since when. Anything else that the ledger has for the
// version is a release that was changed.
//
// While the tag of an image serves other content, the ledger also gets whether
// the pinned content could still be pulled, but only from a lookup that got
// every answer it asked for. Once it could not, the same goes for a tag that
// serves the pinned content, until all of it is back.
func (g gatherer) addSightings(ctx context.Context, update *facts.Update, wasGone bool) error {
	release := &update.Release
	if err := g.identify(ctx, update); err != nil {
		return err
	}
	if release.ServedDigest == "" && release.Availability != facts.Missing && !release.NotServed {
		return nil
	}
	if update.Datasource == facts.PyPI {
		return g.addPackageSightings(ctx, update)
	}
	answer := facts.Observation{Digest: release.ServedDigest, PushedAt: release.PublishedAt, Age: g.ageOf(release.CheckedAt)}
	if update.Datasource == facts.Container && (release.Content == facts.ContentDiffers || release.Content == facts.ContentMatches && wasGone) && release.Availability == facts.Available {
		if release.Gone != "" {
			answer.Unpullable = update.NewDigest
		} else {
			answer.Pullable = update.NewDigest
		}
	}
	if err := g.ledger.Observe(ctx, *update, answer); err != nil {
		return err
	}
	if update.Datasource == facts.GitHubReleases {
		return g.addReleaseSightings(ctx, update)
	}
	if release.Content != facts.ContentMatches && release.Content != facts.ContentDiffers {
		return nil
	}
	seen, err := g.ledger.Sightings(ctx, *update)
	if err != nil {
		return err
	}
	switch {
	case seen.FirstSeenAt.IsZero():
	case release.Content == facts.ContentDiffers && update.Datasource != facts.Container:
		release.OtherContent = seen.OtherContent
	case release.Content == facts.ContentDiffers:
		release.Content, release.Sightings = facts.ContentMoved, seen
	default:
		release.Sightings = whileServed(seen)
	}
	return nil
}

// whileServed leaves out what is known only of content that moved.
func whileServed(seen facts.Sightings) facts.Sightings {
	seen.MovedAt, seen.MissingAt, seen.WentBack = time.Time{}, time.Time{}, false
	return seen
}

// addPackageSightings records that pypi.org has the version and which of the
// files that the lock file names, each on its own. The files together are not
// the content of the version, because another lock file names others of them.
// Only the comparison with pypi.org says whether they are genuine.
//
// A version that pypi.org did not have before it was first seen there counts
// as returned at that first sighting. The soak of other kinds starts there
// anyway, but the upload time of a package can be from before the gap.
func (g gatherer) addPackageSightings(ctx context.Context, update *facts.Update) error {
	release := &update.Release
	version := *update
	version.NewDigest, version.OldDigest = facts.VersionPublished, ""
	answer := facts.Observation{Digest: facts.VersionPublished, Age: g.ageOf(release.CheckedAt), Files: release.Files}
	if release.Availability == facts.Missing || release.NotServed {
		answer.Digest = ""
	}
	if err := g.ledger.Observe(ctx, version, answer); err != nil {
		return err
	}
	if release.Content != facts.ContentMatches {
		return nil
	}
	seen, err := g.ledger.Sightings(ctx, version)
	if err != nil {
		return err
	}
	returned, err := g.ledger.FilesReturnedAt(ctx, version)
	if returned.After(seen.ReturnedAt) {
		seen.ReturnedAt = returned
	}
	if !seen.GoneAnswerAt.IsZero() && seen.ReturnedAt.Before(seen.FirstSeenAt) {
		seen.ReturnedAt = seen.FirstSeenAt
	}
	release.Sightings = whileServed(seen)
	return err
}

func (g gatherer) addReleaseSightings(ctx context.Context, update *facts.Update) error {
	release := &update.Release
	if release.Availability != facts.Available || release.ServedDigest == "" {
		return nil
	}
	watched := *update
	watched.NewDigest = release.ServedDigest
	seen, err := g.ledger.Sightings(ctx, watched)
	if err != nil || seen.FirstSeenAt.IsZero() {
		return err
	}
	release.Content = facts.ContentMatches
	release.Sightings = facts.Sightings{FirstSeenAt: seen.FirstSeenAt, LastSeenAt: seen.LastSeenAt, PushedAt: seen.PushedAt, OtherContent: seen.OtherContent, ReturnedAt: seen.ReturnedAt}
	return nil
}

// addReceipt dates the pinned digest of an official image of Docker Hub by
// the registry's own date of its tag. The resolver gives an image a date only
// from Docker Hub, and only while Docker Hub names the pinned digest for the
// tag; here the registry must also have served that digest. A date does not
// count if peephole was answered at or after it that the version or the
// pinned content was gone: what it saw itself beats what the registry reports.
func addReceipt(update *facts.Update) {
	release := &update.Release
	dated := update.DatedByItsRegistry() && release.Content == facts.ContentMatches && release.PublishedAt != nil && !release.PublishedAt.IsZero()
	if dated && !answeredSince(release.GoneAnswerAt, *release.PublishedAt) {
		release.ReceivedAt = release.PublishedAt
	}
}

// dateNewer records the line of the update on the list, and notes what peephole saw of the newer tags before.
func (g gatherer) dateNewer(ctx context.Context, update *facts.Update) error {
	if !update.Release.TagsListed {
		return nil
	}
	newer := slices.Clone(update.Release.Newer)
	seen, err := g.ledger.DateTags(ctx, *update, update.Release.LineTags, g.ageOf(update.Release.TagsListedAt))
	if err != nil {
		return err
	}
	for index := range newer {
		newer[index].TagDates = seen[newer[index].Version]
	}
	update.Release.Newer = newer
	return nil
}

func (g gatherer) ageOf(moment time.Time) time.Duration {
	return min(max(g.now().Sub(moment), 0), upstream.PollAnswerAge)
}

// identify remembers which repository the name of an action or of a tool, or
// the path of a Go module, or the entry of a module or a package in the policy,
// stands for. The ledger keeps it next to the versions, under a name no version
// can have.
func (g gatherer) identify(ctx context.Context, update *facts.Update) error {
	if update.Release.RepositoryID == 0 {
		return nil
	}
	repository := g.repositoryOf(*update)
	if err := g.ledger.Observe(ctx, repository, facts.Observation{Digest: repository.NewDigest}); err != nil {
		return err
	}
	seen, err := g.ledger.Sightings(ctx, repository)
	update.Release.AnotherRepository = seen.OtherContent
	return err
}

// repositoryOf is the entry under which the ledger keeps the repository of an
// update. All modules and packages of a repository share one, however their
// names are written, because GitHub does not tell upper and lower case apart.
// It has the datasource of modules: by the spelling rules of pypi.org the names
// of two repositories can be the same.
func (g gatherer) repositoryOf(update facts.Update) facts.Update {
	entry := facts.Update{
		Datasource: update.Datasource, Package: facts.ActionRepository(update.Package),
		NewVersion: RepositoryVersion, NewDigest: strconv.FormatInt(update.Release.RepositoryID, 10),
	}
	if update.Datasource == facts.Go || update.Datasource == facts.PyPI {
		repository, _ := g.policy.ReleaseRepository(update)
		entry.Datasource, entry.Package = facts.Go, strings.ToLower(repository)
	}
	return entry
}

// shorten keeps the beginning of a text.
func shorten(text string) string {
	return strings.ToValidUTF8(text[:min(len(text), facts.MaxDescription)], "")
}
