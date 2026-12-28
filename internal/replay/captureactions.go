package replay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/sharpintelligence/peephole/internal/action"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
)

const (
	gapOfRepositories = "GitHub does not say which repository a name led to then or whether it was public; the numbers and names in " + ActionsName + " and private_sources are those of today"
	gapOfTags         = "GitHub does not say which tags and releases %s had then or where a tag pointed; those that nothing dates later are recorded as they are today; correct %s if a tag was moved, added or removed since"
	gapOfLaterTags    = "%s has the tags %s today, which their release or their own date puts later, or which point to the commit of a tag that is left out; they are left out; add those that were there, with the commit each pointed to then"
	gapOfRemadeTags   = "the tags %s of %s were made again after their release and after the moment of the case, and where they pointed then is not known; they are left out with their releases; add them as they were"
	gapOfStrangeTags  = "the tags %s of %s point to no commit, which a case cannot hold; they are left out"
	gapOfTouched      = "the releases %s of %s were touched later, and GitHub does not say whether each was marked as a pre-release then; they are recorded as they are marked today"
	gapOfActionNotes  = "the release notes %s of %s may have been touched later, so the release is left out and its tag counts as one without a release; add it to %s and its text to release_notes if they say nothing new"
	gapOfBranches     = "GitHub does not say where the branches of %s pointed then or since when they have a commit; the default branch, and those for older releases if they were searched, are recorded as they are today, and every other branch is left out"
	gapOfAdvisories   = "GitHub does not say what its advisory database listed then; the entries about the actions of the change that were reviewed by then and not changed since are recorded, and one that was taken out since is missing"
	gapOfAdvisory     = "the advisory %s was changed later, and GitHub does not say what it said before, so it is left out; add it to " + ActionsName + "/" + advisoryDirectory + " as it was then"
	gapOfLinks        = "the files %s of %s at %s are links or submodules, which a case cannot hold; they are left out"
	gapOfModes        = "the commits of %s differ in whether %s can be executed, which a case cannot hold"
)

// actionRecorder stands between production code and what GitHub says about the
// repositories of actions. It keeps what was known at a moment, as far as
// GitHub dates it, in the form a case has, and lets the replay's own code
// answer from that. What GitHub does not date becomes a gap.
type actionRecorder struct {
	client       *github.Client
	upstream     github.Upstream
	moment       func() time.Time
	gap          func(format string, values ...any)
	fail         func(error)
	repositories map[string]*capturedRepository
	advisories   map[string][]github.GlobalAdvisory
	changed      []github.GlobalAdvisory
	asked        map[string]bool
	records      actionRecords
	tookBack     bool
}

// capturedRepository is what was read of one repository so far. It has no
// actionRepository if the name leads to no public one. Texts holds the
// releases of then with their notes, by tag. Sought are the commits that
// branches were searched for, and contained the answers by head and commit.
type capturedRepository struct {
	*actionRepository

	spelled   string
	listed    bool
	texts     map[string]github.Release
	searched  map[string]bool
	sought    []string
	contained map[placeInHistory]bool
	modes     map[string]string
}

type placeInHistory struct{ head, commit string }

func newActionRecorder(client *github.Client, credentialRepository string, moment func() time.Time, gap func(string, ...any), fail func(error)) *actionRecorder {
	return &actionRecorder{
		client: client, upstream: client.Upstream(credentialRepository), moment: moment, gap: gap, fail: fail,
		repositories: map[string]*capturedRepository{}, advisories: map[string][]github.GlobalAdvisory{},
	}
}

// startOver forgets what was asked for, but not what GitHub answered.
func (a *actionRecorder) startOver() {
	a.asked, a.tookBack = map[string]bool{}, false
	a.records = actionRecords{repositories: map[string]*actionRepository{}, advisories: map[string][]github.GlobalAdvisory{}}
}

func (a *actionRecorder) holds(name string) bool {
	_, recorded := a.records.repositories[strings.ToLower(name)]
	return recorded
}

func (a *actionRecorder) answers() actionAnswers {
	var private []string
	for _, known := range a.repositories {
		if known.actionRepository == nil {
			private = append(private, known.spelled)
		}
	}
	return actionAnswers{answers: newPlayback(&Case{Document: Document{PrivateSources: private}, actions: a.records})}
}

func (a *actionRecorder) failed(err error) error {
	a.fail(err)
	return err
}

// about asks which repository a name leads to, once.
func (a *actionRecorder) about(ctx context.Context, name string) (*capturedRepository, error) {
	key := strings.ToLower(name)
	known, found := a.repositories[key]
	if !found {
		today, err := a.upstream.Repository(ctx, name)
		if err == nil && today.Public && (today.ID == 0 || today.DefaultBranch == "") {
			err = fmt.Errorf("read repository: %w: %s has no number or no default branch", github.ErrIncomplete, name)
		}
		if err != nil && !errors.Is(err, github.ErrNotFound) {
			return nil, a.failed(err)
		}
		known = &capturedRepository{spelled: name, texts: map[string]github.Release{}, searched: map[string]bool{}, contained: map[placeInHistory]bool{}, modes: map[string]string{}}
		if today.Public {
			known.actionRepository = newActionRepository(key)
			known.ID, known.DefaultBranch = today.ID, today.DefaultBranch
			if !strings.EqualFold(today.FullName, name) {
				known.FullName = today.FullName
			}
		}
		a.repositories[key] = known
		a.gap(gapOfRepositories)
	}
	if known.actionRepository != nil {
		a.records.repositories[key] = known.actionRepository
	}
	return known, nil
}

// read is about for a repository whose content is asked for.
func (a *actionRecorder) read(ctx context.Context, name string) (*capturedRepository, error) {
	known, err := a.about(ctx, name)
	if err != nil {
		return nil, err
	}
	a.asked[strings.ToLower(name)] = true
	if known.actionRepository == nil {
		return nil, github.ErrNotFound
	}
	return known, nil
}

// list is read with the tags and releases.
func (a *actionRecorder) list(ctx context.Context, name string) (*capturedRepository, error) {
	known, err := a.read(ctx, name)
	if err != nil || known.listed {
		return known, err
	}
	releases, err := a.upstream.EveryRelease(ctx, name)
	if err != nil {
		return nil, a.failed(err)
	}
	tags, err := a.upstream.DatedTags(ctx, name)
	if err != nil {
		return nil, a.failed(err)
	}
	releasedLater := map[string]bool{}
	for _, release := range releases {
		switch {
		case release.PublishedAt == nil:
			return nil, a.failed(fmt.Errorf("%w: the release %s of %s has no date", github.ErrIncomplete, release.Tag, name))
		case release.PublishedAt.After(a.moment()):
			releasedLater[release.Tag] = true
		default:
			known.texts[release.Tag] = release
		}
	}
	a.keepTags(known, tags, releasedLater)
	tagged := map[string]bool{}
	for _, tag := range known.Tags {
		tagged[tag.Name] = true
	}
	maps.DeleteFunc(known.texts, func(tag string, _ github.Release) bool { return !tagged[tag] })
	for _, release := range known.texts {
		known.Releases = append(known.Releases, ActionRelease{Tag: release.Tag, PublishedAt: release.PublishedAt.UTC(), Prerelease: release.Prerelease})
	}
	slices.SortFunc(known.Releases, func(first, second ActionRelease) int {
		if order := second.PublishedAt.Compare(first.PublishedAt); order != 0 {
			return order
		}
		return strings.Compare(first.Tag, second.Tag)
	})
	known.listed = true
	return known, nil
}

// keepTags records the tags that nothing dates after the moment. A tag without
// a release that points where a later one points was moved there with it, as
// projects do with the tag of a major version, so it is left out as well.
func (a *actionRecorder) keepTags(known *capturedRepository, tags []github.DatedTag, releasedLater map[string]bool) {
	var strange, later, remade []string
	laterCommits := map[string]bool{}
	tags = slices.DeleteFunc(tags, func(tag github.DatedTag) bool {
		_, released := known.texts[tag.Name]
		switch madeLater := tag.TaggedAt.After(a.moment()); {
		case tag.Commit == "":
			strange = append(strange, tag.Name)
		case released && madeLater:
			remade = append(remade, tag.Name)
			laterCommits[tag.Commit] = true
		case releasedLater[tag.Name] || madeLater:
			later = append(later, tag.Name)
			laterCommits[tag.Commit] = true
		default:
			return false
		}
		return true
	})
	for _, tag := range tags {
		if _, released := known.texts[tag.Name]; !released && laterCommits[tag.Commit] {
			later = append(later, tag.Name)
			continue
		}
		known.Tags = append(known.Tags, ActionTag{Name: tag.Name, Commit: tag.Commit})
	}
	a.gap(gapOfTags, known.name, repositoryPath(known.name))
	if len(later) > 0 {
		a.gap(gapOfLaterTags, known.name, someOf(later))
	}
	if len(remade) > 0 {
		a.gap(gapOfRemadeTags, someOf(remade), known.name)
	}
	if len(strange) > 0 {
		a.gap(gapOfStrangeTags, someOf(strange), known.name)
	}
}

// Repository implements upstream.Actions and action.GitHub.
func (a *actionRecorder) Repository(ctx context.Context, name string) (github.Repository, error) {
	if _, err := a.read(ctx, name); err != nil {
		return github.Repository{}, err
	}
	return a.answers().Repository(ctx, name)
}

// TagCommit implements upstream.Actions and action.GitHub.
func (a *actionRecorder) TagCommit(ctx context.Context, repository, name string) (string, error) {
	if _, err := a.list(ctx, repository); err != nil {
		return "", err
	}
	return a.answers().TagCommit(ctx, repository, name)
}

// Tags implements upstream.Actions.
func (a *actionRecorder) Tags(ctx context.Context, repository, prefix string) ([]github.Tag, error) {
	if _, err := a.list(ctx, repository); err != nil {
		return nil, err
	}
	return a.answers().Tags(ctx, repository, prefix)
}

// Releases implements upstream.Actions.
func (a *actionRecorder) Releases(ctx context.Context, repository string) ([]github.Release, error) {
	if _, err := a.list(ctx, repository); err != nil {
		return nil, err
	}
	return a.answers().Releases(ctx, repository)
}

// Release implements upstream.Actions.
func (a *actionRecorder) Release(ctx context.Context, repository, tag string) (github.Release, error) {
	if _, err := a.list(ctx, repository); err != nil {
		return github.Release{}, err
	}
	return a.answers().Release(ctx, repository, tag)
}

// notesOf returns a release with its text. A case cannot hold a release whose
// text is not known, so one that may have been touched later is taken back.
func (a *actionRecorder) notesOf(ctx context.Context, repository, tag string) (github.Release, error) {
	known, err := a.list(ctx, repository)
	if err != nil {
		return github.Release{}, err
	}
	release, published := known.texts[tag]
	if !published {
		return github.Release{}, fmt.Errorf("the release %s of %s: %w", tag, repository, github.ErrNotFound)
	}
	if a.untouched(release) {
		return release, nil
	}
	delete(known.texts, tag)
	known.Releases = slices.DeleteFunc(known.Releases, func(listed ActionRelease) bool { return listed.Tag == tag })
	a.tookBack = true
	a.gap(gapOfActionNotes, tag, known.name, repositoryPath(known.name))
	return github.Release{}, github.ErrNotFound
}

func (a *actionRecorder) untouched(release github.Release) bool {
	return release.UpdatedAt != nil && !release.UpdatedAt.After(a.moment())
}

func (a *actionRecorder) missTouchedReleases() {
	for _, name := range slices.Sorted(maps.Keys(a.records.repositories)) {
		var touched []string
		for _, release := range a.records.repositories[name].Releases {
			if !a.untouched(a.repositories[name].texts[release.Tag]) {
				touched = append(touched, release.Tag)
			}
		}
		if len(touched) > 0 {
			a.gap(gapOfTouched, someOf(touched), name)
		}
	}
}

// Branches implements action.GitHub. It keeps the branches production searches
// for a commit. No other one is worth asking which commits it has.
func (a *actionRecorder) Branches(ctx context.Context, repository, prefix string) ([]github.Branch, error) {
	known, err := a.read(ctx, repository)
	if err != nil {
		return nil, err
	}
	if !known.searched[prefix] {
		branches, err := a.upstream.Branches(ctx, repository, prefix)
		if err != nil {
			return nil, a.failed(err)
		}
		for _, branch := range branches {
			wanted := branch.Name == known.DefaultBranch || action.KeepsOlderReleases(branch.Name)
			if wanted && !slices.ContainsFunc(known.Branches, func(kept ActionBranch) bool { return kept.Name == branch.Name }) {
				known.Branches = append(known.Branches, ActionBranch{Name: branch.Name, Head: branch.Head})
			}
		}
		known.searched[prefix] = true
		a.gap(gapOfBranches, known.name)
	}
	return a.answers().Branches(ctx, repository, prefix)
}

// Contains implements action.GitHub.
func (a *actionRecorder) Contains(ctx context.Context, repository, head, commit string) (bool, error) {
	known, err := a.read(ctx, repository)
	if err != nil {
		return false, err
	}
	if !slices.Contains(known.sought, commit) {
		known.sought = append(known.sought, commit)
	}
	if err := a.compare(ctx, known, head, commit); err != nil {
		return false, err
	}
	known.completeBranches()
	return a.answers().Contains(ctx, repository, head, commit)
}

// compare asks whether a commit is part of the history of a head, once. The
// head itself needs no question.
func (a *actionRecorder) compare(ctx context.Context, known *capturedRepository, head, commit string) error {
	place := placeInHistory{head: head, commit: commit}
	if _, compared := known.contained[place]; compared || head == commit {
		return nil
	}
	contains, err := a.upstream.Contains(ctx, known.spelled, head, commit)
	if err != nil && !errors.Is(err, github.ErrNotFound) {
		return a.failed(err)
	}
	known.contained[place] = contains
	return nil
}

// completeBranches lists under every branch the sought commits its head has.
// Branches with the same head then have the same list, whenever each was found.
func (r *capturedRepository) completeBranches() {
	for index := range r.Branches {
		branch := &r.Branches[index]
		branch.Contains = nil
		for _, commit := range r.sought {
			if r.contained[placeInHistory{head: branch.Head, commit: commit}] {
				branch.Contains = append(branch.Contains, commit)
			}
		}
	}
}

// Tree implements action.GitHub. It reads the whole repository at a commit.
func (a *actionRecorder) Tree(ctx context.Context, repository, commit string) ([]github.TreeEntry, error) {
	known, err := a.read(ctx, repository)
	if err != nil {
		return nil, err
	}
	if known.commits[commit] == nil {
		if err := a.readCommit(ctx, known, commit); err != nil {
			return nil, a.failed(fmt.Errorf("the files of %s at %s: %w", repository, commit, err))
		}
	}
	return a.answers().Tree(ctx, repository, commit)
}

// readCommit takes the content of a file from the archive of the commit if it
// is the one the list of files names, and asks for it otherwise: an archive
// leaves out or rewrites what the repository tells it to, and one that is too
// large is not read.
func (a *actionRecorder) readCommit(ctx context.Context, known *capturedRepository, commit string) error {
	entries, err := a.upstream.Tree(ctx, known.spelled, commit)
	if err != nil {
		return a.unanswered(err)
	}
	archived := map[string]string{}
	packed, err := a.upstream.Archive(ctx, known.spelled, commit)
	if err == nil {
		archived, _, err = unpack(packed, commit, func(string) bool { return true })
	}
	if err != nil && !errors.Is(err, github.ErrIncomplete) {
		return a.unanswered(err)
	}
	files := map[string]string{}
	var links, differing []string
	for _, entry := range entries {
		if !filepath.IsLocal(filepath.FromSlash(entry.Path)) {
			return fmt.Errorf("%q is no path a case can hold", entry.Path)
		}
		if mode, elsewhere := known.modes[entry.Path]; elsewhere && mode != entry.Mode {
			differing = append(differing, entry.Path)
		}
		known.modes[entry.Path] = entry.Mode
		if !entry.Regular() {
			links = append(links, entry.Path)
			continue
		}
		content, there := archived[entry.Path]
		if !there || blobOf(content) != entry.SHA {
			read, err := a.upstream.Blob(ctx, known.spelled, entry.SHA)
			if err != nil {
				return a.unanswered(err)
			}
			content = string(read)
		}
		files[entry.Path] = content
	}
	known.commits[commit] = map[string]string{}
	for path, content := range files {
		known.commits[commit][path], known.blobs[blobOf(content)] = content, content
	}
	if len(links) > 0 {
		a.gap(gapOfLinks, someOf(links), known.name, commit)
	}
	if len(differing) > 0 {
		a.gap(gapOfModes, known.name, someOf(differing))
	}
	return nil
}

// unanswered keeps "not found" from being taken for an answer: what GitHub
// lacks today says nothing about then, and a case cannot hold it.
func (a *actionRecorder) unanswered(err error) error {
	if errors.Is(err, github.ErrNotFound) || errors.Is(err, github.ErrIncomplete) {
		return fmt.Errorf("a case cannot hold a commit whose files GitHub does not list or have: %s", err.Error())
	}
	return err
}

// Blob implements action.GitHub.
func (a *actionRecorder) Blob(ctx context.Context, repository, sha string) ([]byte, error) {
	return a.answers().Blob(ctx, repository, sha)
}

// advisoryRecorder answers what is asked about GitHub's advisory database. It
// is apart from the actionRecorder because the database names repositories that
// have nothing to do with the change, and settle drops those.
type advisoryRecorder struct {
	actions *actionRecorder
}

// Repository implements action.Database.
func (d advisoryRecorder) Repository(ctx context.Context, name string) (github.Repository, error) {
	if _, err := d.actions.about(ctx, name); err != nil {
		return github.Repository{}, err
	}
	return d.actions.answers().Repository(ctx, name)
}

// Advisories implements action.Database. It leaves out the entries that were
// not in the list yet and those that were changed later.
func (d advisoryRecorder) Advisories(ctx context.Context, ecosystem, kind string) ([]github.GlobalAdvisory, error) {
	a := d.actions
	then, known := a.advisories[kind]
	if !known {
		today, err := a.upstream.Advisories(ctx, ecosystem, kind)
		if err != nil {
			return nil, a.failed(err)
		}
		for _, entry := range today {
			switch {
			case a.isLater(entry.PublishedAt) || a.isLater(entry.ReviewedAt):
			case entry.UpdatedAt == nil || a.isLater(entry.UpdatedAt) || a.isLater(entry.WithdrawnAt):
				a.changed = append(a.changed, entry)
			default:
				then = append(then, entry)
			}
		}
		if kind == reviewedAdvisory && len(then) == 0 {
			return nil, a.failed(fmt.Errorf("the advisory database has no entry about actions that is unchanged since %s", a.moment().Format(time.RFC3339)))
		}
		a.advisories[kind] = then
		a.gap(gapOfAdvisories)
	}
	a.records.advisories[kind] = then
	return then, nil
}

func (a *actionRecorder) isLater(date *time.Time) bool {
	return date != nil && date.After(a.moment())
}

// settle completes what the case says about the branches, and cuts the
// advisories down to those about the actions of the change, with the
// repositories that nothing else asks for.
func (a *actionRecorder) settle(ctx context.Context, snapshot facts.Snapshot, document *Document) error {
	for _, name := range slices.Sorted(maps.Keys(a.records.repositories)) {
		known := a.repositories[name]
		for _, branch := range known.Branches {
			for _, commit := range known.sought {
				if err := a.compare(ctx, known, branch.Head, commit); err != nil {
					return err
				}
			}
		}
		known.completeBranches()
	}
	concerned, err := a.concerning(ctx, snapshot)
	if err != nil {
		return err
	}
	needed := maps.Clone(a.asked)
	for kind, entries := range a.records.advisories {
		kept := slices.DeleteFunc(slices.Clone(entries), func(entry github.GlobalAdvisory) bool { return !concerned(entry) })
		if kind == reviewedAdvisory && len(kept) == 0 {
			kept = append(kept, slices.MinFunc(entries, func(first, second github.GlobalAdvisory) int {
				return len(action.AdvisedRepositories(first)) - len(action.AdvisedRepositories(second))
			}))
		}
		a.records.advisories[kind] = kept
		for _, entry := range kept {
			for _, name := range action.AdvisedRepositories(entry) {
				needed[name] = true
			}
		}
	}
	maps.DeleteFunc(a.records.repositories, func(name string, _ *actionRepository) bool { return !needed[name] })
	for _, name := range slices.Sorted(maps.Keys(needed)) {
		known := a.repositories[name]
		if known.actionRepository == nil && !slices.Contains(document.PrivateSources, known.spelled) {
			document.PrivateSources = append(document.PrivateSources, known.spelled)
		}
	}
	return nil
}

// concerning tells the advisories about the actions of the change from others:
// they name one as production reads names, the repository of one, or a name that
// leads to the same number. It also says which of them were changed later.
func (a *actionRecorder) concerning(ctx context.Context, snapshot facts.Snapshot) (func(github.GlobalAdvisory) bool, error) {
	var packages []string
	names, numbers := map[string]bool{}, map[int64]bool{}
	for _, update := range snapshot.Updates {
		if update.Datasource != facts.GitHubActions {
			continue
		}
		name := strings.ToLower(facts.ActionRepository(update.Package))
		names[name] = true
		packages = append(packages, update.Package)
		if known := a.repositories[name]; known != nil && known.actionRepository != nil {
			numbers[known.ID] = true
		}
	}
	concerned := func(entry github.GlobalAdvisory) bool {
		if slices.ContainsFunc(packages, func(name string) bool { return action.Advises(entry, name) }) {
			return true
		}
		return slices.ContainsFunc(action.AdvisedRepositories(entry), func(name string) bool {
			known := a.repositories[name]
			return names[name] || known != nil && known.actionRepository != nil && numbers[known.ID]
		})
	}
	for _, entry := range a.changed {
		for _, name := range action.AdvisedRepositories(entry) {
			if _, err := a.about(ctx, name); err != nil {
				return nil, err
			}
		}
		if concerned(entry) {
			a.gap(gapOfAdvisory, entry.ID)
		}
	}
	return concerned, nil
}

// files are what the case holds below ActionsName, by the path there.
func (a *actionRecorder) files() (map[string]string, error) {
	found := map[string]string{}
	add := func(path string, content []byte) { found[strings.TrimPrefix(path, ActionsName+"/")] = string(content) }
	for name, recorded := range a.records.repositories {
		said, err := yaml.Marshal(recorded.ActionRepository)
		if err != nil {
			return nil, err
		}
		add(repositoryPath(name), said)
		for commit, files := range recorded.commits {
			for path, content := range files {
				add(commitPath(name, commit)+"/"+path, []byte(content))
			}
		}
	}
	for kind, entries := range a.records.advisories {
		if entries == nil {
			entries = []github.GlobalAdvisory{}
		}
		listed, err := json.MarshalIndent(entries, "", "  ")
		if err != nil {
			return nil, err
		}
		add(advisoryPath(kind), append(listed, '\n'))
	}
	return found, nil
}

// keptIn refuses a case that was read back with other files than were written,
// as from a disk that takes two names for one.
func (a *actionRecorder) keptIn(recorded *Case) error {
	written, err := a.files()
	if err != nil {
		return err
	}
	if !maps.Equal(written, recorded.actionFiles) {
		return errors.New("the files of an action are not on the disk as they were written; does it take names that differ only by case for one?")
	}
	return nil
}
