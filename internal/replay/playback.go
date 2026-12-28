package replay

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/chartimage"
	"github.com/sharpintelligence/peephole/internal/controller"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/upstream"
	"github.com/sharpintelligence/peephole/internal/version"
)

const (
	webAddress = "https://github.com/"

	// A case does not say which number GitHub gives a release source. These
	// stand for the one it has, and for another one that its name had before.
	sourceNumber        = 1
	earlierSourceNumber = 2
)

var errNotRecorded = errors.New("not recorded in the case")

// playback answers everything peephole asks about a change from the case. It
// never reaches a network. Resolver looks up Go modules and packages of
// pypi.org in the services the case records and GitHub Actions in what it
// records of their repositories. asksModules, asksActions, asksTools and
// asksPackages say that the policy makes production ask about them, so that what
// the case records of them has to be asked for.
type playback struct {
	recorded     *Case
	rules        *policy.Policy
	used         map[string]bool
	missing      []string
	ledger       map[facts.UpdateKey][]facts.LedgerEntry
	resolver     *upstream.Resolver
	asksModules  bool
	asksActions  bool
	asksTools    bool
	asksPackages bool
}

func newPlayback(recorded *Case) *playback {
	return &playback{recorded: recorded, used: map[string]bool{}, ledger: map[facts.UpdateKey][]facts.LedgerEntry{}}
}

func (p *playback) lacks(format string, values ...any) error {
	text := fmt.Sprintf(format, values...)
	p.missing = append(p.missing, text)
	return fmt.Errorf("%w: %s", errNotRecorded, text)
}

// complaint names what was asked for and not recorded, or recorded and never
// asked for. Either means that the case does not describe its change. Release
// notes and names of a spared repository may go unread, and so may files that
// notRead reports. Under a policy without a rule for Go modules, for actions, for
// tools or for packages of pypi.org nobody asks about them, so what the case
// records of them is left alone.
func (p *playback) complaint(spared func(repository string) bool, notRead func(SourceFile) bool) error {
	problems := p.missing
	for index, release := range p.recorded.Releases {
		if !p.used[releaseKey(index)] && p.asksAbout(release.Datasource) {
			problems = append(problems, fmt.Sprintf("the change does not move to %s %s, which releases lists", release.Package, release.Version))
		}
	}
	for index, scan := range p.recorded.scans {
		if !p.used[scanKey(index)] {
			problems = append(problems, "the change does not have the images of the scan of "+scan.Image)
		}
	}
	if p.asksModules {
		problems = append(problems, p.unasked()...)
	}
	if p.asksActions {
		problems = append(problems, p.unaskedActions(spared)...)
	}
	if p.asksPackages {
		problems = append(problems, p.unaskedPackages()...)
	}
	for _, note := range p.unread() {
		if !spared(note.Repository) {
			problems = append(problems, "nothing asks for the release notes of "+noteKey(note.Repository, note.Tag))
		}
	}
	for _, file := range p.recorded.SourceFiles {
		if !p.used[file.name()] && !notRead(file) {
			problems = append(problems, "nothing asks for the file "+file.name()+", which source_files lists")
		}
	}
	for _, source := range p.recorded.ReplacedSources {
		if (p.asksModules || p.asksPackages) && !p.used[replacedKey(source)] && !spared(source) {
			problems = append(problems, "no module or package of the change is in "+source+", which replaced_sources lists")
		}
	}
	for _, source := range slices.Sorted(maps.Keys(p.recorded.RenamedSources)) {
		if !p.used[renameKey(source)] && !spared(source) {
			problems = append(problems, "nothing asks for the name of "+source+", which renamed_sources lists")
		}
	}
	if len(problems) == 0 {
		return nil
	}
	return errors.New(strings.Join(problems, "; "))
}

// asksAbout reports whether anything is asked about updates of a datasource
// under the policy of the replay.
func (p *playback) asksAbout(datasource facts.Datasource) bool {
	asked, needsRule := map[facts.Datasource]bool{facts.Go: p.asksModules, facts.GitHubActions: p.asksActions, facts.GitHubReleases: p.asksTools, facts.PyPI: p.asksPackages}[datasource]
	return asked || !needsRule
}

// unread lists the recorded release notes that nothing asked for.
func (p *playback) unread() []ReleaseNote {
	var notes []ReleaseNote
	for _, note := range p.recorded.ReleaseNotes {
		if !p.used[noteKey(note.Repository, note.Tag)] {
			notes = append(notes, note)
		}
	}
	return notes
}

func releaseKey(index int) string {
	return fmt.Sprintf("release %d", index)
}

func noteKey(repository, tag string) string {
	return repository + " " + tag
}

func renameKey(repository string) string {
	return "name of " + strings.ToLower(repository)
}

func replacedKey(repository string) string {
	return "earlier repository of " + strings.ToLower(repository)
}

func (p *playback) PullRequest(context.Context, string, int) (github.PullRequest, error) {
	pull := p.recorded.PullRequest
	mergeable := !pull.Conflicts
	headRepository := pull.Head.Repository
	if headRepository == "" {
		headRepository = pull.Repository
	}
	return github.PullRequest{
		Number: pull.Number, Title: pull.Title, Description: pull.Description, URL: fmt.Sprintf("%s%s/pull/%d", webAddress, pull.Repository, pull.Number),
		Open: true, Draft: pull.Draft, Mergeable: &mergeable, Author: facts.Account(pull.Author),
		HeadSHA: pull.Head.SHA, HeadBranch: pull.Head.Name, HeadRepository: headRepository,
		BaseSHA: pull.Base.SHA, BaseBranch: pull.Base.Name, BaseRepository: pull.Repository, DefaultBranch: pull.DefaultBranch,
		Commits: len(p.recorded.Commits), ChangedFiles: len(p.recorded.changed),
	}, nil
}

func (p *playback) Compare(context.Context, string, string, string) (github.Comparison, error) {
	comparison := github.Comparison{Linear: true, MergeBase: p.recorded.PullRequest.Base.SHA, Files: p.recorded.changes()}
	for _, commit := range p.recorded.Commits {
		comparison.Commits = append(comparison.Commits, facts.Commit{SHA: commit.SHA, Verified: commit.Verified, Origin: commit.SignedBy, Author: commit.AuthorID})
	}
	return comparison, nil
}

// Tree lists the files of the head commit, of the commit before the change,
// or of the base branch as it is now.
func (p *playback) Tree(_ context.Context, _, commit string) ([]github.TreeEntry, error) {
	pull := p.recorded.PullRequest
	atHead := commit == pull.Head.SHA
	entries := map[string]github.TreeEntry{}
	for _, entry := range p.recorded.files.entries {
		entries[entry.Path] = entry
	}
	for _, file := range p.recorded.changed {
		content, mode, absent := p.recorded.before[file.Path], file.oldMode, file.Status == statusAdded
		if atHead {
			content, mode, absent = p.recorded.files.files[file.Path], file.newMode, file.Status == statusRemoved
		}
		delete(entries, file.Path)
		if !absent {
			entries[file.Path] = entryOf(file.Path, mode, content)
		}
	}
	if !atHead && commit == pull.Base.MovedTo {
		for path, content := range p.recorded.moved {
			entries[path] = entryOf(path, github.ModeFile, content)
		}
	}
	return slices.Collect(maps.Values(entries)), nil
}

func entryOf(path, mode, content string) github.TreeEntry {
	return github.TreeEntry{Path: path, Mode: mode, SHA: blobOf(content), Size: int64(len(content))}
}

func (p *playback) Blob(_ context.Context, _, sha string) ([]byte, error) {
	for _, contents := range []map[string]string{p.recorded.files.files, p.recorded.before, p.recorded.moved} {
		for _, content := range contents {
			if blobOf(content) == sha {
				return []byte(content), nil
			}
		}
	}
	return nil, p.lacks("a file before the change whose diff is missing; add it to %s", BeforeName)
}

func (p *playback) Pushes(context.Context, string, string) ([]facts.Push, error) {
	var pushes []facts.Push
	for _, push := range p.recorded.Pushes {
		pushes = append(pushes, facts.Push{Actor: facts.Account(push.Actor), Action: push.Action, After: push.After, At: push.At})
	}
	return pushes, nil
}

func (p *playback) Checks(context.Context, string, string) ([]facts.Check, error) {
	var checks []facts.Check
	for _, check := range p.recorded.Checks {
		checks = append(checks, facts.Check(check))
	}
	return checks, nil
}

// find returns what the case says about the version an update moves to. For a
// Go module, an action or a tool that is only what peephole saw before, and
// nothing if it is new. The ledger also asks what it saw behind the name of the
// repository of an action or a tool, and under the datasource of modules behind
// that of a module or a package.
func (p *playback) find(update facts.Update) (Release, error) {
	if update.NewVersion == controller.RepositoryVersion {
		if update.Datasource == facts.Go {
			return p.seenBehindSource(update.Package), nil
		}
		return p.seenBehind(update.Package), nil
	}
	for index, release := range p.recorded.Releases {
		same := release.Datasource == update.Datasource && release.Package == update.Package && release.Version == update.NewVersion
		if same && (release.Digest == "" || release.Digest == update.NewDigest) {
			p.used[releaseKey(index)] = true
			return release, nil
		}
	}
	if _, inFiles := recordedInFiles[update.Datasource]; inFiles {
		return Release{}, nil
	}
	return Release{}, p.lacks("releases has no entry for %s %s %s %s", update.Datasource, update.Package, update.NewVersion, update.NewDigest)
}

func (p *playback) Resolve(ctx context.Context, update facts.Update, maxAge time.Duration) (facts.Release, error) {
	release, err := p.find(update)
	if err != nil {
		return facts.Release{Availability: facts.Unreachable}, err
	}
	if _, inFiles := recordedInFiles[update.Datasource]; inFiles {
		if err := (actionAnswers{answers: p}).checkAddresses(update); err != nil {
			return facts.Release{Availability: facts.Unreachable}, err
		}
		return p.resolver.Resolve(ctx, update, maxAge)
	}
	if update.Datasource == facts.Container && release.PublishedAt != nil && release.Serves != update.NewDigest {
		p.missing = append(p.missing, fmt.Sprintf("releases has a published_at for %s %s, which production gets only while Docker Hub names the pinned digest, and it does not serve that", update.Package, update.NewVersion))
	}
	return facts.Release{
		Availability: release.Availability, Source: release.URL, CheckedAt: p.recorded.AsOf, PublishedAt: release.PublishedAt,
		Content: upstream.CompareDigest(update.NewDigest, release.Serves), ServedDigest: release.Serves, Gone: release.Gone,
		Withdrawn: release.Withdrawn, SupersededBy: release.SupersededBy, TagsUnlisted: release.TagsUnlisted, TagsListed: release.TagsUnlisted == "" && listsTags(update, release.Availability), Newer: newerTags(release), ApartFrom: release.ApartFrom,
	}, nil
}

// Chart implements chartimage.Charts.
func (p *playback) Chart(_ context.Context, update facts.Update, chartVersion string) (chartimage.Chart, error) {
	release, err := p.find(update)
	if err != nil || release.Chart == nil {
		return chartimage.Chart{}, errors.Join(errNotRecorded, err)
	}
	defaults := release.Chart.New
	if chartVersion == update.OldVersion {
		defaults = release.Chart.Old
	}
	return chartimage.Chart{Version: chartVersion, AppVersion: defaults.AppVersion, Values: []byte(defaults.Values)}, nil
}

// listsTags reports whether production looks at the tags next to a version.
func listsTags(update facts.Update, availability facts.Availability) bool {
	return update.NamesRelease() && availability == facts.Available
}

// newerTags reads the tags like production does. Whether a version of two
// numbers served the content of its longer release only the case can say.
func newerTags(release Release) []facts.NewerTag {
	others := map[string]OtherTag{}
	for _, other := range release.Tags {
		others[other.Tag] = other
	}
	names := version.NewerInLine(release.Version, release.tagNames())
	if release.ApartFrom != "" {
		names = version.NewerBeside(release.Version, release.tagNames())
	}
	var found []facts.NewerTag
	for _, name := range slices.Concat(names, version.NewerWithOtherSuffixNumbers(release.Version, release.tagNames())) {
		found = append(found, facts.NewerTag{Version: name, UploadedAt: others[name].UploadedAt, TagDates: facts.TagDates{AbsentAt: others[name].AbsentAt, FirstSeenAt: others[name].FirstSeenAt}})
	}
	for index := len(names); index < len(found); index++ {
		found[index].OtherSuffix = true
	}
	return found
}

// DateTags implements controller.Ledger. The case says when each tag was missing.
func (p *playback) DateTags(_ context.Context, update facts.Update, _ []string, _ time.Duration) (map[string]facts.TagDates, error) {
	release, err := p.find(update)
	seen := map[string]facts.TagDates{}
	for _, other := range release.Tags {
		seen[other.Tag] = facts.TagDates{AbsentAt: other.AbsentAt, FirstSeenAt: other.FirstSeenAt}
	}
	return seen, err
}

// Observe adds what the registry serves at the moment of the case to what
// peephole saw before, like a poll does. Content that is back after the
// version was missing, with no return on record, returns at the moment of
// the case, which facts.SightingsIn works out. So does pinned content that
// could not be pulled before and that the registry has now.
func (p *playback) Observe(_ context.Context, update facts.Update, answer facts.Observation) error {
	release, err := p.find(update)
	if err != nil {
		return err
	}
	content := cmp.Or(answer.Digest, facts.VersionMissing)
	at := p.recorded.AsOf.Add(-answer.Age)
	current := facts.LedgerEntry{Content: content, FirstSeenAt: at, LastSeenAt: at, PushedAt: answer.PushedAt}
	var entries []facts.LedgerEntry
	for _, seen := range release.Sightings {
		if seen.Digest == content {
			current.FirstSeenAt, current.ReturnedAt = seen.FirstSeenAt, seen.ReturnedAt
			if current.PushedAt == nil {
				current.PushedAt = seen.PushedAt
			}
			continue
		}
		entries = append(entries, facts.LedgerEntry{Content: seen.Digest, FirstSeenAt: seen.FirstSeenAt, LastSeenAt: seen.LastSeenAt, PushedAt: seen.PushedAt, ReturnedAt: seen.ReturnedAt})
	}
	if gone, found := goneNow(release.GoneBefore, update.NewDigest, answer, at); found {
		entries = append(entries, gone)
	}
	p.ledger[ledgerKey(update)] = append(entries, current)
	return nil
}

// ledgerKey names an update in the ledger. A tool version pins no content, and
// production looks for what its release was made of under the same version.
func ledgerKey(update facts.Update) facts.UpdateKey {
	key := update.Key()
	if update.Datasource == facts.GitHubReleases {
		key.NewDigest = ""
	}
	return key
}

// goneNow is the entry about pinned content that could not be pulled, if there
// is one, after an answer was added to what the case says about it.
func goneNow(before *Gap, pinned string, answer facts.Observation, at time.Time) (entry facts.LedgerEntry, found bool) {
	entry = facts.LedgerEntry{Content: pinned, Unpullable: true, FirstSeenAt: at, LastSeenAt: at}
	if before != nil {
		entry.FirstSeenAt, entry.LastSeenAt, entry.ReturnedAt = before.FirstSeenAt, before.LastSeenAt, before.ReturnedAt
	}
	switch {
	case pinned == "":
		return facts.LedgerEntry{}, false
	case answer.Unpullable == pinned:
		if at.After(entry.LastSeenAt) {
			entry.LastSeenAt = at
		}
		return entry, true
	case before != nil && entry.ReturnedAt == nil && answer.Pullable == pinned && !at.Before(entry.LastSeenAt):
		entry.ReturnedAt = &at
	}
	return entry, before != nil
}

// StillGone implements controller.Ledger.
func (p *playback) StillGone(_ context.Context, update facts.Update) (bool, error) {
	return slices.ContainsFunc(p.recorded.Releases, func(release Release) bool {
		same := release.Datasource == update.Datasource && release.Package == update.Package && release.Version == update.NewVersion
		return same && (release.Digest == "" || release.Digest == update.NewDigest) && release.GoneBefore != nil && release.GoneBefore.ReturnedAt == nil
	}), nil
}

// FilesReturnedAt implements controller.Ledger. A case says of a package only
// when its version was missing, which has the same effect as a missing file.
func (p *playback) FilesReturnedAt(context.Context, facts.Update) (time.Time, error) {
	return time.Time{}, nil
}

// Sightings implements controller.Ledger.
func (p *playback) Sightings(_ context.Context, update facts.Update) (facts.Sightings, error) {
	return facts.SightingsIn(p.ledger[ledgerKey(update)], update.NewDigest, update.OldDigest), nil
}

func (p *playback) Archive(context.Context, string, string) ([]byte, error) {
	return p.recorded.files.archive, nil
}

// Repository says whether a release source is public and what it is called
// today. One that is recorded as the repository of an action or a tool is what
// its repository.yaml says.
func (p *playback) Repository(ctx context.Context, _, source string) (github.Repository, error) {
	if p.recordsAction(source) {
		return actionAnswers{answers: p}.Repository(ctx, source)
	}
	return github.Repository{ID: sourceNumber, FullName: p.nameToday(source), Public: !slices.Contains(p.recorded.PrivateSources, source)}, nil
}

// nameToday looks a release source up without regard to case, like GitHub does.
func (p *playback) nameToday(source string) string {
	for earlier, name := range p.recorded.RenamedSources {
		if strings.EqualFold(earlier, source) {
			p.used[renameKey(source)] = true
			return name
		}
	}
	return source
}

// seenBehindSource returns what peephole saw behind the name of the repository
// of a module or a package before. A case says only whether that was another repository.
func (p *playback) seenBehindSource(name string) Release {
	if !slices.ContainsFunc(p.recorded.ReplacedSources, func(source string) bool { return strings.EqualFold(source, name) }) {
		return Release{}
	}
	p.used[replacedKey(name)] = true
	return Release{Sightings: []Sighting{{Digest: strconv.Itoa(earlierSourceNumber), FirstSeenAt: p.recorded.AsOf, LastSeenAt: p.recorded.AsOf}}}
}

// releaseRepositories answers which repository publishes a module or a package, as
// a playback or a recorder does for a release source.
type releaseRepositories struct {
	sources interface {
		Repository(ctx context.Context, credentialRepository, name string) (github.Repository, error)
	}
	credentialRepository string
}

func (m releaseRepositories) Repository(ctx context.Context, name string) (github.Repository, error) {
	return m.sources.Repository(ctx, m.credentialRepository, name)
}

func (p *playback) recordsAction(source string) bool {
	_, recorded := p.recorded.actions.repositories[strings.ToLower(source)]
	return recorded
}

// Tags lists the tags of a release source: those of its release notes and its
// bare tags, or for the repository of an action or a tool those of its
// repository.yaml.
func (p *playback) Tags(ctx context.Context, _, source, prefix string) ([]github.Tag, error) {
	if p.recordsAction(source) {
		return actionAnswers{answers: p}.Tags(ctx, source, prefix)
	}
	var tags []github.Tag
	add := func(repository, tag string) {
		if repository == source && strings.HasPrefix(tag, prefix) {
			tags = append(tags, github.Tag{Name: tag, Object: p.objectOf(source, tag)})
		}
	}
	for _, note := range p.recorded.ReleaseNotes {
		add(note.Repository, note.Tag)
	}
	for _, bare := range p.recorded.BareTags {
		add(bare.Repository, bare.Tag)
	}
	return tags, nil
}

func (p *playback) Release(_ context.Context, _, source, tag string) (github.Release, error) {
	for _, note := range p.recorded.ReleaseNotes {
		if note.Repository == source && note.Tag == tag {
			p.used[noteKey(source, tag)] = true
			return github.Release{Tag: note.Tag, PublishedAt: &note.PublishedAt, URL: note.URL, Body: note.Text}, nil
		}
	}
	if recorded, known := p.recorded.actions.repositories[strings.ToLower(source)]; known {
		if _, released := recorded.release(tag); released {
			return github.Release{}, p.lacks("release_notes has no entry for %s %s, which %s lists as a release", source, tag, repositoryPath(recorded.name))
		}
	}
	return github.Release{}, github.ErrNotFound
}

// forge answers for the release sources on Forgejo hosts from the same case,
// which names their repositories with the host in front.
type forge struct {
	answers *playback
}

func (f forge) Repository(ctx context.Context, host, name string) (github.Repository, error) {
	found, err := f.answers.Repository(ctx, "", host+"/"+name)
	found.FullName = name
	return found, err
}

func (f forge) Tags(ctx context.Context, host, name, prefix string) ([]github.Tag, error) {
	return f.answers.Tags(ctx, "", host+"/"+name, prefix)
}

func (f forge) Release(ctx context.Context, host, name, tag string) (github.Release, error) {
	return f.answers.Release(ctx, "", host+"/"+name, tag)
}

func (p *playback) BranchHead(context.Context, string, string) (string, error) {
	base := p.recorded.PullRequest.Base
	return cmp.Or(base.MovedTo, base.SHA), nil
}
