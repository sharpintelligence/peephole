package replay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/miselock"
	"github.com/sharpintelligence/peephole/internal/strictyaml"
)

// Names inside the directory ActionsName of a case.
const (
	repositoryFile    = "repository.yaml"
	commitsDirectory  = "commits"
	advisoryDirectory = "advisories"
	advisorySuffix    = ".json"
	reviewedAdvisory  = "reviewed"
	malwareAdvisory   = "malware"
)

const (
	advisoryDepth   = 2
	repositoryDepth = 3
	commitDepth     = 5
	releasePage     = "/releases/tag/"
	secureAddress   = "https://"
)

// actionRepository is what a case records of one repository: the answers of
// repository.yaml, and the files of each recorded commit by their path. Name
// is owner/name in lower case, as GitHub does not tell the cases apart.
type actionRepository struct {
	ActionRepository

	name    string
	commits map[string]map[string]string
	blobs   map[string]string
}

// actionRecords are the files below ActionsName, read and checked.
type actionRecords struct {
	repositories map[string]*actionRepository
	advisories   map[string][]github.GlobalAdvisory
}

func newActionRepository(name string) *actionRepository {
	return &actionRepository{name: name, commits: map[string]map[string]string{}, blobs: map[string]string{}}
}

func repositoryPath(name string) string {
	return ActionsName + "/" + name + "/" + repositoryFile
}

func commitPath(name, commit string) string {
	return strings.Join([]string{ActionsName, name, commitsDirectory, commit}, "/")
}

func advisoryPath(kind string) string {
	return strings.Join([]string{ActionsName, advisoryDirectory, kind + advisorySuffix}, "/")
}

// readActions checks the files below ActionsName: only the paths a case has
// for an action, and nothing that contradicts itself or is dated after asOf.
func readActions(files map[string]string, asOf time.Time) (actionRecords, error) {
	records := actionRecords{repositories: map[string]*actionRepository{}, advisories: map[string][]github.GlobalAdvisory{}}
	names := slices.Sorted(maps.Keys(files))
	for _, path := range names {
		parts := strings.Split(path, "/")
		var err error
		switch kind, isList := strings.CutSuffix(parts[len(parts)-1], advisorySuffix); {
		case len(parts) == advisoryDepth && parts[0] == advisoryDirectory && isList && (kind == reviewedAdvisory || kind == malwareAdvisory):
			records.advisories[kind], err = readAdvisories(kind, files[path], asOf)
		case len(parts) == repositoryDepth && parts[2] == repositoryFile:
			err = records.addRepository(parts[0]+"/"+parts[1], files[path], asOf)
		case len(parts) >= commitDepth && parts[2] == commitsDirectory:
		default:
			err = errStrangeFile
		}
		if err != nil {
			return actionRecords{}, fmt.Errorf("%s/%s: %w", ActionsName, path, err)
		}
	}
	for _, path := range names {
		parts := strings.Split(path, "/")
		if len(parts) < commitDepth || parts[2] != commitsDirectory {
			continue
		}
		if err := records.addFile(parts[0]+"/"+parts[1], parts[3], strings.Join(parts[commitDepth-1:], "/"), files[path]); err != nil {
			return actionRecords{}, fmt.Errorf("%s/%s: %w", ActionsName, path, err)
		}
	}
	return records, nil
}

func (r actionRecords) addRepository(name, text string, asOf time.Time) error {
	if !github.ValidRepository(name) || strings.ToLower(name) != name {
		return errors.New("is not below owner/name in lower case, which is how a case names a repository, because GitHub does not tell upper and lower case apart")
	}
	recorded := newActionRepository(name)
	if err := strictyaml.Decode([]byte(text), &recorded.ActionRepository); err != nil {
		return err
	}
	if problems := recorded.problems(asOf); len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	r.repositories[name] = recorded
	return nil
}

func (r actionRecords) addFile(name, commit, path, content string) error {
	recorded, known := r.repositories[name]
	if !known {
		return fmt.Errorf("is of a repository without %s", repositoryFile)
	}
	if !commitHash.MatchString(commit) {
		return fmt.Errorf("%s is not the full hash of a commit", commit)
	}
	if recorded.commits[commit] == nil {
		recorded.commits[commit] = map[string]string{}
	}
	recorded.commits[commit][path] = content
	recorded.blobs[blobOf(content)] = content
	return nil
}

func (r *actionRepository) problems(asOf time.Time) []string {
	var found problemList
	found.require(r.ID > 0 && r.DefaultBranch != "", "id and default_branch are required")
	found.require(r.FullName == "" || github.ValidRepository(r.FullName) && !strings.EqualFold(r.FullName, r.name), "full_name is only for a name that leads to a repository of another name")
	tags := map[string]bool{}
	for _, tag := range r.Tags {
		found.require(tag.Name != "" && commitHash.MatchString(tag.Commit), "tags: %q needs a name and the full hash of its commit", tag.Name)
		found.require(!tags[tag.Name], "tags: %s is listed twice", tag.Name)
		tags[tag.Name] = true
	}
	heads := map[string]ActionBranch{}
	branches := map[string]bool{}
	for _, branch := range r.Branches {
		full := commitHash.MatchString(branch.Head) && !slices.ContainsFunc(branch.Contains, func(commit string) bool { return !commitHash.MatchString(commit) })
		found.require(branch.Name != "" && full, "branches: %q needs a name and the full hash of its head and of every commit it contains", branch.Name)
		found.require(!branches[branch.Name], "branches: %s is listed twice", branch.Name)
		branches[branch.Name] = true
		twin, shared := heads[branch.Head]
		found.require(!shared || sameCommits(twin.Contains, branch.Contains), "branches: %s and %s have the same head and must contain the same commits", twin.Name, branch.Name)
		heads[branch.Head] = branch
	}
	releases := map[string]bool{}
	for _, release := range r.Releases {
		found.require(release.Tag != "" && !release.PublishedAt.IsZero(), "releases: %q needs tag and published_at", release.Tag)
		found.require(!release.PublishedAt.After(asOf), "releases: %s was published after as_of", release.Tag)
		found.require(tags[release.Tag], "releases: %s is not one of tags", release.Tag)
		found.require(!releases[release.Tag], "releases: %s is listed twice", release.Tag)
		releases[release.Tag] = true
		release.fileProblems(&found)
	}
	found.require(slices.IsSortedFunc(r.Releases, func(newer, older ActionRelease) int { return older.PublishedAt.Compare(newer.PublishedAt) }), "releases must be newest first")
	for _, advisory := range r.Advisories {
		found.require(advisory.ID != "" && !advisory.PublishedAt.IsZero(), "advisories: %q needs id and published_at", advisory.ID)
		found.require(!advisory.PublishedAt.After(asOf) && (advisory.WithdrawnAt == nil || !advisory.WithdrawnAt.After(asOf)), "advisories: %s has a date after as_of", advisory.ID)
	}
	for _, seen := range r.SeenBefore {
		ordered := !seen.FirstSeenAt.IsZero() && !seen.LastSeenAt.Before(seen.FirstSeenAt) && !seen.LastSeenAt.After(asOf)
		found.require(seen.ID > 0 && ordered, "seen_before needs id, first_seen_at and last_seen_at, in order and not after as_of")
	}
	return found
}

func (r ActionRelease) fileProblems(found *problemList) {
	names := map[string]bool{}
	for _, file := range r.Files {
		found.require(file.Name != "" && file.Size >= 0 && (file.Digest == "" || fileDigest.MatchString(file.Digest)), "releases: the file %q of %s needs a name, its size and as digest nothing or sha256:<hex>", file.Name, r.Tag)
		none := file.URL == "" && file.APIURL == ""
		withAPI := file.APIURL == "" || strings.HasPrefix(file.APIURL, secureAddress)
		found.require(none || strings.HasPrefix(file.URL, secureAddress) && withAPI, "releases: the file %s of %s needs url as an https address, and may have api_url as another one beside it", file.Name, r.Tag)
		found.require(!names[file.Name], "releases: the file %s of %s is listed twice", file.Name, r.Tag)
		names[file.Name] = true
	}
}

func sameCommits(first, second []string) bool {
	return slices.Equal(slices.Sorted(slices.Values(first)), slices.Sorted(slices.Values(second)))
}

func (r *actionRepository) tag(name string) (ActionTag, bool) {
	index := slices.IndexFunc(r.Tags, func(tag ActionTag) bool { return tag.Name == name })
	if index < 0 {
		return ActionTag{}, false
	}
	return r.Tags[index], true
}

func (r *actionRepository) release(tag string) (ActionRelease, bool) {
	index := slices.IndexFunc(r.Releases, func(release ActionRelease) bool { return release.Tag == tag })
	if index < 0 {
		return ActionRelease{}, false
	}
	return r.Releases[index], true
}

// readAdvisories reads one list of the advisory database as its API serves
// it. An entry of another type than the list is refused, because GitHub
// serves each list by type. An empty list of reviewed entries is refused,
// because production takes it for a database that did not answer.
func readAdvisories(kind, text string, asOf time.Time) ([]github.GlobalAdvisory, error) {
	var entries []github.GlobalAdvisory
	if err := json.Unmarshal([]byte(text), &entries); err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if entry.Type != kind {
			return nil, fmt.Errorf("%s has the type %q, and GitHub serves only the type %s in this list", entry.ID, entry.Type, kind)
		}
		for _, date := range []*time.Time{entry.PublishedAt, entry.UpdatedAt, entry.ReviewedAt, entry.WithdrawnAt} {
			if date != nil && date.After(asOf) {
				return nil, errors.New("has a date after as_of")
			}
		}
	}
	if kind == reviewedAdvisory && len(entries) == 0 {
		return nil, errors.New("lists no entry, which production takes for a database that did not answer")
	}
	return entries, nil
}

// readActions reads what GitHub said about the actions of the change and the
// tools whose version it passes to one, or names in mise.toml or in an argument
// of a Dockerfile. Only a change of such a file asks about any.
func (c *Case) readActions(directory string) error {
	var err error
	if c.actionFiles, err = readFiles(filepath.Join(directory, ActionsName)); err != nil || len(c.actionFiles) == 0 {
		return err
	}
	if !slices.ContainsFunc(c.changed, func(file changedFile) bool {
		return change.IsWorkflow(file.Path) || miselock.Reads(file.Path) || change.IsDockerfile(file.Path)
	}) {
		return fmt.Errorf("%s is only for a change of a workflow, mise.toml, mise.lock or a Dockerfile", ActionsName)
	}
	if c.actions, err = readActions(c.actionFiles, c.AsOf); err != nil {
		return err
	}
	if problems := c.actionProblems(); len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

// actionProblems finds what case.yaml says otherwise than the files below
// ActionsName. The releases and tags of a repository have one place.
func (c *Case) actionProblems() []string {
	var found problemList
	for _, source := range c.PrivateSources {
		_, recorded := c.actions.repositories[strings.ToLower(source)]
		found.require(!recorded, "private_sources: %s cannot be private and have %s", source, repositoryPath(strings.ToLower(source)))
	}
	for _, source := range slices.Sorted(maps.Keys(c.RenamedSources)) {
		_, recorded := c.actions.repositories[strings.ToLower(source)]
		found.require(!recorded, "renamed_sources: %s has %s, whose full_name says its name today", source, repositoryPath(strings.ToLower(source)))
	}
	for _, note := range c.ReleaseNotes {
		recorded, known := c.actions.repositories[strings.ToLower(note.Repository)]
		if !known {
			continue
		}
		release, listed := recorded.release(note.Tag)
		found.require(listed && release.PublishedAt.Equal(note.PublishedAt), "release_notes: %s must be a release of %s with the same published_at", note.Tag, repositoryPath(recorded.name))
	}
	for _, bare := range c.BareTags {
		recorded, known := c.actions.repositories[strings.ToLower(bare.Repository)]
		if !known {
			continue
		}
		_, tagged := recorded.tag(bare.Tag)
		_, released := recorded.release(bare.Tag)
		found.require(tagged && !released, "bare_tags: %s must be a tag without a release in %s", bare.Tag, repositoryPath(recorded.name))
	}
	return found
}

// actionAnswers answers what production asks GitHub about an action or a tool,
// about its repository and about the advisory database, from the files below
// ActionsName. A repository, a commit or a list that is asked for and not
// recorded is an error and never "not found", because production takes that
// answer for a fact. Inside a recorded repository.yaml the lists are complete,
// so a tag, a branch or a release that is not listed is not there.
type actionAnswers struct {
	answers *playback
}

// about returns what the case records of a repository. One that
// private_sources names gets the answer GitHub gives for it.
func (a actionAnswers) about(name string) (*actionRepository, error) {
	key := strings.ToLower(name)
	if recorded, known := a.answers.recorded.actions.repositories[key]; known {
		a.answers.used[repositoryPath(key)] = true
		return recorded, nil
	}
	if slices.ContainsFunc(a.answers.recorded.PrivateSources, func(source string) bool { return strings.EqualFold(source, name) }) {
		return nil, github.ErrNotFound
	}
	return nil, a.answers.lacks("%s is asked for and not there, and private_sources does not name %s", repositoryPath(key), name)
}

// Repository implements upstream.Actions, action.GitHub and action.Database.
func (a actionAnswers) Repository(_ context.Context, name string) (github.Repository, error) {
	recorded, err := a.about(name)
	if err != nil {
		return github.Repository{}, err
	}
	fullName := recorded.FullName
	if fullName == "" {
		fullName = name
	}
	return github.Repository{ID: recorded.ID, FullName: fullName, DefaultBranch: recorded.DefaultBranch, Public: true}, nil
}

// TagCommit implements upstream.Actions and action.GitHub.
func (a actionAnswers) TagCommit(_ context.Context, repository, name string) (string, error) {
	recorded, err := a.about(repository)
	if err != nil {
		return "", err
	}
	tag, listed := recorded.tag(name)
	if !listed {
		return "", fmt.Errorf("the tag %s of %s: %w", name, repository, github.ErrNotFound)
	}
	return tag.Commit, nil
}

// Tags implements upstream.Actions.
func (a actionAnswers) Tags(_ context.Context, repository, prefix string) ([]github.Tag, error) {
	recorded, err := a.about(repository)
	if err != nil {
		return nil, err
	}
	var tags []github.Tag
	for _, tag := range recorded.Tags {
		if strings.HasPrefix(tag.Name, prefix) {
			tags = append(tags, github.Tag{Name: tag.Name, Object: tag.Commit})
		}
	}
	return tags, nil
}

// Releases implements upstream.Actions. Like GitHub's list, it ends after the
// newest github.NewestReleases.
func (a actionAnswers) Releases(_ context.Context, repository string) ([]github.Release, error) {
	recorded, err := a.about(repository)
	if err != nil {
		return nil, err
	}
	var releases []github.Release
	for _, release := range recorded.Releases[:min(len(recorded.Releases), github.NewestReleases)] {
		releases = append(releases, publishedRelease(recorded.name, release))
	}
	return releases, nil
}

// Release implements upstream.Actions. The text of a release is in the
// release notes of the case, and nothing asks for it here.
func (a actionAnswers) Release(_ context.Context, repository, tag string) (github.Release, error) {
	recorded, err := a.about(repository)
	if err != nil {
		return github.Release{}, err
	}
	release, listed := recorded.release(tag)
	if !listed {
		return github.Release{}, fmt.Errorf("the release %s of %s: %w", tag, repository, github.ErrNotFound)
	}
	return publishedRelease(recorded.name, release), nil
}

func publishedRelease(repository string, release ActionRelease) github.Release {
	published := github.Release{Tag: release.Tag, Prerelease: release.Prerelease, PublishedAt: &release.PublishedAt, URL: webAddress + repository + releasePage + release.Tag}
	for _, file := range release.Files {
		published.Assets = append(published.Assets, github.Asset{Name: file.Name, URL: file.URL, APIURL: file.APIURL, Size: file.Size, Digest: file.Digest})
	}
	return published
}

// checkAddresses makes a file without an address an error where a lock file or
// a Dockerfile is compared with the release. Production would take it for a
// file that neither names. Only a lock file has addresses at the API.
func (a actionAnswers) checkAddresses(update facts.Update) error {
	if len(update.LockedArtifacts) == 0 {
		return nil
	}
	recorded, known := a.answers.recorded.actions.repositories[strings.ToLower(update.Package)]
	if !known {
		return nil
	}
	release, _ := recorded.release(update.Tool.Tag(update.NewVersion))
	missing := func(field, file string) error {
		return a.answers.lacks("%s does not give %s of the file %s of %s, which %s is compared with", repositoryPath(recorded.name), field, file, release.Tag, update.LockedBy())
	}
	withAPI := slices.ContainsFunc(update.LockedArtifacts, func(artifact facts.LockedArtifact) bool { return artifact.APIURL != "" })
	for _, file := range release.Files {
		if file.URL == "" {
			return missing("url", file.Name)
		}
		if withAPI && file.APIURL == "" {
			return missing("api_url", file.Name)
		}
	}
	return nil
}

// RepositoryAdvisories implements action.Repositories. A repository.yaml that
// has no list is not taken for a repository that publishes nothing.
func (a actionAnswers) RepositoryAdvisories(_ context.Context, repository string) ([]github.RepositoryAdvisory, error) {
	recorded, err := a.about(repository)
	if err != nil {
		return nil, err
	}
	if recorded.Advisories == nil {
		return nil, a.answers.lacks("%s does not say what the repository publishes about itself; add its advisories, or advisories: [] if there were none", repositoryPath(recorded.name))
	}
	a.answers.used[ownAdvisoriesKey(recorded.name)] = true
	entries := []github.RepositoryAdvisory{}
	for _, advisory := range recorded.Advisories {
		entries = append(entries, advisory.entry())
	}
	return entries, nil
}

func (o OwnAdvisory) entry() github.RepositoryAdvisory {
	entry := github.RepositoryAdvisory{ID: o.ID, CVE: o.CVE, URL: o.URL, Severity: o.Severity}
	if o.WithdrawnAt != nil {
		withdrawn := o.WithdrawnAt.Format(time.RFC3339)
		entry.WithdrawnAt = &withdrawn
	}
	for _, versions := range o.Ranges {
		entry.Vulnerabilities = append(entry.Vulnerabilities, github.VulnerableRange{Range: versions})
	}
	return entry
}

// AdvisoriesAbout implements action.ToolDatabase. A case has no place for what
// the global database lists about a package, and an empty answer would read as
// a package without advisories.
func (a actionAnswers) AdvisoriesAbout(_ context.Context, ecosystem, kind, name string) ([]github.GlobalAdvisory, error) {
	return nil, a.answers.lacks("the policy names the package %s %s for a tool, and a case cannot record what the advisory database lists about a package (%s)", ecosystem, name, kind)
}

func ownAdvisoriesKey(name string) string {
	return "advisories in " + repositoryPath(name)
}

// Branches implements action.GitHub.
func (a actionAnswers) Branches(_ context.Context, repository, prefix string) ([]github.Branch, error) {
	recorded, err := a.about(repository)
	if err != nil {
		return nil, err
	}
	var branches []github.Branch
	for _, branch := range recorded.Branches {
		if strings.HasPrefix(branch.Name, prefix) {
			branches = append(branches, github.Branch{Name: branch.Name, Head: branch.Head})
		}
	}
	return branches, nil
}

// Contains implements action.GitHub. The case states which commits are part
// of the history of a branch, so nothing here tells the commit of a fork apart.
func (a actionAnswers) Contains(_ context.Context, repository, head, commit string) (bool, error) {
	recorded, err := a.about(repository)
	if err != nil {
		return false, err
	}
	index := slices.IndexFunc(recorded.Branches, func(branch ActionBranch) bool { return branch.Head == head })
	if index < 0 {
		return false, a.answers.lacks("%s has no branch whose head is %s", repositoryPath(recorded.name), head)
	}
	return head == commit || slices.Contains(recorded.Branches[index].Contains, commit), nil
}

// Tree implements action.GitHub. Every recorded file is a plain file.
func (a actionAnswers) Tree(_ context.Context, repository, commit string) ([]github.TreeEntry, error) {
	recorded, err := a.about(repository)
	if err != nil {
		return nil, err
	}
	files, known := recorded.commits[commit]
	if !known {
		return nil, a.answers.lacks("%s is asked for and not there", commitPath(recorded.name, commit))
	}
	a.answers.used[commitPath(recorded.name, commit)] = true
	var entries []github.TreeEntry
	for _, path := range slices.Sorted(maps.Keys(files)) {
		entries = append(entries, entryOf(path, github.ModeFile, files[path]))
	}
	return entries, nil
}

// Blob implements action.GitHub.
func (a actionAnswers) Blob(_ context.Context, repository, sha string) ([]byte, error) {
	recorded, err := a.about(repository)
	if err != nil {
		return nil, err
	}
	content, known := recorded.blobs[sha]
	if !known {
		return nil, a.answers.lacks("no recorded commit of %s/%s has a file with the hash %s", ActionsName, recorded.name, sha)
	}
	return []byte(content), nil
}

// Advisories implements action.Database. The case holds the lists about actions.
func (a actionAnswers) Advisories(_ context.Context, _, kind string) ([]github.GlobalAdvisory, error) {
	entries, known := a.answers.recorded.actions.advisories[kind]
	if !known {
		return nil, a.answers.lacks("%s is asked for and not there", advisoryPath(kind))
	}
	a.answers.used[advisoryPath(kind)] = true
	return entries, nil
}

// seenBehind returns the numbers peephole saw behind the name of a repository
// before, as the ledger keeps them: as what the name served.
func (p *playback) seenBehind(name string) Release {
	var seen Release
	if recorded, known := p.recorded.actions.repositories[strings.ToLower(name)]; known {
		for _, earlier := range recorded.SeenBefore {
			seen.Sightings = append(seen.Sightings, Sighting{Digest: strconv.FormatInt(earlier.ID, 10), FirstSeenAt: earlier.FirstSeenAt, LastSeenAt: earlier.LastSeenAt})
		}
	}
	return seen
}

// unaskedActions lists what the case records below ActionsName and nothing
// asked for. Under a policy without a rule for tools the repository of a tool
// is left alone.
func (p *playback) unaskedActions(spared func(repository string) bool) []string {
	var paths []string
	for _, name := range slices.Sorted(maps.Keys(p.recorded.actions.repositories)) {
		recorded := p.recorded.actions.repositories[name]
		if p.asksTools || !p.recordsTool(recorded, spared) {
			paths = append(paths, repositoryPath(name))
		}
		if p.asksTools && recorded.Advisories != nil {
			paths = append(paths, ownAdvisoriesKey(name))
		}
		for _, commit := range slices.Sorted(maps.Keys(recorded.commits)) {
			paths = append(paths, commitPath(name, commit))
		}
	}
	for _, kind := range slices.Sorted(maps.Keys(p.recorded.actions.advisories)) {
		paths = append(paths, advisoryPath(kind))
	}
	var unused []string
	for _, path := range paths {
		if !p.used[path] {
			unused = append(unused, "nothing asks for "+path)
		}
	}
	return unused
}

// recordsTool reports whether a repository is recorded as that of a tool. Its
// own advisories alone do not show that: the policy or an entry of releases
// has to name it too, unless the repository is spared.
func (p *playback) recordsTool(recorded *actionRepository, spared func(repository string) bool) bool {
	if recorded.Advisories == nil {
		return false
	}
	_, named := p.rules.ToolSource(recorded.name)
	return named || spared(recorded.name) || slices.ContainsFunc(p.recorded.Releases, func(release Release) bool {
		return release.Datasource == facts.GitHubReleases && facts.GitHubReleases.SamePackage(release.Package, recorded.name)
	})
}
