package material

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/forgejo"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/store"
	"github.com/sharpintelligence/peephole/internal/version"
)

const (
	maxNoteBytes      = 32 << 10
	maxNotesPerUpdate = 12
	maxAllNotesBytes  = 128 << 10
	gitHubRegistry    = "ghcr.io/"

	sourceUnknown  = "no repository is known that publishes the releases of an image"
	imageElsewhere = "an image on ghcr.io has no source on a GitHub that is not github.com, unless release_sources names it"
	sourcePrivate  = "the repository that publishes the releases of an image is not public"
	sourceRenamed  = "the repository that publishes the releases of an image was renamed or moved, and nothing is read under its new name; check it and write that name into release_sources"
	sourceMoved    = "the repository that publishes the releases of an image answers with a redirect to another place, which is not followed"
	tagUnreadable  = "the version cannot be read from an image tag"
	tagNotFull     = "an image has new content under a tag that names no full version, so what changed is not known"
	releaseAbsent  = "the source repository has no release for the new version"
	onlySuffixed   = "a version between the old and the new one exists only with a suffix"
	releaseSkipped = "a version between the old and the new one has a tag and no release"
	notesTooMany   = "there are too many releases between the two versions"
	tagsTooMany    = "the source repository has too many tags to find every release"
	notesCut       = "the notes of a release are cut"
	notesEmpty     = "a release has no notes"

	actionUnknown    = "the name of an action does not say which repository releases it"
	actionPrivate    = "the repository that releases an action is not public"
	actionRenamed    = "the repository that releases an action has another name today"
	actionUnreadable = "the version of an action cannot be read from its tag"

	toolUnlisted   = "the policy no longer names the repository that releases a tool"
	toolPrivate    = "the repository that releases a tool is not public"
	toolRenamed    = "the repository that releases a tool has another name today"
	toolUnreadable = "the version of a tool cannot be read from its value"

	sameVersion   = "an image has new content for the same version: its tag names a full version of the source repository, and no longer version there could be meant by it"
	plainContents = "; inside it the distribution release is the same, no package or program is gone and no package has a new major version"
)

// fullVersion is what a tag of most projects looks like when it names one release.
var fullVersion = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+(?:-|$)`)

const prereleaseWords = `(?:rc|alpha|beta|pre|preview|dev|snapshot|nightly|canary|next|ea|test)`

var (
	// prereleaseOf matches a version followed by such a word.
	prereleaseOf = regexp.MustCompile(`(?i)[0-9][-._+]?` + prereleaseWords + `(?:[-._+]?[0-9]+)*$`)
	// unfinished matches an image tag that does not mean a finished version,
	// wherever the word stands. When in doubt it matches.
	unfinished = regexp.MustCompile(`(?i)(?:^|[^a-z])(?:` + prereleaseWords + `|a|b|c|m|edge|testing|unstable|latest|main|master)(?:[^a-z]|$)`)
)

var errAnotherAnswer = errors.New("GitHub gave another number for the repository, or none, when the facts of the update were collected")

// SourceOf returns where the release notes of an update are looked for under
// the policy, if anywhere.
func (d *Desk) SourceOf(update facts.Update) (policy.ReleaseSource, bool) {
	return d.sourceOf(update)
}

// gapWording is how the gaps of one kind of update are worded. Only a kind
// whose releases are read from github.com alone has a text for otherGitHub.
type gapWording struct{ unknown, otherGitHub, private, renamed, unreadable string }

func wordingOf(update facts.Update) gapWording {
	if update.Datasource == facts.Go {
		return gapWording{unknown: moduleElsewhere, otherGitHub: moduleOtherGitHub, private: modulePrivate, renamed: moduleMoved, unreadable: moduleNotReleased}
	}
	if update.Datasource == facts.PyPI {
		return gapWording{unknown: packageUnlisted, otherGitHub: packageOtherGitHub, private: packagePrivate, renamed: packageMoved, unreadable: packageNotPlain}
	}
	if update.Datasource == facts.GitHubReleases {
		return gapWording{unknown: toolUnlisted, private: toolPrivate, renamed: toolRenamed, unreadable: toolUnreadable}
	}
	if update.Datasource == facts.GitHubActions {
		return gapWording{unknown: actionUnknown, private: actionPrivate, renamed: actionRenamed, unreadable: actionUnreadable}
	}
	return gapWording{unknown: sourceUnknown, private: sourcePrivate, renamed: sourceRenamed, unreadable: tagUnreadable}
}

func (d *Desk) unknownSource(update facts.Update) string {
	wording := wordingOf(update)
	switch {
	case wording.otherGitHub != "" && !d.GitHubCom:
		return wording.otherGitHub
	case d.namesakeElsewhere(update):
		return imageElsewhere
	default:
		return wording.unknown
	}
}

// namesakeElsewhere reports whether the name of an image gives a repository on
// github.com, while another GitHub is asked. Anyone there could have created a
// repository of that name.
func (d *Desk) namesakeElsewhere(update facts.Update) bool {
	if d.GitHubCom || update.Datasource != facts.Container {
		return false
	}
	_, mapped := d.Policy.ReleaseSource(update.Package)
	_, named := registrySource(update.Package)
	return named && !mapped
}

// sourceOf returns the repository of an action, or for a tool or a package of
// pypi.org the one the operator names for it, with the form of its release tags,
// or for a Go module the one its path names on github.com and elsewhere the
// operator's mapping, or for an image the operator's mapping, or for an image on
// GitHub's own registry the repository with the same owner and name. What a path
// or an image names on github.com, and any source of a module or a package,
// counts only if that is the GitHub that is asked. An image's labels are never
// used, because whoever publishes the image writes them, and neither are the
// addresses pypi.org shows for a project, for the same reason. A mapping to a
// Forgejo host is not known where no such host can be read.
func (d *Desk) sourceOf(update facts.Update) (policy.ReleaseSource, bool) {
	if update.Datasource == facts.GitHubActions {
		repository := facts.ActionRepository(update.Package)
		return policy.ReleaseSource{Image: update.Package, Repository: repository}, github.ValidRepository(repository)
	}
	if update.Datasource == facts.GitHubReleases {
		return d.Policy.ToolSource(update.Package)
	}
	if (update.Datasource == facts.Go || update.Datasource == facts.PyPI) && !d.GitHubCom {
		return policy.ReleaseSource{}, false
	}
	if update.Datasource == facts.PyPI {
		return d.Policy.PackageSource(update.Package)
	}
	if update.Datasource == facts.Go {
		return d.Policy.ModuleSource(update.Package)
	}
	if update.Datasource != facts.Container {
		return policy.ReleaseSource{}, false
	}
	if source, mapped := d.Policy.ReleaseSource(update.Package); mapped {
		return source, source.Forgejo == "" || d.Forge != nil
	}
	if !d.GitHubCom {
		return policy.ReleaseSource{}, false
	}
	return registrySource(update.Package)
}

// registrySource returns the repository on github.com with the owner and name
// of an image on GitHub's own registry.
func registrySource(image string) (policy.ReleaseSource, bool) {
	path, onGitHub := strings.CutPrefix(facts.Container.Canonical(image), gitHubRegistry)
	const ownerAndName = 2
	parts := strings.Split(path, "/")
	if !onGitHub || len(parts) < ownerAndName {
		return policy.ReleaseSource{}, false
	}
	repository := strings.Join(parts[:ownerAndName], "/")
	return policy.ReleaseSource{Image: image, Repository: repository}, github.ValidRepository(repository)
}

// usedTags are the git tags that something about an update rests on. With
// rebuilt they prove that its image is a rebuild of the same version, and
// otherwise the release notes of a Go module or a package were read under them,
// or a changelog file was compared at them.
type usedTags struct {
	proofs  []store.TagProof
	rebuilt bool
}

// addNotes adds the notes of every release the new image can contain and the
// old one did not. For a rebuild of the same version there are none, and it
// returns the git tags of the source that prove that. If neither is possible,
// a rebuild that newer packages explain needs no notes either. A source with
// another name today sends every update to a person, whatever it needs.
func (d *Desk) addNotes(ctx context.Context, repository string, update facts.Update, scan facts.UpdateAdvisories, number int, material *review.Material) (usedTags, error) {
	source, known := d.sourceOf(update)
	gap := ""
	if known {
		var err error
		if gap, err = d.sourceGap(ctx, repository, update, source); err != nil {
			return usedTags{}, err
		}
	} else {
		gap = d.unknownSource(update)
	}
	if gap != "" && (!onlyDigest(update) || gap == wordingOf(update).renamed) {
		material.Miss(review.NotesSection, gap, describe(update))
		return usedTags{}, nil
	}
	if !onlyDigest(update) {
		proofs, err := d.addVersionNotes(ctx, repository, source, update, material)
		return usedTags{proofs: proofs}, err
	}
	if gap == "" {
		if proofs, err := d.provenRebuild(ctx, repository, source, update); len(proofs) > 0 || err != nil {
			return usedTags{proofs: proofs, rebuilt: true}, err
		}
	}
	if scan.Rebuild.Explained() && scan.Rebuild.Identical {
		material.Rebuilt = append(material.Rebuilt, number)
		return usedTags{}, nil
	}
	possible := *material
	possible.Gaps = nil
	var used usedTags
	if gap == "" {
		var err error
		if used.proofs, err = d.addVersionNotes(ctx, repository, source, update, &possible); err != nil {
			return usedTags{}, err
		}
	}
	switch {
	case gap == "" && len(possible.Gaps) == 0:
		material.ReleaseNotes = possible.ReleaseNotes
		return used, nil
	case scan.Rebuild.Explained():
		material.Rebuilt = append(material.Rebuilt, number)
		missCutChanges(material, update, scan)
	case !known && fullVersion.MatchString(update.NewVersion):
		missRebuild(material, gap, update, scan.Rebuild)
	default:
		if d.namesakeElsewhere(update) {
			material.Miss(review.NotesSection, imageElsewhere, describe(update))
		}
		missRebuild(material, tagNotFull, update, scan.Rebuild)
	}
	return usedTags{}, nil
}

// provenRebuild returns the git tags that prove that the image tag can only
// mean one version: the source has a tag for exactly it, and nothing longer or
// with a suffix that is not clearly a pre-release of it.
func (d *Desk) provenRebuild(ctx context.Context, repository string, source policy.ReleaseSource, update facts.Update) ([]store.TagProof, error) {
	name, plain := source.VersionOfImage(update.NewVersion)
	if !plain || unfinished.MatchString(update.NewVersion) {
		return nil, nil
	}
	var proofs []store.TagProof
	for index, spelling := range source.Spellings() {
		for _, prefix := range spelling.ReleasePrefixes(name) {
			tags, err := d.upstream(repository, source).tags(ctx, prefix)
			if errors.Is(err, github.ErrIncomplete) {
				return nil, nil
			}
			if err != nil {
				return nil, err
			}
			for _, tag := range tags {
				found, whole := spelling.VersionOfRelease(tag.Name)
				switch {
				case found == name && whole && index == 0:
					proofs = append(proofs, store.TagProof{Repository: source.Key(), Tag: tag.Name, Object: tag.Object})
				case found == name && whole:
				case found == name && !isPrerelease(tag.Name), strings.HasPrefix(found, name+"."):
					return nil, nil
				}
			}
		}
	}
	return proofs, nil
}

// sourceGap says why the releases of a source must not be read, or nothing. A
// repository must still have the name it is asked for under, so a redirect of
// GitHub is not followed on trust. An old name that somebody else has
// registered again is not noticed here, because GitHub answers for it with
// exactly that name: the number of the repository shows that, which the facts
// of a Go module, an action or a package have, and for an image the tags. Those
// facts were asked for on their own, maybe earlier. So for a module or a package
// it fails if they do not have the number of the repository that answers now:
// the number that was compared with the ledger is then not that of the notes,
// and a later poll asks for both again. If the lookup of the release failed there
// is no number to compare, and no reviewer is asked about such an update. A
// Forgejo host that answers with a redirect is not followed either.
func (d *Desk) sourceGap(ctx context.Context, repository string, update facts.Update, source policy.ReleaseSource) (string, error) {
	wording := wordingOf(update)
	found, err := d.upstream(repository, source).repository(ctx)
	switch {
	case errors.Is(err, forgejo.ErrRedirected):
		return sourceMoved, nil
	case errors.Is(err, github.ErrNotFound):
		return wording.private, nil
	case err != nil:
		return "", err
	case !strings.EqualFold(found.FullName, source.Repository):
		return wording.renamed, nil
	case !found.Public:
		return wording.private, nil
	case tiedByTags(update) && update.Release.Availability == facts.Available && (found.ID == 0 || found.ID != update.Release.RepositoryID):
		return "", fmt.Errorf("%w: %s for %s", errAnotherAnswer, source.Repository, describe(update))
	}
	return "", nil
}

// addVersionNotes adds the notes of the releases between two versions, or for a
// source with a changelog file the lines that this file gained. For a
// Go module or a package of pypi.org it returns the git tags of those releases:
// nothing else ties the notes to the content that the checksum database or
// pypi.org vouches for, so a tag must stay what it was when its notes were
// first read. For a changelog file it returns the tags it was compared at,
// whatever the update is.
func (d *Desk) addVersionNotes(ctx context.Context, repository string, source policy.ReleaseSource, update facts.Update, material *review.Material) ([]store.TagProof, error) {
	miss := func(reason string) { material.Miss(review.NotesSection, reason, describe(update)) }
	before, beforeKnown := source.VersionOfImage(update.OldVersion)
	after, afterKnown := source.VersionOfImage(update.NewVersion)
	if !beforeKnown || !afterKnown || unfinished.MatchString(update.NewVersion) {
		return nil, d.addNamedRelease(ctx, repository, source, update, material)
	}
	upstream, err := d.releasesBetween(ctx, repository, source, before, after, namesOneRelease(update))
	if errors.Is(err, github.ErrIncomplete) {
		miss(tagsTooMany)
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	for _, version := range upstream.onlySuffixed {
		material.Miss(review.NotesSection, onlySuffixed, update.Package+" "+version)
	}
	if comparesChangelog(update, source) {
		return d.addChangelog(ctx, repository, source, update, upstream.releases, before, after, material)
	}
	if len(upstream.releases) > maxNotesPerUpdate {
		miss(notesTooMany)
		return nil, nil
	}
	read, found, err := d.addReleases(ctx, repository, source, update, upstream.releases, after, material)
	if err != nil {
		return nil, err
	}
	if !found {
		miss(releaseAbsent)
	}
	if !tiedByTags(update) {
		return nil, nil
	}
	return proofsOf(source, read), nil
}

func proofsOf(source policy.ReleaseSource, tags []github.Tag) []store.TagProof {
	var proofs []store.TagProof
	for _, tag := range tags {
		proofs = append(proofs, store.TagProof{Repository: source.Key(), Tag: tag.Name, Object: tag.Object})
	}
	return proofs
}

// comparesChangelog reports whether the release notes of an update are the
// lines that the changelog file of its source gained. New content under the same
// tag has no other version whose file could be compared, so for that the
// releases count in any case.
func comparesChangelog(update facts.Update, source policy.ReleaseSource) bool {
	return source.Changelog != "" && !onlyDigest(update)
}

// tiedByTags reports whether the git tags under which the release notes of an
// update were read must stay what they were.
func tiedByTags(update facts.Update) bool {
	return update.Datasource == facts.Go || update.Datasource == facts.PyPI
}

// addNamedRelease handles a tag that is not a plain version, such as a
// release candidate. New content under it can only be judged when upstream
// has a release of exactly this name.
func (d *Desk) addNamedRelease(ctx context.Context, repository string, source policy.ReleaseSource, update facts.Update, material *review.Material) error {
	if onlyDigest(update) && source.ReleaseTag == "" {
		name := strings.TrimPrefix(update.NewVersion, "v")
		published, _, err := d.upstream(repository, source).releaseOf(ctx, []github.Tag{{Name: name}, {Name: "v" + name}})
		if err != nil {
			return err
		}
		if published != nil {
			addNote(material, noteOf(update, *published))
			return nil
		}
	}
	material.Miss(review.NotesSection, wordingOf(update).unreadable, describe(update))
	return nil
}

func onlyDigest(update facts.Update) bool {
	return update.OnlyDigest()
}

// establishRebuilds answers what only release notes could say when every image
// is a rebuild of the same version. Upstream then migrated nothing. What the
// rebuild itself can break is a question, unless the scanner saw that the image
// kept its distribution, its packages with their major versions, and its settings.
//
// Newer packages that explain every difference settle both questions as well,
// with an answer that says what stays unknown.
func establishRebuilds(material *review.Material, rebuilt []facts.Update, snapshot facts.Snapshot) {
	unchanged := slices.DeleteFunc(slices.Clone(rebuilt), func(update facts.Update) bool { return !plainRebuild(snapshot.Advisories, update) })
	answer := func(settled []facts.Update) review.Reply {
		switch {
		case len(settled)+len(material.Rebuilt) < len(snapshot.Updates):
			return ""
		case len(material.Rebuilt) > 0:
			return review.Explained
		default:
			return review.No
		}
	}
	for _, number := range material.Rebuilt {
		scan := scanOf(snapshot, snapshot.Updates[number-1])
		material.Establish(explainedFinding(review.Migrations, answer(rebuilt), snapshot.Updates[number-1], scan))
		material.Establish(explainedFinding(review.BreakingChanges, answer(unchanged), snapshot.Updates[number-1], scan))
	}
	for _, update := range rebuilt {
		material.Establish(review.Finding{Question: review.Migrations, Answer: answer(rebuilt), Text: sameVersion, Detail: describe(update)})
		finding := review.Finding{Question: review.BreakingChanges, Answer: answer(unchanged), Text: sameVersion, Detail: describe(update)}
		if slices.ContainsFunc(unchanged, func(known facts.Update) bool { return known.Key() == update.Key() }) {
			finding.Text += plainContents
		}
		material.Establish(finding)
	}
}

func plainRebuild(report *facts.AdvisoryReport, update facts.Update) bool {
	scan, scanned := report.For(update)
	if scan.Rebuild.Explained() && scan.Rebuild.Identical {
		return true
	}
	return scanned && scan.Unscanned == "" && keepsSettings(scan.Rebuild) && !slices.ContainsFunc(scan.Changes, func(change facts.ImageChange) bool { return change.Kind.Disruptive() })
}

// release is one version of an upstream repository and the tags it has.
type release struct {
	name   string
	parsed version.Version
	tags   []github.Tag
}

// upstreamRange is what an upstream repository has between two versions.
type upstreamRange struct {
	releases     []release
	onlySuffixed []string
}

// releasesBetween lists what the new image can contain, newest first: every
// version after before up to after, and longer versions of after, because an
// image tag such as 1.3 moves when there is a 1.3.1. When the version stays the
// same, tags that add a suffix to it count as well. Tags show which releases
// there should be. An exact version never moves, so nothing longer is part of it.
func (d *Desk) releasesBetween(ctx context.Context, repository string, source policy.ReleaseSource, before, after string, exact bool) (upstreamRange, error) {
	var found upstreamRange
	var suffixed []release
	plainVersions := map[string]bool{}
	for _, prefix := range source.ReleasePrefixes(commonStart(before, after)) {
		tags, err := d.upstream(repository, source).tags(ctx, prefix)
		if err != nil {
			return upstreamRange{}, err
		}
		for _, listed := range tags {
			tag := listed.Name
			name, plain := source.VersionOfRelease(tag)
			parsed, valid := version.Parse(name)
			if !valid {
				continue
			}
			if plain {
				plainVersions[padded(name)] = true
			}
			switch rebuilt := before == after && name == after; {
			case !within(name, parsed, before, after, exact), !plain && isPrerelease(tag):
			case plain:
				found.releases = addTag(found.releases, name, parsed, listed)
			case rebuilt:
				found.releases = addTag(found.releases, tag, parsed, listed)
			default:
				suffixed = append(suffixed, release{name: name})
			}
		}
	}
	for _, candidate := range suffixed {
		if !plainVersions[padded(candidate.name)] && !slices.Contains(found.onlySuffixed, candidate.name) {
			found.onlySuffixed = append(found.onlySuffixed, candidate.name)
		}
	}
	slices.SortFunc(found.releases, func(a, b release) int { return cmp.Or(b.parsed.Compare(a.parsed), strings.Compare(b.name, a.name)) })
	return found, nil
}

// namesOneRelease reports whether the version of an update is that of one
// release for good. A tag of an image such as 1.3 can move to 1.3.1, and version
// 1.3 of a package cannot.
func namesOneRelease(update facts.Update) bool {
	return update.Datasource == facts.PyPI
}

func within(name string, parsed version.Version, before, after string, exact bool) bool {
	first, _ := version.Parse(before)
	last, _ := version.Parse(after)
	return name == after || !exact && strings.HasPrefix(name, after+".") || parsed.Compare(first) > 0 && parsed.Compare(last) <= 0
}

func addTag(releases []release, name string, parsed version.Version, tag github.Tag) []release {
	index := slices.IndexFunc(releases, func(known release) bool { return known.name == name })
	if index < 0 {
		return append(releases, release{name: name, parsed: parsed, tags: []github.Tag{tag}})
	}
	if !slices.Contains(releases[index].tags, tag) {
		releases[index].tags = append(releases[index].tags, tag)
	}
	return releases
}

// isPrerelease looks at what follows the version. Only words that are written
// out count, because a letter such as b can also number builds.
func isPrerelease(tag string) bool {
	return prereleaseOf.MatchString(tag)
}

// padded makes 1.8 and 1.8.0 the same version.
func padded(name string) string {
	for strings.HasSuffix(name, ".0") {
		name = strings.TrimSuffix(name, ".0")
	}
	return name
}

// commonStart returns the leading numbers two versions share.
func commonStart(first, second string) string {
	var shared []string
	others := strings.Split(second, ".")
	for index, number := range strings.Split(first, ".") {
		if index >= len(others) || others[index] != number {
			break
		}
		shared = append(shared, number)
	}
	return strings.Join(shared, ".")
}

// addReleases adds the notes of each release and returns the tags it read them
// under. It reports whether the newest content the image can have is a release:
// the wanted version itself or, for a tag that moves, one of its longer versions.
func (d *Desk) addReleases(ctx context.Context, repository string, source policy.ReleaseSource, update facts.Update, releases []release, wanted string, material *review.Material) (read []github.Tag, newest bool, err error) {
	isLonger := func(candidate release) bool {
		return !namesOneRelease(update) && strings.HasPrefix(candidate.name, wanted+".")
	}
	longer := slices.ContainsFunc(releases, isLonger)
	for _, candidate := range releases {
		published, tag, err := d.upstream(repository, source).releaseOf(ctx, candidate.tags)
		if err != nil {
			return nil, false, err
		}
		isWanted := candidate.name == wanted
		if published == nil {
			if !isWanted || longer {
				material.Miss(review.NotesSection, releaseSkipped, update.Package+" "+candidate.name)
			}
			continue
		}
		newest = newest || isWanted || isLonger(candidate)
		read = append(read, tag)
		addNote(material, noteOf(update, *published))
	}
	return read, newest, nil
}

// releaseOf returns the release of the first of the tags that has one, and that tag.
func (u upstream) releaseOf(ctx context.Context, tags []github.Tag) (*github.Release, github.Tag, error) {
	for _, tag := range tags {
		published, err := u.release(ctx, tag.Name)
		if errors.Is(err, github.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, github.Tag{}, err
		}
		return &published, tag, nil
	}
	return nil, github.Tag{}, nil
}

func noteOf(update facts.Update, published github.Release) review.ReleaseNote {
	return review.ReleaseNote{Package: update.Package, Version: published.Tag, URL: published.URL, Text: published.Body}
}

// addNote adds a note as far as there is room for it. All of its text is from
// strangers.
func addNote(material *review.Material, note review.ReleaseNote) {
	name := note.Package + " " + note.Version
	for _, text := range []*string{&note.Package, &note.Version, &note.From, &note.File, &note.URL, &note.Text} {
		*text = review.Visible(*text)
	}
	if strings.TrimSpace(note.Text) == "" {
		material.Miss(review.NotesSection, notesEmpty, name)
	}
	used := 0
	for _, known := range material.ReleaseNotes {
		used += len(known.Text)
	}
	if limit := min(maxNoteBytes, max(0, maxAllNotesBytes-used)); len(note.Text) > limit {
		material.Miss(review.NotesSection, notesCut, name)
		note.Text = review.Cut(note.Text, limit)
	}
	material.ReleaseNotes = append(material.ReleaseNotes, note)
}
