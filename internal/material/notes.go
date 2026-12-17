package material

import (
	"cmp"
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/version"
)

const (
	maxNoteBytes      = 32 << 10
	maxNotesPerUpdate = 12
	maxAllNotesBytes  = 128 << 10
	gitHubRegistry    = "ghcr.io/"

	sourceUnknown  = "no repository is known that publishes the releases of an image"
	sourcePrivate  = "the repository that publishes the releases of an image is not public"
	tagUnreadable  = "the version cannot be read from an image tag"
	tagMoves       = "an image tag may follow later releases, so its version is not known"
	releaseAbsent  = "the source repository has no release for the new version"
	releaseSkipped = "a version between the old and the new one has a tag and no release"
	notesTooMany   = "there are too many releases between the two versions"
	tagsTooMany    = "the source repository has too many tags to find every release"
	notesCut       = "the notes of a release are cut"
	notesEmpty     = "a release has no notes"

	sameVersion = "an image changes only its digest and stays at the same version, so it has no new release and no release notes"
)

var fullVersion = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+`)

// sourceOf returns the operator's mapping, or for an image on GitHub's own
// registry the repository with the same owner and name. An image's labels are
// never used: whoever publishes the image writes them.
func (d *Desk) sourceOf(update facts.Update) (policy.ReleaseSource, bool) {
	if update.Datasource != facts.Container {
		return policy.ReleaseSource{}, false
	}
	if source, mapped := d.Policy.ReleaseSource(update.Package); mapped {
		return source, true
	}
	path, onGitHub := strings.CutPrefix(facts.Container.Canonical(update.Package), gitHubRegistry)
	const ownerAndName = 2
	parts := strings.Split(path, "/")
	if !onGitHub || len(parts) < ownerAndName {
		return policy.ReleaseSource{}, false
	}
	repository := strings.Join(parts[:ownerAndName], "/")
	return policy.ReleaseSource{Image: update.Package, Repository: repository}, github.ValidRepository(repository)
}

func (d *Desk) addNotes(ctx context.Context, repository string, update facts.Update, material *review.Material) error {
	miss := func(reason string) { material.Miss(review.NotesSection, reason, describe(update)) }
	if onlyDigest(update) && fullVersion.MatchString(update.NewVersion) {
		return nil
	}
	source, known := d.sourceOf(update)
	if !known {
		miss(sourceUnknown)
		return nil
	}
	public, err := d.GitHub.Public(ctx, repository, source.Repository)
	if errors.Is(err, github.ErrNotFound) || err == nil && !public {
		miss(sourcePrivate)
		return nil
	}
	if err != nil {
		return err
	}
	before, beforeKnown := source.VersionOfImage(update.OldVersion)
	after, afterKnown := source.VersionOfImage(update.NewVersion)
	if !beforeKnown || !afterKnown {
		miss(tagUnreadable)
		return nil
	}
	tags, moves, err := d.tagsBetween(ctx, repository, source, before, after)
	if errors.Is(err, github.ErrIncomplete) {
		miss(tagsTooMany)
		return nil
	}
	if err != nil {
		return err
	}
	if moves {
		miss(tagMoves)
		return nil
	}
	if len(tags) > maxNotesPerUpdate {
		miss(notesTooMany)
		return nil
	}
	found, err := d.addReleases(ctx, repository, source, update, tags, after, material)
	if err != nil {
		return err
	}
	if !found {
		miss(releaseAbsent)
	}
	return nil
}

func onlyDigest(update facts.Update) bool {
	return update.OldVersion != "" && update.OldVersion == update.NewVersion
}

// establishSameVersions answers what only release notes could say when no
// image changes its version. A version that is not known for certain has
// already left a gap.
func establishSameVersions(material *review.Material, updates []facts.Update) {
	same := slices.DeleteFunc(slices.Clone(updates), func(update facts.Update) bool { return !onlyDigest(update) })
	var answer review.Reply
	if len(same) == len(updates) {
		answer = review.No
	}
	for _, update := range same {
		for _, question := range []review.Question{review.Migrations, review.BreakingChanges} {
			material.Establish(review.Finding{Question: question, Answer: answer, Text: sameVersion, Detail: describe(update)})
		}
	}
}

// release is one version of an upstream repository and the tags it has.
type release struct {
	version string
	parsed  version.Version
	tags    []string
}

// tagsBetween lists the versions after before, up to and including after,
// newest first. Tags show which releases there should be. An image tag such as
// 1.3 moves when there is also a 1.3.1.
func (d *Desk) tagsBetween(ctx context.Context, repository string, source policy.ReleaseSource, before, after string) (found []release, moves bool, err error) {
	first, _ := version.Parse(before)
	last, _ := version.Parse(after)
	for _, prefix := range source.ReleasePrefixes(commonStart(before, after)) {
		tags, err := d.GitHub.Tags(ctx, repository, source.Repository, prefix)
		if err != nil {
			return nil, false, err
		}
		for _, tag := range tags {
			name, plain := source.VersionOfRelease(tag)
			moves = moves || plain && strings.HasPrefix(name, after+".")
			parsed, valid := version.Parse(name)
			if !plain || !valid || name != after && (parsed.Compare(first) <= 0 || parsed.Compare(last) > 0) {
				continue
			}
			index := slices.IndexFunc(found, func(known release) bool { return known.version == name })
			if index < 0 {
				found = append(found, release{version: name, parsed: parsed, tags: []string{tag}})
			} else if !slices.Contains(found[index].tags, tag) {
				found[index].tags = append(found[index].tags, tag)
			}
		}
	}
	slices.SortFunc(found, func(a, b release) int {
		return cmp.Or(b.parsed.Compare(a.parsed), strings.Compare(b.version, a.version))
	})
	return found, moves, nil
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

func (d *Desk) addReleases(ctx context.Context, repository string, source policy.ReleaseSource, update facts.Update, versions []release, wanted string, material *review.Material) (foundWanted bool, err error) {
	for _, candidate := range versions {
		published, err := d.releaseOf(ctx, repository, source.Repository, candidate.tags)
		if err != nil {
			return false, err
		}
		if published == nil {
			if candidate.version != wanted {
				material.Miss(review.NotesSection, releaseSkipped, update.Package+" "+candidate.version)
			}
			continue
		}
		foundWanted = foundWanted || candidate.version == wanted
		addNote(material, update, *published)
	}
	return foundWanted, nil
}

func (d *Desk) releaseOf(ctx context.Context, repository, source string, tags []string) (*github.Release, error) {
	for _, tag := range tags {
		published, err := d.GitHub.Release(ctx, repository, source, tag)
		if errors.Is(err, github.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		return &published, nil
	}
	return nil, nil
}

func addNote(material *review.Material, update facts.Update, published github.Release) {
	name := update.Package + " " + published.Tag
	text := review.Visible(published.Body)
	if strings.TrimSpace(text) == "" {
		material.Miss(review.NotesSection, notesEmpty, name)
	}
	used := 0
	for _, note := range material.ReleaseNotes {
		used += len(note.Text)
	}
	if limit := min(maxNoteBytes, max(0, maxAllNotesBytes-used)); len(text) > limit {
		material.Miss(review.NotesSection, notesCut, name)
		text = review.Cut(text, limit)
	}
	material.ReleaseNotes = append(material.ReleaseNotes, review.ReleaseNote{
		Package: review.Visible(update.Package), Version: review.Visible(published.Tag), URL: review.Visible(published.URL), Text: text,
	})
}
