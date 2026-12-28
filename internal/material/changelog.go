package material

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/store"
)

const (
	changelogUntagged  = "the source repository has no tag for exactly the old or exactly the new version, so its changelog file cannot be compared"
	changelogAbsent    = "the changelog file the policy names is not in the source repository at the tag of the old or of the new version"
	changelogUnchanged = "the changelog file is the same at the tags of both versions, so it says nothing about the new one"
	changelogRewritten = "the changelog file did not only gain one run of lines between the two tags: lines of the old version's file are changed, gone or added in more than one place"
	changelogUnnamed   = "the lines the changelog file gained do not name a version that the update brings"
	changelogEmpty     = "the changelog file gained no line of text besides those that name a version and those that were in it before, so what changed may stand in the lines from before"
	changelogOutgrown  = "a longer version than the new one has a tag and can be what the new one means, and the changelog file at the tag of the new one says nothing about it"
	changelogTooLarge  = "the changelog file is too large to compare"
	changelogNotText   = "the changelog file is not a regular text file"
	tagAmbiguous       = "a version has two tags that point to different things"
)

// changelog is the changelog file of a source at one version. All tags of the
// version point to the same object.
type changelog struct {
	tags []github.Tag
	file github.File
}

func (c changelog) tag() github.Tag {
	return c.tags[0]
}

// addChangelog adds the lines that the changelog file of a source gained from
// the tag of the old version to that of the new one, as one release note. The
// lines are found by comparing the two files and never by reading headings,
// and they have to name each of the releases, which are those the update
// brings. Anything else is a gap. It returns the git tags of both versions: a
// tag that points elsewhere, also that of the old version, changes which lines
// were gained, so both must stay what they were when they were first compared.
func (d *Desk) addChangelog(ctx context.Context, repository string, source policy.ReleaseSource, update facts.Update, releases []release, before, after string, material *review.Material) ([]store.TagProof, error) {
	miss := func(reason, place string) {
		material.Miss(review.NotesSection, reason, fmt.Sprintf("%s, %s %s", describe(update), source.Changelog, place))
	}
	if longer := slices.IndexFunc(releases, func(found release) bool { return strings.HasPrefix(found.name, after+".") }); longer >= 0 {
		miss(changelogOutgrown, "for "+releases[longer].name)
		return nil, nil
	}
	var proofs []store.TagProof
	var sides [2]changelog
	for index, version := range []string{before, after} {
		found, gap, err := d.changelogOf(ctx, repository, source, version)
		if err != nil {
			return nil, err
		}
		if gap != "" {
			miss(gap, "of "+version)
			return proofs, nil
		}
		sides[index] = found
		proofs = append(proofs, proofsOf(source, found.tags)...)
	}
	older, newer := sides[0], sides[1]
	if bytes.Equal(older.file.Content, newer.file.Content) {
		miss(changelogUnchanged, fmt.Sprintf("at %s and %s", older.tag().Name, newer.tag().Name))
		return proofs, nil
	}
	gained, differs, inserted := insertedRun(string(older.file.Content), string(newer.file.Content))
	if !inserted {
		miss(changelogRewritten, fmt.Sprintf("at %s, from line %d", older.tag().Name, differs))
		return proofs, nil
	}
	for _, found := range releases {
		if !namesVersion(gained, found.name) {
			miss(changelogUnnamed, "without "+found.name)
			return proofs, nil
		}
	}
	if !saysMore(gained, string(older.file.Content), releases) {
		miss(changelogEmpty, "at "+newer.tag().Name)
		return proofs, nil
	}
	addNote(material, review.ReleaseNote{
		Package: update.Package, From: older.tag().Name, Version: newer.tag().Name, File: source.Changelog, URL: addressAt(newer.file.URL, newer.tag()), Text: gained,
	})
	return proofs, nil
}

// changelogOf reads the changelog file at the tag that is exactly the version,
// or says why it cannot be compared. It is read at the object that the list of
// tags gave, so that a tag that moves meanwhile changes nothing.
func (d *Desk) changelogOf(ctx context.Context, repository string, source policy.ReleaseSource, version string) (found changelog, gap string, err error) {
	var tags []github.Tag
	for _, prefix := range source.ReleasePrefixes(version) {
		listed, err := d.upstream(repository, source).tags(ctx, prefix)
		if errors.Is(err, github.ErrIncomplete) {
			return changelog{}, tagsTooMany, nil
		}
		if err != nil {
			return changelog{}, "", err
		}
		for _, tag := range listed {
			if name, whole := source.VersionOfRelease(tag.Name); whole && name == version {
				tags = append(tags, tag)
			}
		}
	}
	if len(tags) == 0 {
		return changelog{}, changelogUntagged, nil
	}
	if slices.ContainsFunc(tags, func(other github.Tag) bool { return other.Object != tags[0].Object }) {
		return changelog{}, tagAmbiguous, nil
	}
	file, err := d.upstream(repository, source).file(ctx, tags[0].Object)
	switch {
	case errors.Is(err, github.ErrNotFound):
		return changelog{}, changelogAbsent, nil
	case errors.Is(err, github.ErrTooLarge):
		return changelog{}, changelogTooLarge, nil
	case errors.Is(err, github.ErrNoFile), err == nil && !isText(file.Content):
		return changelog{}, changelogNotText, nil
	}
	return changelog{tags: tags, file: file}, "", err
}

func isText(content []byte) bool {
	return utf8.Valid(content) && !bytes.ContainsRune(content, 0)
}

// insertedRun returns the lines that were inserted into before in one place to
// make after, if that is all that differs. Otherwise it returns the number of
// the first line of before that has no counterpart. Lines are compared with
// their endings, byte for byte.
func insertedRun(before, after string) (run string, differs int, inserted bool) {
	older, newer := slices.Collect(strings.Lines(before)), slices.Collect(strings.Lines(after))
	first := 0
	for first < min(len(older), len(newer)) && older[first] == newer[first] {
		first++
	}
	added := len(newer) - len(older)
	if added <= 0 || !slices.Equal(older[first:], newer[first+added:]) {
		return "", first + 1, false
	}
	return strings.Join(newer[first:first+added], ""), 0, true
}

// saysMore reports whether one of the gained lines has a letter, names none of
// the releases and is not a line of the text before. Without one, it may
// be that only a heading was put above entries that were there already.
func saysMore(gained, before string, releases []release) bool {
	known := map[string]bool{}
	for line := range strings.Lines(before) {
		known[strings.TrimSpace(line)] = true
	}
	for line := range strings.Lines(gained) {
		named := slices.ContainsFunc(releases, func(found release) bool { return namesVersion(line, found.name) })
		if !named && !known[strings.TrimSpace(line)] && strings.ContainsFunc(line, unicode.IsLetter) {
			return true
		}
	}
	return false
}

// namesVersion reports whether a version stands in a text by itself and not as
// a part of another one, such as 1.2.3 in 11.2.3, 1.2.30, 1.2.3.4 or 1.2.3-rc1,
// or as the start of a range, such as 1.2.3...1.2.4.
func namesVersion(text, version string) bool {
	alone := `(?:^|[^0-9.]|(?:^|[^0-9])\.)` + regexp.QuoteMeta(version) + `(?:$|[^A-Za-z0-9.+~_-]|[+~_-](?:$|[^A-Za-z0-9])|\.(?:$|[^A-Za-z0-9.]))`
	return regexp.MustCompile(alone).MatchString(text)
}

// addressAt names the tag in the address of a file in place of the object it
// was read at, because GitHub shows no page for the object of an annotated tag.
func addressAt(address string, tag github.Tag) string {
	const shown = "/blob/"
	name := (&url.URL{Path: tag.Name}).EscapedPath()
	return strings.Replace(address, shown+tag.Object+"/", shown+name+"/", 1)
}
