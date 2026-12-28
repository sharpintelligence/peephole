package material

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/version"
)

const (
	tagMoved     = "the git tag %s of %s points to %s. It pointed to %s on %s, when %s"
	tagGone      = "the git tag %s of %s can no longer be found. It pointed to %s on %s, when %s"
	tagProved    = "it proved that %s is the same version"
	tagHadNotes  = "its release notes were first read for %s"
	tagHadFile   = "it was first used to find what changed in %s for %s"
	proofUnknown = "it is not known whether the git tags that prove the version or have the release notes are still the same"
)

// movedProofs compares the git tags that an update rests on with what they
// pointed to when they were first used: those that proved that an image is a
// rebuild of the same version, and those under which the release notes of a Go
// module or a package of pypi.org were read, or a changelog file was compared.
func (d *Desk) movedProofs(ctx context.Context, snapshot facts.Snapshot) ([]review.Obstacle, error) {
	var moved []review.Obstacle
	for _, update := range snapshot.Updates {
		source, known := d.sourceOf(update)
		if !known || d.Policy.NeverBuilt(snapshot.Subject.Repository, update) {
			continue
		}
		restsOn, use := tagsBehind(update, source)
		if restsOn == nil {
			continue
		}
		remembered, err := d.Store.RememberedTags(ctx, source.Key())
		if err != nil {
			return nil, err
		}
		for _, proof := range remembered {
			if name, whole := source.VersionOfRelease(proof.Tag); !whole || !restsOn(name) {
				continue
			}
			object, err := d.upstream(snapshot.Subject.Repository, source).objectOf(ctx, proof.Tag)
			if err != nil {
				return nil, err
			}
			since := proof.FirstUsedAt.UTC().Format(time.DateOnly)
			detail := fmt.Sprintf(tagMoved, proof.Tag, source.Key(), object, proof.Object, since, use)
			switch object {
			case proof.Object:
				continue
			case "":
				detail = fmt.Sprintf(tagGone, proof.Tag, source.Key(), proof.Object, since, use)
			}
			moved = append(moved, review.Obstacle{Kind: review.SourceTagMoved, Detail: review.Visible(detail)})
		}
	}
	return moved, nil
}

// tagsBehind returns which versions of the source an update rests on, and what
// their git tags were used for. It returns nothing for an update that rests on
// no tag.
func tagsBehind(update facts.Update, source policy.ReleaseSource) (restsOn func(name string) bool, use string) {
	after, plain := source.VersionOfImage(update.NewVersion)
	if !plain {
		return nil, ""
	}
	if onlyDigest(update) {
		return func(name string) bool { return name == after }, fmt.Sprintf(tagProved, describe(update))
	}
	before, plain := source.VersionOfImage(update.OldVersion)
	if !plain {
		return nil, ""
	}
	between := func(name string) bool {
		parsed, valid := version.Parse(name)
		return valid && within(name, parsed, before, after, namesOneRelease(update))
	}
	if comparesChangelog(update, source) {
		return func(name string) bool { return name == before || between(name) }, fmt.Sprintf(tagHadFile, source.Changelog, update.Package)
	}
	if !tiedByTags(update) {
		return nil, ""
	}
	return between, fmt.Sprintf(tagHadNotes, update.Package)
}

// objectOf returns what a git tag points to now, or nothing if it cannot be found.
func (u upstream) objectOf(ctx context.Context, name string) (string, error) {
	tags, err := u.tags(ctx, name)
	if err != nil && !errors.Is(err, github.ErrNotFound) && !errors.Is(err, github.ErrIncomplete) {
		return "", err
	}
	index := slices.IndexFunc(tags, func(tag github.Tag) bool { return tag.Name == name })
	if index < 0 {
		return "", nil
	}
	return tags[index].Object, nil
}
