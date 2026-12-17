package material

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/review"
)

const (
	tagMoved     = "the git tag %s of %s points to %s. It pointed to %s on %s, when it proved that %s is the same version"
	tagGone      = "the git tag %s of %s can no longer be found. It pointed to %s on %s, when it proved that %s is the same version"
	proofUnknown = "it is not known whether the git tags that prove the version are still the same"
)

// movedProofs compares the git tags that proved that an image is a rebuild of
// the same version with what they pointed to when they were first used.
func (d *Desk) movedProofs(ctx context.Context, snapshot facts.Snapshot) ([]review.Obstacle, error) {
	var moved []review.Obstacle
	for _, update := range snapshot.Updates {
		source, known := d.sourceOf(update)
		name, plain := source.VersionOfImage(update.NewVersion)
		if !known || !plain || !onlyDigest(update) {
			continue
		}
		remembered, err := d.Store.RememberedTags(ctx, source.Repository)
		if err != nil {
			return nil, err
		}
		for _, proof := range remembered {
			if version, whole := source.VersionOfRelease(proof.Tag); version != name || !whole {
				continue
			}
			object, err := d.objectOf(ctx, snapshot.Subject.Repository, source.Repository, proof.Tag)
			if err != nil {
				return nil, err
			}
			since := proof.FirstUsedAt.UTC().Format(time.DateOnly)
			detail := fmt.Sprintf(tagMoved, proof.Tag, source.Repository, object, proof.Object, since, describe(update))
			switch object {
			case proof.Object:
				continue
			case "":
				detail = fmt.Sprintf(tagGone, proof.Tag, source.Repository, proof.Object, since, describe(update))
			}
			moved = append(moved, review.Obstacle{Kind: review.SourceTagMoved, Detail: review.Visible(detail)})
		}
	}
	return moved, nil
}

// objectOf returns what a git tag points to now, or nothing if it cannot be found.
func (d *Desk) objectOf(ctx context.Context, repository, source, name string) (string, error) {
	tags, err := d.GitHub.Tags(ctx, repository, source, name)
	if err != nil && !errors.Is(err, github.ErrNotFound) && !errors.Is(err, github.ErrIncomplete) {
		return "", err
	}
	index := slices.IndexFunc(tags, func(tag github.Tag) bool { return tag.Name == name })
	if index < 0 {
		return "", nil
	}
	return tags[index].Object, nil
}
