// Package material collects the text a reviewer reads about one change: the
// diff, what upstream wrote about the releases, and the lines of the
// repository that mention what is updated.
package material

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/store"
)

const (
	maxDiffBytes = 256 << 10
	maxUpdates   = 20

	archiveTooLarge = "the repository is too large to search"
	archiveBroken   = "the files of the repository could not be read"
	diffCut         = "a file's diff is cut"
	diffMissing     = "a file has no diff"
	tooManyUpdates  = "there are too many updates to fetch release notes for all of them"
)

// GitHub is the part of the GitHub client used here.
type GitHub interface {
	Compare(ctx context.Context, repository, base, head string) (github.Comparison, error)
	Archive(ctx context.Context, repository, sha string) ([]byte, error)
	Release(ctx context.Context, credentialRepository, upstream, tag string) (github.Release, error)
	Tags(ctx context.Context, credentialRepository, upstream, prefix string) ([]string, error)
	Public(ctx context.Context, credentialRepository, name string) (bool, error)
}

// Store keeps the reviews.
type Store interface {
	SetOffered(ctx context.Context, lease store.Lease, subject facts.Subject, offered bool) (store.ReviewState, error)
	AddReview(ctx context.Context, lease store.Lease, snapshot facts.Snapshot, material review.Material, sources string) error
	AddObstacles(ctx context.Context, lease store.Lease, snapshot facts.Snapshot, obstacles []review.Obstacle, sources string) error
}

// Desk offers changes to reviewers once their code checks have passed.
type Desk struct {
	GitHub  GitHub
	Store   Store
	Policy  *policy.Policy
	Sources string
}

// Offer makes a change available to runners if only a verdict is missing, and
// withdraws it otherwise. The material is collected once for each review. When
// code finds a pin that was left behind, or the material can never be complete,
// no reviewer is asked and the returned decision sends the change to a person. The decision is usable even with an error.
func (d *Desk) Offer(ctx context.Context, lease store.Lease, decision policy.Decision, snapshot facts.Snapshot) (policy.Decision, error) {
	state, err := d.Store.SetOffered(ctx, lease, snapshot.Subject, decision.AwaitsReview())
	if err != nil {
		return decision, err
	}
	if len(state.Obstacles) > 0 {
		return decision.WithObstacles(state.Obstacles), nil
	}
	if !state.Missing {
		return decision, nil
	}
	material, leftBehind, err := d.collect(ctx, snapshot)
	if err != nil {
		return decision, fmt.Errorf("collect review material: %w", err)
	}
	bundle, err := review.NewBundle(snapshot, material)
	if err != nil {
		return decision, err
	}
	if obstacles := slices.Concat(leftBehind, bundle.Obstacles()); len(obstacles) > 0 {
		return decision.WithObstacles(obstacles), d.Store.AddObstacles(ctx, lease, snapshot, obstacles, d.Sources)
	}
	return decision, d.Store.AddReview(ctx, lease, snapshot, material, d.Sources)
}

// collect fails when something may work next time, such as a registry that
// does not answer. What will stay missing becomes a gap.
func (d *Desk) collect(ctx context.Context, snapshot facts.Snapshot) (review.Material, []review.Obstacle, error) {
	material := review.Material{Diff: []review.FileDiff{}, ReleaseNotes: []review.ReleaseNote{}, Mentions: []review.Mention{}, Gaps: []review.Gap{}, Findings: []review.Finding{}}
	comparison, err := d.GitHub.Compare(ctx, snapshot.Subject.Repository, snapshot.BaseSHA, snapshot.Subject.HeadSHA)
	if err != nil {
		return review.Material{}, nil, err
	}
	addDiff(&material, comparison.Files)
	for index, update := range snapshot.Updates {
		if index >= maxUpdates {
			material.Miss(review.NotesSection, tooManyUpdates, describe(update))
			continue
		}
		if err := d.addNotes(ctx, snapshot.Subject.Repository, update, &material); err != nil {
			return review.Material{}, nil, err
		}
	}
	establishSameVersions(&material, snapshot.Updates)
	archive, err := d.GitHub.Archive(ctx, snapshot.Subject.Repository, snapshot.Subject.HeadSHA)
	if errors.Is(err, github.ErrIncomplete) {
		material.Miss(review.MentionsSection, archiveTooLarge, "")
		return material, nil, nil
	}
	if err != nil {
		return review.Material{}, nil, err
	}
	leftBehind, err := addMentions(&material, archive, snapshot.Updates)
	if err != nil {
		material.Miss(review.MentionsSection, archiveBroken, "")
	}
	return material, leftBehind, nil
}

func addDiff(material *review.Material, files []change.File) {
	left := maxDiffBytes
	for _, file := range files {
		patch := review.Visible(file.Patch)
		if patch == "" {
			material.Miss(review.DiffSection, diffMissing, file.Path)
		}
		if len(patch) > left {
			material.Miss(review.DiffSection, diffCut, file.Path)
			patch = review.Cut(patch, left)
		}
		left = max(0, left-len(patch))
		material.Diff = append(material.Diff, review.FileDiff{Path: review.Visible(file.Path), Patch: patch})
	}
}

func describe(update facts.Update) string {
	return review.Visible(strings.TrimSpace(update.Package + " " + update.NewVersion))
}
