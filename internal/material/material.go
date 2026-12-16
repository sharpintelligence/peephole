// Package material collects the text a reviewer reads about one change: the
// diff, what upstream wrote about the releases, and the lines of the
// repository that mention what is updated.
package material

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/store"
)

const (
	maxDiffBytes       = 256 << 10
	maxDirectUpdates   = 20
	unavailableFiles   = "the files of the repository could not be searched"
	unavailableUpdates = "only the first %d updates have release notes"
)

// GitHub is the part of the GitHub client used here.
type GitHub interface {
	Compare(ctx context.Context, repository, base, head string) (github.Comparison, error)
	Archive(ctx context.Context, repository, sha string) ([]byte, error)
	Release(ctx context.Context, credentialRepository, upstream, tag string) (github.Release, error)
	Releases(ctx context.Context, credentialRepository, upstream string) ([]github.Release, error)
}

// Store keeps the reviews.
type Store interface {
	SetOffered(ctx context.Context, lease store.Lease, subject facts.Subject, offered bool) (missing bool, err error)
	AddReview(ctx context.Context, lease store.Lease, snapshot facts.Snapshot, material review.Material) error
}

// Desk offers changes to reviewers once their code checks have passed. HTTP
// must be safe to use with addresses taken from a pull request.
type Desk struct {
	GitHub    GitHub
	Store     Store
	HTTP      *http.Client
	Endpoints Endpoints
}

// Offer makes a change available to runners if only a verdict is missing, and
// withdraws it otherwise. The material is collected once for each review.
func (d *Desk) Offer(ctx context.Context, lease store.Lease, decision policy.Decision, snapshot facts.Snapshot) error {
	missing, err := d.Store.SetOffered(ctx, lease, snapshot.Subject, decision.AwaitsReview())
	if err != nil || !missing {
		return err
	}
	material, err := d.collect(ctx, snapshot)
	if err != nil {
		return fmt.Errorf("collect review material: %w", err)
	}
	return d.Store.AddReview(ctx, lease, snapshot, material)
}

func (d *Desk) collect(ctx context.Context, snapshot facts.Snapshot) (review.Material, error) {
	material := review.Material{Diff: []review.FileDiff{}, ReleaseNotes: []review.ReleaseNote{}, Mentions: []review.Mention{}, Unavailable: []string{}}
	comparison, err := d.GitHub.Compare(ctx, snapshot.Subject.Repository, snapshot.BaseSHA, snapshot.Subject.HeadSHA)
	if err != nil {
		return review.Material{}, err
	}
	addDiff(&material, comparison.Files)
	direct := 0
	for _, update := range snapshot.Updates {
		if update.Indirect {
			continue
		}
		if direct == maxDirectUpdates {
			material.Unavailable = append(material.Unavailable, fmt.Sprintf(unavailableUpdates, maxDirectUpdates))
			break
		}
		direct++
		if err := d.addNotes(ctx, snapshot.Subject.Repository, update, &material); err != nil {
			return review.Material{}, err
		}
	}
	archive, err := d.GitHub.Archive(ctx, snapshot.Subject.Repository, snapshot.Subject.HeadSHA)
	if err == nil {
		err = addMentions(&material, archive, snapshot.Updates)
	}
	if mustStop(ctx, err) {
		return review.Material{}, err
	}
	if err != nil {
		material.Unavailable = append(material.Unavailable, unavailableFiles)
	}
	return material, nil
}

func mustStop(ctx context.Context, err error) bool {
	var limited *github.RateLimitError
	return ctx.Err() != nil || errors.As(err, &limited) || errors.Is(err, github.ErrCredentials)
}

func addDiff(material *review.Material, files []change.File) {
	left := maxDiffBytes
	for _, file := range files {
		patch := review.Visible(file.Patch)
		if len(patch) > left {
			material.Unavailable = append(material.Unavailable, "the diff was cut at "+review.Visible(file.Path))
			patch = review.Cut(patch, left)
		}
		left = max(0, left-len(patch))
		material.Diff = append(material.Diff, review.FileDiff{Path: review.Visible(file.Path), Patch: patch})
	}
}

func describe(update facts.Update) string {
	return review.Visible(strings.TrimSpace(update.Package + " " + update.NewVersion))
}
