package upstream

import (
	"context"
	"errors"
	"fmt"

	"github.com/sharpintelligence/peephole/internal/action"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
)

const (
	gitHubPages      = "https://github.com/"
	markedPrerelease = "its publisher marks the release as a pre-release"
)

// Actions is what is asked about the repository of a GitHub Action.
type Actions interface {
	Repository(ctx context.Context, name string) (github.Repository, error)
	TagCommit(ctx context.Context, repository, tag string) (string, error)
	Releases(ctx context.Context, repository string) ([]github.Release, error)
	Release(ctx context.Context, repository, tag string) (github.Release, error)
}

// WithActions lets the resolver look up GitHub Actions. Without it they are unsupported.
func (r *Resolver) WithActions(actions Actions) *Resolver {
	r.actions = actions
	return r
}

// action compares the pinned commit with the one the version's tag points to
// in the action's own repository. The date of a release comes from GitHub's
// clock, but an action needs no release, so there can be none.
func (r *Resolver) action(ctx context.Context, update facts.Update) (facts.Release, error) {
	name := facts.ActionRepository(update.Package)
	release := facts.Release{Source: gitHubPages + name + "/tree/" + update.NewVersion}
	repository, err := r.actions.Repository(ctx, name)
	if errors.Is(err, github.ErrNotFound) || err == nil && !action.Usable(repository, name) {
		return release, fmt.Errorf("%w: %s is not a public repository of this name", errUnsupported, name)
	}
	if err != nil {
		return release, err
	}
	release.RepositoryID = repository.ID
	release.ServedDigest, err = r.actions.TagCommit(ctx, name, update.NewVersion)
	if err != nil {
		return release, actionError(err)
	}
	release.Content = CompareDigest(update.NewDigest, release.ServedDigest)
	newest, err := r.actions.Releases(ctx, name)
	if err != nil {
		return release, err
	}
	published, err := r.actions.Release(ctx, name, update.NewVersion)
	if errors.Is(err, github.ErrNotFound) {
		return release, nil
	}
	if err != nil {
		return release, err
	}
	if published.Prerelease {
		release.Withdrawn = markedPrerelease
	}
	if release.PublishedAt = published.PublishedAt; release.PublishedAt == nil {
		return release, nil
	}
	var others []candidate
	for _, other := range newest {
		if other.PublishedAt != nil && !other.Draft && !other.Prerelease {
			others = append(others, candidate{version: other.Tag, at: *other.PublishedAt})
		}
	}
	release.SupersededBy, release.SupersededAt = replacement(update.NewVersion, *release.PublishedAt, others)
	return release, nil
}

func actionError(err error) error {
	if errors.Is(err, github.ErrNotFound) {
		return fmt.Errorf("%w: %w", errMissing, err)
	}
	return err
}
