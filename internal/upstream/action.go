package upstream

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/sharpintelligence/peephole/internal/action"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/version"
)

const (
	gitHubPages      = "https://github.com/"
	markedPrerelease = "its publisher marks the release as a pre-release"
)

// Actions is what is asked about the repository of a GitHub Action.
type Actions interface {
	Repository(ctx context.Context, name string) (github.Repository, error)
	TagCommit(ctx context.Context, repository, tag string) (string, error)
	Tags(ctx context.Context, repository, prefix string) ([]github.Tag, error)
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
	if err := r.addNewerTags(ctx, name, update, newest, &release); err != nil {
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

// addNewerTags looks for newer releases among the tags of the repository,
// because an action needs no release. What its publisher marks as a pre-release
// is none.
func (r *Resolver) addNewerTags(ctx context.Context, name string, update facts.Update, releases []github.Release, release *facts.Release) error {
	if !update.NamesRelease() {
		return nil
	}
	release.TagsListedAt = r.now()
	tags, err := r.actions.Tags(ctx, name, version.LinePrefix(update.NewVersion))
	if errors.Is(err, github.ErrIncomplete) {
		release.TagsUnlisted = isUnusable
		return nil
	}
	if err != nil {
		return err
	}
	var listed []string
	for _, tag := range tags {
		if tag.Name == update.NewVersion || !slices.ContainsFunc(releases, func(other github.Release) bool { return other.Tag == tag.Name && other.Prerelease }) {
			listed = append(listed, tag.Name)
		}
	}
	keepNewer(update.NewVersion, listed, release)
	return nil
}

func actionError(err error) error {
	if errors.Is(err, github.ErrNotFound) {
		return fmt.Errorf("%w: %w", errMissing, err)
	}
	return err
}
