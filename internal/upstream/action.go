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
	versionMark      = "v"

	// maxOlderReleases limits how many releases are asked for one by one.
	maxOlderReleases = 20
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
		release.NotServed = true
		return release, fmt.Errorf("%w: %s is not a public repository of this name", errUnsupported, name)
	}
	if err != nil {
		return release, err
	}
	release.RepositoryID = repository.ID
	commit, err := r.actions.TagCommit(ctx, name, update.NewVersion)
	if err != nil {
		release.NotServed = errors.Is(err, github.ErrIncomplete)
		return release, actionError(err)
	}
	release.ServedDigest = commit
	release.Content = CompareDigest(update.NewDigest, release.ServedDigest)
	newest, err := r.actions.Releases(ctx, name)
	if err != nil {
		return release, err
	}
	published, err := r.actions.Release(ctx, name, update.NewVersion)
	isReleased := err == nil
	if err != nil && !errors.Is(err, github.ErrNotFound) {
		return release, err
	}
	if err := r.addNewerTags(ctx, name, update, actionReleases{newest: newest, hasCurrent: isReleased}, &release); err != nil {
		return release, err
	}
	if !isReleased {
		return release, nil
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

// actionReleases are the newest releases of a repository, and whether the
// version that is asked about has one.
type actionReleases struct {
	newest     []github.Release
	hasCurrent bool
}

// addNewerTags looks for newer releases among the tags of the repository,
// because an action needs no release. A v in front is an accident of the
// publisher here, so it does not matter. If the line has releases on GitHub, a
// tag without one is none: its release often failed, and the next number
// replaced it. What the publisher marks as a pre-release is none either.
func (r *Resolver) addNewerTags(ctx context.Context, name string, update facts.Update, releases actionReleases, release *facts.Release) error {
	if !update.NamesRelease() {
		return nil
	}
	release.TagsListedAt = r.now()
	written := map[string]string{}
	var listed []string
	prefix := version.WithoutMark(version.LinePrefix(update.NewVersion))
	for _, start := range []string{prefix, versionMark + prefix} {
		tags, err := r.actions.Tags(ctx, name, start)
		if errors.Is(err, github.ErrIncomplete) {
			release.TagsUnlisted = isUnusable
			return nil
		}
		if err != nil {
			return err
		}
		for _, tag := range tags {
			plain := version.WithoutMark(tag.Name)
			written[plain] = tag.Name
			listed = append(listed, plain)
		}
	}
	keepNewer(version.WithoutMark(update.NewVersion), listed, release)
	return r.keepReleased(ctx, name, update.NewVersion, releases, written, release)
}

// keepReleased leaves out the newer tags that are no release, and names the
// others as they are written.
func (r *Resolver) keepReleased(ctx context.Context, name, current string, releases actionReleases, written map[string]string, release *facts.Release) error {
	sameLine := func(other github.Release) bool {
		return !other.Draft && version.SameLine(version.WithoutMark(other.Tag), version.WithoutMark(current))
	}
	hasReleases := releases.hasCurrent || slices.ContainsFunc(releases.newest, sameLine)
	var published, unpublished []facts.NewerTag
	for index, newer := range release.Newer {
		tag := written[newer.Version]
		found, err := r.releaseOf(ctx, name, tag, releases.newest, index < maxOlderReleases)
		switch {
		case errors.Is(err, github.ErrNotFound):
			unpublished = append(unpublished, facts.NewerTag{Version: tag})
		case err != nil:
			return err
		case !found.Prerelease:
			published = append(published, facts.NewerTag{Version: tag, PublishedAt: found.PublishedAt})
			hasReleases = true
		default:
			hasReleases = true
		}
	}
	for index, plain := range release.LineTags {
		release.LineTags[index] = written[plain]
	}
	release.Newer = published
	if !hasReleases {
		release.Newer = unpublished
	}
	return nil
}

// releaseOf looks among the newest releases, which are all there are unless
// the list is full. Then it asks for this one.
func (r *Resolver) releaseOf(ctx context.Context, name, tag string, newest []github.Release, mayAsk bool) (github.Release, error) {
	for _, release := range newest {
		if !release.Draft && version.WithoutMark(release.Tag) == version.WithoutMark(tag) {
			return release, nil
		}
	}
	if len(newest) < github.NewestReleases || !mayAsk {
		return github.Release{}, github.ErrNotFound
	}
	return r.actions.Release(ctx, name, tag)
}

func actionError(err error) error {
	if errors.Is(err, github.ErrNotFound) {
		return fmt.Errorf("%w: %w", errMissing, err)
	}
	return err
}
