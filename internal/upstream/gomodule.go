package upstream

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"golang.org/x/mod/module"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/gomodule"
	"github.com/sharpintelligence/peephole/internal/version"
)

// goModule compares the pinned hash with the checksum database, not with the
// proxy. The date comes from the publisher's tag, so it is only a claim.
func (r *Resolver) goModule(ctx context.Context, update facts.Update) (facts.Release, error) {
	subject := module.Version{Path: update.Package, Version: update.NewVersion}
	release := facts.Release{Source: gomodule.PublicChecksumDatabase + "/lookup/" + subject.String()}
	published, err := r.modules.Hashes(ctx, subject)
	if err != nil {
		return release, moduleError(err)
	}
	release.ServedDigest = published.Content
	if update.NewDigest == published.ModuleFile {
		release.ServedDigest = published.ModuleFile
	}
	release.Content = CompareDigest(update.NewDigest, release.ServedDigest)
	claimed, err := r.modules.ClaimedTime(ctx, subject)
	if err != nil {
		return release, moduleError(err)
	}
	if !claimed.IsZero() {
		release.ClaimedAt = &claimed
	}
	release.TagsListedAt = r.now()
	versions, err := r.modules.Versions(ctx, subject.Path)
	if err != nil {
		return release, moduleError(err)
	}
	if release.Withdrawn, err = r.modules.Retraction(ctx, subject, versions); err != nil {
		return release, moduleError(err)
	}
	var later []candidate
	var renamed []string
	for _, other := range laterPatches(update.NewVersion, versions) {
		name, err := r.modules.Name(ctx, module.Version{Path: subject.Path, Version: other})
		if err != nil {
			return release, moduleError(err)
		}
		if name != subject.Path {
			renamed = append(renamed, other)
			continue
		}
		at, err := r.modules.ClaimedTime(ctx, module.Version{Path: subject.Path, Version: other})
		if err != nil {
			return release, moduleError(err)
		}
		later = append(later, candidate{version: other, at: at})
	}
	release.SupersededBy, release.SupersededAt = replacement(update.NewVersion, claimed, later)
	if update.NamesRelease() {
		usable := slices.DeleteFunc(slices.Clone(versions), func(listed string) bool { return slices.Contains(renamed, listed) })
		keepNewer(update.NewVersion, usable, &release)
	}
	var kept []facts.NewerTag
	for _, newer := range release.Newer {
		withdrawn, err := r.modules.Retraction(ctx, module.Version{Path: subject.Path, Version: newer.Version}, versions)
		if err != nil {
			return release, moduleError(err)
		}
		if withdrawn == "" {
			newer.PublishedAt = dateOf(newer.Version, later)
			kept = append(kept, newer)
		}
	}
	release.Newer = kept
	release.RepositoryID, err = r.releaseRepository(ctx, update)
	return release, err
}

func dateOf(name string, candidates []candidate) *time.Time {
	for _, other := range candidates {
		if other.version == name && !other.at.IsZero() {
			return &other.at
		}
	}
	return nil
}

func laterPatches(current string, versions []string) []string {
	base, _ := version.Parse(current)
	var later []string
	for _, other := range versions {
		if parsed, _ := version.Parse(other); parsed.SameMinor(base) && parsed.SameFlavour(base) && parsed.Compare(base) > 0 {
			later = append(later, other)
		}
	}
	return later
}

func moduleError(err error) error {
	switch {
	case errors.Is(err, gomodule.ErrMissing):
		return fmt.Errorf("%w: %w", errMissing, err)
	case errors.Is(err, gomodule.ErrPrivate):
		return fmt.Errorf("%w: %w", errUnsupported, err)
	default:
		return err
	}
}
