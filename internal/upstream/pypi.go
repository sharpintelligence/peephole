package upstream

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/pypi"
	"github.com/sharpintelligence/peephole/internal/uvlock"
)

const (
	maxFollowers     = 30
	releaseYanked    = "yanked on pypi.org"
	fileYanked       = "yanked on pypi.org in one of the files the lock file names"
	tooManyFollowers = "pypi.org lists more later versions of its line than are asked about"
)

// errNotPublished means that pypi.org does not have the version a lock file
// names. Then it does not have the files the lock file names either, which is
// a comparison that failed and no answer to wait for.
var errNotPublished = errors.New("pypi.org does not have the version")

// errNoUpload means that pypi.org lists a later version and does not say when
// a file of it was uploaded, so nobody can tell how soon it followed.
var errNoUpload = errors.New("pypi.org states no file with an upload time")

// WithPackages lets the resolver look up packages of pypi.org. Without it they are unsupported.
func (r *Resolver) WithPackages(client *pypi.Client) *Resolver {
	r.packages = client
	return r
}

// pythonPackage compares what a lock file says about the files it names with
// what pypi.org states about the same files of exactly that version. The lock
// file may name fewer files than pypi.org has, never one it lacks. The soak
// starts at the latest upload of a named file, by the clock of pypi.org. A
// later version of the same line that was first uploaded soon after this one
// was replaces it. A later version that pypi.org lists and cannot be asked
// about, or that has no file, fails the lookup: it is asked about again. Files
// says which of the named files pypi.org states. The repository that the policy
// names for the package is identified as that of a Go module is.
func (r *Resolver) pythonPackage(ctx context.Context, update facts.Update) (facts.Release, error) {
	release, err := r.publishedPackage(ctx, update)
	if err != nil {
		return release, err
	}
	release.RepositoryID, err = r.releaseRepository(ctx, update)
	return release, err
}

func (r *Resolver) publishedPackage(ctx context.Context, update facts.Update) (facts.Release, error) {
	release := facts.Release{Source: pypi.PageOf(update.Package, update.NewVersion)}
	published, err := r.packages.Release(ctx, update.Package, update.NewVersion)
	if errors.Is(err, pypi.ErrMissing) || errors.Is(err, pypi.ErrAnother) {
		return release, fmt.Errorf("%w: %w", errNotPublished, err)
	}
	if err != nil {
		return release, err
	}
	if len(update.LockedFiles) == 0 {
		release.Content = facts.ContentUnverified
		return release, nil
	}
	release.NotServed, release.Files = len(published.Files) == 0, map[string]bool{}
	var stated []uvlock.File
	var latest time.Time
	if published.Yanked {
		release.Withdrawn = releaseYanked
	}
	for _, address := range update.LockedFiles {
		file, found := fileAt(published.Files, address)
		release.Files[address] = found
		if !found {
			continue
		}
		stated = append(stated, file.File)
		if file.UploadedAt.After(latest) {
			latest = file.UploadedAt
		}
		if file.Yanked && release.Withdrawn == "" {
			release.Withdrawn = fileYanked
		}
	}
	release.ServedDigest = uvlock.Digest(stated)
	if release.Content = CompareDigest(update.NewDigest, release.ServedDigest); release.Content != facts.ContentMatches {
		return release, nil
	}
	release.UploadedAt = &latest
	versions, err := r.packages.Versions(ctx, update.Package)
	if err != nil {
		return release, err
	}
	followers := pypi.Followers(update.NewVersion, versions)
	if len(followers) > maxFollowers {
		release.TagsUnlisted = tooManyFollowers
		return release, nil
	}
	first, _ := published.FirstUploaded()
	for _, follower := range followers {
		other, err := r.packages.Release(ctx, update.Package, follower)
		if err != nil {
			return release, fmt.Errorf("the later version %s: %w", follower, err)
		}
		at, known := other.FirstUploaded()
		if !known {
			return release, fmt.Errorf("the later version %s: %w", follower, errNoUpload)
		}
		if at.Sub(first) <= quickReplacement {
			release.SupersededBy, release.SupersededAt = follower, &at
		}
	}
	return release, nil
}

// fileAt returns the one file at an address. Two files at one address are none.
func fileAt(files []pypi.File, address string) (found pypi.File, one bool) {
	count := 0
	for _, file := range files {
		if file.URL == address {
			found = file
			count++
		}
	}
	return found, count == 1
}
