package upstream

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/action"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/version"
)

const (
	notPublished      = "its publisher has not published the release, which is a draft"
	fingerprintPrefix = "sha256:"

	// maxReleaseFiles is how many files GitHub lets a release have. Its answer
	// about a release was seen to name all 991 files of one. A longer list
	// could be a part of the whole, so it is not watched.
	maxReleaseFiles = 1000
)

// releasedVersion is the only form of a release tag's version that can follow
// the version of a tool: numbers and nothing else.
var releasedVersion = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+)+$`)

// tool asks the repository that the policy names for the release whose tag the
// value of the input stands for. Only a release with exactly that tag counts.
// A tool version pins no content, so what the release is made of is served as
// its content: the commit of its tag and its files. The caller compares that
// with what it saw before.
func (r *Resolver) tool(ctx context.Context, update facts.Update) (facts.Release, error) {
	name, tag := update.Package, update.Tool.Tag(update.NewVersion)
	release := facts.Release{Source: gitHubPages + name + "/releases/tag/" + tag}
	repository, err := r.actions.Repository(ctx, name)
	if errors.Is(err, github.ErrNotFound) || err == nil && !action.Usable(repository, name) {
		release.NotServed = true
		return release, fmt.Errorf("%w: %s is not a public repository of this name", errUnsupported, name)
	}
	if err != nil {
		return release, err
	}
	release.RepositoryID = repository.ID
	published, err := r.actions.Release(ctx, name, tag)
	if err == nil && published.Tag != tag {
		err = fmt.Errorf("%w: the release that answers for %s has the tag %q", github.ErrNotFound, tag, published.Tag)
	}
	if err != nil {
		return release, actionError(err)
	}
	if len(published.Assets) > maxReleaseFiles {
		return release, fmt.Errorf("%w: the release lists %d files, more than a release can have", errUnsupported, len(published.Assets))
	}
	commit, err := r.actions.TagCommit(ctx, name, tag)
	if err != nil {
		release.NotServed = errors.Is(err, github.ErrIncomplete)
		return release, actionError(err)
	}
	release.ServedDigest = releaseFingerprint(commit, published.Assets)
	if len(update.LockedArtifacts) > 0 {
		if release.LockProblem, err = r.lockedProblem(ctx, update, published.Assets); err != nil {
			return release, err
		}
		release.Lock = facts.ContentMatches
		if release.LockProblem != "" {
			release.Lock = facts.ContentDiffers
		}
	}
	switch {
	case published.Draft:
		release.Withdrawn = notPublished
	case published.Prerelease:
		release.Withdrawn = markedPrerelease
	}
	release.PublishedAt = published.PublishedAt
	newest, err := r.actions.Releases(ctx, name)
	if err != nil {
		return release, err
	}
	if err := r.addNewerReleases(ctx, update, newest, &release); err != nil {
		return release, err
	}
	if release.PublishedAt == nil {
		return release, nil
	}
	var others []candidate
	written := map[string]string{}
	for _, other := range newest {
		found, fits := update.Tool.VersionOfTag(other.Tag)
		if fits && releasedVersion.MatchString(found) && other.PublishedAt != nil && !other.Draft && !other.Prerelease {
			others = append(others, candidate{version: found, at: *other.PublishedAt})
			written[found] = other.Tag
		}
	}
	follower, at := replacement(facts.ToolVersion(update.NewVersion), *release.PublishedAt, others)
	release.SupersededBy, release.SupersededAt = written[follower], at
	return release, nil
}

// lockedProblem compares every locked file by its own means: one that a
// Dockerfile downloads from another host with what the project of the tool
// states and signs, and every other one with the files of the release.
func (r *Resolver) lockedProblem(ctx context.Context, update facts.Update, assets []github.Asset) (string, error) {
	released := slices.DeleteFunc(slices.Clone(update.LockedArtifacts), facts.LockedArtifact.Hosted)
	hosted := update.HostedArtifacts()
	if problem := lockProblem(released, assets); problem != "" || len(hosted) == 0 {
		return problem, nil
	}
	if r.hosted == nil {
		return fmt.Sprintf("line %d of %s: no configuration says how a download from another host than github.com is compared", hosted[0].Line, hosted[0].File), nil
	}
	return r.hosted.JudgeDownloads(ctx, update, hosted)
}

// lockProblem says what the first entry of a lock file, or the first line of a
// Dockerfile that downloads the tool, differs in from the files of the release. Both of its addresses must be those of one file, and
// its checksum the one that GitHub itself states for that file. No file is
// downloaded, so one without such a checksum differs.
func lockProblem(locked []facts.LockedArtifact, assets []github.Asset) string {
	for _, artifact := range locked {
		place := artifact.Platform
		if artifact.File != "" {
			place = fmt.Sprintf("line %d of %s", artifact.Line, artifact.File)
		}
		same := slices.DeleteFunc(slices.Clone(assets), func(asset github.Asset) bool { return asset.URL != artifact.URL })
		switch {
		case len(same) != 1:
			return "the address for " + place + " is not that of one file of the release"
		case same[0].Digest == "":
			return "GitHub states no checksum of the file for " + place
		case same[0].Digest != artifact.Checksum:
			return "the checksum for " + place + " is not the one that GitHub states for the file"
		case artifact.APIURL != "" && same[0].APIURL != artifact.APIURL:
			return "the address at GitHub's API for " + place + " is not that of the same file"
		}
	}
	return ""
}

// releaseFingerprint identifies what a release is made of: the commit of its
// tag, and the name, size and GitHub's own digest of every file, in the order
// of their names. Nothing else of a release is in it, so that an edited text
// or a download changes nothing. Its form must stay: with another one every
// release that was seen before would look changed.
func releaseFingerprint(commit string, assets []github.Asset) string {
	type file struct {
		Name   string `json:"name"`
		Size   int64  `json:"size"`
		Digest string `json:"digest"`
	}
	files := make([]file, 0, len(assets))
	for _, asset := range assets {
		files = append(files, file{Name: asset.Name, Size: asset.Size, Digest: asset.Digest})
	}
	slices.SortFunc(files, func(first, second file) int {
		return strings.Compare(first.Name+"\x00"+first.Digest, second.Name+"\x00"+second.Digest)
	})
	encoded, err := json.Marshal(struct {
		Commit string `json:"commit"`
		Files  []file `json:"files"`
	}{commit, files})
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(encoded)
	return fingerprintPrefix + hex.EncodeToString(sum[:])
}

// addNewerReleases looks for higher releases of the line among the tags that
// have the form the policy gives and are nothing but a version. A tool is
// downloaded from its release, so a tag without one is no release, and neither
// is what the publisher marks as a pre-release.
func (r *Resolver) addNewerReleases(ctx context.Context, update facts.Update, newest []github.Release, release *facts.Release) error {
	if !update.NamesRelease() {
		return nil
	}
	release.TagsListedAt = r.now()
	current := facts.ToolVersion(update.NewVersion)
	tags, err := r.actions.Tags(ctx, update.Package, update.Tool.TagPrefix(version.LinePrefix(current)))
	if errors.Is(err, github.ErrIncomplete) {
		release.TagsUnlisted = isUnusable
		return nil
	}
	if err != nil {
		return err
	}
	written := map[string]string{}
	var listed []string
	for _, tag := range tags {
		if found, fits := update.Tool.VersionOfTag(tag.Name); fits && releasedVersion.MatchString(found) {
			written[found] = tag.Name
			listed = append(listed, found)
		}
	}
	keepNewer(current, listed, release)
	return r.keepReleased(ctx, update.Package, update.Tool.Tag(update.NewVersion), actionReleases{newest: newest, hasCurrent: true}, written, release)
}
