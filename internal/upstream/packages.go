package upstream

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
)

const (
	yanked         = "yanked"
	sha1Integrity  = "sha1-"
	deprecatedNote = "deprecated: "
)

func (r *Resolver) npm(ctx context.Context, update facts.Update) (facts.Release, error) {
	release := facts.Release{Source: join(r.endpoints.NPM, update.Package)}
	var document struct {
		Time     map[string]string `json:"time"`
		Versions map[string]struct {
			Deprecated any `json:"deprecated"`
			Dist       struct {
				Integrity string `json:"integrity"`
				SHA1      string `json:"shasum"`
			} `json:"dist"`
		} `json:"versions"`
	}
	if err := r.fetchJSON(ctx, release.Source, &document); err != nil {
		return release, err
	}
	published, found := document.Versions[update.NewVersion]
	if !found {
		return release, errMissing
	}
	if note, isText := published.Deprecated.(string); isText && note != "" {
		release.Withdrawn = deprecatedNote + note
	}
	release.Content = compareHashes(update.Hashes, npmHashes(published.Dist.Integrity, published.Dist.SHA1))
	if at, err := time.Parse(time.RFC3339, document.Time[update.NewVersion]); err == nil {
		release.PublishedAt = &at
		var others []candidate
		for name := range document.Versions {
			if otherAt, err := time.Parse(time.RFC3339, document.Time[name]); err == nil {
				others = append(others, candidate{version: name, at: otherAt})
			}
		}
		release.SupersededBy = replacement(update.NewVersion, at, others)
	}
	return release, nil
}

func npmHashes(integrity, sha1 string) []string {
	var hashes []string
	if integrity != "" {
		hashes = append(hashes, integrity)
	}
	if raw, err := hex.DecodeString(sha1); err == nil && len(raw) > 0 {
		hashes = append(hashes, sha1Integrity+base64.StdEncoding.EncodeToString(raw))
	}
	return hashes
}

func (r *Resolver) pypi(ctx context.Context, update facts.Update) (facts.Release, error) {
	release := facts.Release{Source: join(r.endpoints.PyPI, "pypi", update.Package, "json")}
	var document struct {
		Releases map[string][]struct {
			UploadedAt time.Time `json:"upload_time_iso_8601"`
			Yanked     bool      `json:"yanked"`
			Digests    struct {
				SHA256 string `json:"sha256"`
			} `json:"digests"`
		} `json:"releases"`
	}
	if err := r.fetchJSON(ctx, release.Source, &document); err != nil {
		return release, err
	}
	files := document.Releases[update.NewVersion]
	if len(files) == 0 {
		return release, errMissing
	}
	var hashes []string
	var published time.Time
	for _, file := range files {
		hashes = append(hashes, file.Digests.SHA256)
		if file.UploadedAt.After(published) {
			published = file.UploadedAt
		}
		if file.Yanked {
			release.Withdrawn = yanked
		}
	}
	release.Content = compareHashes(update.Hashes, hashes)
	if !published.IsZero() {
		release.PublishedAt = &published
		var others []candidate
		for name, otherFiles := range document.Releases {
			if len(otherFiles) > 0 {
				others = append(others, candidate{version: name, at: otherFiles[0].UploadedAt})
			}
		}
		release.SupersededBy = replacement(update.NewVersion, published, others)
	}
	return release, nil
}

func (r *Resolver) crates(ctx context.Context, update facts.Update) (facts.Release, error) {
	release := facts.Release{Source: join(r.endpoints.Crates, "api", "v1", "crates", update.Package)}
	var document struct {
		Versions []struct {
			Number    string    `json:"num"`
			Yanked    bool      `json:"yanked"`
			CreatedAt time.Time `json:"created_at"`
			Checksum  string    `json:"checksum"`
		} `json:"versions"`
	}
	if err := r.fetchJSON(ctx, release.Source, &document); err != nil {
		return release, err
	}
	var others []candidate
	found := false
	for _, published := range document.Versions {
		others = append(others, candidate{version: published.Number, at: published.CreatedAt})
		if published.Number != update.NewVersion {
			continue
		}
		found = true
		release.Content = compareHashes(update.Hashes, []string{published.Checksum})
		if !published.CreatedAt.IsZero() {
			at := published.CreatedAt
			release.PublishedAt = &at
		}
		if published.Yanked {
			release.Withdrawn = yanked
		}
	}
	if !found {
		return release, errMissing
	}
	if release.PublishedAt != nil {
		release.SupersededBy = replacement(update.NewVersion, *release.PublishedAt, others)
	}
	return release, nil
}

func (r *Resolver) githubTag(ctx context.Context, repository string, update facts.Update) (facts.Release, error) {
	release := facts.Release{Source: "https://github.com/" + update.Package + "/releases/tag/" + url.PathEscape(update.NewVersion)}
	if update.NewVersion == "" || !github.ValidRepository(update.Package) {
		return release, errUnsupported
	}
	commit, err := r.github.TagCommit(ctx, repository, update.Package, update.NewVersion)
	if err != nil {
		return release, err
	}
	release.Content = compareDigest(update.NewDigest, commit)
	published, err := r.github.Release(ctx, repository, update.Package, update.NewVersion)
	if isMissing(err) {
		return release, nil
	}
	if err != nil {
		return release, err
	}
	if published.Prerelease {
		release.Withdrawn = "marked as a pre-release"
	}
	if published.PublishedAt == nil {
		return release, nil
	}
	if published.Immutable {
		release.PublishedAt = published.PublishedAt
	} else {
		release.ClaimedAt = published.PublishedAt
	}
	newest, err := r.github.Releases(ctx, repository, update.Package)
	if err != nil {
		return release, err
	}
	var others []candidate
	for _, other := range newest {
		if other.PublishedAt != nil && !other.Draft && !other.Prerelease {
			others = append(others, candidate{version: other.Tag, at: *other.PublishedAt})
		}
	}
	release.SupersededBy = replacement(update.NewVersion, *published.PublishedAt, others)
	return release, nil
}
