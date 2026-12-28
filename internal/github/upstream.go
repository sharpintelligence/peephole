package github

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	branchReference  = "refs/heads/"
	objectCommit     = "commit"
	objectTag        = "tag"
	maxTagDepth      = 5
	comparedAlike    = "identical"
	comparedBehind   = "behind"
	pageWithoutFiles = "2"
	smallestPage     = "1"
	publishedState   = "published"
)

// NewestReleases is how many releases Releases lists at most.
const NewestReleases = pageSize

// Upstream reads repositories that others publish, with the credential of a
// repository that peephole watches.
type Upstream struct {
	client               *Client
	credentialRepository string
}

// Upstream returns a reader that uses the credential of credentialRepository.
func (c *Client) Upstream(credentialRepository string) Upstream {
	return Upstream{client: c, credentialRepository: credentialRepository}
}

// Repository is what GitHub says about a repository. FullName differs from
// the name that was asked for if the repository was renamed or moved. ID stays
// the same then, and is another one for a new repository of an old name.
type Repository struct {
	ID            int64
	FullName      string
	DefaultBranch string
	Public        bool
}

// Repository reads one repository.
func (u Upstream) Repository(ctx context.Context, name string) (Repository, error) {
	var found struct {
		ID            int64  `json:"id"`
		FullName      string `json:"full_name"`
		DefaultBranch string `json:"default_branch"`
		Private       *bool  `json:"private"`
		Visibility    string `json:"visibility"`
	}
	if err := u.get(ctx, &found, nil, repositoryEndpoint(name)...); err != nil {
		return Repository{}, fmt.Errorf("read repository: %w", err)
	}
	return Repository{
		ID: found.ID, FullName: found.FullName, DefaultBranch: found.DefaultBranch,
		Public: found.Private != nil && !*found.Private && found.Visibility == publicVisibility,
	}, nil
}

func (u Upstream) get(ctx context.Context, out any, query url.Values, segments ...string) error {
	_, err := u.client.get(ctx, u.credentialRepository, u.client.endpoint(query, segments...), out)
	return err
}

type gitObject struct {
	Type string `json:"type"`
	SHA  string `json:"sha"`
}

type gitReference struct {
	Ref    string    `json:"ref"`
	Object gitObject `json:"object"`
}

// TagCommit returns the commit a tag points to, also through annotated tags.
func (u Upstream) TagCommit(ctx context.Context, repository, tag string) (string, error) {
	var reference gitReference
	if err := u.get(ctx, &reference, nil, repositoryEndpoint(repository, "git", "ref", "tags", tag)...); err != nil {
		return "", fmt.Errorf("read tag: %w", err)
	}
	if reference.Ref != tagReference+tag {
		return "", fmt.Errorf("read tag: %w: the answer is about %q", ErrIncomplete, reference.Ref)
	}
	object, _, err := u.follow(ctx, repository, reference.Object)
	if err != nil {
		return "", err
	}
	if object.Type != objectCommit || object.SHA == "" {
		return "", fmt.Errorf("read tag: %w: it points to a %q", ErrIncomplete, object.Type)
	}
	return object.SHA, nil
}

// follow returns what an object leads to through annotated tags, and the latest
// date that whoever made one of them wrote into it. Without any annotated tag,
// or without a date in it, the time is zero.
func (u Upstream) follow(ctx context.Context, repository string, object gitObject) (gitObject, time.Time, error) {
	var latest time.Time
	for range maxTagDepth {
		if object.Type != objectTag {
			break
		}
		var annotated struct {
			Object gitObject `json:"object"`
			Tagger struct {
				Date string `json:"date"`
			} `json:"tagger"`
		}
		if err := u.get(ctx, &annotated, nil, repositoryEndpoint(repository, "git", "tags", object.SHA)...); err != nil {
			return gitObject{}, time.Time{}, fmt.Errorf("read annotated tag: %w", err)
		}
		if written, err := time.Parse(time.RFC3339, annotated.Tagger.Date); err == nil && written.After(latest) {
			latest = written
		}
		object = annotated.Object
	}
	return object, latest, nil
}

// DatedTag is a tag and the commit it leads to, which is empty for a tag of
// anything else. TaggedAt is the date in an annotated tag, which whoever made
// it chose, and zero for a tag without one: GitHub does not date a tag.
type DatedTag struct {
	Name     string
	Commit   string
	TaggedAt time.Time
}

// DatedTags lists every tag of a repository. It asks once more for each
// annotated tag.
func (u Upstream) DatedTags(ctx context.Context, repository string) ([]DatedTag, error) {
	var references []gitReference
	address := u.client.endpoint(paged(nil), repositoryEndpoint(repository, "git", "matching-refs", "tags", "")...)
	err := eachPage(ctx, u.client, u.credentialRepository, address, func(page []gitReference) bool {
		references = append(references, page...)
		return false
	})
	if err != nil {
		return nil, fmt.Errorf("list tags: %w", err)
	}
	var tags []DatedTag
	for _, reference := range references {
		object, taggedAt, err := u.follow(ctx, repository, reference.Object)
		if err != nil {
			return nil, err
		}
		tag := DatedTag{Name: strings.TrimPrefix(reference.Ref, tagReference), TaggedAt: taggedAt}
		if object.Type == objectCommit {
			tag.Commit = object.SHA
		}
		tags = append(tags, tag)
	}
	return tags, nil
}

// Branch is a branch and the commit it points to.
type Branch struct {
	Name string
	Head string
}

// Branches lists the branches whose names start with prefix.
func (u Upstream) Branches(ctx context.Context, repository, prefix string) ([]Branch, error) {
	var branches []Branch
	address := u.client.endpoint(paged(nil), repositoryEndpoint(repository, "git", "matching-refs", "heads", prefix)...)
	err := eachPage(ctx, u.client, u.credentialRepository, address, func(page []gitReference) bool {
		for _, found := range page {
			branches = append(branches, Branch{Name: strings.TrimPrefix(found.Ref, branchReference), Head: found.Object.SHA})
		}
		return false
	})
	if err != nil {
		return nil, fmt.Errorf("list branches: %w", err)
	}
	return branches, nil
}

// Tags lists the tags whose names start with prefix.
func (u Upstream) Tags(ctx context.Context, repository, prefix string) ([]Tag, error) {
	return u.client.Tags(ctx, u.credentialRepository, repository, prefix)
}

// Contains reports whether commit is part of the history that ends at head.
//
// GitHub answers requests for a commit that exists only in a fork as if the
// commit were in the original repository: its page, its files and its tree are
// all served under the name of the original. Only its place in the history
// tells them apart, so nothing else counts here.
func (u Upstream) Contains(ctx context.Context, repository, head, commit string) (bool, error) {
	var comparison struct {
		Status    string `json:"status"`
		AheadBy   *int   `json:"ahead_by"`
		MergeBase struct {
			SHA string `json:"sha"`
		} `json:"merge_base_commit"`
	}
	query := url.Values{"per_page": {smallestPage}, "page": {pageWithoutFiles}}
	if err := u.get(ctx, &comparison, query, repositoryEndpoint(repository, "compare", head+"..."+commit)...); err != nil {
		return false, fmt.Errorf("compare commits: %w", err)
	}
	if comparison.AheadBy == nil {
		return false, fmt.Errorf("compare commits: %w", ErrIncomplete)
	}
	behind := comparison.Status == comparedBehind || comparison.Status == comparedAlike
	return behind && *comparison.AheadBy == 0 && comparison.MergeBase.SHA == commit, nil
}

// Releases lists the newest releases of a repository.
func (u Upstream) Releases(ctx context.Context, repository string) ([]Release, error) {
	var releases []Release
	if err := u.get(ctx, &releases, paged(nil), repositoryEndpoint(repository, "releases")...); err != nil {
		return nil, fmt.Errorf("list releases: %w", err)
	}
	return releases, nil
}

// EveryRelease lists all published releases of a repository, not only the newest.
func (u Upstream) EveryRelease(ctx context.Context, repository string) ([]Release, error) {
	var releases []Release
	address := u.client.endpoint(paged(nil), repositoryEndpoint(repository, "releases")...)
	err := eachPage(ctx, u.client, u.credentialRepository, address, func(page []Release) bool {
		releases = append(releases, page...)
		return false
	})
	if err != nil {
		return nil, fmt.Errorf("list releases: %w", err)
	}
	return slices.DeleteFunc(releases, func(release Release) bool { return release.Draft }), nil
}

// Release returns the release for a tag.
func (u Upstream) Release(ctx context.Context, repository, tag string) (Release, error) {
	return u.client.Release(ctx, u.credentialRepository, repository, tag)
}

// GlobalAdvisory is an entry of GitHub's advisory database. It is in the list
// of reviewed entries since ReviewedAt, which can be later than PublishedAt.
type GlobalAdvisory struct {
	ID              string     `json:"ghsa_id"`
	CVE             string     `json:"cve_id"`
	URL             string     `json:"html_url"`
	Type            string     `json:"type"`
	Severity        string     `json:"severity"`
	PublishedAt     *time.Time `json:"published_at"`
	UpdatedAt       *time.Time `json:"updated_at"`
	ReviewedAt      *time.Time `json:"github_reviewed_at"`
	WithdrawnAt     *time.Time `json:"withdrawn_at"`
	Vulnerabilities []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Range        string  `json:"vulnerable_version_range"`
		FirstPatched *string `json:"first_patched_version"`
	} `json:"vulnerabilities"`
}

// Advisories lists every entry of one type for an ecosystem from the global
// database. The advisories a repository publishes itself are fewer.
func (u Upstream) Advisories(ctx context.Context, ecosystem, kind string) ([]GlobalAdvisory, error) {
	return u.globalAdvisories(ctx, url.Values{"ecosystem": {ecosystem}, "type": {kind}})
}

// AdvisoriesAbout lists the entries of one type that name a package. GitHub
// finds it only under its exact name, in which case alone does not matter. A
// name that no entry has gets an empty list.
func (u Upstream) AdvisoriesAbout(ctx context.Context, ecosystem, kind, name string) ([]GlobalAdvisory, error) {
	return u.globalAdvisories(ctx, url.Values{"ecosystem": {ecosystem}, "type": {kind}, "affects": {name}})
}

func (u Upstream) globalAdvisories(ctx context.Context, query url.Values) ([]GlobalAdvisory, error) {
	var found []GlobalAdvisory
	address := u.client.endpoint(paged(query), "advisories")
	err := eachPage(ctx, u.client, u.credentialRepository, address, func(page []GlobalAdvisory) bool {
		found = append(found, page...)
		return false
	})
	if err != nil {
		return nil, fmt.Errorf("list advisories: %w", err)
	}
	return found, nil
}

// RepositoryAdvisory is an advisory that a repository publishes about its own
// code. Range is text that a maintainer typed, in no fixed form.
type RepositoryAdvisory struct {
	ID              string            `json:"ghsa_id"`
	CVE             string            `json:"cve_id"`
	URL             string            `json:"html_url"`
	Severity        string            `json:"severity"`
	WithdrawnAt     *string           `json:"withdrawn_at"`
	Vulnerabilities []VulnerableRange `json:"vulnerabilities"`
}

// VulnerableRange is one entry of a RepositoryAdvisory about the versions of
// one package that it covers.
type VulnerableRange struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	} `json:"package"`
	Range string `json:"vulnerable_version_range"`
}

// RepositoryAdvisories lists the advisories that a repository has published
// about itself. A repository that publishes none has an empty list, which says
// nothing about its code.
func (u Upstream) RepositoryAdvisories(ctx context.Context, repository string) ([]RepositoryAdvisory, error) {
	found := []RepositoryAdvisory{}
	address := u.client.endpoint(paged(url.Values{"state": {publishedState}}), repositoryEndpoint(repository, "security-advisories")...)
	err := eachPage(ctx, u.client, u.credentialRepository, address, func(page []RepositoryAdvisory) bool {
		found = append(found, page...)
		return false
	})
	if err != nil {
		return nil, fmt.Errorf("list advisories of the repository: %w", err)
	}
	return found, nil
}
