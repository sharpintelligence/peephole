package github

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
)

// ReleasesListed is how many releases GitHub lists at once. When there are
// more, older ones are missing from the list.
const ReleasesListed = pageSize

// Events that change what a pull request says about itself.
const (
	EventRenamed     = "renamed"
	EventBaseChanged = "base_ref_changed"
)

// PullEvent is something that happened to a pull request. OldTitle is set for EventRenamed.
type PullEvent struct {
	Name     string
	At       time.Time
	OldTitle string
}

// PullEvents lists what happened to a pull request, oldest first.
func (c *Client) PullEvents(ctx context.Context, repository string, number int) ([]PullEvent, error) {
	type response struct {
		Event     string    `json:"event"`
		CreatedAt time.Time `json:"created_at"`
		Rename    struct {
			From string `json:"from"`
		} `json:"rename"`
	}
	var events []PullEvent
	address := c.endpoint(paged(nil), repositoryEndpoint(repository, "issues", strconv.Itoa(number), "events")...)
	err := eachPage(ctx, c, repository, address, func(page []response) bool {
		for _, event := range page {
			events = append(events, PullEvent{Name: event.Event, At: event.CreatedAt, OldTitle: event.Rename.From})
		}
		return false
	})
	if err != nil {
		return nil, fmt.Errorf("list events: %w", err)
	}
	return events, nil
}

// BranchHistory lists every recorded push to a branch name, newest first. It
// includes those to earlier branches of the same name, unlike Pushes.
func (c *Client) BranchHistory(ctx context.Context, repository, branch string) ([]facts.Push, error) {
	var pushes []facts.Push
	address := c.endpoint(paged(url.Values{"ref": {"refs/heads/" + branch}}), repositoryEndpoint(repository, "activity")...)
	err := eachPage(ctx, c, repository, address, func(page []activityResponse) bool {
		for _, activity := range page {
			pushes = append(pushes, activity.push())
		}
		return false
	})
	if err != nil {
		return nil, fmt.Errorf("read branch activity: %w", err)
	}
	return pushes, nil
}

// ReleasesBefore returns the newest releases that were published by a moment,
// at most one page like Releases. Drafts are left out.
func (c *Client) ReleasesBefore(ctx context.Context, credentialRepository, upstream string, at time.Time) ([]Release, error) {
	var releases []Release
	address := c.endpoint(paged(nil), repositoryEndpoint(upstream, "releases")...)
	err := eachPage(ctx, c, credentialRepository, address, func(page []Release) bool {
		for _, release := range page {
			if !release.Draft && release.PublishedAt != nil && !release.PublishedAt.After(at) {
				releases = append(releases, release)
			}
		}
		return len(releases) >= pageSize
	})
	if err != nil {
		return nil, fmt.Errorf("list releases: %w", err)
	}
	return releases[:min(len(releases), pageSize)], nil
}
