package replay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
)

const (
	registryHost   = "https://registry.invalid/"
	webAddress     = "https://github.com/"
	advisoriesName = "advisories"
	notListed      = "(not recorded)"
)

var errNotRecorded = errors.New("not recorded in the case")

// playback answers everything peephole asks about a change from the case. It
// never reaches a network.
type playback struct {
	recorded *Case
	used     map[string]bool
	missing  []string
}

func newPlayback(recorded *Case) *playback {
	return &playback{recorded: recorded, used: map[string]bool{}}
}

func (p *playback) lacks(format string, values ...any) error {
	text := fmt.Sprintf(format, values...)
	p.missing = append(p.missing, text)
	return fmt.Errorf("%w: %s", errNotRecorded, text)
}

// complaint names what was asked for and not recorded, or recorded and never
// asked for. Either means that the case does not describe its change.
func (p *playback) complaint() error {
	problems := p.missing
	for index, release := range p.recorded.Releases {
		if !p.used[releaseKey(index)] {
			problems = append(problems, fmt.Sprintf("the change does not move to %s %s, which releases lists", release.Package, release.Version))
		}
	}
	for _, source := range p.recorded.Sources {
		if !p.used[sourceKey(source)] {
			problems = append(problems, "nothing asks for the source of "+source.Package)
		}
	}
	for _, note := range p.recorded.ReleaseNotes {
		if !p.used[note.Repository] {
			problems = append(problems, "nothing asks for the release notes of "+note.Repository)
		}
	}
	if len(problems) == 0 {
		return nil
	}
	return errors.New(strings.Join(problems, "; "))
}

func releaseKey(index int) string {
	return fmt.Sprintf("release %d", index)
}

func sourceKey(source Source) string {
	return string(source.Datasource) + " " + source.Package
}

func (p *playback) PullRequest(context.Context, string, int) (github.PullRequest, error) {
	pull := p.recorded.PullRequest
	mergeable := !pull.Conflicts
	headRepository := pull.Head.Repository
	if headRepository == "" {
		headRepository = pull.Repository
	}
	return github.PullRequest{
		Number: pull.Number, Title: pull.Title, URL: fmt.Sprintf("%s%s/pull/%d", webAddress, pull.Repository, pull.Number),
		Open: true, Draft: pull.Draft, Mergeable: &mergeable, Author: facts.Account(pull.Author),
		HeadSHA: pull.Head.SHA, HeadBranch: pull.Head.Name, HeadRepository: headRepository,
		BaseSHA: pull.Base.SHA, BaseBranch: pull.Base.Name, BaseRepository: pull.Repository, DefaultBranch: pull.DefaultBranch,
		Commits: len(p.recorded.Commits), ChangedFiles: len(p.recorded.changed),
	}, nil
}

func (p *playback) Compare(context.Context, string, string, string) (github.Comparison, error) {
	comparison := github.Comparison{MergeBase: p.recorded.PullRequest.Base.SHA, Files: p.recorded.changes()}
	for _, commit := range p.recorded.Commits {
		comparison.Commits = append(comparison.Commits, facts.Commit{SHA: commit.SHA, Verified: commit.Verified, Origin: commit.SignedBy, Author: commit.AuthorID})
	}
	return comparison, nil
}

func (p *playback) FileContent(_ context.Context, _, path, commit string) ([]byte, error) {
	contents := p.recorded.before
	if commit == p.recorded.PullRequest.Head.SHA {
		contents = p.recorded.files.files
	}
	content, found := contents[path]
	if !found {
		return nil, p.lacks("the content of %s before the change", path)
	}
	return []byte(content), nil
}

func (p *playback) Pushes(context.Context, string, string) ([]facts.Push, error) {
	var pushes []facts.Push
	for _, push := range p.recorded.Pushes {
		pushes = append(pushes, facts.Push{Actor: facts.Account(push.Actor), Action: push.Action, After: push.After, At: push.At})
	}
	return pushes, nil
}

func (p *playback) Checks(context.Context, string, string) ([]facts.Check, error) {
	var checks []facts.Check
	for _, check := range p.recorded.Checks {
		checks = append(checks, facts.Check(check))
	}
	return checks, nil
}

func (p *playback) find(update facts.Update) (Release, error) {
	for index, release := range p.recorded.Releases {
		same := release.Datasource == update.Datasource && release.Package == update.Package && release.Version == update.NewVersion
		if same && (release.Digest == "" || release.Digest == update.NewDigest) {
			p.used[releaseKey(index)] = true
			return release, nil
		}
	}
	return Release{}, p.lacks("releases has no entry for %s %s %s %s", update.Datasource, update.Package, update.NewVersion, update.NewDigest)
}

func (p *playback) Resolve(_ context.Context, _ string, update facts.Update, _ time.Duration) (facts.Release, error) {
	release, err := p.find(update)
	if err != nil {
		return facts.Release{Availability: facts.Unreachable}, err
	}
	return facts.Release{
		Availability: release.Availability, Source: release.URL, Content: release.Content, CheckedAt: p.recorded.AsOf,
		PublishedAt: release.PublishedAt, ClaimedAt: release.ClaimedAt, Withdrawn: release.Withdrawn, SupersededBy: release.SupersededBy,
	}, nil
}

func (p *playback) FirstSeen(_ context.Context, update facts.Update, _ string) (time.Time, error) {
	release, err := p.find(update)
	if err != nil {
		return time.Time{}, err
	}
	if release.FirstSeenAt == nil {
		return p.recorded.AsOf, nil
	}
	return *release.FirstSeenAt, nil
}

func (p *playback) Name() string {
	return advisoriesName
}

func (p *playback) Enrich(_ context.Context, snapshot *facts.Snapshot) error {
	recorded := p.recorded.Advisories
	if recorded == nil {
		return nil
	}
	snapshot.Advisories = &facts.AdvisoryReport{
		Scanner: recorded.Scanner, ScannedAt: recorded.ScannedAt, Fixed: toAdvisories(recorded.Fixed), Introduced: toAdvisories(recorded.Introduced),
	}
	return nil
}

func toAdvisories(recorded []Advisory) []facts.Advisory {
	advisories := []facts.Advisory{}
	for _, advisory := range recorded {
		advisories = append(advisories, facts.Advisory(advisory))
	}
	return advisories
}

func (p *playback) Archive(context.Context, string, string) ([]byte, error) {
	return p.recorded.files.archive, nil
}

func (p *playback) Releases(_ context.Context, _, upstream string) ([]github.Release, error) {
	p.used[upstream] = true
	var releases []github.Release
	for _, note := range p.recorded.ReleaseNotes {
		if note.Repository == upstream {
			releases = append(releases, github.Release{Tag: note.Tag, PublishedAt: &note.PublishedAt, URL: note.URL, Body: note.Text})
		}
	}
	for slices.Contains(p.recorded.CutReleaseLists, upstream) && len(releases) < github.ReleasesListed {
		releases = append(releases, github.Release{Tag: notListed})
	}
	return releases, nil
}

// Public implements material.GitHub. Only what peephole could read is recorded.
func (p *playback) Public(context.Context, string, string) (bool, error) {
	return true, nil
}

func (p *playback) Release(context.Context, string, string, string) (github.Release, error) {
	return github.Release{}, github.ErrNotFound
}

// RoundTrip answers the registries of npm, PyPI and crates.io, which are only
// asked where a package is developed. One document has the form of all three.
func (p *playback) RoundTrip(request *http.Request) (*http.Response, error) {
	response := &http.Response{StatusCode: http.StatusNotFound, Body: http.NoBody, Request: request}
	for _, source := range p.recorded.Sources {
		if !strings.HasPrefix(request.URL.EscapedPath()+"/", registryPath(source)+"/") {
			continue
		}
		p.used[sourceKey(source)] = true
		address := webAddress + source.Repository
		document, err := json.Marshal(map[string]any{
			"repository": address, "info": map[string]string{"home_page": address}, "crate": map[string]string{"repository": address},
		})
		if err != nil {
			return nil, err
		}
		response.StatusCode, response.Body = http.StatusOK, io.NopCloser(strings.NewReader(string(document)))
	}
	return response, nil
}

func registryPath(source Source) string {
	prefix := map[facts.Datasource]string{facts.NPM: "", facts.PyPI: "pypi/", facts.Crates: "api/v1/crates/"}[source.Datasource]
	return "/" + string(source.Datasource) + "/" + prefix + url.PathEscape(source.Package)
}
