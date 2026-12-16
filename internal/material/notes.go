package material

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/version"
)

const (
	userAgent         = "peephole (+https://github.com/sharpintelligence/peephole)"
	maxMetadataBytes  = 32 << 20
	maxNoteBytes      = 32 << 10
	maxNotesPerUpdate = 12
	maxAllNotesBytes  = 128 << 10
	gitHubHost        = "github.com/"
	gitHubRegistry    = "ghcr.io/"
	releasesPerPage   = 100

	notesUnknown = "no public source of release notes is known for an update"
	notesAbsent  = "no release was found for an update"
	notesTooMany = "older releases between the two versions are left out"
	notesTooOld  = "there may be more releases between the two versions than GitHub listed"
	notesCut     = "the notes of a release are cut"
	notesEmpty   = "a release has no notes"
)

var (
	errNoSource = errors.New("the source repository is not known")

	sourceRepository = regexp.MustCompile(`github\.com[/:]([A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+)`)
)

// Endpoints are the registries that know where a package is developed.
type Endpoints struct {
	NPM    string
	PyPI   string
	Crates string
}

func (d *Desk) addNotes(ctx context.Context, repository string, update facts.Update, material *review.Material) error {
	source, err := d.Source(ctx, update)
	if errors.Is(err, errNoSource) {
		material.Miss(review.NotesSection, notesUnknown, describe(update))
		return nil
	}
	if err != nil {
		return err
	}
	releases, complete, err := d.releases(ctx, repository, source, update)
	if err != nil {
		return err
	}
	if !complete {
		material.Miss(review.NotesSection, notesTooOld, describe(update))
	}
	if len(releases) == 0 {
		material.Miss(review.NotesSection, notesAbsent, describe(update))
	}
	if len(releases) > maxNotesPerUpdate {
		material.Miss(review.NotesSection, notesTooMany, describe(update))
		releases = releases[:maxNotesPerUpdate]
	}
	used := 0
	for _, note := range material.ReleaseNotes {
		used += len(note.Text)
	}
	for _, release := range releases {
		name := update.Package + " " + release.Tag
		text := review.Visible(release.Body)
		if strings.TrimSpace(text) == "" {
			material.Miss(review.NotesSection, notesEmpty, name)
		}
		limit := min(maxNoteBytes, max(0, maxAllNotesBytes-used))
		if len(text) > limit {
			material.Miss(review.NotesSection, notesCut, name)
			text = review.Cut(text, limit)
		}
		used += len(text)
		material.ReleaseNotes = append(material.ReleaseNotes, review.ReleaseNote{
			Package: review.Visible(update.Package), Version: review.Visible(release.Tag), URL: review.Visible(release.URL), Text: text,
		})
	}
	return nil
}

// releases returns the releases after the old version up to the new one. It
// reports false when GitHub's list may have ended before the old version.
func (d *Desk) releases(ctx context.Context, repository, source string, update facts.Update) (found []github.Release, complete bool, err error) {
	public, err := d.GitHub.Public(ctx, repository, source)
	if errors.Is(err, github.ErrNotFound) || err == nil && !public {
		return nil, true, nil
	}
	if err != nil {
		return nil, false, err
	}
	published, err := d.GitHub.Releases(ctx, repository, source)
	if err != nil {
		return nil, false, err
	}
	before, beforeKnown := version.Parse(update.OldVersion)
	after, afterKnown := version.Parse(update.NewVersion)
	reachedOld, hasNew := false, false
	for _, release := range published {
		if release.Draft {
			continue
		}
		current, comparable := version.Parse(release.Tag)
		reachedOld = reachedOld || beforeKnown && comparable && current.Compare(before) <= 0
		between := beforeKnown && afterKnown && comparable && current.Compare(before) > 0 && current.Compare(after) <= 0
		isNew := isRelease(release.Tag, update.NewVersion)
		hasNew = hasNew || isNew
		if between || isNew {
			found = append(found, release)
		}
	}
	complete = reachedOld || len(published) < releasesPerPage
	if update.NewVersion == "" || hasNew {
		return found, complete, nil
	}
	single, err := d.GitHub.Release(ctx, repository, source, update.NewVersion)
	if errors.Is(err, github.ErrNotFound) {
		return nil, complete, nil
	}
	if err != nil {
		return nil, false, err
	}
	return append(found, single), complete, nil
}

func isRelease(tag, wanted string) bool {
	return strings.TrimPrefix(tag, "v") == strings.TrimPrefix(wanted, "v")
}

// Source returns the GitHub repository whose releases describe an update.
func (d *Desk) Source(ctx context.Context, update facts.Update) (string, error) {
	switch update.Datasource {
	case facts.GitHub:
		return repositoryIn(gitHubHost + update.Package)
	case facts.Go:
		return repositoryIn(update.Package)
	case facts.Container:
		path, found := strings.CutPrefix(update.Package, gitHubRegistry)
		if !found {
			return "", errNoSource
		}
		return repositoryIn(gitHubHost + path)
	case facts.NPM:
		var document struct {
			Repository json.RawMessage `json:"repository"`
		}
		err := d.fetch(ctx, join(d.Endpoints.NPM, update.Package, "latest"), &document)
		return firstRepository(err, string(document.Repository))
	case facts.PyPI:
		var document struct {
			Info struct {
				HomePage string            `json:"home_page"`
				Links    map[string]string `json:"project_urls"`
			} `json:"info"`
		}
		err := d.fetch(ctx, join(d.Endpoints.PyPI, "pypi", update.Package, "json"), &document)
		links := []string{document.Info.Links["Source"], document.Info.Links["Repository"], document.Info.Links["Source Code"], document.Info.Links["Homepage"], document.Info.HomePage}
		return firstRepository(err, links...)
	case facts.Crates:
		var document struct {
			Crate struct {
				Repository string `json:"repository"`
			} `json:"crate"`
		}
		err := d.fetch(ctx, join(d.Endpoints.Crates, "api", "v1", "crates", update.Package), &document)
		return firstRepository(err, document.Crate.Repository)
	case facts.Helm, facts.Unrecognised:
		return "", errNoSource
	default:
		return "", errNoSource
	}
}

func firstRepository(err error, links ...string) (string, error) {
	if err != nil {
		return "", err
	}
	for _, link := range links {
		if name, err := repositoryIn(link); err == nil {
			return name, nil
		}
	}
	return "", errNoSource
}

func repositoryIn(link string) (string, error) {
	match := sourceRepository.FindStringSubmatch(link)
	if match == nil {
		return "", errNoSource
	}
	name := strings.TrimSuffix(match[1], ".git")
	if !github.ValidRepository(name) {
		return "", errNoSource
	}
	return name, nil
}

func join(base string, segments ...string) string {
	escaped := []string{base}
	for _, segment := range segments {
		escaped = append(escaped, url.PathEscape(segment))
	}
	return strings.Join(escaped, "/")
}

func (d *Desk) fetch(ctx context.Context, address string, out any) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	request.Header.Set("User-Agent", userAgent)
	response, err := d.HTTP.Do(request)
	if err != nil {
		return err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode == http.StatusNotFound || response.StatusCode == http.StatusGone {
		return errNoSource
	}
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("the registry answered %d", response.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, maxMetadataBytes)).Decode(out); err != nil {
		return fmt.Errorf("%w: %w", errNoSource, err)
	}
	return nil
}
