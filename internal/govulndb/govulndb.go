// Package govulndb compares what the Go vulnerability database says about the
// old and the new version of each Go module an update moves.
//
// It downloads the public list of all modules with known vulnerabilities and
// searches it here, so the database never learns which modules are in use
// beyond the entries that are opened.
package govulndb

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"golang.org/x/mod/semver"

	"github.com/sharpintelligence/peephole/internal/facts"
)

// PublicDatabase is the address of the database of the Go project.
const PublicDatabase = "https://vuln.go.dev"

const (
	scannerName      = "Go vulnerability database"
	reasonNoAnswer   = "the Go vulnerability database did not answer"
	publicPage       = "https://pkg.go.dev/vuln/"
	userAgent        = "peephole (+https://github.com/sharpintelligence/peephole)"
	maxResponseBytes = 32 << 20
	semverRange      = "SEMVER"
	firstVersion     = "0"
)

// Enricher adds an entry for every Go module to the advisory report. Other
// updates are left to the scanners that know them.
type Enricher struct {
	HTTP     *http.Client
	Database string
	Now      func() time.Time
}

type moduleIndex []struct {
	Path            string `json:"path"`
	Vulnerabilities []struct {
		ID string `json:"id"`
	} `json:"vulns"`
}

type entry struct {
	ID        string     `json:"id"`
	Aliases   []string   `json:"aliases"`
	Withdrawn *time.Time `json:"withdrawn"`
	Affected  []struct {
		Package struct {
			Name string `json:"name"`
		} `json:"package"`
		Ranges []struct {
			Type   string `json:"type"`
			Events []struct {
				Introduced   string `json:"introduced"`
				Fixed        string `json:"fixed"`
				LastAffected string `json:"last_affected"`
			} `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
}

// Name names the scan when it fails.
func (e *Enricher) Name() string {
	return scannerName
}

// Enrich compares every module update. When the database does not answer, all
// of them are left unscanned.
func (e *Enricher) Enrich(ctx context.Context, snapshot *facts.Snapshot) error {
	modules := slices.DeleteFunc(slices.Clone(snapshot.Updates), func(update facts.Update) bool { return update.Datasource != facts.Go })
	if len(modules) == 0 {
		return nil
	}
	entries, err := e.compare(ctx, modules)
	if err != nil {
		entries = nil
		for _, update := range modules {
			entries = append(entries, facts.UpdateAdvisories{Update: update.Key(), Unscanned: reasonNoAnswer})
		}
	}
	if snapshot.Advisories == nil {
		snapshot.Advisories = &facts.AdvisoryReport{}
	}
	snapshot.Advisories.Updates = append(snapshot.Advisories.Updates, entries...)
	return err
}

func (e *Enricher) compare(ctx context.Context, modules []facts.Update) ([]facts.UpdateAdvisories, error) {
	asked := e.Now()
	known, err := e.affectedModules(ctx)
	if err != nil {
		return nil, err
	}
	var entries []facts.UpdateAdvisories
	for _, update := range modules {
		result := facts.UpdateAdvisories{Update: update.Key(), Scanner: scannerName, ScannedAt: asked, DataFrom: asked}
		for _, id := range known[update.Package] {
			var found entry
			if err := e.fetch(ctx, "ID/"+url.PathEscape(id)+".json", &found); err != nil {
				return nil, err
			}
			if found.ID != id {
				return nil, fmt.Errorf("the %s answered about %q instead of %s", scannerName, found.ID, id)
			}
			advisory := facts.Advisory{ID: id, Aliases: found.Aliases, Severity: facts.Unrated, Fix: facts.FixUnknown, Package: update.Package, URL: publicPage + id}
			before, after := found.affects(update.Package, update.OldVersion), found.affects(update.Package, update.NewVersion)
			if successor := update.Release.SupersededBy; after && successor != "" && !found.affects(update.Package, successor) {
				result.FixedNext = append(result.FixedNext, advisory)
			}
			switch {
			case after && before:
				result.Unchanged = append(result.Unchanged, advisory)
			case after:
				result.Introduced = append(result.Introduced, advisory)
			case before:
				result.Fixed = append(result.Fixed, advisory)
			}
		}
		entries = append(entries, result)
	}
	return entries, nil
}

// affectedModules returns the identifiers of all entries by module.
func (e *Enricher) affectedModules(ctx context.Context) (map[string][]string, error) {
	var index moduleIndex
	if err := e.fetch(ctx, "index/modules.json", &index); err != nil {
		return nil, err
	}
	if len(index) == 0 {
		return nil, fmt.Errorf("the list of modules in the %s is empty", scannerName)
	}
	known := map[string][]string{}
	for _, module := range index {
		for _, vulnerability := range module.Vulnerabilities {
			if !slices.Contains(known[module.Path], vulnerability.ID) {
				known[module.Path] = append(known[module.Path], vulnerability.ID)
			}
		}
	}
	return known, nil
}

// affects reports whether a version is vulnerable. A module that was not in
// the build before was not vulnerable.
func (e entry) affects(module, version string) bool {
	if version == "" || e.Withdrawn != nil {
		return false
	}
	for _, affected := range e.Affected {
		if affected.Package.Name != module {
			continue
		}
		if len(affected.Ranges) == 0 {
			return true
		}
		for _, versions := range affected.Ranges {
			if versions.Type != semverRange {
				return true
			}
			vulnerable := false
			for _, event := range versions.Events {
				switch {
				case event.Introduced == firstVersion:
					vulnerable = true
				case event.Introduced != "":
					vulnerable = vulnerable || semver.Compare(version, canonical(event.Introduced)) >= 0
				case event.Fixed != "":
					vulnerable = vulnerable && semver.Compare(version, canonical(event.Fixed)) < 0
				case event.LastAffected != "":
					vulnerable = vulnerable && semver.Compare(version, canonical(event.LastAffected)) <= 0
				}
			}
			if vulnerable {
				return true
			}
		}
	}
	return false
}

func canonical(version string) string {
	return "v" + strings.TrimPrefix(version, "v")
}

func (e *Enricher) fetch(ctx context.Context, path string, out any) error {
	address := e.Database + "/" + path
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	request.Header.Set("User-Agent", userAgent)
	response, err := e.HTTP.Do(request)
	if err != nil {
		return err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered %d", address, response.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, maxResponseBytes)).Decode(out); err != nil {
		return fmt.Errorf("malformed answer from %s: %w", address, err)
	}
	return nil
}
