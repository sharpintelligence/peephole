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
	userAgent        = "peephole (+https://github.com/sharpintelligence/peephole)"
	maxResponseBytes = 32 << 20
	semverRange      = "SEMVER"
	firstVersion     = "0"
)

// Enricher adds advisories to a change that only moves Go modules. Other
// changes stay without a scan, which holds them.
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

// Enrich compares every module update.
func (e *Enricher) Enrich(ctx context.Context, snapshot *facts.Snapshot) error {
	isOther := func(update facts.Update) bool { return update.Datasource != facts.Go }
	if len(snapshot.Updates) == 0 || slices.ContainsFunc(snapshot.Updates, isOther) {
		return nil
	}
	report := facts.AdvisoryReport{Scanner: scannerName, ScannedAt: e.Now()}
	var index moduleIndex
	if err := e.fetch(ctx, "index/modules.json", &index); err != nil {
		return err
	}
	if len(index) == 0 {
		return fmt.Errorf("the list of modules in the %s is empty", scannerName)
	}
	known := map[string][]string{}
	for _, module := range index {
		for _, vulnerability := range module.Vulnerabilities {
			if !slices.Contains(known[module.Path], vulnerability.ID) {
				known[module.Path] = append(known[module.Path], vulnerability.ID)
			}
		}
	}
	for _, update := range snapshot.Updates {
		for _, id := range known[update.Package] {
			var found entry
			if err := e.fetch(ctx, "ID/"+url.PathEscape(id)+".json", &found); err != nil {
				return err
			}
			if found.ID != id {
				return fmt.Errorf("the %s answered about %q instead of %s", scannerName, found.ID, id)
			}
			advisory := facts.Advisory{ID: id, Severity: facts.SeverityUnknown, Package: update.Package, URL: "https://pkg.go.dev/vuln/" + id}
			before, after := found.affects(update.Package, update.OldVersion), found.affects(update.Package, update.NewVersion)
			switch {
			case after && !before:
				report.Introduced = append(report.Introduced, advisory)
			case before && !after:
				report.Fixed = append(report.Fixed, advisory)
			}
		}
	}
	snapshot.Advisories = &report
	return nil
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
