// Package govulndb compares what the Go vulnerability database says about the
// old and the new version of each Go module an update moves.
//
// It downloads the public list of all modules with known vulnerabilities and
// searches it here, so the database never learns which modules are in use
// beyond the entries that are opened.
//
// The database says when it last changed, which can be weeks ago, so that
// time is no age. It is compared instead: the list of modules and every
// opened entry must be of the state the database says it has, and that state
// must not be older than the newest one used before, also by another replica
// or before a restart.
//
// Two things are taken for granted about the database. The entry that changed
// last names an affected module, or else the list of modules would not show
// the state of the database. And the time of the last change never goes
// back. If either stops being true, the Go updates stay unscanned, which
// holds them, until the database changes again or an operator deletes the
// remembered state.
package govulndb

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
	statePath        = "index/db.json"
	modulesPath      = "index/modules.json"
)

// doubt is why an answer of the database cannot be used, in words for the
// pull request.
type doubt string

func (d doubt) Error() string { return string(d) }

const (
	undated    doubt = "the Go vulnerability database does not say when it last changed"
	fromFuture doubt = "the Go vulnerability database says that it last changed in the future"
	mixedIndex doubt = "the list of modules of the Go vulnerability database is of another state than the database says it has"
	mixedEntry doubt = "an entry of the Go vulnerability database is of another state than its list of modules"
	rolledBack doubt = "the Go vulnerability database is older than the one that answered before"
	unknownAge doubt = "peephole could not look up or save which state of the Go vulnerability database it used last"
)

// Enricher adds an entry for every Go module to the advisory report. Other
// updates are left to the scanners that know them. States has the newest state
// of the database that was used, and is required.
type Enricher struct {
	HTTP     *http.Client
	Database string
	States   States
	Now      func() time.Time
}

type state struct {
	Modified time.Time `json:"modified"`
}

type listed struct {
	ID       string    `json:"id"`
	Modified time.Time `json:"modified"`
}

type moduleIndex []struct {
	Path            string   `json:"path"`
	Vulnerabilities []listed `json:"vulns"`
}

type entry struct {
	ID        string     `json:"id"`
	Modified  time.Time  `json:"modified"`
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

// Enrich compares every module update. When the database does not answer, or
// its answers do not belong together, all of them are left unscanned.
func (e *Enricher) Enrich(ctx context.Context, snapshot *facts.Snapshot) error {
	modules := slices.DeleteFunc(slices.Clone(snapshot.Updates), func(update facts.Update) bool { return update.Datasource != facts.Go })
	if len(modules) == 0 {
		return nil
	}
	entries, err := e.compare(ctx, modules)
	if err != nil {
		reason := reasonNoAnswer
		if why := doubt(""); errors.As(err, &why) {
			reason = string(why)
		}
		entries = nil
		for _, update := range modules {
			entries = append(entries, facts.UpdateAdvisories{Update: update.Key(), Unscanned: reason})
		}
	}
	if snapshot.Advisories == nil {
		snapshot.Advisories = &facts.AdvisoryReport{}
	}
	snapshot.Advisories.Updates = append(snapshot.Advisories.Updates, entries...)
	return err
}

// compare remembers the state of the database only once everything in the
// answer was compared, so that one bad answer does not rule out the next. If
// another replica has used a newer state by then, this one does not count.
func (e *Enricher) compare(ctx context.Context, modules []facts.Update) ([]facts.UpdateAdvisories, error) {
	asked := e.Now()
	current, err := e.state(ctx, asked)
	if err != nil {
		return nil, err
	}
	known, err := e.affectedModules(ctx, current)
	if err != nil {
		return nil, err
	}
	var entries []facts.UpdateAdvisories
	for _, update := range modules {
		result := facts.UpdateAdvisories{Update: update.Key(), Scanner: scannerName, ScannedAt: asked, DataFrom: asked}
		for _, vulnerability := range known[update.Package] {
			id := vulnerability.ID
			var found entry
			if err := e.fetch(ctx, "ID/"+url.PathEscape(id)+".json", &found); err != nil {
				return nil, err
			}
			if found.ID != id {
				return nil, fmt.Errorf("the %s answered about %q instead of %s", scannerName, found.ID, id)
			}
			if !found.Modified.Equal(vulnerability.Modified) {
				return nil, fmt.Errorf("%w: %s is of %s there and of %s here", mixedEntry, id, vulnerability.Modified.Format(time.RFC3339), found.Modified.Format(time.RFC3339))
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
	newest, err := e.States.SaveState(ctx, e.Database, current)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", unknownAge, err)
	}
	if err := notBefore(current, newest); err != nil {
		return nil, err
	}
	return entries, nil
}

// state returns when the database says it last changed. That can be long
// ago, but not later than now, and not before a time it gave earlier.
func (e *Enricher) state(ctx context.Context, asked time.Time) (time.Time, error) {
	var current state
	if err := e.fetch(ctx, statePath, &current); err != nil {
		return time.Time{}, err
	}
	switch {
	case current.Modified.IsZero():
		return time.Time{}, undated
	case current.Modified.After(asked.Add(facts.ClockTolerance)):
		return time.Time{}, fmt.Errorf("%w: %s", fromFuture, current.Modified.Format(time.RFC3339))
	}
	newest, err := e.States.NewestState(ctx, e.Database)
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: %w", unknownAge, err)
	}
	return current.Modified, notBefore(current.Modified, newest)
}

func notBefore(current, newest time.Time) error {
	if current.Before(newest) {
		return fmt.Errorf("%w: it last changed at %s, and the one before at %s", rolledBack, current.UTC().Format(time.RFC3339), newest.UTC().Format(time.RFC3339))
	}
	return nil
}

// affectedModules returns the entries of each module. The newest of them all
// is the last change of the database, so a list of another state shows.
func (e *Enricher) affectedModules(ctx context.Context, current time.Time) (map[string][]listed, error) {
	var index moduleIndex
	if err := e.fetch(ctx, modulesPath, &index); err != nil {
		return nil, err
	}
	if len(index) == 0 {
		return nil, fmt.Errorf("the list of modules in the %s is empty", scannerName)
	}
	known := map[string][]listed{}
	var newest time.Time
	for _, module := range index {
		for _, vulnerability := range module.Vulnerabilities {
			if vulnerability.Modified.After(newest) {
				newest = vulnerability.Modified
			}
			if !slices.ContainsFunc(known[module.Path], func(other listed) bool { return other.ID == vulnerability.ID }) {
				known[module.Path] = append(known[module.Path], vulnerability)
			}
		}
	}
	if !newest.Equal(current) {
		return nil, fmt.Errorf("%w: its newest entry is of %s, and the database of %s", mixedIndex, newest.Format(time.RFC3339), current.Format(time.RFC3339))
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
