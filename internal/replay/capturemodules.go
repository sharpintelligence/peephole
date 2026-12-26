package replay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/gomodule"
	"github.com/sharpintelligence/peephole/internal/govulndb"
)

const (
	captureUserAgent  = "peephole (+https://github.com/sharpintelligence/peephole)"
	lookupDirectory   = "lookup/"
	maxServiceAnswer  = 32 << 20
	maxDatesAtOnce    = 8
	maxNamedVersions  = 5
	gapOfModuleDates  = "the module proxy does not say when it first had a version of a module; each version counts as there from the date its publisher wrote, so take those that came later out of the lists in " + GoName + "/proxy"
	gapOfGrownList    = "the list of versions of %s names %s today, dated later by the publisher and left out; add those that were there"
	gapOfLatest       = "the proxy names %s as the latest version of %s today, dated later; %s is recorded as the latest instead; put the one it named then into @latest"
	gapOfChangedEntry = "the vulnerability %s of %s was changed later, and the database does not say what it said before, so it is left out; add it to " + GoName + "/vulnerabilities as it was then"
)

// moduleRecorder stands between the production clients for Go modules and the
// public services. It passes on what the services said as of a moment, as far
// as their dates tell, and keeps what it passed on in the layout of a case.
type moduleRecorder struct {
	http            *http.Client
	moment          func() time.Time
	gap             func(format string, values ...any)
	modules         *gomodule.Client
	vulnerabilities *govulndb.Enricher
	moving          module.Version
	index           vulnerabilityIndex

	mutex    sync.Mutex
	answers  map[string][]byte
	files    map[string][]byte
	lookedUp map[module.Version]bool
	failures []error
}

func newModuleRecorder(origin Origin, private []string, moment func() time.Time, gap func(string, ...any)) *moduleRecorder {
	r := &moduleRecorder{http: origin.HTTP, moment: moment, gap: gap, answers: map[string][]byte{}, files: map[string][]byte{}, lookedUp: map[module.Version]bool{}}
	client := &http.Client{Transport: r}
	r.modules = gomodule.NewClient(gomodule.Options{HTTP: client, Proxy: gomodule.PublicProxy, ChecksumDatabase: gomodule.PublicChecksumDatabase, Keys: origin.ChecksumKeys, Private: private})
	r.vulnerabilities = &govulndb.Enricher{HTTP: client, Database: govulndb.PublicDatabase, States: &govulndb.HeldStates{}, Now: moment}
	return r
}

// RoundTrip implements http.RoundTripper. What a service
// fails to answer or does not have today says nothing about the moment of the
// case, so every such answer ends the capture.
func (r *moduleRecorder) RoundTrip(request *http.Request) (*http.Response, error) {
	content, err := r.answer(request.Context(), request.URL.String())
	if err != nil {
		r.mutex.Lock()
		defer r.mutex.Unlock()
		r.failures = append(r.failures, err)
		return nil, err
	}
	return answered(request, content), nil
}

func (r *moduleRecorder) answer(ctx context.Context, address string) ([]byte, error) {
	if path, isProxy := strings.CutPrefix(address, gomodule.PublicProxy+"/"); isProxy {
		content, err := r.fromProxy(ctx, path)
		return r.keep(proxyDirectory+path, content, err)
	}
	if path, isDatabase := strings.CutPrefix(address, govulndb.PublicDatabase+"/"); isDatabase {
		content, err := r.fromVulnerabilities(ctx, vulnerabilityDirectory+path)
		return r.keep(vulnerabilityDirectory+path, content, err)
	}
	path, isLog := strings.CutPrefix(address, gomodule.PublicChecksumDatabase+"/")
	if !isLog {
		return nil, fmt.Errorf("%s is none of the services for Go modules", address)
	}
	if subject, isLookup := strings.CutPrefix(path, lookupDirectory); isLookup {
		version, err := unescape(subject)
		if err != nil {
			return nil, err
		}
		r.mutex.Lock()
		r.lookedUp[version] = true
		r.mutex.Unlock()
	}
	return r.fetch(ctx, address)
}

func unescape(subject string) (module.Version, error) {
	escapedPath, escapedVersion, _ := strings.Cut(subject, "@")
	path, pathErr := module.UnescapePath(escapedPath)
	version, versionErr := module.UnescapeVersion(escapedVersion)
	return module.Version{Path: path, Version: version}, errors.Join(pathErr, versionErr)
}

func (r *moduleRecorder) keep(name string, content []byte, err error) ([]byte, error) {
	if err != nil {
		return nil, err
	}
	r.mutex.Lock()
	defer r.mutex.Unlock()
	r.files[name] = content
	return content, nil
}

// fetch asks a service once and gives the same answer ever after.
func (r *moduleRecorder) fetch(ctx context.Context, address string) ([]byte, error) {
	r.mutex.Lock()
	known, found := r.answers[address]
	r.mutex.Unlock()
	if found {
		return known, nil
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil) //nolint:gosec // every address is below one of the three public services
	if err != nil {
		return nil, err
	}
	request.Header.Set("User-Agent", captureUserAgent)
	response, err := r.http.Do(request) //nolint:gosec // as above
	if err != nil {
		return nil, err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %d today, which does not say what it answered then", address, response.StatusCode)
	}
	content, err := io.ReadAll(io.LimitReader(response.Body, maxServiceAnswer+1))
	if err != nil {
		return nil, err
	}
	if len(content) > maxServiceAnswer {
		return nil, fmt.Errorf("%s answered with too much data", address)
	}
	r.mutex.Lock()
	defer r.mutex.Unlock()
	r.answers[address] = content
	return content, nil
}

func (r *moduleRecorder) fromProxy(ctx context.Context, path string) ([]byte, error) {
	if escaped, isList := strings.CutSuffix(path, versionsDirectory+versionList); isList {
		return r.listAsOf(ctx, escaped)
	}
	if escaped, isLatest := strings.CutSuffix(path, latestVersion); isLatest {
		return r.latestAsOf(ctx, escaped)
	}
	content, err := r.fetch(ctx, gomodule.PublicProxy+"/"+path)
	if err != nil || !strings.HasSuffix(path, infoSuffix) {
		return content, err
	}
	later, err := r.datedLater(content)
	if later {
		err = fmt.Errorf("the publisher dated %s after %s, which a case cannot hold", path, r.moment().Format(time.RFC3339))
	}
	return content, err
}

// listAsOf leaves out the versions that their publisher dated later.
func (r *moduleRecorder) listAsOf(ctx context.Context, escaped string) ([]byte, error) {
	path, err := module.UnescapePath(escaped)
	if err != nil {
		return nil, err
	}
	content, err := r.fetch(ctx, gomodule.PublicProxy+"/"+escaped+versionsDirectory+versionList)
	if err != nil {
		return nil, err
	}
	lines := slices.Collect(strings.Lines(string(content)))
	later := make([]bool, len(lines))
	problems := make([]error, len(lines))
	slots := make(chan struct{}, maxDatesAtOnce)
	var dated sync.WaitGroup
	for index, line := range lines {
		version := strings.TrimSpace(line)
		if !semver.IsValid(version) {
			continue
		}
		slots <- struct{}{}
		dated.Go(func() {
			defer func() { <-slots }()
			later[index], problems[index] = r.isLater(ctx, escaped, version)
		})
	}
	dated.Wait()
	if err := errors.Join(problems...); err != nil {
		return nil, err
	}
	var kept strings.Builder
	var left []string
	for index, line := range lines {
		if later[index] {
			left = append(left, strings.TrimSpace(line))
			continue
		}
		kept.WriteString(line)
	}
	r.gap(gapOfModuleDates)
	if len(left) > 0 {
		r.gap(gapOfGrownList, path, someOf(left))
	}
	return []byte(kept.String()), nil
}

func someOf(versions []string) string {
	slices.SortFunc(versions, semver.Compare)
	if len(versions) <= maxNamedVersions {
		return strings.Join(versions, ", ")
	}
	return fmt.Sprintf("%s and %d more up to %s", strings.Join(versions[:maxNamedVersions], ", "), len(versions)-maxNamedVersions, versions[len(versions)-1])
}

func (r *moduleRecorder) isLater(ctx context.Context, escaped, version string) (bool, error) {
	content, err := r.info(ctx, escaped, version)
	if err != nil {
		return false, err
	}
	return r.datedLater(content)
}

func (r *moduleRecorder) info(ctx context.Context, escaped, version string) ([]byte, error) {
	escapedVersion, err := module.EscapeVersion(version)
	if err != nil {
		return nil, err
	}
	return r.fetch(ctx, gomodule.PublicProxy+"/"+escaped+versionsDirectory+escapedVersion+infoSuffix)
}

func (r *moduleRecorder) datedLater(info []byte) (bool, error) {
	dates, err := dateOfVersion(string(info))
	if err != nil {
		return false, fmt.Errorf("malformed answer of the module proxy: %w", err)
	}
	return dates[0].After(r.moment()), nil
}

// latestAsOf answers for a module without a tagged version. If the version the
// proxy names today is dated later, the one the change moves to stands in.
func (r *moduleRecorder) latestAsOf(ctx context.Context, escaped string) ([]byte, error) {
	content, err := r.fetch(ctx, gomodule.PublicProxy+"/"+escaped+latestVersion)
	if err != nil {
		return nil, err
	}
	later, err := r.datedLater(content)
	if err != nil || !later {
		return content, err
	}
	var today struct{ Version string }
	if err := json.Unmarshal(content, &today); err != nil {
		return nil, err
	}
	r.gap(gapOfLatest, today.Version, r.moving.Path, r.moving.Version)
	return r.info(ctx, escaped, r.moving.Version)
}

type indexedVulnerability struct {
	ID       string    `json:"id"`
	Modified time.Time `json:"modified"`
	Fixed    string    `json:"fixed,omitempty"`
}

type indexedModule struct {
	Path            string                 `json:"path"`
	Vulnerabilities []indexedVulnerability `json:"vulns"`
}

// vulnerabilityIndex is the list of modules of the vulnerability database.
type vulnerabilityIndex []indexedModule

// only keeps the entries that are wanted and the modules that have one.
func (v vulnerabilityIndex) only(wanted func(path string, entry indexedVulnerability) bool) vulnerabilityIndex {
	var kept vulnerabilityIndex
	for _, listed := range v {
		entries := slices.DeleteFunc(slices.Clone(listed.Vulnerabilities), func(entry indexedVulnerability) bool { return !wanted(listed.Path, entry) })
		if len(entries) > 0 {
			kept = append(kept, indexedModule{Path: listed.Path, Vulnerabilities: entries})
		}
	}
	return kept
}

func (v vulnerabilityIndex) newest() time.Time {
	var newest time.Time
	for _, listed := range v {
		for _, entry := range listed.Vulnerabilities {
			if entry.Modified.After(newest) {
				newest = entry.Modified
			}
		}
	}
	return newest
}

// cutTo keeps the entries of the modules and, if none of them is the newest,
// one module that has it, because its date is the state of the database.
func (v vulnerabilityIndex) cutTo(modules []string) vulnerabilityIndex {
	newest := v.newest()
	carrier := ""
	for _, listed := range v.only(func(_ string, entry indexedVulnerability) bool { return entry.Modified.Equal(newest) }) {
		if carrier == "" || slices.Contains(modules, listed.Path) {
			carrier = listed.Path
		}
	}
	return v.only(func(path string, entry indexedVulnerability) bool {
		return slices.Contains(modules, path) || path == carrier && entry.Modified.Equal(newest)
	})
}

// indexAsOf is the index without the entries that were changed later.
func (r *moduleRecorder) indexAsOf() vulnerabilityIndex {
	return r.index.only(func(_ string, entry indexedVulnerability) bool { return !entry.Modified.After(r.moment()) })
}

func (r *moduleRecorder) fromVulnerabilities(ctx context.Context, name string) ([]byte, error) {
	if name != databaseState && name != databaseModules {
		return r.fetch(ctx, addressIn(name))
	}
	if err := r.readIndex(ctx); err != nil {
		return nil, err
	}
	known := r.indexAsOf()
	if len(known) == 0 {
		return nil, fmt.Errorf("the vulnerability database has no entry that is unchanged since %s", r.moment().Format(time.RFC3339))
	}
	if name == databaseModules {
		return json.Marshal(known)
	}
	return json.Marshal(map[string]time.Time{"modified": known.newest()})
}

func addressIn(name string) string {
	return govulndb.PublicDatabase + "/" + strings.TrimPrefix(name, vulnerabilityDirectory)
}

// readIndex reads the state and the list of modules as they are today, and
// refuses them if they do not belong together, as production does.
func (r *moduleRecorder) readIndex(ctx context.Context) error {
	if r.index != nil {
		return nil
	}
	state, err := r.fetch(ctx, addressIn(databaseState))
	if err != nil {
		return err
	}
	listed, err := r.fetch(ctx, addressIn(databaseModules))
	if err != nil {
		return err
	}
	var current datedEntry
	var index vulnerabilityIndex
	if err := errors.Join(json.Unmarshal(state, &current), json.Unmarshal(listed, &index)); err != nil {
		return fmt.Errorf("malformed answer of the vulnerability database: %w", err)
	}
	if newest := index.newest(); !newest.Equal(current.Modified) {
		return fmt.Errorf("the vulnerability database is of %s and its list of modules of %s; try again", current.Modified.Format(time.RFC3339), newest.Format(time.RFC3339))
	}
	r.index = index
	return nil
}

// record returns the files of a case below GoName: what was passed on, with
// the vulnerabilities cut down to the modules the change moves.
func (r *moduleRecorder) record(ctx context.Context, snapshot facts.Snapshot) (map[string][]byte, error) {
	files := maps.Clone(r.files)
	if _, asked := files[databaseModules]; asked {
		var moved []string
		for _, update := range snapshot.Updates {
			if update.Datasource == facts.Go {
				moved = append(moved, update.Package)
			}
		}
		if err := r.missChangedEntries(ctx, moved); err != nil {
			return nil, err
		}
		content, err := json.MarshalIndent(r.indexAsOf().cutTo(moved), "", "  ")
		if err != nil {
			return nil, err
		}
		files[databaseModules] = append(content, '\n')
	}
	var sums strings.Builder
	for _, version := range slices.SortedFunc(maps.Keys(r.lookedUp), func(first, second module.Version) int { return strings.Compare(first.String(), second.String()) }) {
		hashes, err := r.modules.Hashes(ctx, version)
		if err != nil {
			return nil, err
		}
		_, _ = fmt.Fprintf(&sums, "%s %s %s\n%s %s%s %s\n", version.Path, version.Version, hashes.Content, version.Path, version.Version, sumOfModuleFile, hashes.ModuleFile)
	}
	if sums.Len() > 0 {
		files[sumsName] = []byte(sums.String())
	}
	return files, nil
}

// missChangedEntries says which entries of the modules were there already and
// were changed later. One that was published later was not there.
func (r *moduleRecorder) missChangedEntries(ctx context.Context, modules []string) error {
	changed := r.index.only(func(path string, entry indexedVulnerability) bool {
		return slices.Contains(modules, path) && entry.Modified.After(r.moment())
	})
	for _, listed := range changed {
		for _, entry := range listed.Vulnerabilities {
			content, err := r.fetch(ctx, addressIn(entryDirectory+entry.ID+entrySuffix))
			if err != nil {
				return err
			}
			var said struct {
				Published time.Time `json:"published"`
			}
			if err := json.Unmarshal(content, &said); err != nil {
				return fmt.Errorf("malformed answer about %s: %w", entry.ID, err)
			}
			if !said.Published.After(r.moment()) {
				r.gap(gapOfChangedEntry, entry.ID, listed.Path)
			}
		}
	}
	return nil
}
