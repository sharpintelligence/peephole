package rendering

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/render"
	"github.com/sharpintelligence/peephole/internal/safetext"
	"github.com/sharpintelligence/peephole/internal/version"
)

const (
	analysisTime     = 2 * time.Minute
	maxUnits         = 20
	maxReportBytes   = 48 << 10
	maxCachedReports = 500
	maxNamedFiles    = 5
	maxNameLength    = 200
	firstRetryDelay  = time.Minute
	longestRetry     = 6 * time.Hour
	retryGrowth      = 2
)

// Repository reads files of the repository under review at exact commits.
type Repository interface {
	MergeBase(ctx context.Context, repository, base, head string) (string, error)
	Tree(ctx context.Context, repository, commit string) ([]github.TreeEntry, error)
	Blob(ctx context.Context, repository, sha string) ([]byte, error)
}

// Sources downloads public content at a fixed version. It must be safe to use
// with addresses taken from a pull request.
type Sources interface {
	Chart(ctx context.Context, repository, name, chartVersion string) ([]byte, error)
	SourceArchive(ctx context.Context, repository, commit string) ([]byte, error)
}

// Renderer compares two versions of a unit.
type Renderer interface {
	Render(ctx context.Context, request render.Request) (render.Response, error)
}

// Options configure an Enricher. Label and Now may be empty.
type Options struct {
	Repository Repository
	Sources    Sources
	Renderer   Renderer
	Rules      map[string][]Rule
	Label      string
	Logger     *slog.Logger
	Now        func() time.Time
}

// Enricher adds the rollback report to a snapshot.
type Enricher struct {
	options Options
	mutex   sync.Mutex
	reports map[string]remembered
}

type remembered struct {
	report  *facts.RollbackReport
	delay   time.Duration
	retryAt time.Time
}

func (r remembered) holds(now time.Time) bool {
	return r.report != nil && (r.delay == 0 || now.Before(r.retryAt))
}

// New returns an Enricher.
func New(options Options) *Enricher {
	if options.Now == nil {
		options.Now = time.Now
	}
	return &Enricher{options: options, reports: map[string]remembered{}}
}

// Name implements controller.Enricher.
func (e *Enricher) Name() string {
	return "rollback analysis"
}

// Enrich sets snapshot.Rollback. A failed analysis is a report that says so,
// because it raises the risk of the update and does not have to hold it.
// Only errors that stop the whole poll are returned.
func (e *Enricher) Enrich(ctx context.Context, snapshot *facts.Snapshot) error {
	key := strings.Join([]string{snapshot.Subject.Repository, snapshot.BaseSHA, snapshot.Subject.HeadSHA}, "\x00")
	report, err := e.recall(ctx, key, snapshot)
	if err != nil {
		return err
	}
	for _, update := range snapshot.Updates {
		report.Raise(judgeVersion(update.Package, update.OldVersion, update.NewVersion, update.Kind)...)
	}
	if e.options.Label != "" && slices.ContainsFunc(snapshot.Labels, func(label string) bool { return strings.EqualFold(label, e.options.Label) }) {
		report.Raise(facts.RollbackReason{Code: facts.RaisedByLabel, Detail: "the pull request has the label " + e.options.Label})
	}
	snapshot.Rollback = report
	return nil
}

func judgeVersion(name, from, to string, kind version.Kind) []facts.RollbackReason {
	detail := safetext.Line(fmt.Sprintf("%s %s to %s", name, from, to), render.MaxDetailBytes)
	switch kind {
	case version.Major:
		return []facts.RollbackReason{{Code: facts.MajorVersion, Detail: detail}}
	case version.Digest, version.Patch, version.Minor:
		return nil
	case version.Unknown:
		return []facts.RollbackReason{{Code: facts.VersionUnclear, Detail: detail}}
	default:
		return []facts.RollbackReason{{Code: facts.VersionUnclear, Detail: detail}}
	}
}

func (e *Enricher) recall(ctx context.Context, key string, snapshot *facts.Snapshot) (*facts.RollbackReport, error) {
	e.mutex.Lock()
	known := e.reports[key]
	e.mutex.Unlock()
	if known.holds(e.options.Now()) {
		return known.report.Clone(), nil
	}
	current := &analysis{enricher: e, snapshot: snapshot, report: facts.NewRollbackReport()}
	limited, cancel := context.WithTimeout(ctx, analysisTime)
	defer cancel()
	if err := current.run(limited); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if stopsPolling(err) {
			return nil, err
		}
		current.raise("", current.explain(limited, err))
	}
	e.mutex.Lock()
	defer e.mutex.Unlock()
	if len(e.reports) >= maxCachedReports {
		clear(e.reports)
	}
	entry := remembered{report: current.report}
	if current.mayPass {
		entry.delay = min(max(known.delay*retryGrowth, firstRetryDelay), longestRetry)
		entry.retryAt = e.options.Now().Add(entry.delay)
	}
	e.reports[key] = entry
	return current.report.Clone(), nil
}

func stopsPolling(err error) bool {
	var limited *github.RateLimitError
	return errors.As(err, &limited) || errors.Is(err, github.ErrCredentials)
}

type analysis struct {
	enricher *Enricher
	snapshot *facts.Snapshot
	report   *facts.RollbackReport
	before   revision
	after    revision
	mayPass  bool
}

func (a *analysis) raise(source string, reason problem) {
	a.report.Raise(facts.RollbackReason{Code: reason.code, Source: source, Detail: safetext.Line(reason.detail, render.MaxDetailBytes)})
}

func (a *analysis) explain(ctx context.Context, err error) problem {
	var known problem
	switch {
	case ctx.Err() != nil:
		a.mayPass = true
		return problem{facts.RenderTimedOut, "the analysis took too long"}
	case errors.As(err, &known):
		return known
	default:
		a.mayPass = true
		a.log(ctx, "repository content", err)
		return problem{facts.SourceUnavailable, "the files of the repository could not be read"}
	}
}

func (a *analysis) unavailable(ctx context.Context, what string, err error) error {
	a.mayPass = true
	a.log(ctx, what, err)
	return problemf(facts.SourceUnavailable, "%s could not be downloaded", what)
}

func (a *analysis) log(ctx context.Context, what string, err error) {
	subject := a.snapshot.Subject
	a.enricher.options.Logger.WarnContext(ctx, "rollback analysis is incomplete", "repository", subject.Repository, "number", subject.Number, "missing", what, "error", err)
}

func (a *analysis) run(ctx context.Context) error {
	repository := a.snapshot.Subject.Repository
	rules := a.enricher.rules(repository)
	if len(rules) == 0 {
		return problemf(facts.NotCovered, "no chart or kustomization is configured for this repository")
	}
	source := a.enricher.options.Repository
	start, err := source.MergeBase(ctx, repository, a.snapshot.BaseSHA, a.snapshot.Subject.HeadSHA)
	if err != nil {
		return err
	}
	contents := &blobs{repository: repository, source: source, known: map[string][]byte{}}
	for commit, side := range map[string]*revision{start: &a.before, a.snapshot.Subject.HeadSHA: &a.after} {
		entries, err := source.Tree(ctx, repository, commit)
		if err != nil {
			return err
		}
		*side = newRevision(entries, contents)
	}
	changed := changedPaths(a.before, a.after)
	covered := map[string]bool{}
	affected := 0
	for _, unit := range a.units(rules) {
		taking, err := a.affected(ctx, unit, changed)
		if stopsPolling(err) {
			return err
		}
		if err == nil && len(taking) == 0 {
			continue
		}
		if affected++; affected > maxUnits {
			return problemf(facts.RenderTooLarge, "it changes more than %d charts and kustomizations", maxUnits)
		}
		unused, err := a.examine(ctx, unit, taking, err)
		if err != nil {
			return err
		}
		for _, file := range taking {
			covered[file] = covered[file] || !slices.Contains(unused, file)
		}
	}
	a.nameUncovered(slices.DeleteFunc(changed, func(file string) bool { return covered[file] }))
	return nil
}

func (e *Enricher) rules(repository string) []Rule {
	for name, rules := range e.options.Rules {
		if strings.EqualFold(name, repository) {
			return rules
		}
	}
	return nil
}

func (a *analysis) units(rules []Rule) []render.Unit {
	kinds := map[string]render.Kind{render.ChartFile: render.Chart}
	for _, name := range render.KustomizationNames {
		kinds[name] = render.Kustomization
	}
	var units []render.Unit
	for _, side := range []revision{a.before, a.after} {
		for file := range side.entries {
			kind, isRoot := kinds[path.Base(file)]
			if !isRoot {
				continue
			}
			for _, rule := range rules {
				unit := rule.unit(kind, path.Dir(file))
				isKnown := slices.ContainsFunc(units, func(known render.Unit) bool { return reflect.DeepEqual(known, unit) })
				if rule.covers(kind, path.Dir(file)) && !isKnown {
					units = append(units, unit)
				}
			}
		}
	}
	slices.SortFunc(units, func(first, second render.Unit) int { return strings.Compare(nameOf(first), nameOf(second)) })
	return units
}

func nameOf(unit render.Unit) string {
	name := unit.Directory
	if unit.Release != "" && unit.Release != path.Base(unit.Directory) {
		name += " as " + unit.Release
	}
	if len(unit.Values) > 0 {
		name += " with " + strings.Join(unit.Values, ", ")
	}
	return name
}

func (a *analysis) affected(ctx context.Context, unit render.Unit, changed []string) ([]string, error) {
	before, beforeErr := a.before.inputs(ctx, unit)
	after, afterErr := a.after.inputs(ctx, unit)
	taking := slices.DeleteFunc(slices.Clone(changed), func(file string) bool { return !before.contain(file) && !after.contain(file) })
	return taking, errors.Join(beforeErr, afterErr)
}

func (a *analysis) nameUncovered(files []string) {
	if len(files) == 0 {
		return
	}
	named := strings.Join(files[:min(len(files), maxNamedFiles)], ", ")
	if len(files) > maxNamedFiles {
		named += fmt.Sprintf(" and %d more", len(files)-maxNamedFiles)
	}
	a.raise("", problem{facts.NotCovered, "no rendering shows the effect of " + named})
}

func (a *analysis) examine(ctx context.Context, unit render.Unit, taking []string, err error) ([]string, error) {
	summary := facts.RenderedSource{Path: unit.Directory, Release: unit.Release, Values: unit.Values}
	var response render.Response
	if err == nil {
		response, err = a.compare(ctx, unit, &summary)
	}
	if stopsPolling(err) {
		return nil, err
	}
	if err != nil {
		a.raise(nameOf(unit), a.explain(ctx, err))
		return nil, nil
	}
	summary.Added, summary.Changed, summary.Removed = response.Added, response.Changed, response.Removed
	summary.LeftOut, summary.Files = cleaned(response.LeftOut), cleaned(response.Files)
	a.report.Rendered = append(a.report.Rendered, summary)
	for _, reason := range response.Reasons {
		a.raise(nameOf(unit), problem{reason.Code, reason.Detail})
		a.mayPass = a.mayPass || reason.Code == facts.ToolMissing
	}
	isEffective := slices.ContainsFunc(taking, func(file string) bool { return !slices.Contains(response.Unused, file) })
	if len(response.Reasons) == 0 && !response.Complete && isEffective {
		a.raise(nameOf(unit), problem{facts.RenderIncomplete, "the render worker did not confirm that it judged everything the update can change"})
	}
	if response.Tool != "" && !slices.Contains(a.report.Tools, response.Tool) {
		a.report.Tools = append(a.report.Tools, response.Tool)
	}
	a.addDiff(unit, response)
	return response.Unused, nil
}

func cleaned(names []string) []string {
	shown := make([]string, len(names))
	for index, name := range names {
		shown[index] = safetext.Line(name, maxNameLength)
	}
	return shown
}

func (a *analysis) addDiff(unit render.Unit, response render.Response) {
	a.report.DiffTruncated = a.report.DiffTruncated || response.DiffTruncated
	if response.Diff == "" {
		return
	}
	section := fmt.Sprintf("# %s %s\n%s", unit.Kind, nameOf(unit), response.Diff)
	if len(a.report.Diff)+len(section) > maxReportBytes {
		a.report.DiffTruncated = true
		return
	}
	a.report.Diff += section
}

func (a *analysis) compare(ctx context.Context, unit render.Unit, summary *facts.RenderedSource) (render.Response, error) {
	if !a.before.holds(unit) || !a.after.holds(unit) {
		return render.Response{}, problemf(facts.LayoutUnsupported, "it exists only before or only after the update")
	}
	request := render.Request{Unit: unit}
	var versions [][]dependency
	for _, side := range []struct {
		revision revision
		source   *render.Source
	}{{a.before, &request.Before}, {a.after, &request.After}} {
		needed, err := a.collect(ctx, unit, side.revision, side.source, summary)
		if err != nil {
			return render.Response{}, err
		}
		versions = append(versions, needed)
	}
	for _, current := range versions[1] {
		previous := previousVersion(versions[0], current)
		if previous != "" && !a.alreadyListed(current) {
			a.report.Raise(judgeVersion("chart "+current.Name, previous, current.Version, version.Classify(previous, current.Version))...)
		}
	}
	response, err := a.enricher.options.Renderer.Render(ctx, request)
	if err != nil && ctx.Err() == nil {
		a.mayPass = true
		a.log(ctx, "rendering of "+unit.Directory, err)
		return response, problemf(facts.WorkerUnavailable, "the render worker did not answer as expected")
	}
	return response, err
}

func (a *analysis) alreadyListed(current dependency) bool {
	return slices.ContainsFunc(a.snapshot.Updates, func(update facts.Update) bool {
		return update.NewVersion == current.Version && (update.Package == current.Name || strings.HasSuffix(update.Package, "/"+current.Name))
	})
}

func (a *analysis) collect(ctx context.Context, unit render.Unit, side revision, source *render.Source, summary *facts.RenderedSource) ([]dependency, error) {
	needed, err := side.inputs(ctx, unit)
	if err != nil {
		return nil, err
	}
	source.Files, err = side.load(ctx, needed.files)
	if err != nil {
		return nil, err
	}
	var dependencies []dependency
	var used []facts.ArchiveUsed
	if unit.Kind == render.Chart {
		if dependencies, err = side.dependencies(ctx, unit.Directory); err != nil {
			return nil, err
		}
		var charts []render.File
		charts, used, err = a.downloadCharts(ctx, unit.Directory, dependencies)
		source.Files = append(source.Files, charts...)
	} else {
		source.Remotes, used, err = a.downloadRemotes(ctx, needed.remotes)
	}
	for _, archive := range used {
		if !slices.Contains(summary.Archives, archive) {
			summary.Archives = append(summary.Archives, archive)
		}
	}
	return dependencies, err
}
