package chartimage

import (
	"context"
	"fmt"
	"log/slog"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
)

const (
	ociScheme       = "oci://"
	schemeMark      = "://"
	maxRemembered   = 500
	maxCacheBytes   = 32 << 20
	maxFiles        = 200
	maxFilesBytes   = 8 << 20
	failureLifetime = time.Hour

	noRepository = "the change does not say where the chart comes from"
	notRead      = "the chart could not be read"
	tooManyBytes = "the YAML files in the directory are too large together"
	tooManyFiles = "the directory has more than %d YAML files"
)

// Files reads the repository under review at exact commits.
type Files interface {
	Tree(ctx context.Context, repository, commit string) ([]github.TreeEntry, error)
	Blob(ctx context.Context, repository, sha string) ([]byte, error)
}

// Charts returns the defaults of one version of the chart of an update.
type Charts interface {
	Chart(ctx context.Context, update facts.Update, version string) (Chart, error)
}

// Enricher compares the values next to each updated chart with its defaults.
type Enricher struct {
	Files  Files
	Charts Charts
	Logger *slog.Logger
}

// Name implements controller.Enricher.
func (e *Enricher) Name() string {
	return "default images of charts"
}

// Enrich sets StaleImages of every updated chart, or NotCompared if nothing
// could be compared.
func (e *Enricher) Enrich(ctx context.Context, snapshot *facts.Snapshot) error {
	var tree []github.TreeEntry
	for index := range snapshot.Updates {
		update := &snapshot.Updates[index]
		if update.Datasource != facts.Helm {
			continue
		}
		old, next, why := e.defaults(ctx, *update)
		if why != "" {
			update.NotCompared = []string{why}
			continue
		}
		if tree == nil {
			var err error
			if tree, err = e.Files.Tree(ctx, snapshot.Subject.Repository, snapshot.Subject.HeadSHA); err != nil {
				return err
			}
			slices.SortFunc(tree, func(first, second github.TreeEntry) int { return strings.Compare(first.Path, second.Path) })
		}
		files, why, err := e.beside(ctx, snapshot.Subject.Repository, tree, update.Files)
		if err != nil {
			return err
		}
		if why != "" {
			update.NotCompared = []string{why}
			continue
		}
		result := Compare(update.Package, old, next, files)
		update.StaleImages, update.NotCompared, update.ChartRemarks = result.Stale, result.NotCompared, result.Remarks
	}
	return nil
}

func (e *Enricher) beside(ctx context.Context, repository string, tree []github.TreeEntry, changed []string) (files []File, why string, err error) {
	together := 0
	for _, entry := range tree {
		if !entry.Regular() || !Beside(entry.Path, changed) {
			continue
		}
		if len(files) >= maxFiles {
			return nil, fmt.Sprintf(tooManyFiles, maxFiles), nil
		}
		if entry.Size > maxFileBytes {
			return nil, fmt.Sprintf(badFile, entry.Path, errTooLarge), nil
		}
		content, err := e.Files.Blob(ctx, repository, entry.SHA)
		if err != nil {
			return nil, "", err
		}
		if together += len(content); together > maxFilesBytes {
			return nil, tooManyBytes, nil
		}
		files = append(files, File{Path: entry.Path, Content: content})
	}
	return files, "", nil
}

func (e *Enricher) defaults(ctx context.Context, update facts.Update) (old, next Chart, why string) {
	if update.Registry == "" {
		return Chart{}, Chart{}, noRepository
	}
	old, err := e.Charts.Chart(ctx, update, update.OldVersion)
	if err == nil {
		next, err = e.Charts.Chart(ctx, update, update.NewVersion)
	}
	if err != nil {
		e.Logger.WarnContext(ctx, "default images of a chart are not known", "chart", update.Package, "error", err)
		return Chart{}, Chart{}, notRead
	}
	return old, next, ""
}

// Beside reports whether a file is YAML in the directory of one of the others.
func Beside(file string, others []string) bool {
	extension := path.Ext(file)
	return (extension == ".yaml" || extension == ".yml") && slices.ContainsFunc(others, func(other string) bool { return path.Dir(other) == path.Dir(file) })
}

// Downloads is where packaged charts come from. It must be safe to use with
// addresses taken from a pull request.
type Downloads interface {
	Chart(ctx context.Context, repository, name, chartVersion string) ([]byte, error)
}

// Published implements Charts with downloads, and remembers what it read. A
// failure is remembered for an hour.
type Published struct {
	Downloads Downloads
	Now       func() time.Time

	mutex sync.Mutex
	known map[string]answer
	bytes int
}

type answer struct {
	chart Chart
	err   error
	until time.Time
}

// Chart implements Charts.
func (p *Published) Chart(ctx context.Context, update facts.Update, version string) (Chart, error) {
	repository := update.Registry
	if !strings.Contains(repository, schemeMark) {
		repository = ociScheme + repository
	}
	key := strings.Join([]string{repository, update.Package, version}, "\x00")
	p.mutex.Lock()
	defer p.mutex.Unlock()
	if known, found := p.known[key]; found && (known.err == nil || p.Now().Before(known.until)) {
		return known.chart, known.err
	}
	var chart Chart
	archive, err := p.Downloads.Chart(ctx, repository, update.Package, version)
	if err == nil {
		chart, err = Read(archive)
	}
	if err != nil {
		err = fmt.Errorf("%s %s: %w", update.Package, version, err)
	}
	if ctx.Err() != nil {
		return Chart{}, err
	}
	if p.known == nil || len(p.known) >= maxRemembered || p.bytes+len(chart.Values) > maxCacheBytes {
		p.known, p.bytes = map[string]answer{}, 0
	}
	p.bytes += len(chart.Values)
	p.known[key] = answer{chart: chart, err: err, until: p.Now().Add(failureLifetime)}
	return chart, err
}
