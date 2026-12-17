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
	failureLifetime = time.Hour

	noRepository = "the change does not say where the chart comes from"
	notRead      = "the chart could not be read"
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

// Enrich sets StaleImages of every updated chart, or DefaultsUnknown if its
// defaults are not known.
func (e *Enricher) Enrich(ctx context.Context, snapshot *facts.Snapshot) error {
	var tree []github.TreeEntry
	for index := range snapshot.Updates {
		update := &snapshot.Updates[index]
		if update.Datasource != facts.Helm {
			continue
		}
		old, next, why := e.defaults(ctx, *update)
		if update.DefaultsUnknown = why; why != "" {
			continue
		}
		if tree == nil {
			var err error
			if tree, err = e.Files.Tree(ctx, snapshot.Subject.Repository, snapshot.Subject.HeadSHA); err != nil {
				return err
			}
		}
		for _, entry := range tree {
			if !entry.Regular() || !Beside(entry.Path, update.Files) {
				continue
			}
			content, err := e.Files.Blob(ctx, snapshot.Subject.Repository, entry.SHA)
			if err != nil {
				return err
			}
			for _, left := range LeftBehind(old, next, content) {
				update.StaleImages = append(update.StaleImages, facts.StaleImage{Path: entry.Path, Line: left.Line, Tag: left.Tag, Default: left.New})
			}
		}
		slices.SortStableFunc(update.StaleImages, func(first, second facts.StaleImage) int { return strings.Compare(first.Path, second.Path) })
	}
	return nil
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
	if p.known == nil || len(p.known) >= maxRemembered {
		p.known = map[string]answer{}
	}
	p.known[key] = answer{chart: chart, err: err, until: p.Now().Add(failureLifetime)}
	return chart, err
}
