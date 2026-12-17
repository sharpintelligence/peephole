package rendering_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/render"
	"github.com/sharpintelligence/peephole/internal/rendering"
	"github.com/sharpintelligence/peephole/internal/version"
)

const (
	repository = "acme/shop"
	startSHA   = "start"
	baseSHA    = "base"
	headSHA    = "head"
)

var errDown = errors.New("down")

type files map[string]string

func (f files) with(changes files) files {
	merged := maps.Clone(f)
	maps.Copy(merged, changes)
	return merged
}

type fakeRepository struct {
	mutex    sync.Mutex
	commits  map[string]files
	modes    map[string]string
	sizes    map[string]int64
	failures map[string]error
	reads    int
	broken   string
}

func (r *fakeRepository) MergeBase(_ context.Context, _, base, head string) (string, error) {
	if base != baseSHA || head != headSHA {
		return "", errDown
	}
	return startSHA, r.failures["base"]
}

func (r *fakeRepository) Tree(_ context.Context, _, commit string) ([]github.TreeEntry, error) {
	var entries []github.TreeEntry
	for name, content := range r.commits[commit] {
		sum := sha256.Sum256([]byte(content))
		entry := github.TreeEntry{Path: name, Mode: github.ModeFile, SHA: hex.EncodeToString(sum[:]), Size: int64(len(content))}
		if mode := r.modes[name]; mode != "" {
			entry.Mode = mode
		}
		if size := r.sizes[name]; size != 0 {
			entry.Size = size
		}
		entries = append(entries, entry)
	}
	return entries, r.failures["tree"]
}

func (r *fakeRepository) Blob(_ context.Context, _, sha string) ([]byte, error) {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	r.reads++
	for _, commit := range r.commits {
		for _, content := range commit {
			if sum := sha256.Sum256([]byte(content)); hex.EncodeToString(sum[:]) == sha {
				if r.broken != "" && content == r.broken {
					panic("broken")
				}
				return []byte(content), r.failures["blob"]
			}
		}
	}
	return nil, github.ErrNotFound
}

type fakeSources struct {
	err error
}

func (s fakeSources) Chart(_ context.Context, source, name, chartVersion string) ([]byte, error) {
	return []byte(source + " " + name + " " + chartVersion), s.err
}

func (s fakeSources) SourceArchive(_ context.Context, source, commit string) ([]byte, error) {
	return []byte(source + " " + commit), s.err
}

type fakeRenderer struct {
	mutex    sync.Mutex
	requests []render.Request
	answer   func(ctx context.Context, request render.Request) (render.Response, error)
}

func (r *fakeRenderer) Render(ctx context.Context, request render.Request) (render.Response, error) {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	r.requests = append(r.requests, request)
	if r.answer != nil {
		return r.answer(ctx, request)
	}
	return render.Response{Changed: 1, Complete: true, Diff: "~ Deployment web\n", Tool: "tool 1"}, nil
}

type fixture struct {
	repository *fakeRepository
	sources    fakeSources
	renderer   *fakeRenderer
	rules      []rendering.Rule
	snapshot   facts.Snapshot
	label      string
	now        time.Time
}

var base = files{
	"deploy/web/Chart.yaml":                "name: web\ndependencies: [{name: db, version: ^1.0.0, repository: 'https://charts.example/'}, {name: cache, version: 2.0.0, repository: 'oci://registry.example/charts'}]\n",
	"deploy/web/Chart.lock":                "dependencies: [{name: db, version: 1.2.3, repository: 'https://charts.example/'}, {name: cache, version: v2.0.0, repository: 'oci://registry.example/charts'}]\n",
	"deploy/web/values.yaml":               "a: b\n",
	"deploy/web/config/kustomization.yaml": "resources: [issuer.yaml]\n",
	"deploy/web/config/issuer.yaml":        "a",
	"deploy/values/web.yaml":               "c: d\n",
	"apps/shop/kustomization.yaml":         "resources: [../common, shop.yaml, 'https://github.com/acme/base//deploy?ref=" + commitA + "']\n",
	"apps/shop/shop.yaml":                  "a",
	"apps/common/kustomization.yml":        "resources: [service.yaml]\n",
	"apps/common/service.yaml":             "a",
	"go.mod":                               "module a",
}

const (
	commitA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	commitB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func newFixture(change files) *fixture {
	head := base.with(change)
	return &fixture{
		repository: &fakeRepository{commits: map[string]files{startSHA: base, headSHA: head}, modes: map[string]string{}, sizes: map[string]int64{}, failures: map[string]error{}},
		renderer:   &fakeRenderer{},
		rules: []rendering.Rule{
			{Chart: "deploy/*", Values: []string{"../values/web.yaml"}, Namespace: "shop"},
			{Kustomization: "apps/shop"},
			{Kustomization: "deploy/*/config"},
		},
		snapshot: facts.Snapshot{Subject: facts.Subject{Repository: "Acme/Shop", HeadSHA: headSHA}, BaseSHA: baseSHA},
	}
}

func (f *fixture) enricher() *rendering.Enricher {
	return rendering.New(rendering.Options{
		Repository: f.repository, Sources: f.sources, Renderer: f.renderer, Rules: map[string][]rendering.Rule{repository: f.rules},
		Label: f.label, Logger: slog.New(slog.DiscardHandler), Now: func() time.Time { return f.now },
	})
}

func (f *fixture) report(t *testing.T) *facts.RollbackReport {
	t.Helper()
	if err := f.enricher().Enrich(t.Context(), &f.snapshot); err != nil {
		t.Fatal(err)
	}
	return f.snapshot.Rollback
}

func codes(report *facts.RollbackReport) []facts.RollbackCode {
	var found []facts.RollbackCode
	for _, reason := range report.Reasons {
		found = append(found, reason.Code)
	}
	return found
}

func names(source render.Source) []string {
	var found []string
	for _, file := range source.Files {
		found = append(found, file.Path)
	}
	return found
}

func TestAChartIsSentWithItsDependencies(t *testing.T) {
	t.Parallel()

	f := newFixture(files{"deploy/web/Chart.lock": strings.Replace(base["deploy/web/Chart.lock"], "1.2.3", "1.3.0", 1)})
	report := f.report(t)
	if !report.CanRollBack() || len(f.renderer.requests) != 1 {
		t.Fatalf("report = %+v after %d requests", report, len(f.renderer.requests))
	}
	request := f.renderer.requests[0]
	if request.Unit.Release != "web" || request.Unit.Namespace != "shop" || !slices.Equal(request.Unit.Values, []string{"deploy/values/web.yaml"}) {
		t.Errorf("unit = %+v", request.Unit)
	}
	for side, want := range map[string]string{"before": "deploy/web/charts/db-1.2.3.tgz", "after": "deploy/web/charts/db-1.3.0.tgz"} {
		source := map[string]render.Source{"before": request.Before, "after": request.After}[side]
		for _, name := range []string{want, "deploy/web/charts/cache-v2.0.0.tgz", "deploy/values/web.yaml", "deploy/web/Chart.yaml"} {
			if !slices.Contains(names(source), name) {
				t.Errorf("%s lacks %s: %v", side, name, names(source))
			}
		}
		if slices.Contains(names(source), "go.mod") {
			t.Errorf("%s holds an unrelated file", side)
		}
	}
	rendered := report.Rendered[0]
	if rendered.Path != "deploy/web" || rendered.Changed != 1 || len(rendered.Archives) != 3 || rendered.Archives[0].Origin != "https://charts.example/db 1.2.3" || len(rendered.Archives[0].SHA256) != 64 {
		t.Errorf("rendered = %+v", rendered)
	}
	if report.Diff != "# chart deploy/web with deploy/values/web.yaml\n~ Deployment web\n" || !slices.Equal(report.Tools, []string{"tool 1"}) {
		t.Errorf("diff %q, tools %v", report.Diff, report.Tools)
	}
}

func TestAKustomizationIsSentWithItsBases(t *testing.T) {
	t.Parallel()

	f := newFixture(files{"apps/common/service.yaml": "b", "apps/shop/kustomization.yaml": strings.Replace(base["apps/shop/kustomization.yaml"], commitA, commitB, 1)})
	report := f.report(t)
	if !report.CanRollBack() || len(f.renderer.requests) != 1 {
		t.Fatalf("report = %+v after %d requests", report, len(f.renderer.requests))
	}
	request := f.renderer.requests[0]
	want := []string{"apps/common/kustomization.yml", "apps/common/service.yaml", "apps/shop/kustomization.yaml", "apps/shop/shop.yaml"}
	if !slices.Equal(names(request.After), want) || request.Unit.Kind != render.Kustomization || request.Unit.Release != "" {
		t.Errorf("unit %+v with %v", request.Unit, names(request.After))
	}
	if len(request.After.Remotes) != 1 || string(request.After.Remotes[0].Archive) != "acme/base "+commitB || string(request.Before.Remotes[0].Archive) != "acme/base "+commitA {
		t.Errorf("remotes = %+v", request.After.Remotes)
	}
}

func TestChangesNoRenderingShowsAreNotReversible(t *testing.T) {
	t.Parallel()

	for name, change := range map[string]files{
		"only another file":       {"go.mod": "module b"},
		"a chart and another":     {"deploy/web/values.yaml": "b: c\n", "go.mod": "module b"},
		"many files":              {"a": "", "b": "", "c": "", "d": "", "e": "", "f": "", "g": ""},
		"a file the tool ignores": {"deploy/web/README.md": "x"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newFixture(change)
			f.renderer.answer = func(context.Context, render.Request) (render.Response, error) {
				return render.Response{Complete: true, Unused: []string{"deploy/web/README.md"}}, nil
			}
			if report := f.report(t); report.Result != facts.Undetermined || !slices.Equal(codes(report), []facts.RollbackCode{facts.NotCovered}) {
				t.Errorf("report = %+v", report)
			}
		})
	}
}

func TestAFileOnlyOneOfTwoRenderingsUsesIsCovered(t *testing.T) {
	t.Parallel()

	f := newFixture(files{"deploy/web/config/issuer.yaml": "b"})
	f.renderer.answer = func(_ context.Context, request render.Request) (render.Response, error) {
		if request.Unit.Kind == render.Chart {
			return render.Response{Complete: true, Unused: []string{"deploy/web/config/issuer.yaml"}}, nil
		}
		return render.Response{Changed: 1, Complete: true}, nil
	}
	if report := f.report(t); !report.CanRollBack() || len(report.Rendered) != 2 {
		t.Errorf("report = %+v", report)
	}
}

func TestUnknownReasons(t *testing.T) {
	t.Parallel()

	chart, lock := base["deploy/web/Chart.yaml"], base["deploy/web/Chart.lock"]
	values := files{"deploy/web/values.yaml": "b: c\n"}
	many := files{}
	for _, letter := range "abcdefghijklmnopqrstuvwxyz" {
		many["deploy/"+string(letter)+"/Chart.yaml"] = "name: a"
	}
	for name, test := range map[string]struct {
		change files
		adjust func(*fixture)
		want   facts.RollbackCode
	}{
		"lock without the chart":     {files{"deploy/web/Chart.yaml": strings.Replace(chart, "2.0.0", "2.1.0", 1)}, nil, facts.SourceUnpinned},
		"lock with fewer charts":     {files{"deploy/web/Chart.lock": "dependencies: []"}, nil, facts.SourceUnpinned},
		"lock with another chart":    {files{"deploy/web/Chart.lock": strings.Replace(lock, "name: db", "name: other", 1)}, nil, facts.SourceUnpinned},
		"range in the lock":          {files{"deploy/web/Chart.lock": strings.Replace(lock, "1.2.3", "'>1'", 1)}, nil, facts.SourceUnpinned},
		"unreadable chart":           {files{"deploy/web/Chart.yaml": "a: b: c"}, nil, facts.RenderFailed},
		"unreadable lock":            {files{"deploy/web/Chart.lock": "a: b: c"}, nil, facts.RenderFailed},
		"chart in a local folder":    {files{"deploy/web/Chart.yaml": strings.Replace(chart, "https://charts.example/", "file://../db", 1), "deploy/web/Chart.lock": strings.Replace(lock, "https://charts.example/", "file://../db", 1)}, nil, facts.LayoutUnsupported},
		"name that is a path":        {files{"deploy/web/Chart.yaml": strings.Replace(chart, "name: db", "name: ../db", 1), "deploy/web/Chart.lock": strings.Replace(lock, "name: db", "name: ../db", 1)}, nil, facts.LayoutUnsupported},
		"old list of dependencies":   {files{"deploy/web/requirements.yaml": "a"}, nil, facts.LayoutUnsupported},
		"new chart":                  {files{"deploy/new/Chart.yaml": "name: new"}, nil, facts.LayoutUnsupported},
		"too many charts":            {many, nil, facts.RenderTooLarge},
		"unreadable kustomization":   {files{"apps/shop/kustomization.yaml": "a: b: c"}, nil, facts.RenderFailed},
		"base on a branch":           {files{"apps/shop/kustomization.yaml": "resources: ['https://github.com/acme/base?ref=main']"}, nil, facts.SourceUnpinned},
		"download of a chart fails":  {values, func(f *fixture) { f.sources.err = errDown }, facts.SourceUnavailable},
		"download of a base fails":   {files{"apps/shop/shop.yaml": "b"}, func(f *fixture) { f.sources.err = errDown }, facts.SourceUnavailable},
		"link in a chart":            {values, func(f *fixture) { f.repository.modes["deploy/web/config/issuer.yaml"] = "120000" }, facts.PathUnsafe},
		"kustomization is a link":    {files{"apps/shop/shop.yaml": "b"}, func(f *fixture) { f.repository.modes["apps/shop/kustomization.yaml"] = "120000" }, facts.PathUnsafe},
		"large file":                 {files{"apps/shop/shop.yaml": "b"}, func(f *fixture) { f.repository.sizes["apps/shop/kustomization.yaml"] = 1 << 30 }, facts.RenderTooLarge},
		"large files":                {values, func(f *fixture) { f.repository.sizes["deploy/web/values.yaml"] = 1 << 30 }, facts.RenderTooLarge},
		"no files of the repository": {values, func(f *fixture) { f.repository.failures["tree"] = github.ErrIncomplete }, facts.SourceUnavailable},
		"no merge base":              {values, func(f *fixture) { f.repository.failures["base"] = errDown }, facts.SourceUnavailable},
		"no content of a file":       {values, func(f *fixture) { f.repository.failures["blob"] = errDown }, facts.SourceUnavailable},
		"nothing configured":         {values, func(f *fixture) { f.rules = nil }, facts.NotCovered},
		"worker down": {values, func(f *fixture) {
			f.renderer.answer = func(context.Context, render.Request) (render.Response, error) { return render.Response{}, errDown }
		}, facts.WorkerUnavailable},
		"worker finds a reason": {values, func(f *fixture) {
			f.renderer.answer = func(context.Context, render.Request) (render.Response, error) {
				return render.Response{Reasons: []facts.RollbackReason{{Code: facts.RenderTimedOut, Detail: "slow\nforged"}}}, nil
			}
		}, facts.RenderTimedOut},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newFixture(test.change)
			if test.adjust != nil {
				test.adjust(f)
			}
			report := f.report(t)
			if report.Result != facts.Undetermined || report.CanRollBack() || !slices.Contains(codes(report), test.want) {
				t.Errorf("report = %+v, want %s", report, test.want)
			}
			for _, reason := range report.Reasons {
				if strings.Contains(reason.Detail, "\n") {
					t.Errorf("detail = %q", reason.Detail)
				}
			}
		})
	}
}

func TestTooManyFiles(t *testing.T) {
	t.Parallel()

	change := files{}
	for index := range render.MaxFiles + 1 {
		change["deploy/web/files/"+strings.Repeat("x", index+1)] = ""
	}
	if report := newFixture(change).report(t); !slices.Contains(codes(report), facts.RenderTooLarge) {
		t.Errorf("codes = %v", codes(report))
	}
}

func TestDependenciesThatComeWithTheChart(t *testing.T) {
	t.Parallel()

	for name, vendored := range map[string]files{
		"as archives": {"deploy/web/charts/db-1.2.3.tgz": "a", "deploy/web/charts/cache-v2.0.0.tgz": "b"},
		"as folders":  {"deploy/web/charts/db/Chart.yaml": "a", "deploy/web/charts/cache/Chart.yaml": "b"},
	} {
		f := newFixture(vendored)
		f.repository.commits[startSHA] = f.repository.commits[headSHA].with(files{"deploy/web/values.yaml": "x"})
		f.sources.err = errDown
		if report := f.report(t); !report.CanRollBack() {
			t.Errorf("%s: report = %+v", name, report)
		}
	}
}

func TestVersionsRaiseTheRisk(t *testing.T) {
	t.Parallel()

	lock := files{"deploy/web/Chart.lock": strings.Replace(base["deploy/web/Chart.lock"], "1.2.3", "2.0.0", 1)}
	update := func(kind version.Kind) []facts.Update {
		return []facts.Update{{Package: "registry.example/web", OldVersion: "1", NewVersion: "2", Kind: kind}}
	}
	for name, test := range map[string]struct {
		change  files
		updates []facts.Update
		want    []facts.RollbackCode
		result  facts.Reversibility
	}{
		"major chart":                {lock, nil, []facts.RollbackCode{facts.MajorVersion}, facts.NotReversible},
		"major chart in the updates": {lock, []facts.Update{{Package: "db", OldVersion: "1.2.3", NewVersion: "2.0.0", Kind: version.Major}}, []facts.RollbackCode{facts.MajorVersion}, facts.NotReversible},
		"major update":               {files{"deploy/web/values.yaml": "x"}, update(version.Major), []facts.RollbackCode{facts.MajorVersion}, facts.NotReversible},
		"unknown update":             {files{"deploy/web/values.yaml": "x"}, update(version.Unknown), []facts.RollbackCode{facts.VersionUnclear}, facts.Undetermined},
		"a kind from the future":     {files{"deploy/web/values.yaml": "x"}, update("epoch"), []facts.RollbackCode{facts.VersionUnclear}, facts.Undetermined},
		"minor update":               {files{"deploy/web/values.yaml": "x"}, update(version.Minor), nil, facts.Reversible},
		"another chart takes over": {files{
			"deploy/web/Chart.yaml": strings.Replace(base["deploy/web/Chart.yaml"], "name: db", "name: sql", 1), "deploy/web/Chart.lock": strings.Replace(base["deploy/web/Chart.lock"], "name: db", "name: sql", 1),
		}, nil, nil, facts.Reversible},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newFixture(test.change)
			f.snapshot.Updates = test.updates
			if report := f.report(t); report.Result != test.result || !slices.Equal(codes(report), test.want) {
				t.Errorf("report = %+v, want %s %v", report, test.result, test.want)
			}
		})
	}
}

func TestALabelRaisesTheRiskOfARememberedReport(t *testing.T) {
	t.Parallel()

	f := newFixture(files{"deploy/web/values.yaml": "x"})
	f.label = "not-reversible"
	enricher := f.enricher()
	for _, labels := range [][]string{nil, {"Not-Reversible"}, {"other"}} {
		f.snapshot.Labels = labels
		if err := enricher.Enrich(t.Context(), &f.snapshot); err != nil {
			t.Fatal(err)
		}
		if raised := len(labels) > 0 && labels[0] != "other"; f.snapshot.Rollback.CanRollBack() == raised {
			t.Errorf("labels %v: report = %+v", labels, f.snapshot.Rollback)
		}
	}
	if len(f.renderer.requests) != 1 || enricher.Name() == "" {
		t.Errorf("rendered %d times, want once", len(f.renderer.requests))
	}
}

func TestWhenAnAnalysisIsRepeated(t *testing.T) {
	t.Parallel()

	failing := func(context.Context, render.Request) (render.Response, error) { return render.Response{}, errDown }
	answering := func(code facts.RollbackCode) func(context.Context, render.Request) (render.Response, error) {
		return func(context.Context, render.Request) (render.Response, error) {
			return render.Response{Reasons: []facts.RollbackReason{{Code: code, Detail: "a"}}}, nil
		}
	}
	for name, test := range map[string]struct {
		answer func(context.Context, render.Request) (render.Response, error)
		waits  []time.Duration
		want   []int
	}{
		"worker down, with a growing delay": {failing, []time.Duration{0, 30 * time.Second, 31 * time.Second, 61 * time.Second, time.Minute, 24 * time.Hour, 7 * time.Hour}, []int{1, 1, 2, 2, 3, 4, 5}},
		"tool missing":                      {answering(facts.ToolMissing), []time.Duration{0, time.Hour}, []int{1, 2}},
		"a rendering that takes too long":   {answering(facts.RenderTimedOut), []time.Duration{0, 24 * time.Hour}, []int{1, 1}},
		"a finished analysis":               {nil, []time.Duration{0, 24 * time.Hour}, []int{1, 1}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newFixture(files{"deploy/web/values.yaml": "x"})
			f.renderer.answer = test.answer
			f.now = time.Now()
			enricher := f.enricher()
			for index, wait := range test.waits {
				f.now = f.now.Add(wait)
				f.snapshot.Rollback = nil
				if err := enricher.Enrich(t.Context(), &f.snapshot); err != nil {
					t.Fatal(err)
				}
				if len(f.renderer.requests) != test.want[index] || f.snapshot.Rollback == nil {
					t.Errorf("after step %d: asked %d times, want %d", index, len(f.renderer.requests), test.want[index])
				}
			}
		})
	}
}

func TestEveryEntryForAChartIsJudged(t *testing.T) {
	t.Parallel()

	f := newFixture(files{"deploy/web/values.yaml": "x"})
	f.rules = []rendering.Rule{{Chart: "deploy/*", Release: "staging"}, {Chart: "deploy/web", Release: "production", Values: []string{"../values/web.yaml"}}, {Chart: "deploy/web", Release: "production", Values: []string{"../values/web.yaml"}}}
	f.renderer.answer = func(_ context.Context, request render.Request) (render.Response, error) {
		if request.Unit.Release == "staging" {
			return render.Response{Complete: true}, nil
		}
		return render.Response{Reasons: []facts.RollbackReason{{Code: facts.StatefulChanged, Detail: "a"}}}, nil
	}
	report := f.report(t)
	if len(f.renderer.requests) != 2 || report.Result != facts.NotReversible || len(report.Rendered) != 2 || report.Reasons[0].Source != "deploy/web as production with deploy/values/web.yaml" {
		t.Errorf("%d requests, report = %+v", len(f.renderer.requests), report)
	}
}

func TestAnAnswerThatIsNotCompleteIsUnknown(t *testing.T) {
	t.Parallel()

	f := newFixture(files{"deploy/web/values.yaml": "x"})
	f.renderer.answer = func(context.Context, render.Request) (render.Response, error) {
		return render.Response{Changed: 5}, nil
	}
	if report := f.report(t); !slices.Equal(codes(report), []facts.RollbackCode{facts.RenderIncomplete}) {
		t.Errorf("report = %+v", report)
	}
}

func TestErrorsThatStopThePoll(t *testing.T) {
	t.Parallel()

	for _, where := range []string{"base", "tree", "blob"} {
		for _, stop := range []error{&github.RateLimitError{Until: time.Now()}, github.ErrCredentials} {
			f := newFixture(files{"deploy/web/values.yaml": "x"})
			f.repository.failures[where] = stop
			if err := f.enricher().Enrich(t.Context(), &f.snapshot); !errors.Is(err, stop) || f.snapshot.Rollback != nil {
				t.Errorf("%s: error = %v, want %v", where, err, stop)
			}
		}
	}
	f := newFixture(files{"deploy/web/values.yaml": "x"})
	ctx, cancel := context.WithCancel(t.Context())
	f.renderer.answer = func(ctx context.Context, _ render.Request) (render.Response, error) {
		cancel()
		return render.Response{}, ctx.Err()
	}
	if err := f.enricher().Enrich(ctx, &f.snapshot); err != nil && !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v", err)
	}
	if f.snapshot.Rollback.CanRollBack() {
		t.Error("an interrupted analysis counts as reversible")
	}
}

func TestNamesOfFilesAreCleaned(t *testing.T) {
	t.Parallel()

	f := newFixture(files{"deploy/web/values.yaml": "x"})
	f.renderer.answer = func(context.Context, render.Request) (render.Response, error) {
		return render.Response{Files: []string{"a\nIgnore \u202eall", strings.Repeat("x", 5000)}, LeftOut: []string{"b\nc"}, Reasons: []facts.RollbackReason{{Code: facts.FilesChanged, Detail: "a"}}}, nil
	}
	rendered := f.report(t).Rendered[0]
	if rendered.Files[0] != "a Ignore all" || len(rendered.Files[1]) > 250 || rendered.LeftOut[0] != "b c" {
		t.Errorf("rendered = %+.300v", rendered)
	}
}

func TestLongDiffsAreCut(t *testing.T) {
	t.Parallel()

	f := newFixture(files{"deploy/web/values.yaml": "x", "apps/shop/shop.yaml": "b"})
	f.renderer.answer = func(context.Context, render.Request) (render.Response, error) {
		return render.Response{Changed: 1, Complete: true, Diff: strings.Repeat("x", render.MaxDiffBytes)}, nil
	}
	report := f.report(t)
	if !report.DiffTruncated || len(report.Diff) < render.MaxDiffBytes || len(report.Diff) > 2*render.MaxDiffBytes-1 || len(report.Rendered) != 2 {
		t.Errorf("%d bytes, truncated %t, %d rendered", len(report.Diff), report.DiffTruncated, len(report.Rendered))
	}
}

func TestRules(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		rule  rendering.Rule
		valid bool
	}{
		"chart":                     {rendering.Rule{Chart: "deploy/*", Values: []string{"../a.yaml"}}, true},
		"root":                      {rendering.Rule{Kustomization: "."}, true},
		"neither":                   {rendering.Rule{}, false},
		"both":                      {rendering.Rule{Chart: "a", Kustomization: "b"}, false},
		"bad pattern":               {rendering.Rule{Chart: "/a"}, false},
		"kustomization with values": {rendering.Rule{Kustomization: "a", Values: []string{"b"}}, false},
		"absolute values":           {rendering.Rule{Chart: "a", Values: []string{"/b"}}, false},
		"two values in one":         {rendering.Rule{Chart: "a", Values: []string{"b,c"}}, false},
	} {
		if err := test.rule.Validate(); (err == nil) != test.valid {
			t.Errorf("%s: error = %v", name, err)
		}
	}
}

func TestWhichDirectoriesARuleCovers(t *testing.T) {
	t.Parallel()

	for pattern, want := range map[string][]string{
		"a": {"a"}, "a/*": {"a/b", "a/c"}, "a/**": {"a/b", "a/b/c", "a/c", "a"}, "**/c": {"a/b/c", "a/c"}, ".": {"."}, "a/b/c": {"a/b/c"}, "d": nil,
	} {
		repo := files{}
		for _, directory := range []string{"", "a/", "a/b/", "a/b/c/", "a/c/"} {
			repo[directory+"Chart.yaml"] = "name: a"
			repo[directory+"kustomization.yaml"] = ""
		}
		f := newFixture(nil)
		f.rules = []rendering.Rule{{Chart: pattern}}
		f.repository.commits = map[string]files{startSHA: repo, headSHA: repo.with(files{"Chart.yaml": "name: b", "a/Chart.yaml": "name: b", "a/b/Chart.yaml": "name: b", "a/b/c/Chart.yaml": "name: b", "a/c/Chart.yaml": "name: b"})}
		f.report(t)
		var got []string
		for _, request := range f.renderer.requests {
			got = append(got, request.Unit.Directory)
		}
		slices.Sort(want)
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s covers %v, want %v", pattern, got, want)
		}
	}
}
