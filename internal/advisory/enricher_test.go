package advisory_test

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/advisory"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
)

type source struct {
	scan advisory.Scan
	err  error
}

func (s source) Scan(context.Context, facts.Update) (advisory.Scan, error) { return s.scan, s.err }

func TestEnricherCoversEveryUpdate(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 5, 20, 12, 0, 0, 0, time.UTC)
	image := facts.Update{Datasource: facts.Container, Package: "web", NewVersion: "1.1"}
	scanned := advisory.Scan{NotOffered: []string{"linux/arm64"}, Scanner: "test", ScannedAt: now, DataFrom: now, Images: []advisory.Image{{
		Old: advisory.Contents{Packages: packages("npm:a|1", "npm:b|"), Findings: []advisory.Finding{finding("npm:a", facts.High, "CVE-1")}},
		New: advisory.Contents{Packages: packages("npm:b|")}, Programs: &advisory.Programs{},
	}}}
	for name, test := range map[string]struct {
		update facts.Update
		source source
		want   string
		failed bool
	}{
		"image":              {image, source{scan: scanned}, "", false},
		"not an image":       {facts.Update{Datasource: facts.Unrecognised, Package: "a"}, source{scan: scanned}, "only container images are scanned", false},
		"no result yet":      {image, source{err: &advisory.UnscannedError{Reason: "not finished"}}, "not finished", true},
		"never possible":     {image, source{err: &advisory.UnscannedError{Reason: "no package", Final: true}}, "no package", false},
		"database not there": {image, source{err: errors.New("password is hunter2")}, "the result of the image scan could not be read", true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			enricher := &advisory.Enricher{Images: test.source, Logger: slog.New(slog.DiscardHandler)}
			snapshot := facts.Snapshot{Updates: []facts.Update{test.update}}
			if err := enricher.Enrich(t.Context(), &snapshot); err != nil || enricher.Name() == "" {
				t.Fatal(err)
			}
			entry, found := snapshot.Advisories.For(test.update)
			if !found || entry.Unscanned != test.want || (entry.Scanner == "") != (test.want != "") {
				t.Errorf("entry = %+v", entry)
			}
			var failed []facts.FailedStep
			if test.failed {
				failed = []facts.FailedStep{{Step: "image scan of web 1.1", Cause: test.want}}
			}
			if !slices.Equal(snapshot.FailedSteps, failed) {
				t.Errorf("failed steps = %+v, want %+v", snapshot.FailedSteps, failed)
			}
			if test.want == "" && (len(entry.Fixed) != 1 || len(entry.Lost) != 1 || len(entry.NotJudged) != 2 || !entry.DataFrom.Equal(now)) {
				t.Errorf("entry = %+v", entry)
			}
		})
	}
}

func TestEnricherJudgesOnlyNewContentUnderTheSameTagAsARebuild(t *testing.T) {
	t.Parallel()

	enricher := &advisory.Enricher{Images: source{scan: advisory.Scan{Images: []advisory.Image{rebuilt()}}}, Logger: slog.New(slog.DiscardHandler)}
	same := facts.Update{Datasource: facts.Container, Package: "debian", OldVersion: "trixie", NewVersion: "trixie"}
	higher := facts.Update{Datasource: facts.Container, Package: "debian", OldVersion: "13.7", NewVersion: "13.8"}
	unpinned := facts.Update{Datasource: facts.Container, Package: "debian"}
	snapshot := facts.Snapshot{Updates: []facts.Update{same, higher, unpinned}}
	if err := enricher.Enrich(t.Context(), &snapshot); err != nil {
		t.Fatal(err)
	}
	if entry, _ := snapshot.Advisories.For(same); !entry.Rebuild.Explained() {
		t.Errorf("rebuild = %+v", entry.Rebuild)
	}
	for _, update := range []facts.Update{higher, unpinned} {
		if entry, found := snapshot.Advisories.For(update); !found || entry.Rebuild != nil || entry.Rebuild.Explained() {
			t.Errorf("%+v: rebuild = %+v", update, entry.Rebuild)
		}
	}
}

func TestEnricherKeepsWhatOthersFound(t *testing.T) {
	t.Parallel()

	module := facts.Update{Datasource: facts.Go, Package: "example.com/web", NewVersion: "v1.1.0"}
	image := facts.Update{Datasource: facts.Container, Package: "web", NewVersion: "1.1"}
	snapshot := facts.Snapshot{
		Updates:    []facts.Update{image, module},
		Advisories: &facts.AdvisoryReport{Updates: []facts.UpdateAdvisories{{Update: module.Key(), Scanner: "another"}}},
	}
	enricher := &advisory.Enricher{Images: source{scan: advisory.Scan{Scanner: "test"}}, Logger: slog.New(slog.DiscardHandler)}
	if err := enricher.Enrich(t.Context(), &snapshot); err != nil {
		t.Fatal(err)
	}
	for scanner, update := range map[string]facts.Update{"another": module, "test": image} {
		if entry, _ := snapshot.Advisories.For(update); entry.Scanner != scanner {
			t.Errorf("%s: entry = %+v", update.Package, entry)
		}
	}
}

func TestEnricherStopsWithItsContext(t *testing.T) {
	t.Parallel()

	ctx, stop := context.WithCancel(t.Context())
	stop()
	snapshot := facts.Snapshot{Updates: []facts.Update{{Datasource: facts.Container}}}
	if err := (&advisory.Enricher{Images: source{err: context.Canceled}}).Enrich(ctx, &snapshot); err == nil || snapshot.Advisories != nil {
		t.Errorf("error = %v, report = %v", err, snapshot.Advisories)
	}
}

type files struct {
	content map[string]string
	reads   int
	err     error
}

func (f *files) Tree(_ context.Context, repository, commit string) ([]github.TreeEntry, error) {
	if f.err != nil {
		return nil, f.err
	}
	entries := []github.TreeEntry{{Path: "link.yaml", Mode: "120000", SHA: "link"}}
	for path := range f.content {
		entries = append(entries, github.TreeEntry{Path: path, Mode: github.ModeFile, SHA: repository + " " + commit + " " + path})
	}
	return entries, nil
}

func (f *files) Blob(_ context.Context, _, object string) ([]byte, error) {
	f.reads++
	content, found := f.content[strings.TrimPrefix(object, "acme/shop head ")]
	if !found {
		return nil, errors.New("not readable")
	}
	return []byte(content), nil
}

func TestEnricherFindsWhatStillUsesAProgram(t *testing.T) {
	t.Parallel()

	const probe = "apiVersion: v1\nkind: Pod\ncontainers:\n  - image: web:1.1\n    livenessProbe: {exec: {command: [curl, -f, http://localhost]}}\n"
	scan := func(programs *advisory.Programs) source {
		return source{scan: advisory.Scan{Images: []advisory.Image{{Platform: "linux/amd64", Programs: programs}, {Platform: "linux/arm64"}}}}
	}
	gone := &advisory.Programs{Gone: []string{"/usr/bin/curl", "curl"}}
	for name, test := range map[string]struct {
		source            source
		path, content     string
		broken, notJudged string
		reads             int
	}{
		"probe":              {scan(gone), "a.yaml", probe, "does not have curl any more, which a.yaml names in livenessProbe", "which programs are gone", 1},
		"not used":           {scan(gone), "a.yaml", "apiVersion: v1\nkind: Pod\ncontainers: [{image: web, command: [server]}]", "", "which programs are gone", 1},
		"usage unknown":      {scan(gone), "a.yaml", "newTag: 1.1", "", "a.yaml does not show how the image is started", 1},
		"installed again":    {scan(gone), "Dockerfile", "FROM web\nRUN apk add curl\nCMD curl x", "", "whether Dockerfile installs curl", 1},
		"nothing is gone":    {scan(&advisory.Programs{}), "a.yaml", probe, "", "which programs are gone", 0},
		"files not listed":   {scan(nil), "a.yaml", probe, "", "which programs are gone", 0},
		"its own entrypoint": {scan(&advisory.Programs{MissingAtStart: "/app"}), "a.yaml", probe, "the new image for linux/amd64 does not have /app", "which programs are gone", 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			repository := &files{content: map[string]string{test.path: test.content}}
			enricher := &advisory.Enricher{Images: test.source, Files: repository, Logger: slog.New(slog.DiscardHandler)}
			update := facts.Update{Datasource: facts.Container, Package: "docker.io/library/web", Files: []string{test.path}}
			snapshot := facts.Snapshot{Subject: facts.Subject{Repository: "acme/shop", HeadSHA: "head"}, Updates: []facts.Update{update}}
			for range 2 {
				if err := enricher.Enrich(t.Context(), &snapshot); err != nil {
					t.Fatal(err)
				}
			}
			entry := snapshot.Advisories.Updates[0]
			if broken := strings.Join(entry.Broken, "; "); (broken == "") != (test.broken == "") || !strings.Contains(broken, test.broken) {
				t.Errorf("broken = %q, want %q", broken, test.broken)
			}
			if notJudged := strings.Join(entry.NotJudged, "; "); !strings.Contains(notJudged, test.notJudged) {
				t.Errorf("not judged = %q, want %q", notJudged, test.notJudged)
			}
			if repository.reads != test.reads {
				t.Errorf("%d reads, want %d", repository.reads, test.reads)
			}
		})
	}
	for name, unreadable := range map[string]struct {
		files *files
		path  string
	}{
		"no tree": {&files{err: errors.New("down")}, "a.yaml"}, "no such file": {&files{}, "a.yaml"}, "a link": {&files{}, "link.yaml"},
		"no content": {&files{content: map[string]string{"a.yaml": probe}}, "a.yaml"},
	} {
		enricher := &advisory.Enricher{Images: scan(gone), Files: unreadable.files}
		snapshot := facts.Snapshot{Subject: facts.Subject{Repository: "another"}, Updates: []facts.Update{{Datasource: facts.Container, Files: []string{unreadable.path}}}}
		if err := enricher.Enrich(t.Context(), &snapshot); err == nil || snapshot.Advisories != nil {
			t.Errorf("%s: error = %v", name, err)
		}
	}
}
