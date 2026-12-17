package chartimage_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/chartimage"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
)

var errDown = errors.New("down")

type entry struct{ name, text string }

func pack(t *testing.T, entries ...entry) []byte {
	t.Helper()
	var packed bytes.Buffer
	compressed := gzip.NewWriter(&packed)
	archive := tar.NewWriter(compressed)
	for _, file := range entries {
		if err := archive.WriteHeader(&tar.Header{Name: file.name, Typeflag: tar.TypeReg, Size: int64(len(file.text)), Mode: 0o600}); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write([]byte(file.text)); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(archive.Close(), compressed.Close()); err != nil {
		t.Fatal(err)
	}
	return packed.Bytes()
}

func TestRead(t *testing.T) {
	t.Parallel()

	about, values := entry{"web/Chart.yaml", "version: 1.2.3\nappVersion: \"4.5\"\n"}, entry{"web/values.yaml", "a: 1"}
	chart, err := chartimage.Read(pack(t, about, values, entry{"web/charts/db/values.yaml", "b: 1"}, entry{"web/charts/db/Chart.yaml", "version: 9.9.9"}))
	if err != nil || chart.Version != "1.2.3" || chart.AppVersion != "4.5" || string(chart.Values) != "a: 1" {
		t.Errorf("chart = %+v, %v", chart, err)
	}
	whole := pack(t, about, values)
	for name, archive := range map[string][]byte{
		"nothing": nil, "no archive": []byte("x"), "cut": whole[:len(whole)/2], "no version": pack(t, values), "twice": pack(t, about, about), "long version": pack(t, entry{"web/Chart.yaml", "version: 1." + strings.Repeat("1", 127)}), "long appVersion": pack(t, entry{"web/Chart.yaml", "version: 1.0.0\nappVersion: 1." + strings.Repeat("1", 127)}),
		"broken":    pack(t, entry{"web/Chart.yaml", "a: ["}),
		"too large": pack(t, about, entry{"web/other", strings.Repeat("x", 65<<20)}), "large values": pack(t, about, entry{"web/values.yaml", strings.Repeat("x", 513<<10)}),
	} {
		if _, err := chartimage.Read(archive); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	many := []entry{about}
	for index := range 10_001 {
		many = append(many, entry{fmt.Sprintf("web/templates/%d", index), ""})
	}
	if _, err := chartimage.Read(pack(t, many...)); err == nil {
		t.Error("too many files: no error")
	}
}

type downloads struct {
	charts map[string][]byte
	asked  []string
}

func (d *downloads) Chart(_ context.Context, repository, name, version string) ([]byte, error) {
	key := repository + " " + name + " " + version
	d.asked = append(d.asked, key)
	content, found := d.charts[key]
	if !found {
		return nil, errDown
	}
	return content, nil
}

func TestChartsAreDownloadedOnce(t *testing.T) {
	t.Parallel()

	moment := time.Date(2026, time.May, 20, 12, 0, 0, 0, time.UTC)
	source := &downloads{charts: map[string][]byte{"oci://registry.example/charts web 1.0.0": pack(t, entry{"web/Chart.yaml", "version: 1.0.0"})}}
	published := &chartimage.Published{Downloads: source, Now: func() time.Time { return moment }}
	update := facts.Update{Package: "web", Registry: "registry.example/charts"}
	for range 2 {
		if chart, err := published.Chart(t.Context(), update, "1.0.0"); err != nil || chart.Version != "1.0.0" {
			t.Errorf("chart = %+v, %v", chart, err)
		}
		if _, err := published.Chart(t.Context(), update, "2.0.0"); !errors.Is(err, errDown) {
			t.Errorf("error = %v", err)
		}
	}
	if len(source.asked) != 2 {
		t.Errorf("asked %q", source.asked)
	}
	moment = moment.Add(time.Hour)
	_, _ = published.Chart(t.Context(), update, "1.0.0")
	_, _ = published.Chart(t.Context(), update, "2.0.0")
	if len(source.asked) != 3 {
		t.Errorf("after an hour only the failure is asked again: %q", source.asked)
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	for range 2 {
		_, _ = published.Chart(ended, update, "3.0.0")
	}
	if len(source.asked) != 5 {
		t.Errorf("a poll that ends says nothing about the chart: %q", source.asked)
	}
}

func TestTheCacheOfChartsHasALimit(t *testing.T) {
	t.Parallel()

	source := &downloads{charts: map[string][]byte{}}
	for index := range 70 {
		source.charts[fmt.Sprintf("https://charts.example web %d.0.0", index)] = pack(t, entry{"web/Chart.yaml", fmt.Sprintf("version: %d.0.0", index)}, entry{"web/values.yaml", strings.Repeat("# x\n", 125<<10)})
	}
	published := &chartimage.Published{Downloads: source, Now: time.Now}
	for range 2 {
		for index := range 70 {
			if _, err := published.Chart(t.Context(), facts.Update{Package: "web", Registry: "https://charts.example"}, fmt.Sprintf("%d.0.0", index)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if len(source.asked) < 130 {
		t.Errorf("%d downloads: 70 charts of 500 KB were all kept", len(source.asked))
	}
}

type repository struct {
	files   map[string]string
	link    string
	size    int64
	failing string
	trees   int
}

func (r *repository) Tree(_ context.Context, _, commit string) ([]github.TreeEntry, error) {
	r.trees++
	if r.failing == "tree" || commit != "head" {
		return nil, errDown
	}
	var entries []github.TreeEntry
	for path := range r.files {
		mode := github.ModeFile
		if path == r.link {
			mode = "120000"
		}
		entries = append(entries, github.TreeEntry{Path: path, Mode: mode, SHA: path, Size: r.size})
	}
	return entries, nil
}

func (r *repository) Blob(_ context.Context, _, sha string) ([]byte, error) {
	if r.failing == "blob" {
		return nil, errDown
	}
	return []byte(r.files[sha]), nil
}

type charts map[string]chartimage.Chart

func (c charts) Chart(_ context.Context, _ facts.Update, version string) (chartimage.Chart, error) {
	found, known := c[version]
	if !known {
		return chartimage.Chart{}, errDown
	}
	return found, nil
}

func TestValuesBesideAChartAreCompared(t *testing.T) {
	t.Parallel()

	const own, stale = "image: {repository: a/b, tag: \"\"}", "image: {repository: a/b, tag: 1.0.0}"
	known := charts{"1.0.0": chart("1.0.0", "1.0.0", own), "1.1.0": chart("1.1.0", "1.1.0", own)}
	helm := facts.Update{Datasource: facts.Helm, Package: "web", Registry: "https://charts.example", OldVersion: "1.0.0", NewVersion: "1.1.0", Files: []string{"deploy/Chart.yaml"}}
	files := map[string]string{"deploy/values.yaml": stale, "deploy/b.yml": stale, "deploy/notes.md": stale, "deploy/link.yaml": stale, "deploy/sub/values.yaml": stale, "values.yaml": stale}
	enrich := func(source *repository, update facts.Update) (facts.Update, error) {
		snapshot := facts.Snapshot{Subject: facts.Subject{HeadSHA: "head"}, Updates: []facts.Update{update}}
		err := (&chartimage.Enricher{Files: source, Charts: known, Logger: slog.New(slog.DiscardHandler)}).Enrich(t.Context(), &snapshot)
		return snapshot.Updates[0], err
	}
	found, err := enrich(&repository{files: files, link: "deploy/link.yaml"}, helm)
	want := []facts.StaleImage{{Path: "deploy/b.yml", Line: 1, Tag: "1.0.0", Of: facts.DefaultAppVersion, Old: "1.0.0", New: "1.1.0"}, {Path: "deploy/values.yaml", Line: 1, Tag: "1.0.0", Of: facts.DefaultAppVersion, Old: "1.0.0", New: "1.1.0"}}
	if err != nil || fmt.Sprint(found.StaleImages) != fmt.Sprint(want) || len(found.NotCompared) != 0 {
		t.Errorf("found %+v, %v", found, err)
	}
	for name, test := range map[string]struct {
		change func(*facts.Update)
		why    string
	}{
		"no repository":   {func(u *facts.Update) { u.Registry = "" }, "where the chart comes from"},
		"old one missing": {func(u *facts.Update) { u.OldVersion = "0.9.0" }, "could not be read"},
		"new one missing": {func(u *facts.Update) { u.NewVersion = "1.2.0" }, "could not be read"},
		"an image":        {func(u *facts.Update) { u.Datasource = facts.Container }, ""},
	} {
		update, source := helm, &repository{files: files}
		test.change(&update)
		if found, err := enrich(source, update); err != nil || len(found.StaleImages) != 0 || !strings.Contains(strings.Join(found.NotCompared, ""), test.why) || (test.why == "") != (len(found.NotCompared) == 0) || source.trees != 0 {
			t.Errorf("%s: %+v, %v", name, found, err)
		}
	}
	many, large := map[string]string{}, map[string]string{}
	for index := range 201 {
		many[fmt.Sprintf("deploy/%d.yaml", index)] = "a: 1"
	}
	for index := range 20 {
		large[fmt.Sprintf("deploy/%d.yaml", index)] = "# " + strings.Repeat("x", 500<<10)
	}
	for want, source := range map[string]*repository{"more than 200 YAML files": {files: many}, "too large together": {files: large}, "cannot be used: it is too large": {files: files, size: 600 << 10, link: "deploy/b.yml"}} {
		if found, err := enrich(source, helm); err != nil || len(found.StaleImages) != 0 || !strings.Contains(strings.Join(found.NotCompared, ""), want) {
			t.Errorf("%s: %+v, %v", want, found, err)
		}
	}
	for _, failing := range []string{"tree", "blob"} {
		if _, err := enrich(&repository{files: files, failing: failing}, helm); !errors.Is(err, errDown) {
			t.Errorf("%s: error = %v", failing, err)
		}
	}
	if (&chartimage.Enricher{}).Name() == "" {
		t.Error("no name")
	}
}
