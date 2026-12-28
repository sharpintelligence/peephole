package pypi_test

import (
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/pypi"
	"github.com/sharpintelligence/peephole/internal/pypi/pypitest"
)

var asked = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

func vulnerable(ids ...string) pypitest.Release {
	var release pypitest.Release
	for _, id := range ids {
		release.Vulnerabilities = append(release.Vulnerabilities, pypitest.Vulnerability{ID: id})
	}
	return release
}

func names(advisories []facts.Advisory) string {
	for _, advisory := range advisories {
		if advisory.Severity != facts.Unrated || advisory.Fix != facts.FixUnknown || advisory.Package != packageName {
			return "an advisory that claims more than its name"
		}
	}
	return identifiers(advisories)
}

func TestEnricherComparesTheKnownVulnerabilities(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name                         string
		prepare                      func(*pypitest.Index)
		introduced, unchanged, fixed string
		unscanned                    string
		final, failed                bool
	}{
		{name: "none on either side", prepare: func(*pypitest.Index) {}},
		{name: "one of each", prepare: func(i *pypitest.Index) {
			i.Publish(packageName, "3.4.0", vulnerable("PYSEC-1", "PYSEC-2"))
			i.Publish(packageName, "3.4.1", vulnerable("PYSEC-2", "PYSEC-3"))
		}, introduced: "PYSEC-3", unchanged: "PYSEC-2", fixed: "PYSEC-1"},
		{name: "a withdrawn one is not new", prepare: func(i *pypitest.Index) {
			i.Publish(packageName, "3.4.1", pypitest.Release{Vulnerabilities: []pypitest.Vulnerability{{ID: "PYSEC-3", Withdrawn: "2026-05-01T00:00:00Z"}}})
		}},
		{name: "the new version has no list", prepare: func(i *pypitest.Index) { i.Publish(packageName, "3.4.1", pypitest.Release{Unlisted: true}) }, unscanned: "gave no list of known vulnerabilities"},
		{name: "the old version has an unreadable list", prepare: func(i *pypitest.Index) { i.Publish(packageName, "3.4.0", vulnerable("a b")) }, unscanned: "without a readable name"},
		{name: "the old version is gone", prepare: func(i *pypitest.Index) { i.Answer("/pypi/acme-example-glob/3.4.0/json", http.StatusNotFound, "") }, unscanned: "does not have version 3.4.0", final: true},
		{name: "the new version is written another way", prepare: func(i *pypitest.Index) { i.Publish(packageName, "3.4.1", pypitest.Release{NamedAs: "3.4.1.0"}) }, unscanned: "does not have version 3.4.1", final: true},
		{name: "pypi.org is down", prepare: func(i *pypitest.Index) { i.Answer(releasePath, http.StatusBadGateway, "") }, unscanned: "pypi.org did not answer", failed: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			index := pypitest.New(t)
			index.Publish(packageName, "3.4.0", pypitest.Release{})
			index.Publish(packageName, "3.4.1", pypitest.Release{})
			test.prepare(index)
			image := facts.Update{Datasource: facts.Container, Package: "registry.example/web", NewVersion: "1"}
			moved := facts.Update{Datasource: facts.PyPI, Package: packageName, OldVersion: "3.4.0", NewVersion: "3.4.1", NewDigest: "sha256:abc"}
			snapshot := facts.Snapshot{Updates: []facts.Update{image, moved}}
			enricher := &pypi.Enricher{Client: pypi.NewClient(index.Client()), Now: func() time.Time { return asked }}
			if err := enricher.Enrich(t.Context(), &snapshot); (err != nil) != test.failed {
				t.Fatalf("err = %v", err)
			}
			if len(snapshot.Advisories.Updates) != 1 {
				t.Fatalf("entries = %+v", snapshot.Advisories.Updates)
			}
			entry, found := snapshot.Advisories.For(moved)
			if !found || !strings.Contains(entry.Unscanned, test.unscanned) || (test.unscanned == "") != (entry.Unscanned == "") || entry.Final != test.final {
				t.Fatalf("entry = %+v, %v", entry, found)
			}
			if got := [3]string{names(entry.Introduced), names(entry.Unchanged), names(entry.Fixed)}; got != [3]string{test.introduced, test.unchanged, test.fixed} {
				t.Errorf("introduced, unchanged, fixed = %q", got)
			}
			if scanned := test.unscanned == ""; scanned != entry.DataFrom.Equal(asked) || scanned != entry.ScannedAt.Equal(asked) || scanned != (entry.Scanner == "pypi.org") {
				t.Errorf("entry = %+v", entry)
			}
		})
	}
}

// TestMalwareOfRecordedAnswers reads answers that pypi.org gave on 2026-12-25,
// cut down, about versions it still served. The last two versions are in the
// same entry about malware.
func TestMalwareOfRecordedAnswers(t *testing.T) {
	t.Parallel()

	const malware = "MAL-2026-4768"
	for _, test := range []struct {
		name, from, to    string
		introduced, fixed string
	}{
		{name: "the new version is malware", from: "0.0.5", to: "0.0.6", introduced: malware},
		{name: "both versions are malware", from: "0.0.6", to: "0.0.11", introduced: malware},
		{name: "only the old version is malware", from: "0.0.6", to: "0.0.5", fixed: malware},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			index := pypitest.New(t)
			client := pypi.NewClient(index.Client())
			for _, version := range []string{test.from, test.to} {
				recorded, err := os.ReadFile(filepath.Clean(filepath.Join("testdata", "sklern-"+version+".json")))
				if err != nil {
					t.Fatal(err)
				}
				index.Answer("/pypi/sklern/"+version+"/json", http.StatusOK, string(recorded))
				if release, err := client.Release(t.Context(), "sklern", version); err != nil || len(release.Files) != 2 || release.Yanked {
					t.Fatalf("%s is not served: %+v, %v", version, release, err)
				}
			}
			moved := facts.Update{Datasource: facts.PyPI, Package: "sklern", OldVersion: test.from, NewVersion: test.to}
			snapshot := facts.Snapshot{Updates: []facts.Update{moved}}
			enricher := &pypi.Enricher{Client: client, Now: func() time.Time { return asked }}
			if err := enricher.Enrich(t.Context(), &snapshot); err != nil {
				t.Fatal(err)
			}
			entry, _ := snapshot.Advisories.For(moved)
			if got := [3]string{identifiers(entry.Introduced), identifiers(entry.Unchanged), identifiers(entry.Fixed)}; got != [3]string{test.introduced, "", test.fixed} {
				t.Errorf("introduced, unchanged, fixed = %q", got)
			}
		})
	}
}

func identifiers(advisories []facts.Advisory) string {
	var found []string
	for _, advisory := range advisories {
		found = append(found, advisory.ID)
	}
	return strings.Join(found, " ")
}

func TestEnricherLeavesOtherUpdatesAlone(t *testing.T) {
	t.Parallel()

	index := pypitest.New(t)
	enricher := &pypi.Enricher{Client: pypi.NewClient(index.Client()), Now: func() time.Time { return asked }}
	snapshot := facts.Snapshot{Updates: []facts.Update{{Datasource: facts.Go, Package: "example.com/web", NewVersion: "v1.0.0"}}}
	if err := enricher.Enrich(t.Context(), &snapshot); err != nil || snapshot.Advisories != nil || len(index.Requests()) != 0 {
		t.Errorf("advisories = %+v, %v", snapshot.Advisories, err)
	}
	if !strings.Contains(enricher.Name(), "pypi.org") {
		t.Errorf("name = %s", enricher.Name())
	}
}

func TestAListThatCannotBeUsedIsAFailedStep(t *testing.T) {
	t.Parallel()

	index := pypitest.New(t)
	index.Publish("acme-example-brace", "1.0.0", pypitest.Release{})
	index.Publish("acme-example-brace", "1.0.1", pypitest.Release{Unlisted: true})
	snapshot := facts.Snapshot{Updates: []facts.Update{
		{Datasource: facts.PyPI, Package: "acme-example-brace", OldVersion: "1.0.0", NewVersion: "1.0.1"},
		{Datasource: facts.PyPI, Package: "acme-example-brace", OldVersion: "1.0.0", NewVersion: "1.0.2"},
	}}
	enricher := &pypi.Enricher{Client: pypi.NewClient(index.Client()), Now: func() time.Time { return asked }}
	if err := enricher.Enrich(t.Context(), &snapshot); err != nil {
		t.Fatal(err)
	}
	want := []facts.FailedStep{{Step: "known vulnerabilities of acme-example-brace", Cause: "pypi.org gave no list of known vulnerabilities"}}
	if !slices.Equal(snapshot.FailedSteps, want) {
		t.Errorf("failed steps = %+v, want %+v", snapshot.FailedSteps, want)
	}
}

func TestEnricherGoesOnAfterAFailure(t *testing.T) {
	t.Parallel()

	index := pypitest.New(t)
	for _, name := range []string{"acme-example-brace", "acme-example-match"} {
		index.Publish(name, "1.0.0", pypitest.Release{})
		index.Publish(name, "1.0.1", pypitest.Release{})
	}
	index.Answer("/pypi/acme-example-brace/1.0.0/json", http.StatusInternalServerError, "")
	snapshot := facts.Snapshot{Updates: []facts.Update{
		{Datasource: facts.PyPI, Package: "acme-example-brace", OldVersion: "1.0.0", NewVersion: "1.0.1"},
		{Datasource: facts.PyPI, Package: "acme-example-match", OldVersion: "1.0.0", NewVersion: "1.0.1"},
	}}
	enricher := &pypi.Enricher{Client: pypi.NewClient(index.Client()), Now: func() time.Time { return asked }}
	if err := enricher.Enrich(t.Context(), &snapshot); err == nil || !strings.Contains(err.Error(), "500") {
		t.Errorf("err = %v", err)
	}
	if entries := snapshot.Advisories.Updates; len(entries) != 2 || entries[0].Unscanned == "" || entries[1].Unscanned != "" {
		t.Errorf("entries = %+v", snapshot.Advisories.Updates)
	}
}
