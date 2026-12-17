package govulndb_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/govulndb"
)

const web = "example.com/web"

var now = time.Date(2026, 5, 20, 12, 0, 0, 0, time.UTC)

func affecting(events string) string {
	return fmt.Sprintf(`{"id": "GO-1", "affected": [{"package": {"name": "example.com/other"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}, {"package": {"name": %q}, "ranges": [{"type": "SEMVER", "events": [%s] }]}]}`, web, events)
}

func newDatabase(t *testing.T, answers map[string]string) (*govulndb.Enricher, *[]string) {
	t.Helper()
	var asked []string
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		asked = append(asked, request.URL.Path)
		answer, found := answers[request.URL.Path]
		if !found {
			writer.WriteHeader(http.StatusNotFound)
		}
		_, _ = fmt.Fprint(writer, answer)
	}))
	t.Cleanup(server.Close)
	return &govulndb.Enricher{HTTP: server.Client(), Database: server.URL, Now: func() time.Time { return now }}, &asked
}

func moving(module, from, to string) facts.Update {
	return facts.Update{Datasource: facts.Go, Package: module, OldVersion: from, NewVersion: to}
}

func identifiers(advisories []facts.Advisory) []string {
	var found []string
	for _, advisory := range advisories {
		found = append(found, advisory.ID)
	}
	return found
}

func TestEnrich(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		entry      string
		from, to   string
		introduced bool
		fixed      bool
	}{
		{"introduced", affecting(`{"introduced": "1.3.0"}`), "v1.2.3", "v1.3.0", true, false},
		{"fixed", affecting(`{"introduced": "0"}, {"fixed": "1.3.0"}`), "v1.2.3", "v1.3.0", false, true},
		{"in both", affecting(`{"introduced": "0"}`), "v1.2.3", "v1.3.0", false, false},
		{"in neither", affecting(`{"introduced": "1.0.0"}, {"fixed": "1.1.0"}, {"introduced": "2.0.0"}`), "v1.2.3", "v1.3.0", false, false},
		{"comes back", affecting(`{"introduced": "0"}, {"fixed": "1.1.0"}, {"introduced": "1.3.0"}, {"fixed": "1.4.0"}`), "v1.2.3", "v1.3.0", true, false},
		{"last affected version", affecting(`{"introduced": "1.3.0"}, {"last_affected": "1.3.0"}`), "v1.2.3", "v1.3.0", true, false},
		{"after the last affected version", affecting(`{"introduced": "0"}, {"last_affected": "1.2.3"}`), "v1.2.3", "v1.3.0", false, true},
		{"new module", affecting(`{"introduced": "0"}`), "", "v1.3.0", true, false},
		{"withdrawn", strings.Replace(affecting(`{"introduced": "1.3.0"}`), "{", `{"withdrawn": "2026-01-01T00:00:00Z", `, 1), "v1.2.3", "v1.3.0", false, false},
		{"no versions given", `{"id": "GO-1", "affected": [{"package": {"name": "example.com/web"}}]}`, "", "v1.3.0", true, false},
		{"another kind of range", `{"id": "GO-1", "affected": [{"package": {"name": "example.com/web"}, "ranges": [{"type": "GIT"}]}]}`, "", "v1.3.0", true, false},
		{"commit before the fix", affecting(`{"introduced": "0"}, {"fixed": "0.0.0-20260115000000-cccccccccccc"}`), "v0.0.0-20260101000000-aaaaaaaaaaaa", "v0.0.0-20260201000000-bbbbbbbbbbbb", false, true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			database, asked := newDatabase(t, map[string]string{
				"/index/modules.json": `[{"path": "example.com/web", "vulns": [{"id": "GO-1"}, {"id": "GO-1"}]}, {"path": "example.com/unrelated", "vulns": [{"id": "GO-2"}]}]`,
				"/ID/GO-1.json":       test.entry,
			})
			snapshot := facts.Snapshot{Updates: []facts.Update{moving(web, test.from, test.to), moving("example.com/secret", "v1.0.0", "v1.1.0")}}
			if err := database.Enrich(t.Context(), &snapshot); err != nil {
				t.Fatal(err)
			}
			want := func(expected bool) []string {
				if expected {
					return []string{"GO-1"}
				}
				return nil
			}
			if len(snapshot.Advisories.Updates) != len(snapshot.Updates) {
				t.Fatalf("report = %+v", snapshot.Advisories)
			}
			report, found := snapshot.Advisories.For(snapshot.Updates[0])
			if !found || !slices.Equal(identifiers(report.Introduced), want(test.introduced)) || !slices.Equal(identifiers(report.Fixed), want(test.fixed)) || !report.DataFrom.Equal(now) || report.Scanner == "" {
				t.Errorf("report = %+v", report)
			}
			for _, advisory := range report.Introduced {
				if advisory.Severity != facts.Unrated || advisory.URL != "https://pkg.go.dev/vuln/GO-1" || advisory.Package != web {
					t.Errorf("advisory = %+v", advisory)
				}
			}
			if !slices.Equal(*asked, []string{"/index/modules.json", "/ID/GO-1.json"}) {
				t.Errorf("the database was asked %q", *asked)
			}
		})
	}
}

func TestWhatTheSuccessorFixes(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		events    string
		successor string
		want      []string
	}{
		"fixed in it":         {`{"introduced": "0"}, {"fixed": "1.3.1"}`, "v1.3.1", []string{"GO-1"}},
		"not fixed in it":     {`{"introduced": "0"}, {"fixed": "1.3.2"}`, "v1.3.1", nil},
		"fixed by the update": {`{"introduced": "0"}, {"fixed": "1.3.0"}`, "v1.3.1", nil},
		"no successor":        {`{"introduced": "0"}, {"fixed": "1.3.1"}`, "", nil},
	} {
		database, _ := newDatabase(t, map[string]string{"/index/modules.json": `[{"path": "example.com/web", "vulns": [{"id": "GO-1"}]}]`, "/ID/GO-1.json": affecting(test.events)})
		update := moving(web, "v1.2.3", "v1.3.0")
		update.Release.SupersededBy = test.successor
		snapshot := facts.Snapshot{Updates: []facts.Update{update}}
		if err := database.Enrich(t.Context(), &snapshot); err != nil {
			t.Fatal(err)
		}
		if got := identifiers(snapshot.Advisories.Updates[0].FixedNext); !slices.Equal(got, test.want) {
			t.Errorf("%s: %v, want %v", name, got, test.want)
		}
	}
}

func TestOtherUpdatesAreLeftAlone(t *testing.T) {
	t.Parallel()

	image := facts.Update{Datasource: facts.Container, Package: "web"}
	database, asked := newDatabase(t, map[string]string{"/index/modules.json": `[{"path": "example.com/web"}]`})
	snapshot := facts.Snapshot{Updates: []facts.Update{image}}
	if err := database.Enrich(t.Context(), &snapshot); err != nil || snapshot.Advisories != nil || len(*asked) > 0 {
		t.Errorf("report %v, error %v, asked %q", snapshot.Advisories, err, *asked)
	}
	snapshot.Updates = append(snapshot.Updates, moving(web, "v1.0.0", "v1.1.0"))
	snapshot.Advisories = &facts.AdvisoryReport{Updates: []facts.UpdateAdvisories{{Update: facts.Update{Package: "other"}.Key()}}}
	if err := database.Enrich(t.Context(), &snapshot); err != nil {
		t.Fatal(err)
	}
	if _, found := snapshot.Advisories.For(image); found || len(snapshot.Advisories.Updates) != 2 {
		t.Errorf("report = %+v", snapshot.Advisories)
	}
}

func TestFailuresLeaveTheModulesUnscanned(t *testing.T) {
	t.Parallel()

	const index = `[{"path": "example.com/web", "vulns": [{"id": "GO-1"}]}]`
	for name, answers := range map[string]map[string]string{
		"no index":        nil,
		"empty index":     {"/index/modules.json": "[]"},
		"malformed index": {"/index/modules.json": "nonsense"},
		"no entry":        {"/index/modules.json": index},
		"another entry":   {"/index/modules.json": index, "/ID/GO-1.json": `{"id": "GO-2"}`},
	} {
		database, _ := newDatabase(t, answers)
		snapshot := facts.Snapshot{Updates: []facts.Update{moving(web, "v1.0.0", "v1.1.0")}}
		err := database.Enrich(t.Context(), &snapshot)
		if entry, found := snapshot.Advisories.For(snapshot.Updates[0]); err == nil || !found || entry.Unscanned == "" || entry.Final {
			t.Errorf("%s: entry %+v, error %v", name, entry, err)
		}
	}
	for _, address := range []string{"http://127.0.0.1:1", "http://[::1"} {
		database := &govulndb.Enricher{HTTP: http.DefaultClient, Database: address, Now: time.Now}
		if err := database.Enrich(t.Context(), &facts.Snapshot{Updates: []facts.Update{moving("example.com/web", "v1", "v2")}}); err == nil {
			t.Errorf("%s: no error", address)
		}
	}
	if (&govulndb.Enricher{}).Name() == "" {
		t.Error("the scan has no name")
	}
}
