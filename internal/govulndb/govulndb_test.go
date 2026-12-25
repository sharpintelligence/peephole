package govulndb_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/govulndb"
)

const (
	web      = "example.com/web"
	noAnswer = "the Go vulnerability database did not answer"
)

var (
	now     = time.Date(2026, 5, 20, 12, 0, 0, 0, time.UTC)
	changed = now.Add(-8 * 24 * time.Hour)
)

func affecting(events string) string {
	return fmt.Sprintf(`{"id": "GO-1", "affected": [{"package": {"name": "example.com/other"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}, {"package": {"name": %q}, "ranges": [{"type": "SEMVER", "events": [%s] }]}]}`, web, events)
}

func modified(at time.Time) string {
	return fmt.Sprintf(`"modified": %q`, at.Format(time.RFC3339))
}

// dated says when an entry last changed.
func dated(entry string, at time.Time) string {
	return strings.Replace(entry, "{", "{"+modified(at)+", ", 1)
}

// published is a database whose three kinds of answers can be of different
// states. It has one entry about the module, listed twice, and an older one.
func published(state, index, entryState time.Time, entry string) map[string]string {
	return map[string]string{
		"/index/db.json": "{" + modified(state) + "}",
		"/index/modules.json": fmt.Sprintf(`[{"path": %q, "vulns": [{"id": "GO-1", %s}, {"id": "GO-1", %s}]}, {"path": "example.com/unrelated", "vulns": [{"id": "GO-2", %s}]}]`,
			web, modified(index), modified(index), modified(index.Add(-time.Hour))),
		"/ID/GO-1.json": dated(entry, entryState),
	}
}

func unchanged(entry string) map[string]string {
	return published(changed, changed, changed, entry)
}

func without(answers map[string]string, path string) map[string]string {
	delete(answers, path)
	return answers
}

func with(answers map[string]string, path, answer string) map[string]string {
	answers[path] = answer
	return answers
}

// source is a database whose answers a test can replace between two polls.
type source struct {
	mutex   sync.Mutex
	answers map[string]string
	asked   []string
}

func (s *source) answer(path string) (string, bool) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	s.asked = append(s.asked, path)
	answer, found := s.answers[path]
	return answer, found
}

// replace gives the database other answers and returns what it was asked so far.
func (s *source) replace(answers map[string]string) []string {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	asked := s.asked
	s.answers, s.asked = answers, nil
	return asked
}

func newDatabase(t *testing.T, answers map[string]string) (*govulndb.Enricher, *source) {
	t.Helper()
	database := &source{answers: answers}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		answer, found := database.answer(request.URL.Path)
		if !found {
			writer.WriteHeader(http.StatusNotFound)
		}
		_, _ = fmt.Fprint(writer, answer)
	}))
	t.Cleanup(server.Close)
	return &govulndb.Enricher{HTTP: server.Client(), Database: server.URL, Now: func() time.Time { return now }}, database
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

			database, source := newDatabase(t, unchanged(test.entry))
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
			if !found || !slices.Equal(identifiers(report.Introduced), want(test.introduced)) || !slices.Equal(identifiers(report.Fixed), want(test.fixed)) || !report.DataFrom.Equal(now) || !report.ScannedAt.Equal(now) || report.Scanner == "" {
				t.Errorf("report = %+v", report)
			}
			for _, advisory := range report.Introduced {
				if advisory.Severity != facts.Unrated || advisory.URL != "https://pkg.go.dev/vuln/GO-1" || advisory.Package != web {
					t.Errorf("advisory = %+v", advisory)
				}
			}
			if asked := source.replace(nil); !slices.Equal(asked, []string{"/index/db.json", "/index/modules.json", "/ID/GO-1.json"}) {
				t.Errorf("the database was asked %q", asked)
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
		database, _ := newDatabase(t, unchanged(affecting(test.events)))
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
	database, source := newDatabase(t, unchanged(affecting(`{"introduced": "0"}`)))
	snapshot := facts.Snapshot{Updates: []facts.Update{image}}
	if err := database.Enrich(t.Context(), &snapshot); err != nil || snapshot.Advisories != nil {
		t.Errorf("report %v, error %v", snapshot.Advisories, err)
	}
	if asked := source.replace(unchanged(affecting(`{"introduced": "0"}`))); len(asked) > 0 {
		t.Errorf("the database was asked %q without a module", asked)
	}
	snapshot.Updates = append(snapshot.Updates, moving("example.com/unknown", "v1.0.0", "v1.1.0"))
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

	entry := affecting(`{"introduced": "0"}`)
	for name, answers := range map[string]map[string]string{
		"nothing":         nil,
		"no state":        without(unchanged(entry), "/index/db.json"),
		"malformed state": with(unchanged(entry), "/index/db.json", "nonsense"),
		"no index":        without(unchanged(entry), "/index/modules.json"),
		"empty index":     with(unchanged(entry), "/index/modules.json", "[]"),
		"malformed index": with(unchanged(entry), "/index/modules.json", "nonsense"),
		"no entry":        without(unchanged(entry), "/ID/GO-1.json"),
		"another entry":   with(unchanged(entry), "/ID/GO-1.json", dated(`{"id": "GO-2"}`, changed)),
	} {
		database, _ := newDatabase(t, answers)
		snapshot := facts.Snapshot{Updates: []facts.Update{moving(web, "v1.0.0", "v1.1.0")}}
		err := database.Enrich(t.Context(), &snapshot)
		if entry, found := snapshot.Advisories.For(snapshot.Updates[0]); err == nil || !found || entry.Unscanned != noAnswer || entry.Final {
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

// TestAnswersThatDoNotBelongTogether asks one database several times. The
// time it gives is that of its last change, which can be long ago, so nothing
// is too old; but its answers must be of one state, and never of an older one
// than before.
func TestAnswersThatDoNotBelongTogether(t *testing.T) {
	t.Parallel()

	const (
		undated    = "the Go vulnerability database does not say when it last changed"
		fromFuture = "the Go vulnerability database says that it last changed in the future"
		mixedIndex = "the list of modules of the Go vulnerability database is of another state than the database says it has"
		mixedEntry = "an entry of the Go vulnerability database is of another state than its list of modules"
		rolledBack = "the Go vulnerability database is older than the one that answered before"
	)
	entry := affecting(`{"introduced": "1.3.0"}`)
	later, future := changed.Add(3*24*time.Hour), now.Add(facts.ClockTolerance+time.Minute)
	type poll struct {
		answers map[string]string
		reason  string
		asked   int
	}
	scanned := func(state time.Time) poll { return poll{published(state, state, state, entry), "", 3} }
	for name, polls := range map[string][]poll{
		"the same state twice":            {scanned(changed), scanned(changed)},
		"a newer state":                   {scanned(changed), scanned(later)},
		"unchanged for a year":            {scanned(now.Add(-365 * 24 * time.Hour))},
		"changed just now":                {scanned(now)},
		"a clock that is a little ahead":  {scanned(now.Add(facts.ClockTolerance - time.Minute))},
		"no date":                         {{with(unchanged(entry), "/index/db.json", "{}"), undated, 1}},
		"no date at all":                  {{with(unchanged(entry), "/index/db.json", "{"+modified(time.Time{})+"}"), undated, 1}},
		"from the future":                 {{published(future, future, future, entry), fromFuture, 1}, scanned(changed)},
		"index newer than the database":   {{published(changed, later, later, entry), mixedIndex, 2}},
		"index older than the database":   {{published(later, changed, changed, entry), mixedIndex, 2}, scanned(later)},
		"index without dates":             {{with(unchanged(entry), "/index/modules.json", `[{"path": "example.com/web", "vulns": [{"id": "GO-1"}]}]`), mixedIndex, 2}},
		"entry newer than the index":      {{published(changed, changed, later, entry), mixedEntry, 3}, scanned(later)},
		"entry older than the index":      {{published(later, later, changed, entry), mixedEntry, 3}, scanned(changed)},
		"entry without a date":            {{with(unchanged(entry), "/ID/GO-1.json", entry), mixedEntry, 3}},
		"an older state after a newer":    {scanned(later), {unchanged(entry), rolledBack, 1}, scanned(later)},
		"a newer state that was not used": {{published(later, changed, changed, entry), mixedIndex, 2}, scanned(changed)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			database, source := newDatabase(t, nil)
			for number, poll := range polls {
				source.replace(poll.answers)
				snapshot := facts.Snapshot{Updates: []facts.Update{moving(web, "v1.2.3", "v1.3.0"), moving("example.com/other", "v1.0.0", "v1.1.0")}}
				err := database.Enrich(t.Context(), &snapshot)
				if asked := source.replace(nil); len(asked) != poll.asked {
					t.Errorf("poll %d: the database was asked %q", number, asked)
				}
				for _, update := range snapshot.Updates {
					report, found := snapshot.Advisories.For(update)
					if !found || report.Unscanned != poll.reason || report.Final {
						t.Fatalf("poll %d: %s: report %+v, error %v, want %q", number, update.Package, report, err, poll.reason)
					}
					if scanned := poll.reason == ""; scanned != (err == nil) || scanned != report.DataFrom.Equal(now) || scanned != report.ScannedAt.Equal(now) || scanned != (report.Scanner != "") {
						t.Errorf("poll %d: %s: report %+v, error %v", number, update.Package, report, err)
					}
				}
				if report, _ := snapshot.Advisories.For(snapshot.Updates[0]); poll.reason == "" && !slices.Equal(identifiers(report.Introduced), []string{"GO-1"}) {
					t.Errorf("poll %d: introduced %v", number, report.Introduced)
				}
			}
		})
	}
}
