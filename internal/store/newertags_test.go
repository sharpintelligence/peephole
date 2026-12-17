package store_test

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

func TestWhatWasSeenOfTheTagsOfALine(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	web := facts.Update{Datasource: facts.Container, Package: "web", NewVersion: "1.2.3"}
	list := func(update facts.Update, age time.Duration, line ...string) map[string]facts.TagDates {
		t.Helper()
		seen, err := database.DateTags(t.Context(), update, line, age)
		if err != nil {
			t.Fatal(err)
		}
		return seen
	}
	about := func(at time.Time, ago time.Duration) bool {
		return !at.IsZero() && (time.Since(at)-ago).Abs() < time.Minute
	}
	if seen := list(web, 3*time.Hour, "1.2.3", "1.2.4"); len(seen) != 2 || !seen["1.2.4"].AbsentAt.IsZero() || !about(seen["1.2.4"].FirstSeenAt, 3*time.Hour) {
		t.Errorf("the first list: %v", seen)
	}
	other := facts.Update{Datasource: facts.Container, Package: "docker.io/library/web", NewVersion: "1.2.4"}
	seen := list(other, time.Hour, "1.2.3", "1.2.4", "1.2.5")
	if dates := seen["1.2.5"]; !about(dates.AbsentAt, 3*time.Hour) || !about(dates.FirstSeenAt, time.Hour) || !seen["1.2.4"].AbsentAt.IsZero() {
		t.Errorf("another version and spelling of the same line: %v", seen)
	}
	for _, line := range [][]string{{"1.2.3", "1.2.5"}, {"1.2.3"}, {"1.2.3", "1.2.5"}} {
		if again := list(web, 0, line...); len(line) > 1 && again["1.2.5"] != seen["1.2.5"] {
			t.Errorf("a later list changed it: %v, want %v", again["1.2.5"], seen["1.2.5"])
		}
	}
	list(facts.Update{Datasource: facts.Container, Package: "web", NewVersion: "1.2.6"}, 0, "1.2.3", "1.2.5", "1.2.6")
	if below := list(web, 0, "1.2.3", "1.2.5", "1.2.6"); !about(below["1.2.6"].FirstSeenAt, 0) || below["1.2.5"] != seen["1.2.5"] {
		t.Errorf("an older version of the line: %v", below)
	}
	for name, update := range map[string]facts.Update{
		"another line":       {Datasource: facts.Container, Package: "web", NewVersion: "1.3.0"},
		"another suffix":     {Datasource: facts.Container, Package: "web", NewVersion: "1.2.3-alpine"},
		"four numbers":       {Datasource: facts.Container, Package: "web", NewVersion: "1.2.3.0"},
		"a v in front":       {Datasource: facts.Container, Package: "web", NewVersion: "v1.2.3"},
		"another image":      {Datasource: facts.Container, Package: "api", NewVersion: "1.2.3"},
		"a module of a name": {Datasource: facts.Go, Package: "docker.io/library/web", NewVersion: "1.2.3"},
	} {
		if seen := list(update, 0, "x-"+name); !seen["x-"+name].AbsentAt.IsZero() {
			t.Errorf("%s shares the lists: %v", name, seen)
		}
	}
	action := facts.Update{Datasource: facts.GitHubActions, Package: "acme/tools", NewVersion: "v1.2.3"}
	list(action, 2*time.Hour, "v1.2.3")
	action.NewVersion = "1.2.4"
	if seen := list(action, 0, "v1.2.3", "1.2.4"); !about(seen["1.2.4"].AbsentAt, 2*time.Hour) {
		t.Errorf("a v in front makes another line of an action: %v", seen)
	}
	database.Close()
	if _, err := database.DateTags(t.Context(), web, nil, 0); err == nil {
		t.Error("no error from a closed database")
	}
}

func TestTheAgeOfNewerTagsSurvivesTheChangeToLines(t *testing.T) {
	t.Parallel()

	database, databaseURL := storetest.OpenWithURL(t)
	pool := storetest.Pool(t, databaseURL)
	for _, statement := range []string{
		`DROP TABLE listed_tags, listed_lines, merge_answers, merge_requests`,
		`DROP FUNCTION refuse_merge_log_change, check_merge_request`,
		`CREATE TABLE tag_listings (package text NOT NULL, version text NOT NULL, listed_at timestamptz NOT NULL, PRIMARY KEY (package, version))`,
		`CREATE TABLE newer_tags (package text NOT NULL, version text NOT NULL, tag text NOT NULL, absent_at timestamptz, PRIMARY KEY (package, version, tag))`,
		`INSERT INTO newer_tags VALUES ('docker.io/library/web', '1.2.3', '1.2.5', now() - interval '9 days'), ('docker.io/library/web', '1.2.4', '1.2.5', NULL), ('docker.io/library/web', '1.2.3', '1.2.4', NULL)`,
		`DELETE FROM schema_migrations WHERE number >= 12`,
	} {
		if _, err := pool.Exec(t.Context(), statement); err != nil {
			t.Fatal(err)
		}
	}
	if applied, err := database.Migrate(t.Context()); err != nil || len(applied) != 2 {
		t.Fatalf("applied %v, %v", applied, err)
	}
	seen, err := database.DateTags(t.Context(), facts.Update{Datasource: facts.Container, Package: "web", NewVersion: "1.2.3"}, []string{"1.2.3", "1.2.4", "1.2.5"}, 0)
	if err != nil || (time.Since(seen["1.2.5"].AbsentAt)-9*24*time.Hour).Abs() > time.Minute || !seen["1.2.4"].AbsentAt.IsZero() {
		t.Errorf("seen = %v, %v", seen, err)
	}
	var withoutLine int
	if err := pool.QueryRow(t.Context(), `SELECT count(*) FROM listed_tags WHERE line = ''`).Scan(&withoutLine); err != nil || withoutLine != 0 {
		t.Errorf("%d tags have no line yet, %v", withoutLine, err)
	}
}

func TestLinesThatNobodyAsksAboutAreForgotten(t *testing.T) {
	t.Parallel()

	database, databaseURL := storetest.OpenWithURL(t)
	pool := storetest.Pool(t, databaseURL)
	const month = 30 * 24 * time.Hour
	list := func(number string, age time.Duration, line ...string) map[string]facts.TagDates {
		t.Helper()
		seen, err := database.DateTags(t.Context(), facts.Update{Datasource: facts.Container, Package: "web", NewVersion: number}, line, age)
		if err != nil {
			t.Fatal(err)
		}
		return seen
	}
	list("1.3.0", 3*month-time.Hour, "1.3.0")
	list("1.2.3", 3*month+time.Hour, "1.2.3")
	if _, err := pool.Exec(t.Context(), `INSERT INTO listed_lines VALUES ('old', '', now() - interval '91 days'); INSERT INTO listed_tags VALUES ('old', '9.9.9', '', NULL, now())`); err != nil {
		t.Fatal(err)
	}
	list("2.0.0", 0, "2.0.0")
	var left []string
	if err := pool.QueryRow(t.Context(), `SELECT array_agg(tag ORDER BY tag) FROM listed_tags`).Scan(&left); err != nil || !slices.Equal(left, []string{"1.3.0", "2.0.0"}) {
		t.Errorf("left = %v, %v", left, err)
	}
	if seen := list("1.2.3", 0, "1.2.3", "1.2.4"); !seen["1.2.4"].AbsentAt.IsZero() {
		t.Errorf("a forgotten line dates a tag: %v", seen)
	}
	if seen := list("1.3.0", 0, "1.3.0", "1.3.1"); seen["1.3.1"].AbsentAt.IsZero() {
		t.Errorf("a line of 89 days is forgotten: %v", seen)
	}
}

func TestALineKeepsABoundedNumberOfTags(t *testing.T) {
	t.Parallel()

	const most = 2000
	database, databaseURL := storetest.OpenWithURL(t)
	pool := storetest.Pool(t, databaseURL)
	list := func(age time.Duration, from, count int) map[string]facts.TagDates {
		t.Helper()
		line := make([]string, count)
		for index := range line {
			line[index] = fmt.Sprintf("1.2.%d", from+index)
		}
		seen, err := database.DateTags(t.Context(), facts.Update{Datasource: facts.Container, Package: "web", NewVersion: "1.2.3"}, line, age)
		if err != nil {
			t.Fatal(err)
		}
		return seen
	}
	stored := func() int {
		t.Helper()
		var count int
		if err := pool.QueryRow(t.Context(), `SELECT count(*) FROM listed_tags`).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	if seen := list(2*time.Hour, 0, most); len(seen) != most {
		t.Errorf("%d tags of a full line", len(seen))
	}
	if seen := list(time.Hour, 0, most+1); len(seen) != 0 || stored() != most {
		t.Errorf("a line that is too long: %d dated, %d stored", len(seen), stored())
	}
	if seen := list(0, most/2, most); len(seen) != most || seen["1.2.2500"].AbsentAt.IsZero() || stored() != most {
		t.Errorf("a line whose old tags were deleted: %d dated, %d stored", len(seen), stored())
	}
}
