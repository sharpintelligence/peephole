package store_test

import (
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
		`DROP TABLE listed_tags, listed_lines`,
		`CREATE TABLE tag_listings (package text NOT NULL, version text NOT NULL, listed_at timestamptz NOT NULL, PRIMARY KEY (package, version))`,
		`CREATE TABLE newer_tags (package text NOT NULL, version text NOT NULL, tag text NOT NULL, absent_at timestamptz, PRIMARY KEY (package, version, tag))`,
		`INSERT INTO newer_tags VALUES ('docker.io/library/web', '1.2.3', '1.2.5', now() - interval '9 days'), ('docker.io/library/web', '1.2.4', '1.2.5', NULL), ('docker.io/library/web', '1.2.3', '1.2.4', NULL)`,
		`DELETE FROM schema_migrations WHERE name LIKE '%tags_of_lines%'`,
	} {
		if _, err := pool.Exec(t.Context(), statement); err != nil {
			t.Fatal(err)
		}
	}
	if applied, err := database.Migrate(t.Context()); err != nil || len(applied) != 1 {
		t.Fatalf("applied %v, %v", applied, err)
	}
	seen, err := database.DateTags(t.Context(), facts.Update{Datasource: facts.Container, Package: "web", NewVersion: "1.2.3"}, []string{"1.2.3", "1.2.4", "1.2.5"}, 0)
	if err != nil || (time.Since(seen["1.2.5"].AbsentAt)-9*24*time.Hour).Abs() > time.Minute || !seen["1.2.4"].AbsentAt.IsZero() {
		t.Errorf("seen = %v, %v", seen, err)
	}
}
