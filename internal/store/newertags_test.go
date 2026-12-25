package store_test

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/store"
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

func TestTheLongerTagsBesideATagOfTwoNumbersAreALineOfTheirOwn(t *testing.T) {
	t.Parallel()

	database, databaseURL := storetest.OpenWithURL(t)
	pool := storetest.Pool(t, databaseURL)
	short := facts.Update{Datasource: facts.Container, Package: "web", NewVersion: "3.10"}
	list := func(update facts.Update, apartFrom string, age time.Duration, line ...string) map[string]facts.TagDates {
		t.Helper()
		update.Release.ApartFrom = apartFrom
		seen, err := database.DateTags(t.Context(), update, line, age)
		if err != nil {
			t.Fatal(err)
		}
		return seen
	}
	about := func(at time.Time, ago time.Duration) bool {
		return !at.IsZero() && (time.Since(at)-ago).Abs() < time.Minute
	}
	list(facts.Update{Datasource: facts.Container, Package: "web", NewVersion: "3.9"}, "", 9*time.Hour, "3.9", "3.10")
	first := list(short, "3.10.1", 8*time.Hour, "3.9", "3.10", "3.11", "3.10.0", "3.10.1")
	if !about(first["3.11"].AbsentAt, 9*time.Hour) || !first["3.10.1"].AbsentAt.IsZero() || !about(first["3.10.1"].FirstSeenAt, 8*time.Hour) || len(first) != 5 {
		t.Errorf("a line that was listed before, and longer tags that were not: %v", first)
	}
	if moving := list(short, "", 7*time.Hour, "3.9", "3.10", "3.11"); len(moving) != 3 || moving["3.11"] != first["3.11"] {
		t.Errorf("while it serves the longer release: %v", moving)
	}
	again := list(short, "3.10.2", 6*time.Hour, "3.9", "3.10", "3.11", "3.10.0", "3.10.1", "3.10.2")
	if again["3.10.1"] != first["3.10.1"] || again["3.11"] != first["3.11"] || !about(again["3.10.2"].AbsentAt, 8*time.Hour) || !about(again["3.10.2"].FirstSeenAt, 6*time.Hour) {
		t.Errorf("apart again, from a release that is new: %v", again)
	}
	patch := list(facts.Update{Datasource: facts.Container, Package: "web", NewVersion: "3.10.1"}, "", 5*time.Hour, "3.10.0", "3.10.1", "3.10.2", "3.10.3")
	if patch["3.10.2"] != again["3.10.2"] || patch["3.10.1"] != first["3.10.1"] || !about(patch["3.10.3"].AbsentAt, 6*time.Hour) {
		t.Errorf("an update to the longer release shares them: %v", patch)
	}
	if later := list(short, "3.10.3", 0, "3.10", "3.11", "3.10.1", "3.10.2", "3.10.3"); later["3.10.3"] != patch["3.10.3"] || later["3.10.2"] != again["3.10.2"] || later["3.11"] != first["3.11"] {
		t.Errorf("after that update: %v", later)
	}
	lines := map[string]string{}
	rows, err := pool.Query(t.Context(), `SELECT tag, line FROM listed_tags`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var tag, line string
		if err := rows.Scan(&tag, &line); err != nil {
			t.Fatal(err)
		}
		lines[tag] = line
	}
	if lines["3.10.2"] != lines["3.10.0"] || lines["3.10.2"] == lines["3.10"] || lines["3.11"] != lines["3.10"] {
		t.Errorf("lines = %v", lines)
	}
}

// TestABuildThatDoesNotCompareTheContentOfTagsStops has the last build that
// takes any longer tag for proof that a tag of two numbers moves.
func TestABuildThatDoesNotCompareTheContentOfTagsStops(t *testing.T) {
	t.Parallel()

	const newestMigrationWithoutIt = 13
	_, databaseURL := storetest.OpenWithURL(t)
	earlier, err := store.OpenEarlier(t.Context(), databaseURL, newestMigrationWithoutIt)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(earlier.Close)
	if _, err := earlier.DateTags(t.Context(), facts.Update{Datasource: facts.Container, Package: "web", NewVersion: "3.10"}, []string{"3.10"}, 0); !errors.Is(err, store.ErrNewerSchema) {
		t.Errorf("error = %v", err)
	}
}

func TestTagsWithOtherNumbersInTheSuffixAreDatedInTheirOwnLines(t *testing.T) {
	t.Parallel()

	database, databaseURL := storetest.OpenWithURL(t)
	pool := storetest.Pool(t, databaseURL)
	list := func(update facts.Update, age time.Duration, line ...string) map[string]facts.TagDates {
		t.Helper()
		seen, err := database.DateTags(t.Context(), update, line, age)
		if err != nil {
			t.Fatal(err)
		}
		return seen
	}
	lines := func() map[string]string {
		t.Helper()
		found := map[string]string{}
		rows, err := pool.Query(t.Context(), `SELECT package || ' ' || tag, line FROM listed_tags`)
		if err != nil {
			t.Fatal(err)
		}
		var tag, line string
		if _, err := pgx.ForEachRow(rows, []any{&tag, &line}, func() error {
			found[tag] = line
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return found
	}
	about := func(at time.Time, ago time.Duration) bool {
		return !at.IsZero() && (time.Since(at)-ago).Abs() < time.Minute
	}
	image := func(tag string) facts.Update {
		return facts.Update{Datasource: facts.Container, Package: "web", NewVersion: tag}
	}
	const old, older, next, later, latest = "1.2.3-alpine3.22", "1.2.2-alpine3.22", "1.2.4-alpine3.23", "1.2.5-alpine3.23", "1.2.5-alpine3.24"
	list(image(old), 9*time.Hour, older, old)
	first := list(image(old), 8*time.Hour, older, old, next)
	if !first[next].AbsentAt.IsZero() || !about(first[next].FirstSeenAt, 8*time.Hour) || len(first) != 3 {
		t.Errorf("a line that was never listed says since when its tag is there: %v", first)
	}
	filed := lines()
	if filed["web "+next] == filed["web "+old] || filed["web "+older] != filed["web "+old] {
		t.Errorf("lines = %v", filed)
	}
	second := list(image(old), 7*time.Hour, older, old, next, later, latest)
	if second[next] != first[next] || !about(second[later].AbsentAt, 8*time.Hour) || !about(second[later].FirstSeenAt, 7*time.Hour) || !second[latest].AbsentAt.IsZero() {
		t.Errorf("a later release of that line, and one of a third line: %v", second)
	}
	if onward := list(image(next), 6*time.Hour, next, later); onward[later] != second[later] || onward[next] != first[next] || len(onward) != 2 {
		t.Errorf("an update of that line shares them: %v", onward)
	}
	filed = lines()
	if again := list(image(old), 5*time.Hour, older, old, next, later, latest); !maps.Equal(again, second) || !maps.Equal(lines(), filed) {
		t.Errorf("after an update of the other line: %v, lines %v, want %v", again, lines(), filed)
	}
	if grown := list(image(next), 4*time.Hour, next, later, "1.2.6-alpine3.23"); !about(grown["1.2.6-alpine3.23"].AbsentAt, 5*time.Hour) {
		t.Errorf("the line of the newer tags is listed with every update that has them: %v", grown)
	}

	action, module := facts.Update{Datasource: facts.GitHubActions, Package: "acme/tools", NewVersion: "v1.2.3-node20"}, facts.Update{Datasource: facts.Go, Package: "example.com/web", NewVersion: "v1.2.3-r1"}
	list(action, 0, "v1.2.3-node20", "1.2.4-node24", "v1.3.0")
	list(module, 0, "v1.2.3-r1", "v1.2.4-r2", "v1.3.0")
	filed = lines()
	for _, tags := range [][]string{{"acme/tools v1.2.3-node20", "acme/tools 1.2.4-node24", "acme/tools v1.3.0"}, {"example.com/web v1.2.3-r1", "example.com/web v1.2.4-r2", "example.com/web v1.3.0"}} {
		if own := filed["github-actions:"+tags[0]] + filed["go:"+tags[0]]; own == "" || own != filed["github-actions:"+tags[1]]+filed["go:"+tags[1]] || own != filed["github-actions:"+tags[2]]+filed["go:"+tags[2]] {
			t.Errorf("an action or a module files a tag elsewhere than in its own line: %v", filed)
		}
	}
}

func TestALineThatIsTooLongLeavesTheOthersTheirDates(t *testing.T) {
	t.Parallel()

	const most = 2000
	database := storetest.Open(t)
	update := facts.Update{Datasource: facts.Container, Package: "web", NewVersion: "1.2.3-alpine3.22"}
	other := func(count int) []string {
		line := make([]string, count)
		for index := range line {
			line[index] = fmt.Sprintf("1.2.%d-alpine3.23", index+4)
		}
		return line
	}
	list := func(tags ...string) map[string]facts.TagDates {
		t.Helper()
		seen, err := database.DateTags(t.Context(), update, tags, 0)
		if err != nil {
			t.Fatal(err)
		}
		return seen
	}
	list("1.2.3-alpine3.22")
	if seen := list(append(other(most), "1.2.3-alpine3.22", "1.2.4-alpine3.22", "1.2.4-alpine3.24")...); len(seen) != most+3 || seen["1.2.4-alpine3.22"].AbsentAt.IsZero() {
		t.Errorf("two full lines beside a short one: %d dated, %v", len(seen), seen["1.2.4-alpine3.22"])
	}
	seen := list(append(other(most+1), "1.2.3-alpine3.22", "1.2.4-alpine3.22", "1.2.5-alpine3.22")...)
	if len(seen) != 3 || seen["1.2.4-alpine3.22"].AbsentAt.IsZero() || seen["1.2.5-alpine3.22"].AbsentAt.IsZero() {
		t.Errorf("beside a line that is too long: %d dated, %v", len(seen), seen["1.2.5-alpine3.22"])
	}
}

// TestABuildThatTakesEveryNewerTagForOneOfTheLineStops has the last build that
// does not know newer tags with other numbers in the suffix.
func TestABuildThatTakesEveryNewerTagForOneOfTheLineStops(t *testing.T) {
	t.Parallel()

	const newestMigrationWithoutThem = 16
	_, databaseURL := storetest.OpenWithURL(t)
	earlier, err := store.OpenEarlier(t.Context(), databaseURL, newestMigrationWithoutThem)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(earlier.Close)
	if _, err := earlier.DateTags(t.Context(), facts.Update{Datasource: facts.Container, Package: "web", NewVersion: "1.2.3-alpine3.22"}, []string{"1.2.3-alpine3.22"}, 0); !errors.Is(err, store.ErrNewerSchema) {
		t.Errorf("error = %v", err)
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
	if applied, err := database.Migrate(t.Context()); err != nil || len(applied) != 6 {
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
