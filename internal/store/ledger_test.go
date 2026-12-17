package store_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

const day = 24 * time.Hour

func TestSoakLedgerKnowsContentByVersionAndImage(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	known := facts.Update{Datasource: facts.Container, Package: "web", NewVersion: "1.2.4", NewDigest: "sha256:a"}
	if err := database.Observe(t.Context(), known, known.NewDigest, 0); err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct {
		change func(*facts.Update)
		known  bool
	}{
		"same":                  {func(*facts.Update) {}, true},
		"another spelling":      {func(u *facts.Update) { u.Package = "Registry-1.docker.io/library/Web" }, true},
		"new digest":            {func(u *facts.Update) { u.NewDigest = "sha256:b" }, false},
		"new version":           {func(u *facts.Update) { u.NewVersion = "1.2.5" }, false},
		"version in capitals":   {func(u *facts.Update) { u.NewVersion = "1.2.4-A" }, false},
		"another image":         {func(u *facts.Update) { u.Package = "acme/web" }, false},
		"another host":          {func(u *facts.Update) { u.Package = "registry.example/library/web" }, false},
		"another registry":      {func(u *facts.Update) { u.Registry = "https://charts.example" }, false},
		"another kind of thing": {func(u *facts.Update) { u.Datasource = facts.Helm }, false},
	} {
		update := known
		test.change(&update)
		seen, err := database.Sightings(t.Context(), update)
		if err != nil {
			t.Fatal(err)
		}
		if seen.FirstSeenAt.IsZero() == test.known {
			t.Errorf("%s: %+v", name, seen)
		}
	}
}

type observation struct {
	content string
	ago     time.Duration
}

// TestSightings replays what a tag served. The update moves from digest "old" to digest "pinned".
func TestSightings(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		served               []observation
		first, last, movedAt time.Duration
		wentBack             bool
	}{
		"still served":                   {served: []observation{{"pinned", 9 * day}, {"pinned", day}}, first: 9 * day, last: day},
		"never served":                   {served: []observation{{"old", 9 * day}, {"newer", day}}},
		"moved on":                       {served: []observation{{"before", 12 * day}, {"pinned", 9 * day}, {"pinned", 7 * day}, {"newer", 6 * day}, {"newer", day}}, first: 9 * day, last: 7 * day, movedAt: 6 * day},
		"moved on twice":                 {served: []observation{{"pinned", 9 * day}, {"newer", 6 * day}, {"newest", 2 * day}}, first: 9 * day, last: 9 * day, movedAt: 6 * day},
		"back to content from before":    {served: []observation{{"before", 12 * day}, {"pinned", 9 * day}, {"before", 8 * day}}, first: 9 * day, last: 9 * day, wentBack: true},
		"back, then on":                  {served: []observation{{"before", 12 * day}, {"pinned", 9 * day}, {"before", 8 * day}, {"newer", 6 * day}}, first: 9 * day, last: 9 * day, movedAt: 6 * day, wentBack: true},
		"back to what is replaced":       {served: []observation{{"pinned", 9 * day}, {"old", 8 * day}, {"newer", 6 * day}}, first: 9 * day, last: 9 * day, movedAt: 8 * day, wentBack: true},
		"stale answer, then pinned":      {served: []observation{{"before", 12 * day}, {"pinned", 9 * day}, {"before", 8 * day}, {"pinned", 7 * day}, {"newer", 5 * day}}, first: 9 * day, last: 7 * day, movedAt: 5 * day},
		"newer one withdrawn":            {served: []observation{{"pinned", 9 * day}, {"newer", 7 * day}, {"newest", 5 * day}, {"newer", 4 * day}}, first: 9 * day, last: 9 * day, movedAt: 7 * day},
		"older answer arrives belatedly": {served: []observation{{"pinned", 5 * day}, {"pinned", 9 * day}}, first: 5 * day, last: 5 * day},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			database := storetest.Open(t)
			update := facts.Update{Datasource: facts.Container, Package: "web", NewVersion: "1.2.4", OldDigest: "old", NewDigest: "pinned"}
			for _, seen := range test.served {
				if err := database.Observe(t.Context(), update, seen.content, seen.ago); err != nil {
					t.Fatal(err)
				}
			}
			got, err := database.Sightings(t.Context(), update)
			if err != nil {
				t.Fatal(err)
			}
			for field, pair := range map[string]struct {
				at   time.Time
				want time.Duration
			}{"first seen": {got.FirstSeenAt, test.first}, "last seen": {got.LastSeenAt, test.last}, "moved": {got.MovedAt, test.movedAt}} {
				if !happened(pair.at, pair.want) {
					t.Errorf("%s at %v, want %v ago", field, pair.at, pair.want)
				}
			}
			if got.WentBack != test.wentBack {
				t.Errorf("went back = %t", got.WentBack)
			}
		})
	}
}

func happened(at time.Time, ago time.Duration) bool {
	if ago == 0 {
		return at.IsZero()
	}
	return (time.Since(at) - ago).Abs() < time.Hour
}

func TestTheSightingsMigrationKeepsTheSoak(t *testing.T) {
	t.Parallel()

	database, databaseURL := storetest.OpenWithURL(t)
	pool := storetest.Pool(t, databaseURL)
	for _, statement := range []string{
		`ALTER TABLE soak_ledger DROP COLUMN last_seen_at`,
		`DELETE FROM schema_migrations WHERE name LIKE '%tag_sightings%'`,
		fmt.Sprintf(`INSERT INTO soak_ledger VALUES ('docker', '', 'docker.io/library/web', '1.2.4', 'pinned', now() - interval '%d hours')`, int((9 * day).Hours())),
	} {
		if _, err := pool.Exec(t.Context(), statement); err != nil {
			t.Fatal(err)
		}
	}
	if applied, err := database.Migrate(t.Context()); err != nil || len(applied) != 1 {
		t.Fatalf("applied %v, %v", applied, err)
	}
	seen, err := database.Sightings(t.Context(), facts.Update{Datasource: facts.Container, Package: "web", NewVersion: "1.2.4", NewDigest: "pinned"})
	if err != nil || !happened(seen.FirstSeenAt, 9*day) || !seen.LastSeenAt.Equal(seen.FirstSeenAt) {
		t.Errorf("sightings = %+v, %v", seen, err)
	}
}
