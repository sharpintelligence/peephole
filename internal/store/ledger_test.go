package store_test

import (
	"fmt"
	"slices"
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
	if err := database.Observe(t.Context(), known, facts.Observation{Digest: known.NewDigest}); err != nil {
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
		missing              time.Duration
		wentBack, oldSeen    bool
	}{
		"still served":                   {served: []observation{{"pinned", 9 * day}, {"pinned", day}}, first: 9 * day, last: day},
		"never served":                   {served: []observation{{"old", 9 * day}, {"newer", day}}},
		"moved on":                       {served: []observation{{"before", 12 * day}, {"pinned", 9 * day}, {"pinned", 7 * day}, {"newer", 6 * day}, {"newer", day}}, first: 9 * day, last: 7 * day, movedAt: 6 * day},
		"moved on twice":                 {served: []observation{{"pinned", 9 * day}, {"newer", 6 * day}, {"newest", 2 * day}}, first: 9 * day, last: 9 * day, movedAt: 6 * day},
		"back to content from before":    {served: []observation{{"before", 12 * day}, {"pinned", 9 * day}, {"before", 8 * day}}, first: 9 * day, last: 9 * day, wentBack: true},
		"back, then on":                  {served: []observation{{"before", 12 * day}, {"pinned", 9 * day}, {"before", 8 * day}, {"newer", 6 * day}}, first: 9 * day, last: 9 * day, movedAt: 6 * day, wentBack: true},
		"back to what is replaced":       {served: []observation{{"pinned", 9 * day}, {"old", 8 * day}, {"newer", 6 * day}}, first: 9 * day, last: 9 * day, movedAt: 8 * day, wentBack: true, oldSeen: true},
		"stale answer, then pinned":      {served: []observation{{"before", 12 * day}, {"pinned", 9 * day}, {"before", 8 * day}, {"pinned", 7 * day}, {"newer", 5 * day}}, first: 9 * day, last: 7 * day, movedAt: 5 * day},
		"newer one withdrawn":            {served: []observation{{"pinned", 9 * day}, {"newer", 7 * day}, {"newest", 5 * day}, {"newer", 4 * day}}, first: 9 * day, last: 9 * day, movedAt: 7 * day},
		"missing afterwards":             {served: []observation{{"pinned", 9 * day}, {"", 8 * day}, {"", 7 * day}, {"newer", 6 * day}}, first: 9 * day, last: 9 * day, movedAt: 6 * day, missing: 7 * day},
		"missing before":                 {served: []observation{{"", 12 * day}, {"pinned", 9 * day}, {"newer", 6 * day}}, first: 9 * day, last: 9 * day, movedAt: 6 * day},
		"missing in between":             {served: []observation{{"", 12 * day}, {"pinned", 9 * day}, {"", 8 * day}, {"pinned", 7 * day}, {"newer", 6 * day}}, first: 9 * day, last: 7 * day, movedAt: 6 * day},
		"missing before and afterwards":  {served: []observation{{"", 12 * day}, {"pinned", 9 * day}, {"", 8 * day}}, first: 9 * day, last: 9 * day, missing: 8 * day},
		"replaced content was seen":      {served: []observation{{"old", 12 * day}, {"pinned", 9 * day}}, first: 9 * day, last: 9 * day, oldSeen: true},
		"older answer arrives belatedly": {served: []observation{{"pinned", 5 * day}, {"pinned", 9 * day}}, first: 5 * day, last: 5 * day},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			database := storetest.Open(t)
			update := facts.Update{Datasource: facts.Container, Package: "web", NewVersion: "1.2.4", OldDigest: "old", NewDigest: "pinned"}
			for _, seen := range test.served {
				if err := database.Observe(t.Context(), update, facts.Observation{Digest: seen.content, Age: seen.ago}); err != nil {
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
			}{"first seen": {got.FirstSeenAt, test.first}, "last seen": {got.LastSeenAt, test.last}, "moved": {got.MovedAt, test.movedAt}, "missing": {got.MissingAt, test.missing}} {
				if !happened(pair.at, pair.want) {
					t.Errorf("%s at %v, want %v ago", field, pair.at, pair.want)
				}
			}
			var other time.Duration
			for _, seen := range test.served {
				if test.first != 0 && seen.content != "pinned" && (other == 0 || seen.ago < other) {
					other = seen.ago
				}
			}
			if !happened(got.OtherAnswerAt, other) {
				t.Errorf("other answer at %v, want %v ago", got.OtherAnswerAt, other)
			}
			others := test.first != 0 && slices.ContainsFunc(test.served, func(seen observation) bool { return seen.content != "" && seen.content != "pinned" })
			if got.OtherContent != others {
				t.Errorf("other content was seen = %t", got.OtherContent)
			}
			if got.WentBack != test.wentBack || got.ReplacedUnseen != (test.first != 0 && !test.oldSeen) {
				t.Errorf("went back = %t, replaced content unseen = %t", got.WentBack, got.ReplacedUnseen)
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
		`ALTER TABLE soak_ledger DROP COLUMN last_seen_at, DROP COLUMN pushed_at`,
		`DROP TABLE checksum_log_heads, poll_results, git_tag_proofs, listed_lines, listed_tags, merge_answers, merge_requests`,
		`DROP FUNCTION refuse_merge_log_change, check_merge_request`,
		`ALTER TABLE pull_requests DROP COLUMN closed_at`,
		`ALTER TABLE reviews DROP COLUMN tags_remembered`,
		`ALTER TABLE review_claims DROP COLUMN part, DROP COLUMN parts, DROP COLUMN report`,
		`ALTER TABLE verdicts DROP COLUMN token_ids`,
		`DELETE FROM schema_migrations WHERE number >= 4`,
		fmt.Sprintf(`INSERT INTO soak_ledger VALUES ('docker', '', 'docker.io/library/web', '1.2.4', 'pinned', now() - interval '%d hours')`, int((9 * day).Hours())),
	} {
		if _, err := pool.Exec(t.Context(), statement); err != nil {
			t.Fatal(err)
		}
	}
	if applied, err := database.Migrate(t.Context()); err != nil || len(applied) != 15 {
		t.Fatalf("applied %v, %v", applied, err)
	}
	seen, err := database.Sightings(t.Context(), facts.Update{Datasource: facts.Container, Package: "web", NewVersion: "1.2.4", NewDigest: "pinned"})
	if err != nil || !happened(seen.FirstSeenAt, 9*day) || !seen.LastSeenAt.Equal(seen.FirstSeenAt) {
		t.Errorf("sightings = %+v, %v", seen, err)
	}
}

func TestTheLatestPushIsKept(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	update := facts.Update{Datasource: facts.Container, Package: "web", NewVersion: "1.2.4", NewDigest: "pinned"}
	early, late := time.Now().Add(-9*day).Truncate(time.Second), time.Now().Add(-2*day).Truncate(time.Second)
	for _, step := range []struct{ pushed, want *time.Time }{{nil, nil}, {&early, &early}, {&late, &late}, {nil, &late}, {&early, &late}} {
		if err := database.Observe(t.Context(), update, facts.Observation{Digest: "pinned", PushedAt: step.pushed}); err != nil {
			t.Fatal(err)
		}
		seen, err := database.Sightings(t.Context(), update)
		if err != nil || (seen.PushedAt == nil) != (step.want == nil) || step.want != nil && !seen.PushedAt.Equal(*step.want) {
			t.Errorf("pushed at %v, want %v, %v", seen.PushedAt, step.want, err)
		}
	}
}
