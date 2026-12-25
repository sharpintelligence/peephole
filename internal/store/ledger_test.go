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
		missing, returned    time.Duration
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
		"missing in between":             {served: []observation{{"", 12 * day}, {"pinned", 9 * day}, {"", 8 * day}, {"pinned", 7 * day}, {"newer", 6 * day}}, first: 9 * day, last: 7 * day, movedAt: 6 * day, returned: 7 * day},
		"missing before and afterwards":  {served: []observation{{"", 12 * day}, {"pinned", 9 * day}, {"", 8 * day}}, first: 9 * day, last: 9 * day, missing: 8 * day},
		"replaced content was seen":      {served: []observation{{"old", 12 * day}, {"pinned", 9 * day}}, first: 9 * day, last: 9 * day, oldSeen: true},
		"older answer arrives belatedly": {served: []observation{{"pinned", 5 * day}, {"pinned", 9 * day}}, first: 5 * day, last: 5 * day},
		"gone and back":                  {served: []observation{{"pinned", 9 * day}, {"", 8 * day}, {"", 2 * day}, {"pinned", day}}, first: 9 * day, last: day, returned: day},
		"back for a while":               {served: []observation{{"pinned", 9 * day}, {"", 8 * day}, {"pinned", 4 * day}, {"pinned", day}}, first: 9 * day, last: day, returned: 4 * day},
		"gone and back twice":            {served: []observation{{"pinned", 9 * day}, {"", 8 * day}, {"pinned", 7 * day}, {"", 5 * day}, {"pinned", 3 * day}, {"pinned", day}}, first: 9 * day, last: day, returned: 3 * day},
		"gone, back and moved on":        {served: []observation{{"pinned", 9 * day}, {"", 8 * day}, {"pinned", 4 * day}, {"newer", 2 * day}}, first: 9 * day, last: 4 * day, movedAt: 2 * day, returned: 4 * day},
		"answer from before the gap":     {served: []observation{{"pinned", 9 * day}, {"", 5 * day}, {"pinned", 7 * day}}, first: 9 * day, last: 7 * day, missing: 5 * day},
		"answer from before the return":  {served: []observation{{"pinned", 9 * day}, {"", 5 * day}, {"pinned", 2 * day}, {"pinned", 3 * day}}, first: 9 * day, last: 2 * day, returned: 2 * day},
		"gap that arrives belatedly":     {served: []observation{{"pinned", 9 * day}, {"pinned", 2 * day}, {"", 5 * day}}, first: 9 * day, last: 2 * day, returned: 2 * day},
		"belated gap, then seen again":   {served: []observation{{"pinned", 9 * day}, {"pinned", 2 * day}, {"", 5 * day}, {"pinned", day}}, first: 9 * day, last: day, returned: day},
		"other content in between":       {served: []observation{{"pinned", 9 * day}, {"other", 5 * day}, {"pinned", day}}, first: 9 * day, last: day, movedAt: 5 * day},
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
			}{"first seen": {got.FirstSeenAt, test.first}, "last seen": {got.LastSeenAt, test.last}, "moved": {got.MovedAt, test.movedAt}, "missing": {got.MissingAt, test.missing}, "returned": {got.ReturnedAt, test.returned}} {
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
		`ALTER TABLE soak_ledger DROP COLUMN last_seen_at, DROP COLUMN pushed_at, DROP COLUMN returned_at`,
		`DROP TABLE checksum_log_heads, poll_results, git_tag_proofs, listed_lines, listed_tags, merge_answers, merge_requests`,
		`DROP FUNCTION refuse_merge_log_change, check_merge_request`,
		`ALTER TABLE pull_requests DROP COLUMN closed_at`,
		`ALTER TABLE reviews DROP COLUMN tags_remembered`,
		`ALTER TABLE review_claims DROP COLUMN part, DROP COLUMN parts, DROP COLUMN report`,
		`ALTER TABLE verdicts DROP COLUMN token_ids`,
		fmt.Sprintf(`INSERT INTO soak_ledger VALUES ('docker', '', 'docker.io/library/web', '1.2.4', 'pinned', now() - interval '%d hours')`, int((9 * day).Hours())),
	} {
		if _, err := pool.Exec(t.Context(), statement); err != nil {
			t.Fatal(err)
		}
	}
	migrateAgainFrom(t, database, pool, 4)
	seen, err := database.Sightings(t.Context(), facts.Update{Datasource: facts.Container, Package: "web", NewVersion: "1.2.4", NewDigest: "pinned"})
	if err != nil || !happened(seen.FirstSeenAt, 9*day) || !seen.LastSeenAt.Equal(seen.FirstSeenAt) {
		t.Errorf("sightings = %+v, %v", seen, err)
	}
}

func TestAReturnFromBeforeItsColumnIsRecordedAtTheNextAnswer(t *testing.T) {
	t.Parallel()

	database, databaseURL := storetest.OpenWithURL(t)
	pool := storetest.Pool(t, databaseURL)
	for _, statement := range []string{
		`ALTER TABLE soak_ledger DROP COLUMN returned_at`,
		fmt.Sprintf(`INSERT INTO soak_ledger VALUES
			('docker', '', 'docker.io/library/web', '1.2.4', 'pinned', now() - interval '%[1]d hours', now() - interval '%[3]d hours'),
			('docker', '', 'docker.io/library/web', '1.2.4', 'missing', now() - interval '%[2]d hours', now() - interval '%[2]d hours'),
			('docker', '', 'docker.io/library/web', '1.2.5', 'pinned', now() - interval '%[1]d hours', now() - interval '%[3]d hours')`,
			int((9 * day).Hours()), int((5 * day).Hours()), int((2 * day).Hours())),
	} {
		if _, err := pool.Exec(t.Context(), statement); err != nil {
			t.Fatal(err)
		}
	}
	migrateAgainFrom(t, database, pool, 25)
	for _, step := range []struct {
		version         string
		answered, since time.Duration
	}{{"1.2.4", 0, 2 * day}, {"1.2.4", day, day}, {"1.2.4", time.Minute, day}, {"1.2.5", 0, 0}, {"1.2.5", day, 0}} {
		update := facts.Update{Datasource: facts.Container, Package: "web", NewVersion: step.version, NewDigest: "pinned"}
		if step.answered != 0 {
			if err := database.Observe(t.Context(), update, facts.Observation{Digest: "pinned", Age: step.answered}); err != nil {
				t.Fatal(err)
			}
		}
		seen, err := database.Sightings(t.Context(), update)
		if err != nil || !happened(seen.FirstSeenAt, 9*day) || !happened(seen.ReturnedAt, step.since) {
			t.Errorf("%s after an answer %v ago: returned at %v, want %v ago, %v", step.version, step.answered, seen.ReturnedAt, step.since, err)
		}
	}
}

func TestAnswersAtTheSameTimeRecordOneReturn(t *testing.T) {
	t.Parallel()

	database, databaseURL := storetest.OpenWithURL(t)
	pool := storetest.Pool(t, databaseURL)
	update := facts.Update{Datasource: facts.Container, Package: "web", NewVersion: "1.2.4", NewDigest: "pinned"}
	for _, seen := range []observation{{"pinned", 9 * day}, {"", 5 * day}} {
		if err := database.Observe(t.Context(), update, facts.Observation{Digest: seen.content, Age: seen.ago}); err != nil {
			t.Fatal(err)
		}
	}
	ages := []time.Duration{time.Hour, 0, 4 * time.Hour, 7 * day, 2 * time.Hour, 0, 3 * time.Hour, 5 * day, 6 * day, time.Hour}
	failed := make(chan error, 2*len(ages))
	for _, age := range ages {
		for _, content := range []string{"pinned", ""} {
			go func() { failed <- database.Observe(t.Context(), update, facts.Observation{Digest: content, Age: age}) }()
		}
	}
	for range cap(failed) {
		if err := <-failed; err != nil {
			t.Fatal(err)
		}
	}
	var inOrder bool
	err := pool.QueryRow(t.Context(), `
		SELECT returned_at > first_seen_at AND returned_at <= last_seen_at AND returned_at > now() - interval '5 days'
		FROM soak_ledger WHERE version = '1.2.4' AND content = 'pinned'`).Scan(&inOrder)
	if err != nil || !inOrder {
		t.Errorf("the return lies after the gap and within the sightings = %t, %v", inOrder, err)
	}
	if err := database.Observe(t.Context(), update, facts.Observation{Digest: "pinned"}); err != nil {
		t.Fatal(err)
	}
	if seen, err := database.Sightings(t.Context(), update); err != nil || seen.ReturnedAt.IsZero() || !happened(seen.LastSeenAt, time.Second) || seen.ReturnedAt.After(seen.LastSeenAt) {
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
