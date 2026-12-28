package store_test

import (
	"fmt"
	"slices"
	"strings"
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

	const newestMigrationWithoutSightings = 3
	database, _ := upgradedFrom(t, newestMigrationWithoutSightings,
		fmt.Sprintf(`INSERT INTO soak_ledger VALUES ('docker', '', 'docker.io/library/web', '1.2.4', 'pinned', now() - interval '%d hours')`, int((9*day).Hours())))
	seen, err := database.Sightings(t.Context(), facts.Update{Datasource: facts.Container, Package: "web", NewVersion: "1.2.4", NewDigest: "pinned"})
	if err != nil || !happened(seen.FirstSeenAt, 9*day) || !seen.LastSeenAt.Equal(seen.FirstSeenAt) {
		t.Errorf("sightings = %+v, %v", seen, err)
	}
}

func TestAReturnFromBeforeItsColumnIsRecordedAtTheNextAnswer(t *testing.T) {
	t.Parallel()

	const newestMigrationWithoutReturns = 24
	database, _ := upgradedFrom(t, newestMigrationWithoutReturns,
		fmt.Sprintf(`INSERT INTO soak_ledger VALUES
			('docker', '', 'docker.io/library/web', '1.2.4', 'pinned', now() - interval '%[1]d hours', now() - interval '%[3]d hours'),
			('docker', '', 'docker.io/library/web', '1.2.4', 'missing', now() - interval '%[2]d hours', now() - interval '%[2]d hours'),
			('docker', '', 'docker.io/library/web', '1.2.5', 'pinned', now() - interval '%[1]d hours', now() - interval '%[3]d hours')`,
			int((9*day).Hours()), int((5*day).Hours()), int((2*day).Hours())))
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

// TestContentThatCouldNotBePulled replays what a registry said about a pinned
// digest while its tag served it or other content.
func TestContentThatCouldNotBePulled(t *testing.T) {
	t.Parallel()

	served := func(ago time.Duration) facts.Observation { return facts.Observation{Digest: "pinned", Age: ago} }
	unpullable := func(ago time.Duration) facts.Observation {
		return facts.Observation{Digest: "other", Unpullable: "pinned", Age: ago}
	}
	pullable := func(ago time.Duration) facts.Observation {
		return facts.Observation{Digest: "other", Pullable: "pinned", Age: ago}
	}
	whole := func(ago time.Duration) facts.Observation {
		return facts.Observation{Digest: "pinned", Pullable: "pinned", Age: ago}
	}
	for name, test := range map[string]struct {
		answers              []facts.Observation
		last, gone, returned time.Duration
	}{
		"pullable all the time":            {[]facts.Observation{served(9 * day), pullable(5 * day), pullable(day)}, 9 * day, 0, 0},
		"still gone":                       {[]facts.Observation{served(9 * day), unpullable(5 * day), unpullable(2 * day)}, 9 * day, 2 * day, 2 * day},
		"back under the tag":               {[]facts.Observation{served(9 * day), unpullable(5 * day), whole(3 * day), served(day)}, day, 5 * day, 3 * day},
		"under the tag, not asked for":     {[]facts.Observation{served(9 * day), unpullable(5 * day), served(3 * day), served(day)}, day, 5 * day, day},
		"back by its digest":               {[]facts.Observation{served(9 * day), unpullable(5 * day), pullable(3 * day), pullable(day)}, 9 * day, 5 * day, 3 * day},
		"gone and back twice":              {[]facts.Observation{served(9 * day), unpullable(7 * day), pullable(6 * day), unpullable(4 * day), whole(2 * day), served(day)}, day, 4 * day, 2 * day},
		"answer from before the gap":       {[]facts.Observation{served(9 * day), unpullable(4 * day), pullable(6 * day)}, 9 * day, 4 * day, 4 * day},
		"sighting from before the gap":     {[]facts.Observation{served(9 * day), unpullable(4 * day), served(6 * day)}, 6 * day, 4 * day, 4 * day},
		"answer from before the return":    {[]facts.Observation{served(9 * day), unpullable(5 * day), pullable(2 * day), pullable(3 * day)}, 9 * day, 5 * day, 2 * day},
		"gap that arrives belatedly":       {[]facts.Observation{served(9 * day), unpullable(5 * day), pullable(3 * day), unpullable(4 * day)}, 9 * day, 4 * day, 3 * day},
		"gap after the return, belatedly":  {[]facts.Observation{served(9 * day), unpullable(5 * day), pullable(3 * day), unpullable(2 * day)}, 9 * day, 2 * day, 2 * day},
		"gone before it was first served":  {[]facts.Observation{unpullable(9 * day), served(5 * day), served(day)}, day, 9 * day, 0},
		"gone, missing and back":           {[]facts.Observation{served(9 * day), unpullable(7 * day), {Age: 5 * day}, whole(2 * day)}, 2 * day, 5 * day, 2 * day},
		"never served, only by its digest": {[]facts.Observation{unpullable(9 * day), pullable(5 * day)}, 0, 0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			database := storetest.Open(t)
			update := facts.Update{Datasource: facts.Container, Package: "web", NewVersion: "1.2.4", OldDigest: "old", NewDigest: "pinned"}
			for _, answer := range test.answers {
				if err := database.Observe(t.Context(), update, answer); err != nil {
					t.Fatal(err)
				}
			}
			got, err := database.Sightings(t.Context(), update)
			if err != nil || !happened(got.LastSeenAt, test.last) || !happened(got.GoneAnswerAt, test.gone) || !happened(got.ReturnedAt, test.returned) {
				t.Errorf("last seen at %v, gone at %v, returned at %v, %v; want %v, %v and %v ago", got.LastSeenAt, got.GoneAnswerAt, got.ReturnedAt, err, test.last, test.gone, test.returned)
			}
		})
	}
}

// TestStillGone asks after every answer whether the pinned content is back.
func TestStillGone(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	update := facts.Update{Datasource: facts.Container, Package: "web", NewVersion: "1.2.4", NewDigest: "pinned"}
	for index, step := range []struct {
		answer facts.Observation
		want   bool
	}{
		{facts.Observation{Digest: "pinned", Age: 9 * day}, false},
		{facts.Observation{Digest: "other", Unpullable: "pinned", Age: 8 * day}, true},
		{facts.Observation{Digest: "pinned", Age: 7 * day}, true},
		{facts.Observation{Digest: "other", Pullable: "other", Age: 6 * day}, true},
		{facts.Observation{Digest: "pinned", Pullable: "pinned", Age: 5 * day}, false},
		{facts.Observation{Digest: "pinned", Unpullable: "pinned", Age: 4 * day}, true},
	} {
		if err := database.Observe(t.Context(), update, step.answer); err != nil {
			t.Fatal(err)
		}
		if got, err := database.StillGone(t.Context(), update); err != nil || got != step.want {
			t.Errorf("after answer %d: %t, %v, want %t", index, got, err, step.want)
		}
	}
	other := update
	other.NewDigest = "other"
	if got, err := database.StillGone(t.Context(), other); err != nil || got {
		t.Errorf("other content: %t, %v", got, err)
	}
	database.Close()
	if _, err := database.StillGone(t.Context(), update); err == nil {
		t.Error("a closed database gave an answer")
	}
}

// TestContentThatCouldNotBePulledLeavesOthersAlone follows the content that a
// tag serves while other pinned content cannot be pulled, at every poll.
func TestContentThatCouldNotBePulledLeavesOthersAlone(t *testing.T) {
	t.Parallel()

	database, databaseURL := storetest.OpenWithURL(t)
	pool := storetest.Pool(t, databaseURL)
	pinned := facts.Update{Datasource: facts.Container, Package: "web", NewVersion: "1.2.4", NewDigest: "pinned"}
	others := map[string]facts.Update{}
	for name, change := range map[string]func(*facts.Update){
		"what the tag serves": func(u *facts.Update) { u.NewDigest = "other" },
		"another version":     func(u *facts.Update) { u.NewVersion = "1.2.5" },
		"another image":       func(u *facts.Update) { u.Package = "acme/web" },
	} {
		other := pinned
		change(&other)
		others[name] = other
		if err := database.Observe(t.Context(), other, facts.Observation{Digest: other.NewDigest, Age: 20 * day}); err != nil {
			t.Fatal(err)
		}
	}
	for poll := range 10 {
		if err := database.Observe(t.Context(), pinned, facts.Observation{Digest: "other", Unpullable: "pinned", Age: time.Duration(10-poll) * day}); err != nil {
			t.Fatal(err)
		}
	}
	for name, other := range others {
		seen, err := database.Sightings(t.Context(), other)
		if err != nil || !happened(seen.FirstSeenAt, 20*day) || !seen.ReturnedAt.IsZero() || !seen.GoneAnswerAt.IsZero() {
			t.Errorf("%s: %+v, %v", name, seen, err)
		}
	}
	if seen, err := database.Sightings(t.Context(), pinned); err != nil || seen != (facts.Sightings{}) {
		t.Errorf("the pinned content was never served: %+v, %v", seen, err)
	}
	var sightings, gaps int
	err := pool.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM soak_ledger WHERE content = 'pinned' AND version = '1.2.4' AND package = 'docker.io/library/web'), (SELECT count(*) FROM soak_ledger_gone)`).Scan(&sightings, &gaps)
	if err != nil || sightings != 0 || gaps != 1 {
		t.Errorf("%d sightings and %d gaps, %v, want one gap and no sighting", sightings, gaps, err)
	}
}

const (
	source = "https://files.pythonhosted.org/packages/kiln-1.2.4.tar.gz"
	wheel  = "https://files.pythonhosted.org/packages/kiln-1.2.4-py3-none-any.whl"
)

func kiln(files ...string) facts.Update {
	return facts.Update{Datasource: facts.PyPI, Package: "kiln", NewVersion: "1.2.4", NewDigest: facts.VersionPublished, LockedFiles: files}
}

func TestFilesReturnedAt(t *testing.T) {
	t.Parallel()

	type answer struct {
		ago   time.Duration
		files map[string]bool
	}
	both, onlySource, onlyWheel := map[string]bool{source: true, wheel: true}, map[string]bool{source: true, wheel: false}, map[string]bool{source: false, wheel: true}
	for name, test := range map[string]struct {
		answers []answer
		named   []string
		want    time.Duration
	}{
		"there all the time":                {[]answer{{9 * day, both}, {day, both}}, []string{source, wheel}, 0},
		"gone and back":                     {[]answer{{9 * day, both}, {5 * day, onlySource}, {3 * day, both}, {day, both}}, []string{source, wheel}, 3 * day},
		"gone and back, not named":          {[]answer{{9 * day, both}, {5 * day, onlySource}, {3 * day, both}}, []string{source}, 0},
		"both gone, one after the other":    {[]answer{{9 * day, both}, {8 * day, onlySource}, {6 * day, onlyWheel}, {4 * day, both}}, []string{source, wheel}, 4 * day},
		"gone now":                          {[]answer{{9 * day, both}, {5 * day, onlySource}}, []string{source, wheel}, 0},
		"missing before it was first there": {[]answer{{9 * day, onlySource}, {5 * day, both}}, []string{source, wheel}, 0},
		"a file nobody asked about":         {[]answer{{9 * day, both}}, []string{"https://files.example.com/kiln"}, 0},
		"no file is named":                  {[]answer{{9 * day, both}}, nil, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			database := storetest.Open(t)
			for _, answer := range test.answers {
				if err := database.Observe(t.Context(), kiln(), facts.Observation{Digest: facts.VersionPublished, Age: answer.ago, Files: answer.files}); err != nil {
					t.Fatal(err)
				}
			}
			if got, err := database.FilesReturnedAt(t.Context(), kiln(test.named...)); err != nil || !happened(got, test.want) {
				t.Errorf("returned at %v, want %v ago, %v", got, test.want, err)
			}
			another := kiln(test.named...)
			another.NewVersion = "1.2.5"
			if got, err := database.FilesReturnedAt(t.Context(), another); err != nil || !got.IsZero() {
				t.Errorf("another version returned at %v, %v", got, err)
			}
			if seen, err := database.Sightings(t.Context(), kiln()); err != nil || !happened(seen.FirstSeenAt, 9*day) || !seen.ReturnedAt.IsZero() || seen.OtherContent {
				t.Errorf("the version was seen as %+v, %v", seen, err)
			}
		})
	}
}

// TestFilesThatWereNeverThereLeaveNoTrace has a lock file that names files
// nobody published, one of them at an address that is too long for a key.
func TestFilesThatWereNeverThereLeaveNoTrace(t *testing.T) {
	t.Parallel()

	database, databaseURL := storetest.OpenWithURL(t)
	long := "https://files.example.com/" + strings.Repeat("0123456789abcdef", 1000)
	files := map[string]bool{source: true, wheel: false, long: false}
	for range 2 {
		if err := database.Observe(t.Context(), kiln(), facts.Observation{Digest: facts.VersionPublished, Files: files}); err != nil {
			t.Fatal(err)
		}
	}
	var rows int
	if err := storetest.Pool(t, databaseURL).QueryRow(t.Context(), `SELECT count(*) FROM soak_ledger`).Scan(&rows); err != nil || rows != 2 {
		t.Errorf("%d rows, want the version and one file, %v", rows, err)
	}
}

func TestFilesReturnedAtSaysThatTheDatabaseFailed(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	database.Close()
	if _, err := database.FilesReturnedAt(t.Context(), kiln(source)); err == nil {
		t.Error("a closed database gives an answer")
	}
}

// TestTheContentOfAPackageBecomesItsVersion upgrades a ledger that kept what
// each lock file named as other content of the version.
func TestTheContentOfAPackageBecomesItsVersion(t *testing.T) {
	t.Parallel()

	const newestMigrationWithoutPackageFiles = 32
	database, pool := upgradedFrom(t, newestMigrationWithoutPackageFiles, `
		INSERT INTO soak_ledger (datasource, registry, package, version, content, first_seen_at, last_seen_at, returned_at) VALUES
			('pypi', '', 'kiln', '1.2.4', 'sha256:a', now() - interval '9 days', now() - interval '4 days', now() - interval '5 days'),
			('pypi', '', 'kiln', '1.2.4', 'sha256:b', now() - interval '8 days', now() - interval '2 days', NULL),
			('pypi', '', 'kiln', '1.2.4', 'missing', now() - interval '6 days', now() - interval '6 days', NULL),
			('pypi', '', 'kiln', '1.2.5', 'sha256:a', now() - interval '9 days', now() - interval '9 days', NULL),
			('pypi', '', 'kiln', '1.2.5', 'missing', now() - interval '6 days', now() - interval '6 days', NULL),
			('pypi', '', 'kiln', '1.2.5', 'sha256:b', now() - interval '3 days', now() - interval '3 days', NULL),
			('docker', '', 'docker.io/library/web', '1.2.4', 'sha256:a', now() - interval '9 days', now() - interval '9 days', NULL)`)
	for version, want := range map[string]struct{ last, returned time.Duration }{"1.2.4": {2 * day, 5 * day}, "1.2.5": {3 * day, 3 * day}} {
		update := kiln()
		update.NewVersion = version
		seen, err := database.Sightings(t.Context(), update)
		if err != nil || seen.OtherContent || !happened(seen.FirstSeenAt, 9*day) || !happened(seen.LastSeenAt, want.last) || !happened(seen.ReturnedAt, want.returned) {
			t.Errorf("%s: %+v, %v", version, seen, err)
		}
	}
	var digests string
	if err := pool.QueryRow(t.Context(), `SELECT string_agg(datasource, ' ') FROM soak_ledger WHERE content LIKE 'sha256:%'`).Scan(&digests); err != nil || digests != "docker" {
		t.Errorf("digests are left for %q, %v", digests, err)
	}
}

func release(version, fingerprint string) facts.Update {
	return facts.Update{Datasource: facts.GitHubReleases, Package: "acme/tool", NewVersion: version, NewDigest: fingerprint}
}

// TestOneReleaseHasOneHistory sees a version under one spelling and asks for
// it under another.
func TestOneReleaseHasOneHistory(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		datasource  facts.Datasource
		seen, asked string
		same        bool
	}{
		"a release first seen with a v":      {facts.GitHubReleases, "v1.2.4", "1.2.4", true},
		"a release first seen without a v":   {facts.GitHubReleases, "1.2.4", "v1.2.4", true},
		"a release with two v, asked by one": {facts.GitHubReleases, "vv1.2.4", "v1.2.4", false},
		"a release with one v, asked by two": {facts.GitHubReleases, "v1.2.4", "vv1.2.4", false},
		"another release":                    {facts.GitHubReleases, "v1.2.4", "1.2.5", false},
		"an image":                           {facts.Container, "v1.2.4", "1.2.4", false},
		"an action":                          {facts.GitHubActions, "v1.2.4", "1.2.4", false},
		"a Go module":                        {facts.Go, "v1.2.4", "1.2.4", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			database := storetest.Open(t)
			under := func(version, content string) facts.Update {
				update := release(version, content)
				update.Datasource = test.datasource
				return update
			}
			if err := database.Observe(t.Context(), under(test.seen, "pinned"), facts.Observation{Digest: "pinned", Unpullable: "pinned", Age: 9 * day}); err != nil {
				t.Fatal(err)
			}
			if seen, err := database.Sightings(t.Context(), under(test.asked, "pinned")); err != nil || seen.FirstSeenAt.IsZero() == test.same {
				t.Errorf("sightings = %+v, %v", seen, err)
			}
			if gone, err := database.StillGone(t.Context(), under(test.asked, "pinned")); err != nil || gone != test.same {
				t.Errorf("still gone = %t, %v", gone, err)
			}
			if err := database.Observe(t.Context(), under(test.asked, "changed"), facts.Observation{Digest: "changed"}); err != nil {
				t.Fatal(err)
			}
			for version, content := range map[string]string{test.seen: "pinned", test.asked: "changed"} {
				if seen, err := database.Sightings(t.Context(), under(version, content)); err != nil || seen.FirstSeenAt.IsZero() || seen.OtherContent != test.same {
					t.Errorf("%s of %s: %+v, %v", content, version, seen, err)
				}
			}
		})
	}
}

// TestTheHistoriesOfAReleaseAreMerged upgrades a ledger that kept a release
// under each spelling of its version. The times are days ago.
func TestTheHistoriesOfAReleaseAreMerged(t *testing.T) {
	t.Parallel()

	type row struct {
		version, content              string
		first, last, returned, pushed int
	}
	type sightings struct{ first, last, returned, missing, gone, moved, pushed int }
	tests := map[string]struct {
		rows, gone []row
		want       sightings
		restarts   bool
	}{
		"only with a v":    {rows: []row{{"v1.2.4", "pinned", 9, 2, 0, 12}}, want: sightings{first: 9, last: 2, pushed: 12}},
		"only without a v": {rows: []row{{"1.2.4", "pinned", 9, 2, 0, 12}}, want: sightings{first: 9, last: 2, pushed: 12}},
		"the same content, first with a v": {
			rows: []row{{"v1.2.4", "pinned", 9, 6, 0, 12}, {"1.2.4", "pinned", 4, 1, 0, 10}},
			want: sightings{first: 9, last: 1, pushed: 10},
		},
		"the same content, first without a v": {
			rows: []row{{"1.2.4", "pinned", 9, 1, 0, 10}, {"v1.2.4", "pinned", 4, 3, 0, 0}},
			want: sightings{first: 9, last: 1, pushed: 10},
		},
		"other content": {
			rows: []row{{"v1.2.4", "pinned", 9, 6, 0, 0}, {"1.2.4", "changed", 4, 1, 0, 0}},
			want: sightings{first: 9, last: 6, moved: 4},
		},
		"a gap that no return was recorded for": {
			rows:     []row{{"v1.2.4", "pinned", 9, 7, 0, 0}, {"1.2.4", "missing", 5, 5, 0, 0}, {"1.2.4", "pinned", 3, 1, 0, 0}},
			want:     sightings{first: 9, last: 1, returned: 1, gone: 5},
			restarts: true,
		},
		"a gap after the return that was recorded": {
			rows:     []row{{"1.2.4", "pinned", 9, 2, 6, 0}, {"1.2.4", "missing", 7, 7, 0, 0}, {"v1.2.4", "missing", 4, 4, 0, 0}},
			want:     sightings{first: 9, last: 2, returned: 2, gone: 4},
			restarts: true,
		},
		"a gap after every sighting": {
			rows:     []row{{"v1.2.4", "pinned", 9, 5, 0, 0}, {"1.2.4", "missing", 2, 2, 0, 0}},
			want:     sightings{first: 9, last: 5, missing: 2, gone: 2},
			restarts: true,
		},
		"a return, and later sightings under the other spelling": {
			rows: []row{{"v1.2.4", "pinned", 9, 6, 6, 0}, {"v1.2.4", "missing", 7, 7, 0, 0}, {"1.2.4", "pinned", 4, 1, 0, 0}},
			want: sightings{first: 9, last: 1, returned: 6, gone: 7},
		},
		"a return under each spelling": {
			rows: []row{{"v1.2.4", "pinned", 9, 5, 6, 0}, {"v1.2.4", "missing", 7, 7, 0, 0}, {"1.2.4", "pinned", 8, 1, 3, 0}, {"1.2.4", "missing", 4, 4, 0, 0}},
			want: sightings{first: 9, last: 1, returned: 3, gone: 4},
		},
		"content that could not be pulled": {
			rows: []row{{"v1.2.4", "pinned", 9, 1, 0, 0}},
			gone: []row{{"v1.2.4", "pinned", 6, 6, 5, 0}, {"1.2.4", "pinned", 7, 3, 0, 0}},
			want: sightings{first: 9, last: 1, returned: 1, gone: 3},
		},
	}
	ago := func(days int) string {
		if days == 0 {
			return "NULL"
		}
		return fmt.Sprintf("now() - interval '%d days'", days)
	}
	seed := []string{`
		INSERT INTO soak_ledger (datasource, registry, package, version, content, first_seen_at, last_seen_at) VALUES
			('github-releases', '', 'acme/twice', 'vv1.2.4', 'pinned', now() - interval '9 days', now()),
			('github-releases', '', 'acme/twice', '1.2.4', 'pinned', now() - interval '5 days', now()),
			('github-releases', '', 'acme/twice', '(repository)', '9', now() - interval '9 days', now()),
			('docker', '', 'acme/twice', 'v1.2.4', 'pinned', now() - interval '9 days', now()),
			('docker', '', 'acme/twice', '1.2.4', 'pinned', now() - interval '5 days', now()),
			('go', '', 'acme/twice', 'v1.2.4', 'pinned', now() - interval '9 days', now())`}
	for name, test := range tests {
		for _, entry := range test.rows {
			seed = append(seed, fmt.Sprintf(`INSERT INTO soak_ledger (datasource, registry, package, version, content, first_seen_at, last_seen_at, returned_at, pushed_at)
				VALUES ('github-releases', '', '%s', '%s', '%s', %s, %s, %s, %s)`, name, entry.version, entry.content, ago(entry.first), ago(entry.last), ago(entry.returned), ago(entry.pushed)))
		}
		for _, entry := range test.gone {
			seed = append(seed, fmt.Sprintf(`INSERT INTO soak_ledger_gone (datasource, registry, package, version, content, first_seen_at, last_seen_at, returned_at)
				VALUES ('github-releases', '', '%s', '%s', '%s', %s, %s, %s)`, name, entry.version, entry.content, ago(entry.first), ago(entry.last), ago(entry.returned)))
		}
	}
	const newestMigrationWithTwoHistories = 38
	database, pool := upgradedFrom(t, newestMigrationWithTwoHistories, seed...)

	for name, test := range tests {
		for _, version := range []string{"v1.2.4", "1.2.4"} {
			update := release(version, "pinned")
			update.Package = name
			seen, err := database.Sightings(t.Context(), update)
			if err != nil || seen.OtherContent != (test.want.moved != 0) {
				t.Errorf("%s, %s: %+v, %v", name, version, seen, err)
			}
			var pushed time.Time
			if seen.PushedAt != nil {
				pushed = *seen.PushedAt
			}
			for field, pair := range map[string]struct {
				at   time.Time
				want int
			}{
				"first seen": {seen.FirstSeenAt, test.want.first}, "last seen": {seen.LastSeenAt, test.want.last}, "returned": {seen.ReturnedAt, test.want.returned},
				"missing": {seen.MissingAt, test.want.missing}, "gone": {seen.GoneAnswerAt, test.want.gone}, "moved": {seen.MovedAt, test.want.moved}, "pushed": {pushed, test.want.pushed},
			} {
				if !happened(pair.at, time.Duration(pair.want)*day) {
					t.Errorf("%s, %s: %s at %v, want %d days ago", name, version, field, pair.at, pair.want)
				}
			}
		}
		if !test.restarts {
			continue
		}
		update := release("v1.2.4", "pinned")
		update.Package = name
		if err := database.Observe(t.Context(), update, facts.Observation{Digest: "pinned"}); err != nil {
			t.Fatal(err)
		}
		if seen, err := database.Sightings(t.Context(), update); err != nil || !happened(seen.ReturnedAt, time.Second) || !seen.ReturnedAt.Equal(seen.LastSeenAt) {
			t.Errorf("%s: the next answer gives %+v, %v", name, seen, err)
		}
	}

	twice := release("vv1.2.4", "pinned")
	twice.Package = "acme/twice"
	if seen, err := database.Sightings(t.Context(), twice); err != nil || !happened(seen.FirstSeenAt, 9*day) {
		t.Errorf("a version with two v: %+v, %v", seen, err)
	}
	var kept string
	err := pool.QueryRow(t.Context(), `
		SELECT string_agg(concat_ws(' ', datasource, version, content, extract(day FROM now() - first_seen_at)), ', ' ORDER BY datasource, version COLLATE "C")
		FROM soak_ledger WHERE package = 'acme/twice'`).Scan(&kept)
	const want = "docker 1.2.4 pinned 5, docker v1.2.4 pinned 9, github-releases (repository) 9 9, github-releases 1.2.4 pinned 5, github-releases v1.2.4 pinned 9, go v1.2.4 pinned 9"
	if err != nil || kept != want {
		t.Errorf("the ledger has %s, %v\nwant %s", kept, err, want)
	}
	var unread int
	err = pool.QueryRow(t.Context(), `
		SELECT count(*) FROM (SELECT package, version FROM soak_ledger WHERE datasource = 'github-releases' UNION ALL SELECT package, version FROM soak_ledger_gone) entry
		WHERE starts_with(version, 'v') AND package <> 'acme/twice'`).Scan(&unread)
	if err != nil || unread != 0 {
		t.Errorf("%d rows are left under a version that nobody asks for, %v", unread, err)
	}
}
