package govulndb_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/govulndb"
	"github.com/sharpintelligence/peephole/internal/store"
	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

const (
	rolledBack = "the Go vulnerability database is older than the one that answered before"
	unknownAge = "peephole could not look up or save which state of the Go vulnerability database it used last"
)

var errStates = errors.New("the states are gone")

// unscanned enriches one update and returns why it was not scanned.
func unscanned(t *testing.T, database *govulndb.Enricher) (string, error) {
	t.Helper()
	snapshot := facts.Snapshot{Updates: []facts.Update{moving(web, "v1.2.3", "v1.3.0")}}
	err := database.Enrich(t.Context(), &snapshot)
	report, found := snapshot.Advisories.For(snapshot.Updates[0])
	if !found || (report.Unscanned == "") != (err == nil) {
		t.Fatalf("report %+v, error %v", report, err)
	}
	return report.Unscanned, err
}

func TestAnOlderStateIsNoticedAfterARestartAndByAnotherReplica(t *testing.T) {
	t.Parallel()

	databaseURL := storetest.DatabaseURL(t)
	start := func() *store.Store {
		states, err := store.Open(t.Context(), databaseURL)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(states.Close)
		if _, err := states.Migrate(t.Context()); err != nil {
			t.Fatal(err)
		}
		return states
	}
	entry := affecting(`{"introduced": "1.3.0"}`)
	later := changed.Add(time.Hour)
	newer := published(later, later, later, entry)

	first, answers := newDatabase(t, newer)
	replica := func(states govulndb.States) *govulndb.Enricher {
		return &govulndb.Enricher{HTTP: first.HTTP, Database: first.Database, States: states, Now: first.Now}
	}
	stopped := start()
	if reason, err := unscanned(t, replica(stopped)); reason != "" {
		t.Fatalf("%s: %v", reason, err)
	}
	stopped.Close()

	restarted, other := replica(start()), replica(start())
	answers.replace(unchanged(entry))
	for name, database := range map[string]*govulndb.Enricher{"restarted": restarted, "other": other} {
		if reason, err := unscanned(t, database); reason != rolledBack {
			t.Errorf("%s: %q, error %v", name, reason, err)
		}
	}
	answers.replace(newer)
	if reason, err := unscanned(t, restarted); reason != "" {
		t.Errorf("the state that was used before: %s: %v", reason, err)
	}
}

// overtaken is what a replica sees while another one uses a newer state.
type overtaken struct {
	govulndb.HeldStates
	by time.Time
}

func (o *overtaken) SaveState(ctx context.Context, address string, modified time.Time) (time.Time, error) {
	if _, err := o.HeldStates.SaveState(ctx, address, o.by); err != nil {
		return time.Time{}, err
	}
	return o.HeldStates.SaveState(ctx, address, modified)
}

type unreadable struct{ govulndb.HeldStates }

func (*unreadable) NewestState(context.Context, string) (time.Time, error) {
	return time.Time{}, errStates
}

type unwritable struct{ govulndb.HeldStates }

func (*unwritable) SaveState(context.Context, string, time.Time) (time.Time, error) {
	return time.Time{}, errStates
}

func TestStatesThatRuleOutAnAnswer(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		states govulndb.States
		reason string
		cause  error
	}{
		"another replica used a newer state meanwhile":  {&overtaken{by: changed.Add(time.Hour)}, rolledBack, nil},
		"another replica used the same state meanwhile": {&overtaken{by: changed}, "", nil},
		"states that cannot be read":                    {&unreadable{}, unknownAge, errStates},
		"states that cannot be saved":                   {&unwritable{}, unknownAge, errStates},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			database, _ := newDatabase(t, unchanged(affecting(`{"introduced": "1.3.0"}`)))
			database.States = test.states
			if reason, err := unscanned(t, database); reason != test.reason || !errors.Is(err, test.cause) && test.cause != nil {
				t.Errorf("reason %q, error %v, want %q because of %v", reason, err, test.reason, test.cause)
			}
		})
	}
}
