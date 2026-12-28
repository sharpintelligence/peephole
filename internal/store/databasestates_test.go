package store_test

import (
	"sync"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

const vulnerabilities = "https://vulnerabilities.example.com"

func TestTheStateOfAVulnerabilityDatabaseOnlyMovesForward(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	first := time.Date(2026, 5, 12, 12, 0, 0, 0, time.UTC)
	if newest, err := database.NewestState(t.Context(), vulnerabilities); err != nil || !newest.IsZero() {
		t.Errorf("newest state %s before any was used, error %v", newest, err)
	}
	for _, step := range []struct{ saved, newest time.Time }{
		{first, first},
		{first, first},
		{first.Add(time.Hour), first.Add(time.Hour)},
		{first, first.Add(time.Hour)},
		{first.Add(time.Hour + 1500*time.Nanosecond), first.Add(time.Hour + time.Microsecond)},
	} {
		if newest, err := database.SaveState(t.Context(), vulnerabilities, step.saved); err != nil || !newest.Equal(step.newest) {
			t.Errorf("saved %s: newest state %s, want %s, error %v", step.saved, newest, step.newest, err)
		}
		if newest, err := database.NewestState(t.Context(), vulnerabilities); err != nil || !newest.Equal(step.newest) {
			t.Errorf("after %s was saved: newest state %s, want %s, error %v", step.saved, newest, step.newest, err)
		}
	}
	if newest, err := database.NewestState(t.Context(), "https://other.example.com"); err != nil || !newest.IsZero() {
		t.Errorf("another database has the state %s, error %v", newest, err)
	}
	database.Close()
	if _, err := database.NewestState(t.Context(), vulnerabilities); err == nil {
		t.Error("no error from a closed database")
	}
	if _, err := database.SaveState(t.Context(), vulnerabilities, first); err == nil {
		t.Error("no error from a closed database")
	}
}

func TestReplicasThatSaveStatesAtOnceKeepTheNewest(t *testing.T) {
	t.Parallel()

	const replicas = 8
	database := storetest.Open(t)
	first := time.Date(2026, 5, 12, 12, 0, 0, 0, time.UTC)
	var running sync.WaitGroup
	for number := range replicas {
		running.Go(func() {
			state := first.Add(time.Duration(number) * time.Hour)
			if newest, err := database.SaveState(t.Context(), vulnerabilities, state); err != nil || newest.Before(state) {
				t.Errorf("saved %s: newest state %s, error %v", state, newest, err)
			}
		})
	}
	running.Wait()
	if newest, err := database.NewestState(t.Context(), vulnerabilities); err != nil || !newest.Equal(first.Add((replicas-1)*time.Hour)) {
		t.Errorf("newest state %s, error %v", newest, err)
	}
}

// TestAStateThatIsForgotten runs the statements the documentation gives an
// operator for a vulnerability database that really went back.
func TestAStateThatIsForgotten(t *testing.T) {
	t.Parallel()

	const address = "https://vuln.go.dev"
	database, databaseURL := storetest.OpenWithURL(t)
	pool := storetest.Pool(t, databaseURL)
	state := time.Date(2026, 5, 12, 12, 0, 0, 0, time.UTC)
	if _, err := database.SaveState(t.Context(), address, state); err != nil {
		t.Fatal(err)
	}
	var name string
	var modified, savedAt time.Time
	if err := pool.QueryRow(t.Context(), `SELECT address, modified, saved_at FROM vulnerability_database_states`).Scan(&name, &modified, &savedAt); err != nil || name != address || !modified.Equal(state) || savedAt.IsZero() {
		t.Errorf("exported %q, %s, %s, error %v", name, modified, savedAt, err)
	}
	if deleted, err := pool.Exec(t.Context(), `DELETE FROM vulnerability_database_states WHERE address = 'https://vuln.go.dev'`); err != nil || deleted.RowsAffected() != 1 {
		t.Fatalf("%d rows deleted, error %v", deleted.RowsAffected(), err)
	}
	earlier := state.Add(-time.Hour)
	if newest, err := database.SaveState(t.Context(), address, earlier); err != nil || !newest.Equal(earlier) {
		t.Errorf("newest state %s after the later one was deleted, error %v", newest, err)
	}
}
