package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/store"
	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

func TestLogHeadIsReplacedOnlyByWhoKnowsIt(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	for _, step := range []struct {
		old, next string
		saved     bool
		head      string
	}{
		{"unknown", "first", false, ""},
		{"", "first", true, "first"},
		{"", "second", false, "first"},
		{"other", "second", false, "first"},
		{"first", "second", true, "second"},
	} {
		saved, err := database.SaveLogHead(t.Context(), "key", []byte(step.old), []byte(step.next))
		if err != nil || saved != step.saved {
			t.Errorf("%q to %q: saved %t, error %v", step.old, step.next, saved, err)
		}
		if head, err := database.LogHead(t.Context(), "key"); err != nil || string(head) != step.head {
			t.Errorf("%q to %q: head %q, error %v", step.old, step.next, head, err)
		}
	}
	if head, err := database.LogHead(t.Context(), "another key"); err != nil || len(head) != 0 {
		t.Errorf("another key has the head %q, error %v", head, err)
	}
	database.Close()
	if _, err := database.LogHead(t.Context(), "key"); err == nil {
		t.Error("no error from a closed database")
	}
	if _, err := database.SaveLogHead(t.Context(), "key", nil, nil); err == nil {
		t.Error("no error from a closed database")
	}
}

func TestFirstRecordOfAForkStays(t *testing.T) {
	t.Parallel()

	const verifier = "sums.example.com+0123abcd"
	database := storetest.Open(t)
	if _, err := database.SaveLogHead(t.Context(), verifier, nil, []byte("head")); err != nil {
		t.Fatal(err)
	}
	save := func(kind, head, evidence string) {
		t.Helper()
		if err := database.SaveLogFork(t.Context(), verifier, kind, []byte(head), evidence); err != nil {
			t.Fatal(err)
		}
	}
	save("marker", "head", "marked")
	if kind, evidence, _, found, err := database.LogFork(t.Context(), verifier); err != nil || !found || kind != "marker" || evidence != "marked" {
		t.Errorf("%s %q, found %t, error %v", kind, evidence, found, err)
	}
	save("proof", "head", "proven")
	save("proof", "later", "proven again")
	save("marker", "later", "marked again")
	kind, evidence, seenAt, found, err := database.LogFork(t.Context(), verifier)
	if err != nil || !found || kind != "proof" || evidence != "proven" || time.Since(seenAt).Abs() > time.Hour {
		t.Errorf("%s %q of %v, found %t, error %v", kind, evidence, seenAt, found, err)
	}
	if _, _, _, found, err := database.LogFork(t.Context(), "another key"); err != nil || found {
		t.Errorf("another key has a proof: %t, error %v", found, err)
	}
	forks, err := database.LogForks(t.Context())
	if err != nil || len(forks) != 2 {
		t.Fatalf("records %v, error %v", forks, err)
	}
	for index, want := range []store.SavedLogFork{{Kind: "marker", Evidence: "marked"}, {Kind: "proof", Evidence: "proven"}} {
		if got := forks[index]; got.Verifier != verifier || got.Kind != want.Kind || string(got.Head) != "head" || got.Evidence != want.Evidence || got.SeenAt.IsZero() {
			t.Errorf("record %d is %+v, want %+v", index, got, want)
		}
	}
	if err := database.SaveLogFork(t.Context(), verifier, "rumour", []byte("head"), "x"); err == nil {
		t.Error("a record of an unknown kind is saved")
	}
}

func TestLogHeadThatIsSetAside(t *testing.T) {
	t.Parallel()

	const verifier, other = "sums.example.com+0123abcd", "sums.example.com+4567cdef"
	database, ctx := storetest.Open(t), t.Context()
	at := time.Date(2026, 1, 31, 11, 0, 0, 0, time.FixedZone("", 3600))
	save := func(key, head string) {
		t.Helper()
		if saved, err := database.SaveLogHead(ctx, key, nil, []byte(head)); err != nil || !saved {
			t.Fatalf("%s: saved %t, error %v", key, saved, err)
		}
		for _, kind := range []string{"marker", "proof"} {
			if err := database.SaveLogFork(ctx, key, kind, []byte(head), kind+" of "+head); err != nil {
				t.Fatal(err)
			}
		}
	}
	save(verifier, "first")
	save(other, "other")
	aside, err := database.SetLogHeadAside(ctx, verifier, at)
	if err != nil || aside != verifier+" set aside 2026-01-31T10:00:00Z" {
		t.Fatalf("set aside as %q, error %v", aside, err)
	}
	if head, err := database.LogHead(ctx, verifier); err != nil || len(head) != 0 {
		t.Errorf("head %q after it was set aside, error %v", head, err)
	}
	if _, _, _, found, err := database.LogFork(ctx, verifier); err != nil || found {
		t.Errorf("the proof still holds after it was set aside: %t, error %v", found, err)
	}
	if _, evidence, _, found, err := database.LogFork(ctx, other); err != nil || !found || evidence != "proof of other" {
		t.Errorf("the proof of the other key is gone: %q, error %v", evidence, err)
	}
	for _, unknown := range []string{verifier, aside, "unknown", ""} {
		if _, err := database.SetLogHeadAside(ctx, unknown, at.Add(time.Minute)); !errors.Is(err, store.ErrLogHeadUnknown) {
			t.Errorf("%q: %v", unknown, err)
		}
	}
	save(verifier, "second")
	if _, err := database.SetLogHeadAside(ctx, verifier, at); err == nil {
		t.Error("two states are set aside under one name")
	}
	again, err := database.SetLogHeadAside(ctx, verifier, at.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{aside: "first", again: "second", other: "other"}
	heads, err := database.LogHeads(ctx)
	if err != nil || len(heads) != len(want) {
		t.Fatalf("heads %v, error %v", heads, err)
	}
	for _, head := range heads {
		if string(head.Head) != want[head.Verifier] || head.SavedAt.IsZero() {
			t.Errorf("%q has the head %q of %v", head.Verifier, head.Head, head.SavedAt)
		}
	}
	forks, err := database.LogForks(ctx)
	if err != nil || len(forks) != 2*len(want) {
		t.Fatalf("records %v, error %v", forks, err)
	}
	for _, fork := range forks {
		if string(fork.Head) != want[fork.Verifier] || fork.Evidence != fork.Kind+" of "+want[fork.Verifier] {
			t.Errorf("%q has the record %+v", fork.Verifier, fork)
		}
	}
}

// TestProofWithoutASavedState has an operator who deleted the state by hand.
func TestProofWithoutASavedState(t *testing.T) {
	t.Parallel()

	database, pool := openedDatabase(t)
	if _, err := database.SaveLogHead(t.Context(), "key", nil, []byte("head")); err != nil {
		t.Fatal(err)
	}
	if err := database.SaveLogFork(t.Context(), "key", "proof", []byte("head"), "proven"); err != nil {
		t.Fatal(err)
	}
	change(t, pool, `DELETE FROM checksum_log_heads`)
	if _, err := database.SetLogHeadAside(t.Context(), "key", time.Now()); err != nil {
		t.Errorf("nothing ends the hold of the proof: %v", err)
	}
}

// TestRecordOfAStateThatIsNoLongerSaved has a replica that saves what it found
// after the state it compared with has changed.
func TestRecordOfAStateThatIsNoLongerSaved(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		change func(context.Context, *store.Store) error
		saved  bool
	}{
		"set aside": {func(ctx context.Context, database *store.Store) error {
			_, err := database.SetLogHeadAside(ctx, "key", time.Now())
			return err
		}, false},
		"replaced by a newer one": {func(ctx context.Context, database *store.Store) error {
			_, err := database.SaveLogHead(ctx, "key", []byte("head"), []byte("newer"))
			return err
		}, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			database, ctx := storetest.Open(t), t.Context()
			if _, err := database.SaveLogHead(ctx, "key", nil, []byte("head")); err != nil {
				t.Fatal(err)
			}
			if err := test.change(ctx, database); err != nil {
				t.Fatal(err)
			}
			for _, kind := range []string{"marker", "proof"} {
				if err := database.SaveLogFork(ctx, "key", kind, []byte("head"), kind); err != nil {
					t.Fatal(err)
				}
			}
			if _, _, _, found, err := database.LogFork(ctx, "key"); err != nil || found != test.saved {
				t.Errorf("the proof holds: %t, error %v", found, err)
			}
			if forks, err := database.LogForks(ctx); err != nil || len(forks) > 0 != test.saved {
				t.Errorf("records %v, error %v", forks, err)
			}
		})
	}
}

// TestRecordWhileAKeyIsSetAside has a replica that saves a proof while the
// command has renamed the state but not yet the records.
func TestRecordWhileAKeyIsSetAside(t *testing.T) {
	t.Parallel()

	database, pool := openedDatabase(t)
	ctx := t.Context()
	if _, err := database.SaveLogHead(ctx, "key", nil, []byte("head")); err != nil {
		t.Fatal(err)
	}
	command, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = command.Rollback(context.WithoutCancel(ctx)) }()
	if _, err := command.Exec(ctx, `UPDATE checksum_log_heads SET verifier = 'key set aside'`); err != nil {
		t.Fatal(err)
	}
	saved := make(chan error, 1)
	go func() { saved <- database.SaveLogFork(ctx, "key", "proof", []byte("head"), "proven") }()
	select {
	case err := <-saved:
		t.Fatalf("the proof does not wait for the command: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := command.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-saved; err != nil {
		t.Fatal(err)
	}
	if _, _, _, found, err := database.LogFork(ctx, "key"); err != nil || found {
		t.Errorf("the proof holds after the key was set aside: %t, error %v", found, err)
	}
}

func TestChecksumLogOfAClosedDatabase(t *testing.T) {
	t.Parallel()

	database, ctx := storetest.Open(t), t.Context()
	database.Close()
	for name, use := range map[string]func() error{
		"read proof":   func() error { _, _, _, _, err := database.LogFork(ctx, "key"); return err },
		"save record":  func() error { return database.SaveLogFork(ctx, "key", "proof", []byte("head"), "x") },
		"list states":  func() error { _, err := database.LogHeads(ctx); return err },
		"list records": func() error { _, err := database.LogForks(ctx); return err },
		"set aside":    func() error { _, err := database.SetLogHeadAside(ctx, "key", time.Now()); return err },
	} {
		if use() == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
