package store_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/store"
	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

func TestFailuresAreDatedFromTheFirstInARow(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	lease := storetest.Lease(t, database)
	first, other := storetest.Snapshot(7).Subject, storetest.Snapshot(8).Subject
	pushed, retargeted := first, first
	pushed.HeadSHA, retargeted.BaseBranch = "2222222222222222222222222222222222222222", "release"
	failed := func(step, cause string) []facts.FailedStep { return []facts.FailedStep{{Step: step, Cause: cause}} }
	start := time.Date(2026, 5, 12, 12, 0, 0, 0, time.UTC)
	for _, step := range []struct {
		name    string
		subject facts.Subject
		failed  []facts.FailedStep
		after   time.Duration
		since   time.Duration
		told    string
	}{
		{"nothing failed yet", first, nil, 0, 0, ""},
		{"the first failure", first, failed("lookup", "one"), 0, 0, "one"},
		{"another pull request", other, failed("lookup", "other"), time.Hour, time.Hour, "other"},
		{"the same step with another text", first, failed("lookup", "two"), 2 * time.Hour, 0, "one"},
		{"another step", first, failed("scan", "three\x00"), 3 * time.Hour, 0, "three\uFFFD"},
		{"the text of a day ago", first, failed("scan", "four"), 3*time.Hour + policy.FailuresPass, 0, "three\uFFFD"},
		{"the text of more than a day ago", first, failed("scan", "five"), 4*time.Hour + policy.FailuresPass, 0, "five"},
		{"a clock that went back", first, failed("lookup", "early"), -time.Hour, 0, "early"},
		{"a success ends it", first, nil, 30 * time.Hour, 0, ""},
		{"a failure after that", first, failed("scan", "six"), 31 * time.Hour, 31 * time.Hour, "six"},
		{"another commit", pushed, failed("scan", "seven"), 32 * time.Hour, 32 * time.Hour, "seven"},
		{"another base branch", retargeted, failed("scan", "eight"), 33 * time.Hour, 33 * time.Hour, "eight"},
		{"the other one goes on", other, failed("lookup", "nine"), 5 * time.Hour, time.Hour, "other"},
	} {
		failing, err := database.NoteFailures(t.Context(), lease, step.subject, step.failed, start.Add(step.after))
		if err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		if step.told == "" {
			if len(failing.Steps) != 0 || !failing.Since.IsZero() {
				t.Errorf("%s: %+v", step.name, failing)
			}
			continue
		}
		if !failing.Since.Equal(start.Add(step.since)) || !slices.Equal(failing.Steps, failed(step.failed[0].Step, step.told)) {
			t.Errorf("%s: %+v", step.name, failing)
		}
	}

	if err := database.CloseMissing(t.Context(), lease, other.Repository, []int{first.Number}); err != nil {
		t.Fatal(err)
	}
	later := start.Add(40 * time.Hour)
	if failing, err := database.NoteFailures(t.Context(), lease, other, failed("lookup", "ten"), later); err != nil || !failing.Since.Equal(later) {
		t.Errorf("after it was closed: %+v, %v", failing, err)
	}
	if failing, err := database.NoteFailures(t.Context(), lease, retargeted, failed("scan", "eight"), later); err != nil || !failing.Since.Equal(start.Add(33*time.Hour)) {
		t.Errorf("one that stayed open: %+v, %v", failing, err)
	}
	lost := store.Lease{Name: lease.Name, Owner: "somebody else"}
	if _, err := database.NoteFailures(t.Context(), lost, first, nil, later); !errors.Is(err, store.ErrLeaseLost) {
		t.Errorf("without the lease: %v", err)
	}
}
