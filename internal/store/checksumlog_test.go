package store_test

import (
	"testing"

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
