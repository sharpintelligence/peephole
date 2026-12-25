package store_test

import (
	"strings"
	"testing"
	"time"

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

// TestLogHeadThatIsSetAside runs the statements the documentation gives an
// operator for a checksum database that contradicts itself.
func TestLogHeadThatIsSetAside(t *testing.T) {
	t.Parallel()

	const verifier, signed = "sums.example.com+0123abcd", "go.sum database tree\n2\nhash\n\n— sums.example.com signature\n"
	database, databaseURL := storetest.OpenWithURL(t)
	pool := storetest.Pool(t, databaseURL)
	if saved, err := database.SaveLogHead(t.Context(), verifier, nil, []byte(signed)); err != nil || !saved {
		t.Fatalf("saved %t, error %v", saved, err)
	}
	export := func() map[string]string {
		rows, err := pool.Query(t.Context(), `SELECT verifier, encode(head, 'escape') AS head, saved_at FROM checksum_log_heads`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		heads := map[string]string{}
		for rows.Next() {
			var name, head string
			var savedAt time.Time
			if err := rows.Scan(&name, &head, &savedAt); err != nil {
				t.Fatal(err)
			}
			heads[name] = head
		}
		return heads
	}
	if heads := export(); len(heads) != 1 || !strings.HasPrefix(heads[verifier], "go.sum database tree\n2\nhash\n\n") {
		t.Errorf("exported %q", heads)
	}
	moved, err := pool.Exec(t.Context(), `UPDATE checksum_log_heads SET verifier = verifier || ' set aside 2026-01-31' WHERE verifier NOT LIKE '% set aside %'`)
	if err != nil || moved.RowsAffected() != 1 {
		t.Fatalf("%d rows are set aside, error %v", moved.RowsAffected(), err)
	}
	if head, err := database.LogHead(t.Context(), verifier); err != nil || len(head) != 0 {
		t.Errorf("head %q after it was set aside, error %v", head, err)
	}
	if saved, err := database.SaveLogHead(t.Context(), verifier, nil, []byte("next")); err != nil || !saved {
		t.Errorf("the next state is not trusted as the first one was: saved %t, error %v", saved, err)
	}
	if heads := export(); len(heads) != 2 || heads[verifier] != "next" || !strings.HasPrefix(heads[verifier+" set aside 2026-01-31"], "go.sum database tree") {
		t.Errorf("the evidence is gone: %q", heads)
	}
}
