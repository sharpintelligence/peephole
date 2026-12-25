package facts_test

import (
	"cmp"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
)

func TestWhenAVersionReturned(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	on := func(day int) time.Time { return start.AddDate(0, 0, day) }
	recorded := func(day int) *time.Time { at := on(day); return &at }
	served := func(content string, first, last int, returned *time.Time) facts.LedgerEntry {
		return facts.LedgerEntry{Content: content, FirstSeenAt: on(first), LastSeenAt: on(last), ReturnedAt: returned}
	}
	for name, test := range map[string]struct {
		entries           []facts.LedgerEntry
		pinned            string
		returned, missing time.Time
	}{
		"never missing":                    {entries: []facts.LedgerEntry{served("pinned", 1, 9, nil)}},
		"gone and back":                    {entries: []facts.LedgerEntry{served("pinned", 1, 10, recorded(9)), served("missing", 2, 8, nil)}, returned: on(9)},
		"gone twice":                       {entries: []facts.LedgerEntry{served("pinned", 1, 20, recorded(15)), served("missing", 2, 14, nil)}, returned: on(15)},
		"return not recorded":              {entries: []facts.LedgerEntry{served("pinned", 1, 10, nil), served("missing", 2, 8, nil)}, returned: on(10)},
		"return recorded before the gap":   {entries: []facts.LedgerEntry{served("pinned", 1, 20, recorded(9)), served("missing", 2, 14, nil)}, returned: on(20)},
		"missing at the recorded return":   {entries: []facts.LedgerEntry{served("pinned", 1, 20, recorded(9)), served("missing", 2, 9, nil)}, returned: on(9)},
		"missing at the last sighting":     {entries: []facts.LedgerEntry{served("pinned", 1, 9, nil), served("missing", 2, 9, nil)}, returned: on(9)},
		"missing at the first sighting":    {entries: []facts.LedgerEntry{served("pinned", 1, 9, nil), served("missing", 1, 1, nil)}},
		"missing only before":              {entries: []facts.LedgerEntry{served("missing", 0, 0, nil), served("pinned", 1, 9, nil)}},
		"missing only afterwards":          {entries: []facts.LedgerEntry{served("pinned", 1, 9, nil), served("missing", 10, 12, nil)}, missing: on(12)},
		"back before, missing again":       {entries: []facts.LedgerEntry{served("pinned", 1, 9, recorded(6)), served("missing", 2, 12, nil)}, returned: on(6), missing: on(12)},
		"other content in between":         {entries: []facts.LedgerEntry{served("pinned", 1, 9, nil), served("other", 3, 5, nil)}},
		"other content after the return":   {entries: []facts.LedgerEntry{served("pinned", 1, 9, recorded(6)), served("missing", 2, 5, nil), served("other", 10, 12, nil)}, returned: on(6)},
		"the pinned content never served":  {entries: []facts.LedgerEntry{served("other", 1, 9, recorded(6)), served("missing", 2, 5, nil)}},
		"the update pins a missing answer": {entries: []facts.LedgerEntry{served("missing", 1, 9, recorded(6))}, pinned: facts.VersionMissing},
	} {
		got := facts.SightingsIn(test.entries, cmp.Or(test.pinned, "pinned"), "old")
		if !got.ReturnedAt.Equal(test.returned) || !got.MissingAt.Equal(test.missing) {
			t.Errorf("%s: returned at %v and missing at %v, want %v and %v", name, got.ReturnedAt, got.MissingAt, test.returned, test.missing)
		}
	}
}
