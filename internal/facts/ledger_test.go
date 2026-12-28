package facts_test

import (
	"cmp"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
)

func TestContentThatCouldNotBePulled(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	on := func(day int) time.Time { return start.AddDate(0, 0, day) }
	served := func(content string, first, last int) facts.LedgerEntry {
		return facts.LedgerEntry{Content: content, FirstSeenAt: on(first), LastSeenAt: on(last)}
	}
	gap := func(content string, first, last, returned int) facts.LedgerEntry {
		entry := facts.LedgerEntry{Content: content, FirstSeenAt: on(first), LastSeenAt: on(last), Unpullable: true}
		if returned != 0 {
			at := on(returned)
			entry.ReturnedAt = &at
		}
		return entry
	}
	back := func(entry facts.LedgerEntry, returned int) facts.LedgerEntry {
		at := on(returned)
		entry.ReturnedAt = &at
		return entry
	}
	for name, test := range map[string]struct {
		entries        []facts.LedgerEntry
		returned, gone time.Time
	}{
		"back under the tag or by its digest":    {[]facts.LedgerEntry{served("pinned", 1, 3), served("other", 4, 12), gap("pinned", 4, 8, 9)}, on(9), on(8)},
		"return not recorded, seen later":        {[]facts.LedgerEntry{served("pinned", 1, 10), gap("pinned", 4, 8, 0)}, on(10), on(8)},
		"return not recorded, not seen later":    {[]facts.LedgerEntry{served("pinned", 1, 3), gap("pinned", 4, 8, 0)}, on(8), on(8)},
		"return from before the gap, seen later": {[]facts.LedgerEntry{served("pinned", 1, 10), gap("pinned", 4, 8, 6)}, on(10), on(8)},
		"return from before the gap":             {[]facts.LedgerEntry{served("pinned", 1, 6), gap("pinned", 4, 8, 6)}, on(8), on(8)},
		"returned at the last answer without it": {[]facts.LedgerEntry{served("pinned", 1, 3), gap("pinned", 4, 8, 8)}, on(8), on(8)},
		"before the first sighting":              {[]facts.LedgerEntry{gap("pinned", 1, 3, 5), served("pinned", 5, 9)}, time.Time{}, on(3)},
		"at the first sighting":                  {[]facts.LedgerEntry{gap("pinned", 1, 5, 5), served("pinned", 5, 9)}, time.Time{}, on(5)},
		"the version was missing later":          {[]facts.LedgerEntry{back(served("pinned", 1, 20), 15), served(facts.VersionMissing, 12, 14), gap("pinned", 4, 8, 9)}, on(15), on(14)},
		"the version was missing before":         {[]facts.LedgerEntry{back(served("pinned", 1, 20), 6), served(facts.VersionMissing, 4, 5), gap("pinned", 8, 14, 15)}, on(15), on(14)},
		"the version was missing at first":       {[]facts.LedgerEntry{served(facts.VersionMissing, 0, 0), served("pinned", 1, 20)}, time.Time{}, on(0)},
		"other content could not be pulled":      {[]facts.LedgerEntry{served("pinned", 1, 9), gap("other", 4, 8, 0)}, time.Time{}, time.Time{}},
		"other content under the tag":            {[]facts.LedgerEntry{served("other", 0, 4), served("pinned", 1, 9)}, time.Time{}, time.Time{}},
	} {
		got := facts.SightingsIn(test.entries, "pinned", "old")
		if !got.ReturnedAt.Equal(test.returned) || !got.GoneAnswerAt.Equal(test.gone) || !got.MissingAt.IsZero() {
			t.Errorf("%s: returned at %v, gone at %v, missing at %v, want %v, %v and never", name, got.ReturnedAt, got.GoneAnswerAt, got.MissingAt, test.returned, test.gone)
		}
		for _, entry := range test.entries {
			if entry.Unpullable && entry.Content == "pinned" && !got.ReturnedAt.IsZero() && got.ReturnedAt.Before(entry.LastSeenAt) {
				t.Errorf("%s: returned at %v, before the last answer without it at %v", name, got.ReturnedAt, entry.LastSeenAt)
			}
		}
	}
}

func TestContentThatCouldNotBePulledIsNoSighting(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	entry := func(content string, first, last int, unpullable bool) facts.LedgerEntry {
		return facts.LedgerEntry{Content: content, FirstSeenAt: start.AddDate(0, 0, first), LastSeenAt: start.AddDate(0, 0, last), Unpullable: unpullable}
	}
	if got := facts.SightingsIn([]facts.LedgerEntry{entry("pinned", 1, 9, true), entry("other", 1, 9, false)}, "pinned", "old"); got != (facts.Sightings{}) {
		t.Errorf("never served: %+v", got)
	}
	for name, served := range map[string][]facts.LedgerEntry{
		"the pinned content only":  {entry("pinned", 2, 5, false)},
		"other content afterwards": {entry("pinned", 2, 5, false), entry("newer", 6, 9, false)},
		"older content afterwards": {entry("older", 1, 9, false), entry("pinned", 2, 5, false)},
	} {
		want := facts.SightingsIn(served, "pinned", "old")
		for _, content := range []string{"old", "older", "newer"} {
			if got := facts.SightingsIn(append([]facts.LedgerEntry{entry(content, 0, 12, true)}, served...), "pinned", "old"); got != want {
				t.Errorf("%s, %s could not be pulled: %+v, want %+v", name, content, got, want)
			}
		}
	}
}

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
