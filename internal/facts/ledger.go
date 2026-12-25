package facts

import "time"

// VersionMissing stands in a ledger for the content of a version the registry did not have.
const VersionMissing = "missing"

// LedgerEntry is what a registry was seen to serve for one version, and when
// for the first and the last time. PushedAt is the latest push it reported.
// ReturnedAt is the first time it served this content after it last did not
// have the version, and nil if that was never recorded.
type LedgerEntry struct {
	Content     string
	FirstSeenAt time.Time
	LastSeenAt  time.Time
	PushedAt    *time.Time
	ReturnedAt  *time.Time
}

// SightingsIn works out what the entries of one version say about the content
// an update pins, which replaces other content. It is empty if the registry
// was never seen to serve the pinned content for this version.
//
// The tag went back if content it served before the pinned one, or the content
// the update replaces, was seen after the pinned one was seen for the last time.
//
// The version returned if the registry did not have it after it first served
// the pinned content and served that content again later. Where no entry
// records when, or the record is older than such an answer, the last sighting
// of the pinned content stands for the return: nothing earlier is known to
// come after the gap. An answer at the very moment of that last sighting
// counts as a gap too.
func SightingsIn(entries []LedgerEntry, pinned, replaced string) Sightings {
	var known LedgerEntry
	for _, entry := range entries {
		if entry.Content == pinned && pinned != VersionMissing {
			known = entry
		}
	}
	if known.Content == "" {
		return Sightings{}
	}
	found := Sightings{FirstSeenAt: known.FirstSeenAt, LastSeenAt: known.LastSeenAt, PushedAt: known.PushedAt, ReplacedUnseen: true}
	if known.ReturnedAt != nil {
		found.ReturnedAt = *known.ReturnedAt
	}
	recorded := found.ReturnedAt
	for _, entry := range entries {
		later := entry.LastSeenAt.After(known.LastSeenAt)
		if entry.Content != pinned && entry.LastSeenAt.After(found.OtherAnswerAt) {
			found.OtherAnswerAt = entry.LastSeenAt
		}
		switch entry.Content {
		case pinned:
			found.ReplacedUnseen = found.ReplacedUnseen && pinned != replaced
			continue
		case VersionMissing:
			if later {
				found.MissingAt = entry.LastSeenAt
			}
			if entry.LastSeenAt.After(known.FirstSeenAt) && !later && entry.LastSeenAt.After(recorded) {
				found.ReturnedAt = known.LastSeenAt
			}
			continue
		case replaced:
			found.ReplacedUnseen = false
		}
		found.OtherContent = true
		cameAfter := entry.FirstSeenAt.After(known.FirstSeenAt)
		found.WentBack = found.WentBack || later && (!cameAfter || entry.Content == replaced)
		if cameAfter && (found.MovedAt.IsZero() || entry.FirstSeenAt.Before(found.MovedAt)) {
			found.MovedAt = entry.FirstSeenAt
		}
	}
	return found
}
