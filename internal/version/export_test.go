package version

import "strings"

// ShowsMove reports whether the tags leave nothing newer than current in its
// line, although current has two numbers.
func ShowsMove(current string, tags []string) bool {
	own, from, found := lineOf(current)
	return found && showsMove(current, own, from, tags)
}

// StandsBehindVersion reports whether the tag ends in current behind another version.
func StandsBehindVersion(current, tag string) bool {
	own, _, found := lineOf(current)
	return found && standsBehindVersion(current, own.suffix, tag)
}

// AddsNumbers reports whether the tag is current with two numbers or more behind its own.
func AddsNumbers(current, tag string) bool {
	own, _, found := lineOf(current)
	return found && addsNumbers(current, own.suffix, tag)
}

// ShowedMoveBefore is the rule that took every longer tag for proof of a move,
// however it was written. What it did not take for proof must never become one.
func ShowedMoveBefore(current, tag string) bool {
	own, _, found := lineOf(current)
	if !found || own.count != fewestComponents {
		return false
	}
	numbers := strings.TrimSuffix(strings.TrimLeft(current, marks), own.suffix)
	return strings.HasPrefix(strings.TrimLeft(tag, marks), numbers+dot) || standsBehindVersion(current, own.suffix, tag)
}

// ShowsMoveInOneReading is what ShowsMove reports, found by reading the list once for all of its tags.
func ShowsMoveInOneReading(current string, tags []string) bool {
	own, _, found := lineOf(current)
	return found && own.count == fewestComponents && movingIn(tags).has(current, own.suffix)
}
