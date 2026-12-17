package manifest

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/safetext"
)

const (
	shownFields     = 5
	maxDetailLength = 300
)

// Result is the outcome of a comparison. Visible counts the resources that
// differ in more than version labels, checksums, descriptions and generated
// values. Diff shows only values whose meaning is known.
type Result struct {
	Reasons       []facts.RollbackReason
	Added         int
	Changed       int
	Removed       int
	Visible       int
	Diff          string
	DiffTruncated bool
}

type pair struct {
	before *Resource
	after  *Resource
	reader string
	access accessIndex
}

func (p pair) identity() identity {
	if p.after != nil {
		return p.after.identity
	}
	return p.before.identity
}

func (p pair) contents() (before, after object) {
	if p.before != nil {
		before = p.before.content
	}
	if p.after != nil {
		after = p.after.content
	}
	return before, after
}

func (p pair) quiet() (before, after object) {
	before, after = p.before.quiet(), p.after.quiet()
	if isDefinition(p.identity()) {
		return withoutProse(before), withoutProse(after)
	}
	return before, after
}

type finding struct {
	code   facts.RollbackCode
	detail string
}

type examined struct {
	pair     pair
	findings []finding
}

var rules = []func(pair) []finding{
	customResourceDefinition, storage, statefulWorkload, immutableFields, accessWidened, versions, migrationJob, configurationUsed,
	contentElsewhere, operatedResource, encrypted,
}

// Compare pairs the resources by kind, namespace and name. A pair that differs
// has a reason unless every difference is known to be safe to undo.
func Compare(before, after Rendering, diffLimit int) Result {
	var result Result
	var changed []examined
	current, generated := settle(before, after)
	readers := findReaders(before.First, current)
	access := newAccessIndex(before.First, current)
	for _, candidate := range pairUp(before.First, current) {
		oldContent, newContent := candidate.contents()
		if sameValue(oldContent, newContent) {
			continue
		}
		candidate.reader = readers[candidate.identity().named()]
		if candidate.reader == "" && candidate.before != nil {
			candidate.reader = readers[candidate.before.named()]
		}
		candidate.access = access
		entry := examined{pair: candidate}
		for _, apply := range rules {
			entry.findings = append(entry.findings, apply(candidate)...)
		}
		if len(entry.findings) == 0 {
			entry.findings = notKnownSafe(candidate)
		}
		if quietBefore, quietAfter := candidate.quiet(); candidate.before == nil || candidate.after == nil || !sameValue(quietBefore, quietAfter) {
			result.Visible++
		}
		changed = append(changed, entry)
		switch {
		case candidate.before == nil:
			result.Added++
		case candidate.after == nil:
			result.Removed++
		default:
			result.Changed++
		}
	}
	slices.SortStableFunc(changed, flaggedFirst)
	writer := diffWriter{limit: diffLimit, generated: generated}
	for _, entry := range changed {
		for _, found := range entry.findings {
			result.Reasons = append(result.Reasons, facts.RollbackReason{Code: found.code, Detail: safetext.Line(entry.pair.identity().String()+": "+found.detail, maxDetailLength)})
		}
		writer.add(entry.pair)
	}
	result.Diff, result.DiffTruncated = writer.finish()
	return result
}

func flaggedFirst(first, second examined) int {
	if flagged := len(first.findings) > 0; flagged != (len(second.findings) > 0) {
		if flagged {
			return -1
		}
		return 1
	}
	return cmp.Compare(first.pair.identity().String(), second.pair.identity().String())
}

func pairUp(before, after []Resource) []pair {
	remaining := map[identity]*Resource{}
	for index := range before {
		remaining[before[index].identity] = &before[index]
	}
	var pairs []pair
	var unmatched []*Resource
	for index := range after {
		current := &after[index]
		if previous, found := remaining[current.identity]; found {
			pairs = append(pairs, pair{before: previous, after: current})
			delete(remaining, current.identity)
			continue
		}
		unmatched = append(unmatched, current)
	}
	generated := map[identity][]*Resource{}
	for index := range before {
		previous := &before[index]
		if base, valid := generatedName(previous.identity); valid && remaining[previous.identity] != nil {
			generated[base] = append(generated[base], previous)
		}
	}
	for _, current := range unmatched {
		base, valid := generatedName(current.identity)
		if !valid || len(generated[base]) == 0 {
			pairs = append(pairs, pair{after: current})
			continue
		}
		previous := generated[base][0]
		generated[base] = generated[base][1:]
		delete(remaining, previous.identity)
		pairs = append(pairs, pair{before: previous, after: current})
	}
	for index := range before {
		if remaining[before[index].identity] != nil {
			pairs = append(pairs, pair{before: &before[index]})
		}
	}
	return pairs
}

func generatedName(full identity) (identity, bool) {
	if full.group != "" || full.kind != configMapKind && full.kind != secretKind || !generatedSuffix.MatchString(full.name) {
		return identity{}, false
	}
	full.name = generatedSuffix.ReplaceAllString(full.name, "")
	return full, true
}

func encrypted(candidate pair) []finding {
	before, after := candidate.contents()
	if before[sopsField] == nil && after[sopsField] == nil {
		return nil
	}
	return []finding{{facts.SecretLeftOut, "its encrypted content changed"}}
}

func addedOrChanged(candidate pair, code facts.RollbackCode, what string) []finding {
	quietBefore, quietAfter := candidate.quiet()
	switch {
	case candidate.after == nil, sameValue(quietBefore, quietAfter):
		return nil
	case candidate.before == nil:
		return []finding{{code, what + " is new, and going back would delete it"}}
	default:
		return []finding{{code, "changed " + changedFields(quietBefore, quietAfter)}}
	}
}

func joined(format string, values []string) string {
	shown := strings.Join(values[:min(len(values), shownFields)], ", ")
	if len(values) > shownFields {
		shown += fmt.Sprintf(" and %d more", len(values)-shownFields)
	}
	return fmt.Sprintf(format, shown)
}
