// Package change reads a pull request's diff and works out which packages it
// moves to which versions, and which lines no pin or lock format explains.
package change

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/version"
)

const (
	statusModified = "modified"
	wholeFile      = "(whole file)"
)

// File is one changed file as GitHub reports it.
type File struct {
	Path      string
	Status    string
	Additions int
	Deletions int
	Patch     string
}

// Result is what the diff says.
type Result struct {
	Updates     []facts.Update
	Unexpected  []facts.Line
	SecretFiles []string
	Incomplete  []string
}

type pin struct {
	datasource facts.Datasource
	registry   string
	name       string
	version    string
	digest     string
	hashes     []facts.Hash
	indirect   bool
	manifest   bool
	changed    bool
	path       string
}

type pinChange struct {
	before []pin
	after  []pin
}

// Analyze reads every changed file. Files it cannot read in full are reported
// in Incomplete.
func Analyze(files []File) Result {
	var result Result
	var changes pinChange
	for _, file := range files {
		if file.Status != statusModified {
			result.Unexpected = append(result.Unexpected, facts.Line{Path: file.Path, Text: wholeFile + " " + file.Status})
			continue
		}
		hunks, err := parsePatch(file)
		if err != nil {
			result.Incomplete = append(result.Incomplete, fmt.Sprintf("diff of %s: %v", file.Path, err))
			continue
		}
		if holdsSecret(hunks) {
			result.SecretFiles = append(result.SecretFiles, file.Path)
		}
		found, unexpected := readerFor(file.Path)(file.Path, hunks)
		for _, text := range unexpected {
			result.Unexpected = append(result.Unexpected, facts.Line{Path: file.Path, Text: text})
		}
		changes.before = append(changes.before, found.before...)
		changes.after = append(changes.after, found.after...)
	}
	result.Updates = combine(changes)
	return result
}

func (p pin) identity() string {
	return string(p.datasource) + "\x00" + p.registry + "\x00" + p.name
}

func combine(changes pinChange) []facts.Update {
	before := groupPins(joinSplitPins(changes.before))
	after := groupPins(joinSplitPins(changes.after))
	hasManifest := slices.ContainsFunc(changes.after, func(p pin) bool { return p.manifest && !p.indirect })

	var updates []facts.Update
	for _, identity := range sortedKeys(after) {
		candidates := after[identity]
		direct := !hasManifest || slices.ContainsFunc(candidates, func(p pin) bool { return p.manifest && !p.indirect })
		for _, current := range resolved(candidates) {
			if unchanged(before[identity], current) {
				continue
			}
			previous := predecessor(resolved(before[identity]), current)
			arrivedWithOthers := !hasManifest && previous.name == ""
			updates = append(updates, newUpdate(previous, current, !direct || arrivedWithOthers, candidates))
		}
	}
	return updates
}

func groupPins(pins []pin) map[string][]pin {
	groups := map[string][]pin{}
	for _, candidate := range pins {
		identity := candidate.identity()
		groups[identity] = append(groups[identity], candidate)
	}
	return groups
}

func joinSplitPins(pins []pin) []pin {
	var joined []pin
	for _, candidate := range pins {
		index := slices.IndexFunc(joined, func(existing pin) bool {
			return existing.identity() == candidate.identity() && existing.path == candidate.path && complementary(existing, candidate)
		})
		if index < 0 {
			joined = append(joined, candidate)
			continue
		}
		joined[index].version = cmp.Or(joined[index].version, candidate.version)
		joined[index].digest = cmp.Or(joined[index].digest, candidate.digest)
	}
	return joined
}

func complementary(first, second pin) bool {
	versionOnly := first.version != "" && first.digest == "" && second.version == "" && second.digest != ""
	digestOnly := first.version == "" && first.digest != "" && second.version != "" && second.digest == ""
	return versionOnly || digestOnly
}

func resolved(candidates []pin) []pin {
	locked := slices.ContainsFunc(candidates, func(p pin) bool { return !p.manifest })
	var merged []pin
	for _, candidate := range candidates {
		if candidate.manifest && locked {
			continue
		}
		index := slices.IndexFunc(merged, func(existing pin) bool {
			return existing.version == candidate.version && existing.digest == candidate.digest
		})
		if index < 0 {
			candidate.hashes = slices.Clone(candidate.hashes)
			merged = append(merged, candidate)
			continue
		}
		merged[index].changed = merged[index].changed || candidate.changed
		for _, hash := range candidate.hashes {
			if !slices.Contains(merged[index].hashes, hash) {
				merged[index].hashes = append(merged[index].hashes, hash)
			}
		}
	}
	return merged
}

func unchanged(before []pin, current pin) bool {
	if !current.changed {
		return true
	}
	return slices.ContainsFunc(resolved(before), func(previous pin) bool {
		return previous.version == current.version && previous.digest == current.digest && containsAll(previous.hashes, current.hashes)
	})
}

func containsAll(known, wanted []facts.Hash) bool {
	return !slices.ContainsFunc(wanted, func(hash facts.Hash) bool { return !slices.Contains(known, hash) })
}

func predecessor(before []pin, current pin) pin {
	var best pin
	for _, candidate := range before {
		if candidate.changed && (best.name == "" || version.Classify(best.version, current.version) == version.Unknown) {
			best = candidate
		}
	}
	if index := slices.IndexFunc(before, func(candidate pin) bool { return candidate.version == current.version }); best.name == "" && index >= 0 {
		return before[index]
	}
	return best
}

func newUpdate(previous, current pin, indirect bool, sources []pin) facts.Update {
	update := facts.Update{
		Datasource: current.datasource, Package: current.name, Registry: current.registry,
		OldVersion: previous.version, NewVersion: current.version,
		OldDigest: previous.digest, NewDigest: current.digest,
		Hashes: current.hashes, Indirect: indirect, Kind: version.Unknown,
	}
	if previous.name != "" {
		update.Kind = version.Classify(previous.version, current.version)
	}
	for _, source := range sources {
		if !slices.Contains(update.Files, source.path) {
			update.Files = append(update.Files, source.path)
		}
	}
	return update
}

func sortedKeys(groups map[string][]pin) []string {
	keys := make([]string, 0, len(groups))
	for key := range groups {
		keys = append(keys, key)
	}
	slices.SortFunc(keys, strings.Compare)
	return keys
}
