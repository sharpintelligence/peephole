// Package change works out which packages a pull request moves from which
// version to which, and what it changes besides.
//
// Nothing is dropped. Every difference ends up in exactly one place: an
// update, a removed package, or an unexpected line. Lock files are read in
// full and compared as data, other files line by line.
package change

import (
	"bytes"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/version"
)

const (
	statusModified = "modified"
	wholeFile      = "(whole file)"
)

// File is one changed file as GitHub reports it. Before and After hold the
// whole content of the files NeedsContent asks for. Previous is the path a
// file was renamed or copied from.
type File struct {
	Path      string
	Previous  string
	Status    string
	Additions int
	Deletions int
	Patch     string
	Before    []byte
	After     []byte
}

// Result is what the change says.
type Result struct {
	Updates     []facts.Update
	Removed     []string
	Unexpected  []facts.Line
	SecretFiles []string
	Incomplete  []string
}

// NeedsContent reports whether a file can only be read with its whole content.
func NeedsContent(file File) bool {
	_, isLock := lockParserFor(file.Path)
	return file.Status == statusModified && (isLock || isGoFile(file.Path))
}

type pin struct {
	version    string
	digest     string
	constraint string
	hashes     []facts.Hash
}

type subject struct {
	datasource facts.Datasource
	registry   string
	name       string
}

// move is one package going from one pin to another in one file. Before is
// nil when the package was not there.
type move struct {
	subject
	before   *pin
	after    pin
	path     string
	indirect bool
}

type findings struct {
	moves      []move
	manifests  []move
	removed    []string
	unexpected []string
}

// Analyze reads every changed file. Files it cannot read in full are reported
// in Incomplete.
func Analyze(files []File) Result {
	var result Result
	var moves, manifests []move
	locks := map[string][]lock{}
	collect := func(filePath string, found findings) {
		moves = append(moves, found.moves...)
		manifests = append(manifests, found.manifests...)
		result.Removed = append(result.Removed, found.removed...)
		for _, text := range found.unexpected {
			result.Unexpected = append(result.Unexpected, facts.Line{Path: filePath, Text: text})
		}
	}
	for _, file := range files {
		if file.Status != statusModified {
			result.Unexpected = append(result.Unexpected, facts.Line{Path: file.Path, Text: wholeFile + " " + file.Status})
			continue
		}
		if NeedsContent(file) {
			if len(file.Before) == 0 || len(file.After) == 0 {
				result.Incomplete = append(result.Incomplete, "content of "+file.Path)
				continue
			}
			if secretMarker.Match(file.After) || secretMarker.Match(file.Before) {
				result.SecretFiles = append(result.SecretFiles, file.Path)
			}
			if isGoFile(file.Path) {
				continue
			}
			parse, _ := lockParserFor(file.Path)
			before, after := parse(file.Before), parse(file.After)
			collect(file.Path, withoutBlindSpot(file, compareLocks(file.Path, before, after)))
			locks[path.Dir(file.Path)] = append(locks[path.Dir(file.Path)], after)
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
		collect(file.Path, readPins(file.Path, hunks))
	}
	for _, file := range files {
		if found, read := readGoModule(file, files); read {
			collect(file.Path, withoutBlindSpot(file, found))
		}
	}
	for _, manifest := range manifests {
		moves = append(moves, resolveManifest(manifest, locks)...)
	}
	result.Updates = toUpdates(moves)
	slices.Sort(result.Removed)
	slices.SortFunc(result.Unexpected, func(first, second facts.Line) int {
		return strings.Compare(first.Path+"\x00"+first.Text, second.Path+"\x00"+second.Text)
	})
	return result
}

// withoutBlindSpot reports a file whose text changed although the comparison
// found nothing, so that a part no parser looks at cannot change unseen.
func withoutBlindSpot(file File, found findings) findings {
	explained := len(found.moves) + len(found.manifests) + len(found.removed) + len(found.unexpected)
	if explained == 0 && !bytes.Equal(file.Before, file.After) {
		found.unexpected = append(found.unexpected, wholeFile+" changed, but not in anything peephole understands")
	}
	return found
}

// resolveManifest finds what the nearest lock file installs for a changed
// manifest entry. Without such an entry the update keeps no hashes, so its
// content cannot be verified.
func resolveManifest(manifest move, locks map[string][]lock) []move {
	for directory := path.Dir(manifest.path); ; directory = path.Dir(directory) {
		governed := false
		for _, candidate := range locks[directory] {
			if candidate.datasource != manifest.datasource {
				continue
			}
			governed = true
			var resolved []move
			for _, installed := range candidate.packages {
				if installed.name == manifest.name && !installed.local && version.Satisfies(manifest.after.constraint, installed.version, manifest.datasource == facts.Crates) {
					entry := manifest
					entry.after.version, entry.after.hashes = installed.version, installed.hashes
					resolved = append(resolved, entry)
				}
			}
			if len(resolved) > 0 {
				return resolved
			}
		}
		if governed || directory == "." || directory == "/" {
			return []move{manifest}
		}
	}
}

func (m move) kind() version.Kind {
	if m.before == nil {
		return version.Added
	}
	kind := version.Classify(m.before.version, m.after.version)
	if m.after.constraint != "" {
		kind = version.Worse(kind, version.Classify(version.Trim(m.before.constraint), version.Trim(m.after.constraint)))
	}
	return kind
}

func toUpdates(moves []move) []facts.Update {
	var updates []facts.Update
	for _, entry := range moves {
		next := facts.Update{
			Datasource: entry.datasource, Package: entry.name, Registry: entry.registry,
			NewVersion: entry.after.version, NewDigest: entry.after.digest, Hashes: entry.after.hashes,
			Kind: entry.kind(), Indirect: entry.indirect, Files: []string{entry.path},
		}
		if entry.before != nil {
			next.OldVersion, next.OldDigest = entry.before.version, entry.before.digest
		}
		index := slices.IndexFunc(updates, func(known facts.Update) bool { return sameMove(known, next) })
		if index < 0 {
			next.Hashes = slices.Clone(next.Hashes)
			updates = append(updates, next)
			continue
		}
		updates[index] = merge(updates[index], next)
	}
	slices.SortFunc(updates, func(first, second facts.Update) int { return strings.Compare(sortKey(first), sortKey(second)) })
	return updates
}

func sameMove(first, second facts.Update) bool {
	return first.Datasource == second.Datasource && first.Registry == second.Registry && first.Package == second.Package &&
		first.OldVersion == second.OldVersion && first.NewVersion == second.NewVersion &&
		first.OldDigest == second.OldDigest && first.NewDigest == second.NewDigest && (len(first.Hashes) == 0) == (len(second.Hashes) == 0)
}

func merge(known, next facts.Update) facts.Update {
	known.Kind = version.Worse(known.Kind, next.Kind)
	known.Indirect = known.Indirect && next.Indirect
	for _, file := range next.Files {
		if !slices.Contains(known.Files, file) {
			known.Files = append(known.Files, file)
		}
	}
	for _, hash := range next.Hashes {
		if !slices.Contains(known.Hashes, hash) {
			known.Hashes = append(known.Hashes, hash)
		}
	}
	return known
}

func sortKey(update facts.Update) string {
	return strings.Join([]string{string(update.Datasource), update.Registry, update.Package, update.NewVersion, update.OldVersion, update.NewDigest, update.OldDigest}, "\x00")
}
