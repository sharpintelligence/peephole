package change

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/version"
)

// lock is a lock file as data. Whatever a parser does not fully understand
// goes to problems with its content, so that a change to it is seen.
type lock struct {
	datasource facts.Datasource
	packages   []lockedPackage
	roots      map[string]root
	listsRoots bool
	direct     map[string]bool
	rest       map[string]string
	problems   []string
	visible    func(slot string) (lockedPackage, bool)
}

// lockedPackage is one installed package. Slot is the exact place it is
// installed for, where the format has one. Fixed holds everything that only
// a new version may change.
type lockedPackage struct {
	name    string
	version string
	slot    string
	hashes  []facts.Hash
	refs    map[string][]string
	fixed   string
	local   bool
}

// root is a dependency the repository itself asks for.
type root struct {
	name       string
	constraint string
	version    string
}

type lockParser func(content []byte) lock

const localSlot = "(local)"

var requirementsFile = regexp.MustCompile(`(?i)requirements[^/]*\.(?:txt|in)$`)

func lockParserFor(filePath string) (lockParser, bool) {
	switch base := path.Base(filePath); {
	case base == "package-lock.json", base == "npm-shrinkwrap.json":
		return parseNPMLock, true
	case base == "pnpm-lock.yaml":
		return parsePNPMLock, true
	case base == "yarn.lock":
		return parseYarnLock, true
	case base == "Cargo.lock":
		return parseCargoLock, true
	case base == "uv.lock":
		return parseUVLock, true
	case base == "poetry.lock":
		return parsePoetryLock, true
	case requirementsFile.MatchString(base):
		return parseRequirements, true
	default:
		return nil, false
	}
}

func newLock(datasource facts.Datasource) lock {
	return lock{datasource: datasource, roots: map[string]root{}, direct: map[string]bool{}, rest: map[string]string{}}
}

func (l *lock) problem(format string, values ...any) {
	l.problems = append(l.problems, fmt.Sprintf(format, values...))
}

func canonical(value any) string {
	encoded, err := json.Marshal(value)
	if err != nil {
		return fmt.Sprintf("%v", value)
	}
	return string(encoded)
}

func (l lock) versions(name string) []string {
	var found []string
	for _, installed := range l.packages {
		if installed.name == name && !slices.Contains(found, installed.version) {
			found = append(found, installed.version)
		}
	}
	return found
}

func (l lock) hashesOf(name, release string) []facts.Hash {
	var found []facts.Hash
	for _, installed := range l.packages {
		if installed.name == name && installed.version == release {
			found = append(found, installed.hashes...)
		}
	}
	return found
}

func (p lockedPackage) content() string {
	hashes := make([]string, len(p.hashes))
	for index, hash := range p.hashes {
		hashes[index] = hash.Label + ":" + hash.Value
	}
	slices.Sort(hashes)
	return strings.Join(hashes, " ")
}

func (p lockedPackage) same(other lockedPackage) bool {
	return p.name == other.name && p.version == other.version && p.content() == other.content() && p.fixed == other.fixed && canonical(p.refs) == canonical(other.refs)
}

type comparison struct {
	findings
	path   string
	before lock
	after  lock
}

func compareLocks(filePath string, before, after lock) findings {
	c := comparison{path: filePath, before: before, after: after}
	c.compareTexts(before.problems, after.problems)
	for _, key := range slices.Sorted(maps.Keys(union(before.rest, after.rest))) {
		if before.rest[key] != after.rest[key] {
			c.unexpected = append(c.unexpected, key+": "+after.rest[key])
		}
	}
	c.compareRoots()
	c.comparePackages()
	return c.findings
}

func union[Value any](first, second map[string]Value) map[string]Value {
	all := maps.Clone(first)
	maps.Copy(all, second)
	return all
}

func (c *comparison) compareTexts(before, after []string) {
	remaining := slices.Clone(before)
	for _, text := range after {
		if index := slices.Index(remaining, text); index >= 0 {
			remaining = slices.Delete(remaining, index, index+1)
			continue
		}
		c.unexpected = append(c.unexpected, text)
	}
	for _, text := range remaining {
		c.unexpected = append(c.unexpected, "removed: "+text)
	}
}

func (c *comparison) compareRoots() {
	for _, slot := range slices.Sorted(maps.Keys(union(c.before.roots, c.after.roots))) {
		old, existed := c.before.roots[slot]
		next, exists := c.after.roots[slot]
		switch {
		case !existed || !exists:
			c.unexpected = append(c.unexpected, "dependency "+slot+" added or removed")
			continue
		case old == next:
			continue
		case old.constraint != next.constraint && version.Trim(old.constraint) == version.Trim(next.constraint):
			c.unexpected = append(c.unexpected, next.name+": "+old.constraint+" became "+next.constraint)
			continue
		}
		if old.constraint != next.constraint {
			entry := c.move(next.name, &pin{version: version.Trim(old.constraint), constraint: old.constraint}, pin{version: version.Trim(next.constraint), constraint: next.constraint})
			c.manifests = append(c.manifests, entry)
		}
		if old.version != next.version {
			c.moves = append(c.moves, c.move(next.name, &pin{version: old.version}, c.installed(next.name, next.version)))
		}
	}
}

func (c *comparison) move(name string, before *pin, after pin) move {
	return move{subject: subject{datasource: c.after.datasource, name: name}, before: before, after: after, path: c.path, indirect: c.provenIndirect(name)}
}

// remove records a package that is gone. Only a package the repository
// provably does not ask for itself may disappear along with an update.
func (c *comparison) remove(old lockedPackage) {
	note := old.name + " " + old.version + " in " + c.path
	if !c.provenIndirect(old.name) {
		c.unexpected = append(c.unexpected, "removed: "+note)
		return
	}
	c.removed = append(c.removed, note)
}

func (c *comparison) provenIndirect(name string) bool {
	return c.before.listsRoots && c.after.listsRoots && !c.before.direct[name] && !c.after.direct[name]
}

func (c *comparison) installed(name, release string) pin {
	return pin{version: release, hashes: c.after.hashesOf(name, release)}
}

func (c *comparison) record(old *lockedPackage, next lockedPackage) {
	var before *pin
	if old != nil {
		before = &pin{version: old.version, hashes: old.hashes}
	}
	c.moves = append(c.moves, c.move(next.name, before, pin{version: next.version, hashes: next.hashes}))
}

// comparePackages pairs what is installed in the same place first, then what
// is left by name.
func (c *comparison) comparePackages() {
	before := slices.Clone(c.before.packages)
	var fresh []lockedPackage
	for _, next := range c.after.packages {
		index := slices.IndexFunc(before, func(old lockedPackage) bool {
			return old.name == next.name && old.slot == next.slot && (next.slot != "" || old.same(next))
		})
		if index < 0 {
			fresh = append(fresh, next)
			continue
		}
		old := before[index]
		before = slices.Delete(before, index, index+1)
		c.compareInPlace(old, next)
	}
	names := map[string]bool{}
	for _, entry := range slices.Concat(before, fresh) {
		names[entry.name] = true
	}
	for _, name := range slices.Sorted(maps.Keys(names)) {
		named := func(entries []lockedPackage) []lockedPackage {
			return slices.DeleteFunc(slices.Clone(entries), func(entry lockedPackage) bool { return entry.name != name })
		}
		c.compareByName(name, named(before), named(fresh))
	}
}

func (c *comparison) compareInPlace(old, next lockedPackage) {
	if old.local || next.local {
		if old.version != next.version || old.fixed != next.fixed || old.local != next.local || old.content() != next.content() {
			c.unexpected = append(c.unexpected, next.name+": a local package changed")
			return
		}
	}
	if old.version != next.version || old.content() != next.content() {
		c.record(&old, next)
		return
	}
	if old.fixed != next.fixed {
		c.unexpected = append(c.unexpected, next.name+" "+next.version+": the entry changed without a new version: "+next.fixed)
	}
	c.compareRefs(old, next)
}

// compareRefs looks at which versions an otherwise unchanged package is tied to.
func (c *comparison) compareRefs(old, next lockedPackage) {
	for _, name := range slices.Sorted(maps.Keys(union(old.refs, next.refs))) {
		before, existed := old.refs[name]
		after, exists := next.refs[name]
		if existed != exists {
			c.unexpected = append(c.unexpected, next.name+" "+next.version+": dependency "+name+" added or removed")
			continue
		}
		gone, fresh := without(before, after), without(after, before)
		for _, step := range pairVersions(gone, fresh, after) {
			if !slices.Contains(c.after.versions(name), step.to) {
				c.unexpected = append(c.unexpected, next.name+" "+next.version+": depends on "+name+" "+step.to+", which is not in the file")
				continue
			}
			c.moves = append(c.moves, c.move(name, &pin{version: step.from}, c.installed(name, step.to)))
		}
	}
}

func (c *comparison) compareByName(name string, gone, fresh []lockedPackage) {
	if slices.ContainsFunc(slices.Concat(gone, fresh), func(entry lockedPackage) bool { return entry.local }) {
		c.unexpected = append(c.unexpected, name+": a local package was added or removed")
		return
	}
	gone, fresh = c.compareVisible(gone, fresh)
	for index := 0; index < len(fresh); index++ {
		next := fresh[index]
		sameVersion := slices.IndexFunc(gone, func(old lockedPackage) bool { return old.version == next.version })
		if sameVersion < 0 {
			continue
		}
		old := gone[sameVersion]
		gone = slices.Delete(gone, sameVersion, sameVersion+1)
		fresh = slices.Delete(fresh, index, index+1)
		index--
		c.compareInPlace(old, next)
	}
	used := map[int]bool{}
	for _, step := range pairVersions(versionsOf(gone), versionsOf(fresh), c.after.versions(name)) {
		index := slices.IndexFunc(fresh, func(entry lockedPackage) bool { return entry.version == step.to })
		if index < 0 {
			c.moves = append(c.moves, c.move(name, &pin{version: step.from}, c.installed(name, step.to)))
			continue
		}
		used[index] = true
		c.record(&lockedPackage{version: step.from}, fresh[index])
	}
	for index, next := range fresh {
		if !used[index] {
			c.record(c.earlier(next), next)
		}
	}
	if len(c.after.versions(name)) == 0 {
		for _, old := range gone {
			c.remove(old)
		}
	}
}

// compareVisible handles formats in which a place without its own entry falls
// back to one further up: adding or removing an entry there changes what the
// packages around it get, even when every version was already in the file.
func (c *comparison) compareVisible(gone, fresh []lockedPackage) (restGone, restFresh []lockedPackage) {
	for _, next := range fresh {
		old, found := c.before.seenFrom(next.slot)
		if !found {
			restFresh = append(restFresh, next)
			continue
		}
		c.compareInPlace(old, next)
	}
	for _, old := range gone {
		next, found := c.after.seenFrom(old.slot)
		if !found {
			restGone = append(restGone, old)
			continue
		}
		c.remove(old)
		c.compareInPlace(old, next)
	}
	return restGone, restFresh
}

func (l lock) seenFrom(slot string) (lockedPackage, bool) {
	if l.visible == nil {
		return lockedPackage{}, false
	}
	return l.visible(slot)
}

// earlier returns the closest version of a newly installed package that was
// already in the file.
func (c *comparison) earlier(next lockedPackage) *lockedPackage {
	known := c.before.versions(next.name)
	if len(known) == 0 {
		return nil
	}
	return &lockedPackage{version: closest(next.version, known)}
}

func versionsOf(entries []lockedPackage) []string {
	var found []string
	for _, entry := range entries {
		if !slices.Contains(found, entry.version) {
			found = append(found, entry.version)
		}
	}
	return found
}

func without(values, excluded []string) []string {
	return slices.DeleteFunc(slices.Clone(values), func(value string) bool { return slices.Contains(excluded, value) })
}

type step struct {
	from string
	to   string
}

// pairVersions says where each version that is gone went: to the closest new
// version that is not older, else to the closest one that was already there,
// else to the newest older one. Only when none is left did it go nowhere.
func pairVersions(gone, fresh, left []string) []step {
	var steps []step
	for _, from := range gone {
		notOlder := func(candidates []string) []string {
			return slices.DeleteFunc(slices.Clone(candidates), func(to string) bool { return older(to, from) })
		}
		switch {
		case len(notOlder(fresh)) > 0:
			steps = append(steps, step{from, slices.MinFunc(notOlder(fresh), compareVersions)})
		case len(notOlder(left)) > 0:
			steps = append(steps, step{from, slices.MinFunc(notOlder(left), compareVersions)})
		case len(left) > 0:
			steps = append(steps, step{from, slices.MaxFunc(left, compareVersions)})
		}
	}
	return steps
}

func closest(release string, known []string) string {
	notNewer := slices.DeleteFunc(slices.Clone(known), func(candidate string) bool { return older(release, candidate) })
	if len(notNewer) > 0 {
		return slices.MaxFunc(notNewer, compareVersions)
	}
	return slices.MinFunc(known, compareVersions)
}

func older(first, second string) bool {
	return compareVersions(first, second) < 0
}

func compareVersions(first, second string) int {
	one, _ := version.Parse(first)
	other, _ := version.Parse(second)
	return cmp.Or(one.Compare(other), strings.Compare(first, second))
}
