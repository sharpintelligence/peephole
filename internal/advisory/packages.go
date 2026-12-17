package advisory

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
)

const (
	kindSeparator = ":"
	namesShown    = 5
	longList      = 20
	shrinkLimit   = 4
)

// SystemKinds are the kinds of package that a distribution manages.
var SystemKinds = []string{"alpm", "apk", "deb", "portage", "rpm"}

var (
	versionStart = regexp.MustCompile(`^[A-Za-z]{0,2}\d`)
	commitHash   = regexp.MustCompile(`^v?[0-9a-f]{7,64}$`)
	hashLetter   = regexp.MustCompile(`[a-f]`)
)

// Readable reports whether a version can be looked up. Scanners list a package
// without one and report no vulnerability for it.
func (p Package) Readable() bool {
	return versionStart.MatchString(p.Version) && (!commitHash.MatchString(p.Version) || !hashLetter.MatchString(p.Version))
}

func (p Package) kind() string {
	kind, _, _ := strings.Cut(p.Name, kindSeparator)
	return kind
}

// Moved returns the packages of a distribution that are new, gone or have
// another version.
func Moved(before, after []Package) map[string]bool {
	old, current := versionsOf(before), versionsOf(after)
	moved := map[string]bool{}
	for _, entry := range slices.Concat(before, after) {
		if isSystem(entry.Name) && old[entry.Name] != current[entry.Name] {
			moved[entry.Name] = true
		}
	}
	return moved
}

// WithoutVersion lists the packages of an image whose version cannot be used.
func WithoutVersion(packages []Package) []string {
	return slices.Sorted(maps.Keys(newPackageList(packages).unreadable))
}

type packageList struct {
	readable   map[string]bool
	unreadable map[string]bool
	origins    map[string]string
}

func newPackageList(packages []Package) packageList {
	list := packageList{readable: map[string]bool{}, unreadable: map[string]bool{}, origins: map[string]string{}}
	for _, entry := range packages {
		if entry.Readable() {
			list.readable[entry.Name] = true
		} else {
			list.unreadable[entry.Name] = true
		}
		list.origins[entry.Name] = entry.kind() + kindSeparator + entry.Origin
	}
	return list
}

func (l packageList) has(name string) bool {
	_, listed := l.origins[name]
	return listed
}

func (l packageList) countKinds() map[string]int {
	counts := map[string]int{}
	for name := range l.origins {
		counts[Package{Name: name}.kind()]++
	}
	return counts
}

func isSystem(name string) bool {
	return slices.Contains(SystemKinds, Package{Name: name}.kind())
}

// implausible reports whether a list can no longer be trusted to be whole.
// Releases drop packages, but hardly ever most of them at once. If the new
// list has less than a quarter of the old one, it is more likely that the
// scanner does not find the packages any more. Short lists change by large
// parts, so they are not judged.
func implausible(before, after int) bool {
	return before >= longList && after*shrinkLimit < before
}

type statements struct {
	platforms map[string][]string
}

func (s *statements) add(platform, format string, values ...any) {
	text := fmt.Sprintf(format, values...)
	s.platforms[text] = append(s.platforms[text], platform)
}

func (s *statements) list() []string {
	var all []string
	for _, text := range slices.Sorted(maps.Keys(s.platforms)) {
		all = append(all, fmt.Sprintf("%s (%s)", text, strings.Join(s.platforms[text], ", ")))
	}
	return all
}

func comparePackages(images []Image) (lost, unreadable, notJudged []string) {
	var gone, broken, unknown statements
	for _, list := range []*statements{&gone, &broken, &unknown} {
		list.platforms = map[string][]string{}
	}
	for _, image := range images {
		old, current := newPackageList(image.Old.Packages), newPackageList(image.New.Packages)
		var became, other []string
		for name := range current.unreadable {
			if old.readable[name] && !current.readable[name] {
				became = append(became, name)
			} else {
				other = append(other, name)
			}
		}
		if len(became) > 0 {
			broken.add(image.Platform, "packages that no longer have a usable version: %s", listNames(became))
		}
		if len(other) > 0 {
			unknown.add(image.Platform, "packages without a usable version: %s", listNames(other))
		}
		if implausible(len(old.origins), len(current.origins)) {
			broken.add(image.Platform, "the new image lists %d packages, the old one %d", len(current.origins), len(old.origins))
		}
		after := current.countKinds()
		for kind, before := range old.countKinds() {
			vanished := slices.Contains(SystemKinds, kind) && after[kind] == 0
			if vanished || implausible(before, after[kind]) {
				broken.add(image.Platform, "the new image lists %d packages of kind %s, the old one %d", after[kind], kind, before)
			}
		}
		if missing := old.missingFrom(current); len(missing) > 0 {
			gone.add(image.Platform, "%d packages are gone: %s", len(missing), listNames(missing))
		}
		if image.Old.SystemUnsupported {
			unknown.add(image.Platform, "the distribution of the old image has no current vulnerability data, so more than is new can look introduced")
		}
		if image.Programs == nil {
			unknown.add(image.Platform, "which programs are gone")
		} else if names := programNames(image.Programs.Gone); len(names) > 0 {
			gone.add(image.Platform, "%d programs are gone: %s", len(names), listNames(names))
		}
	}
	return gone.list(), broken.list(), unknown.list()
}

func programNames(gone []string) []string {
	return slices.DeleteFunc(slices.Clone(gone), func(program string) bool { return strings.Contains(program, "/") })
}

// missingFrom returns the packages that are gone, except those of a
// distribution that a new package built from the same source replaced.
func (l packageList) missingFrom(current packageList) []string {
	replaced := map[string]bool{}
	for name, origin := range current.origins {
		if !l.has(name) && isSystem(name) && !strings.HasSuffix(origin, kindSeparator) {
			replaced[origin] = true
		}
	}
	var missing []string
	for name, origin := range l.origins {
		if !current.has(name) && !replaced[origin] {
			missing = append(missing, name)
		}
	}
	return missing
}

func listNames(names []string) string {
	slices.Sort(names)
	if hidden := len(names) - namesShown; hidden > 0 {
		return fmt.Sprintf("%s and %d more", strings.Join(names[:namesShown], ", "), hidden)
	}
	return strings.Join(names, ", ")
}
