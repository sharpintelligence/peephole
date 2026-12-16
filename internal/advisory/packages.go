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
)

// SystemKinds are the kinds of package that a distribution manages.
var SystemKinds = []string{"alpm", "apk", "deb", "portage", "rpm"}

var (
	versionStart = regexp.MustCompile(`^[A-Za-z]{0,2}\d`)
	commitHash   = regexp.MustCompile(`^[0-9a-f]{7,64}$`)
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

func comparePackages(images []Image) (lost, notJudged []string) {
	unreadable := map[string]bool{}
	for _, image := range images {
		old, current := newPackageList(image.Old.Packages), newPackageList(image.New.Packages)
		var unjudged []string
		for name := range current.unreadable {
			if old.unreadable[name] && (current.readable[name] || !old.readable[name]) {
				unreadable[name] = true
			} else {
				unjudged = append(unjudged, name)
			}
		}
		if len(unjudged) > 0 {
			lost = append(lost, fmt.Sprintf("the new image for %s has packages without a usable version: %s", image.Platform, listNames(unjudged)))
		}
		lost = append(lost, old.missingFrom(current, image.Platform)...)
	}
	return lost, slices.Sorted(maps.Keys(unreadable))
}

// missingFrom looks for packages that are gone. A package of the distribution
// must still be there, or must have been replaced by a new one built from the
// same source. Libraries of a program come and go, so for them only the
// number counts.
func (l packageList) missingFrom(current packageList, platform string) []string {
	replaced := map[string]bool{}
	for name, origin := range current.origins {
		if !l.has(name) && !strings.HasSuffix(origin, kindSeparator) {
			replaced[origin] = true
		}
	}
	var missing []string
	for name, origin := range l.origins {
		if slices.Contains(SystemKinds, Package{Name: name}.kind()) && !current.has(name) && !replaced[origin] {
			missing = append(missing, name)
		}
	}
	var lost []string
	if len(missing) > 0 {
		lost = append(lost, fmt.Sprintf("the new image for %s no longer lists %s", platform, listNames(missing)))
	}
	after := current.countKinds()
	before := l.countKinds()
	for _, kind := range slices.Sorted(maps.Keys(before)) {
		if !slices.Contains(SystemKinds, kind) && after[kind] < before[kind] {
			lost = append(lost, fmt.Sprintf("the new image for %s lists %d packages of kind %s, the old one %d", platform, after[kind], kind, before[kind]))
		}
	}
	return lost
}

func listNames(names []string) string {
	slices.Sort(names)
	if hidden := len(names) - namesShown; hidden > 0 {
		return fmt.Sprintf("%s and %d more", strings.Join(names[:namesShown], ", "), hidden)
	}
	return strings.Join(names, ", ")
}
