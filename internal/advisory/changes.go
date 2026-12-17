package advisory

import (
	"cmp"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/rootfs"
)

const (
	maxChangedNames  = 100
	versionSeparator = "@"
	versionStep      = ".."
	joinedVersions   = " and "
)

// Changes lists what differs between the contents of the old and the new
// image. Platforms with the same difference share an entry.
func Changes(images []Image) []facts.ImageChange {
	var found []facts.ImageChange
	for _, image := range images {
		before, after := versionsOf(image.Old.Packages), versionsOf(image.New.Packages)
		var added, removed, updated, jumped []string
		for name, version := range after {
			old, known := before[name]
			switch {
			case !known:
				added = append(added, name+versionSeparator+version)
			case old != version:
				step := name + versionSeparator + old + versionStep + version
				updated = append(updated, step)
				if jumps(name, old, version) {
					jumped = append(jumped, step)
				}
			}
		}
		for name, version := range before {
			if _, kept := after[name]; !kept {
				removed = append(removed, name+versionSeparator+version)
			}
		}
		for kind, names := range map[facts.ImageChangeKind][]string{facts.PackagesAdded: added, facts.PackagesRemoved: removed, facts.PackagesUpdated: updated, facts.PackagesJumped: jumped, facts.ProgramsGone: programsGone(image)} {
			if len(names) > 0 {
				found = addChange(found, image.Platform, kind, names)
			}
		}
	}
	for _, image := range images {
		if kind, name := compareSystems(image); kind != "" {
			found = addChange(found, image.Platform, kind, []string{name})
		}
	}
	slices.SortStableFunc(found, func(first, second facts.ImageChange) int {
		return strings.Compare(string(first.Kind)+first.Platforms[0], string(second.Kind)+second.Platforms[0])
	})
	return found
}

// programsGone lists the programs of the old image that the new one cannot
// start. rootfs.ReleaseInformation that only stopped being executable never
// was one. Everything that speaks of programs that are gone asks here.
func programsGone(image Image) []string {
	if image.Programs == nil {
		return nil
	}
	programs := slices.Clone(image.Programs.Gone)
	if image.Files == nil || !slices.Contains(image.Files.Changed, rootfs.FileChange{Path: rootfs.ReleaseInformation, How: rootfs.NoProgram}) {
		return programs
	}
	return slices.DeleteFunc(programs, func(program string) bool { return program == rootfs.ReleaseInformation })
}

const (
	firstStable     = 1
	earliestYear    = 1900
	epochSeparator  = ":"
	noSystem        = "unknown"
	systemSeparator = " "
)

var (
	// cLibraries break programs and stored data with a minor version.
	cLibraries    = regexp.MustCompile(`^(?:deb:(?:libc6|libc-bin|musl)|apk:(?:musl|glibc)|rpm:glibc|alpm:glibc|portage:(?:sys-libs/)?(?:glibc|musl))$`)
	versionNumber = regexp.MustCompile(`^[A-Za-z]{0,2}([0-9]+)(?:\.([0-9]+))?`)

	// releaseNumbers says how many numbers of its version name a release of a
	// distribution. The next one counts its updates, as in debian 13.8.
	releaseNumbers = map[string]int{"alpine": 2, "debian": 1, "ubuntu": 2}
)

const usualReleaseNumbers = 2

// jumps reports whether a package may have changed its behaviour: its major
// version is another one, below 1.0 its minor version, and for a C library the
// minor version as well. A version that cannot be read counts as a jump. One
// that starts with a year is a date and does not.
func jumps(name, old, current string) bool {
	before, after := versionNumber.FindStringSubmatch(withoutEpoch(old)), versionNumber.FindStringSubmatch(withoutEpoch(current))
	if before == nil || after == nil || strings.Contains(old+current, joinedVersions) {
		return true
	}
	oldMajor, _ := strconv.Atoi(before[1])
	newMajor, _ := strconv.Atoi(after[1])
	if oldMajor >= earliestYear && newMajor >= earliestYear {
		return false
	}
	minorCounts := oldMajor < firstStable || cLibraries.MatchString(name)
	return oldMajor != newMajor || minorCounts && before[2] != after[2]
}

func withoutEpoch(version string) string {
	if _, rest, found := strings.Cut(version, epochSeparator); found {
		return rest
	}
	return version
}

// compareSystems compares distributions by name and the numbers that name their
// release. Without a name or a version, an image with packages of a
// distribution is not understood.
func compareSystems(image Image) (kind facts.ImageChangeKind, name string) {
	before, after := releaseOf(image.Old.System), releaseOf(image.New.System)
	switch {
	case before != after:
		return facts.SystemChanged, cmp.Or(image.Old.System, noSystem) + versionStep + cmp.Or(image.New.System, noSystem)
	case strings.HasSuffix(after, systemSeparator) && slices.ContainsFunc(slices.Concat(image.Old.Packages, image.New.Packages), func(entry Package) bool { return isSystem(entry.Name) }):
		return facts.SystemUnknown, cmp.Or(image.New.System, noSystem)
	default:
		return "", ""
	}
}

func releaseOf(system string) string {
	name, version, _ := strings.Cut(system, systemSeparator)
	numbers := strings.Split(version, ".")
	count := cmp.Or(releaseNumbers[name], usualReleaseNumbers)
	return name + systemSeparator + strings.Join(numbers[:min(len(numbers), count)], ".")
}

// versionsOf joins the versions of a package that an image has several times.
func versionsOf(packages []Package) map[string]string {
	all := map[string]map[string]bool{}
	for _, entry := range packages {
		if all[entry.Name] == nil {
			all[entry.Name] = map[string]bool{}
		}
		all[entry.Name][entry.Version] = true
	}
	joined := map[string]string{}
	for name, versions := range all {
		joined[name] = strings.Join(slices.Sorted(maps.Keys(versions)), joinedVersions)
	}
	return joined
}

func addChange(changes []facts.ImageChange, platform string, kind facts.ImageChangeKind, names []string) []facts.ImageChange {
	slices.Sort(names)
	shown := names[:min(len(names), maxChangedNames)]
	index := slices.IndexFunc(changes, func(known facts.ImageChange) bool {
		return known.Kind == kind && known.Total == len(names) && slices.Equal(known.Names, shown)
	})
	if index < 0 {
		return append(changes, facts.ImageChange{Kind: kind, Platforms: []string{platform}, Names: shown, Total: len(names)})
	}
	changes[index].Platforms = append(changes[index].Platforms, platform)
	return changes
}
