package advisory

import (
	"cmp"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/packageversion"
	"github.com/sharpintelligence/peephole/internal/rootfs"
)

const (
	maxShownValue = 200
	cutValue      = "..."
	noEntry       = "nothing"
	notKnown      = "unknown"
	moreFiles     = "%d more files differ"
	labelPrefix   = "config.Labels."
)

// harmlessSettings describe how and where an image was built, and nothing
// that a container gets. Every other setting counts, also an unfamiliar one.
var harmlessSettings = []string{
	"created", "container", "docker_version", "config.Hostname", "config.Image",
	labelPrefix + "org.opencontainers.image.base.digest", labelPrefix + "org.opencontainers.image.created", labelPrefix + "org.opencontainers.image.revision",
}

// harmlessFiles are written anew by every build of an image. What the
// databases among them say about packages is compared as packages.
var harmlessFiles = []string{
	"/etc/cloud/build.info", "/etc/ld.so.cache", "/lib/apk/db/installed",
	"/var/cache/debconf/config.dat-old", "/var/cache/debconf/templates.dat-old", "/var/cache/debconf/tmp.ci", "/var/cache/ldconfig/aux-cache",
	"/var/lib/dpkg/available", "/var/lib/dpkg/status", "/var/lib/dpkg/status-old",
	"/var/log/alternatives.log", "/var/log/apt/eipp.log.xz", "/var/log/apt/history.log", "/var/log/apt/term.log", "/var/log/bootstrap.log", "/var/log/dpkg.log",
}

// packageRecord matches what dpkg keeps about one package, and the files a
// distroless image has in its place.
var packageRecord = regexp.MustCompile(`^/var/lib/dpkg/(?:info/([a-z0-9][a-z0-9+.-]*)(?::[a-z0-9]+)?\.(?:conffiles|config|list|md5sums|postinst|postrm|preinst|prerm|shlibs|symbols|templates|triggers)|status\.d/([a-z0-9][a-z0-9+.-]*?)(?:\.md5sums)?)$`)

// fixesInSecondNumber are source packages whose minor version counts fixes, so
// that a release of a distribution moves it: Debian 13 went from systemd 257.7
// to 257.13.
var fixesInSecondNumber = []string{"systemd"}

// releaseFile holds the version of the distribution. Distroless images do not
// say that it belongs to the package it comes from.
const (
	releaseFile    = "/etc/debian_version"
	releasePackage = "base-files"
)

type rebuildFindings struct {
	platform string
	against  map[facts.ImageChangeKind][]string
	harmless map[facts.ImageChangeKind][]string
}

// JudgeRebuild decides whether newer packages of the same distribution release
// explain every difference between the old and the new image. It does not
// interpret a difference: one that is not listed here as harmless counts. The
// result is nil without an image.
func JudgeRebuild(images []Image) *facts.Rebuild {
	if len(images) == 0 {
		return nil
	}
	result := &facts.Rebuild{}
	for _, image := range images {
		found := rebuildFindings{platform: image.Platform, against: map[facts.ImageChangeKind][]string{}, harmless: map[facts.ImageChangeKind][]string{}}
		found.judgeSystem(image)
		found.judgePackages(image)
		found.judgePrograms(image.Programs)
		found.judgeSettings(image.Old.Settings, image.New.Settings)
		found.judgeFiles(image)
		for _, kind := range slices.Sorted(maps.Keys(found.against)) {
			result.Against = addChange(result.Against, image.Platform, kind, found.against[kind])
		}
		for _, kind := range slices.Sorted(maps.Keys(found.harmless)) {
			result.Harmless = addChange(result.Harmless, image.Platform, kind, found.harmless[kind])
		}
		if image.Files != nil {
			result.Replaced += image.Files.Replaced
		}
	}
	return result
}

func (r rebuildFindings) object(kind facts.ImageChangeKind, name string) {
	r.against[kind] = append(r.against[kind], name)
}

func (r rebuildFindings) judgeSystem(image Image) {
	before, after := image.Old.System, image.New.System
	name, version, _ := strings.Cut(after, systemSeparator)
	_, familiar := releaseNumbers[name]
	switch {
	case releaseOf(before) != releaseOf(after):
		r.object(facts.SystemChanged, cmp.Or(before, noSystem)+versionStep+cmp.Or(after, noSystem))
	case !familiar || version == "":
		r.object(facts.SystemUnknown, cmp.Or(after, noSystem))
	}
}

func (r rebuildFindings) judgePackages(image Image) {
	before, after := versionsOf(image.Old.Packages), versionsOf(image.New.Packages)
	for name, version := range before {
		if _, kept := after[name]; !kept {
			r.object(facts.PackagesRemoved, name+versionSeparator+version)
		}
	}
	origins := newPackageList(image.New.Packages).origins
	for name, version := range after {
		old, known := before[name]
		readable := Package{Name: name, Version: version}.Readable()
		if !known {
			if !readable {
				r.object(facts.PackagesNotOrdered, name+versionSeparator+version)
			}
			continue
		}
		if old == version && readable {
			continue
		}
		step := name + versionSeparator + old + versionStep + version
		kind, _, _ := strings.Cut(name, kindSeparator)
		switch order, ordered := packageversion.Compare(kind, old, version); {
		case !ordered:
			r.object(facts.PackagesNotOrdered, step)
		case order > 0:
			r.object(facts.PackagesLower, step)
		case changesSeries(origins[name], old, version):
			r.object(facts.PackagesOtherSeries, step)
		}
	}
}

// changesSeries reports whether the major or minor version is another one. A
// distribution keeps both within a release and only adds fixes, so such a
// package probably comes from elsewhere, and its tag names no version of it. A
// version that starts with a year is a date.
func changesSeries(origin, old, current string) bool {
	before, after := versionNumber.FindStringSubmatch(withoutEpoch(old)), versionNumber.FindStringSubmatch(withoutEpoch(current))
	if before == nil || after == nil {
		return true
	}
	oldMajor, _ := strconv.Atoi(before[1])
	newMajor, _ := strconv.Atoi(after[1])
	if oldMajor >= earliestYear && newMajor >= earliestYear {
		return false
	}
	_, source, _ := strings.Cut(origin, kindSeparator)
	return oldMajor != newMajor || before[2] != after[2] && !slices.Contains(fixesInSecondNumber, source)
}

func (r rebuildFindings) judgePrograms(programs *Programs) {
	if programs == nil {
		r.object(facts.ProgramsUnknown, notKnown)
		return
	}
	for _, program := range programs.Gone {
		r.object(facts.ProgramsGone, program)
	}
}

func (r rebuildFindings) judgeSettings(before, after map[string]string) {
	if before == nil || after == nil {
		r.object(facts.SettingsUnknown, notKnown)
		return
	}
	names := maps.Clone(before)
	maps.Copy(names, after)
	for name := range names {
		old, existed := before[name]
		current, exists := after[name]
		if existed == exists && old == current {
			continue
		}
		list := r.against
		if slices.Contains(harmlessSettings, name) {
			list = r.harmless
		}
		list[facts.SettingsChanged] = append(list[facts.SettingsChanged], name+" "+shownValue(old, existed)+versionStep+shownValue(current, exists))
	}
}

func shownValue(value string, exists bool) string {
	if !exists {
		return noEntry
	}
	if len(value) > maxShownValue {
		return strings.ToValidUTF8(value[:maxShownValue], "") + cutValue
	}
	return value
}

func (r rebuildFindings) judgeFiles(image Image) {
	if image.Files == nil {
		r.object(facts.FilesUnknown, notKnown)
		return
	}
	moved := Moved(image.Old.Packages, image.New.Packages)
	for _, change := range image.Files.Changed {
		list := r.against
		if isHarmlessFile(change, moved) {
			list = r.harmless
		}
		list[facts.FilesDiffer] = append(list[facts.FilesDiffer], change.Path+" ("+string(change.How)+")")
	}
	if left := image.Files.Total - len(image.Files.Changed); left > 0 {
		r.object(facts.FilesUnknown, fmt.Sprintf(moreFiles, left))
	}
}

// isHarmlessFile never accepts another type, mode or owner.
func isHarmlessFile(change rootfs.FileChange, moved map[string]bool) bool {
	switch change.How {
	case rootfs.OtherDates, rootfs.OtherComments:
		return slices.Contains(rootfs.ReadPaths(), change.Path)
	case rootfs.Added, rootfs.Removed, rootfs.OtherContent:
		return slices.Contains(harmlessFiles, change.Path) || moved[packageversion.Debian+kindSeparator+recordedPackage(change.Path)]
	case rootfs.OtherProperties:
	}
	return false
}

// recordedPackage names the package a file is a record of.
func recordedPackage(path string) string {
	if path == releaseFile {
		return releasePackage
	}
	if found := packageRecord.FindStringSubmatch(path); found != nil {
		return cmp.Or(found[1], found[2])
	}
	return ""
}
