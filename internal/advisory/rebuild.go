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
	pathSeparator = "\x00"
	noEpoch       = "0"

	topLevel   = 1
	belowStart = 2
)

// rebuildRules is the version of what this file and the worker's comparison
// accept. Raising it ends every answer that rests on an earlier version.
const rebuildRules = 2

// harmlessSettings describe how and where an image was built, and nothing
// that a container gets. Every other setting counts.
var harmlessSettings = []string{
	settingKey("created"), settingKey("container"), settingKey("docker_version"),
	settingKey(rootfs.ConfigurationKey, "Hostname"), settingKey(rootfs.ConfigurationKey, "Image"),
	settingKey(rootfs.ConfigurationKey, rootfs.LabelsKey, "org.opencontainers.image.base.digest"),
	settingKey(rootfs.ConfigurationKey, rootfs.LabelsKey, "org.opencontainers.image.created"),
	settingKey(rootfs.ConfigurationKey, rootfs.LabelsKey, "org.opencontainers.image.revision"),
}

// familiarSettings are the entries an image can have, in exactly this
// spelling. Some programs also read others, such as user for User.
var familiarSettings = []string{
	"architecture", "author", "container", "created", "docker_version", "os", "os.features", "os.version", "variant",
}

// familiarStart are those below config.
var familiarStart = []string{
	"ArgsEscaped", "AttachStderr", "AttachStdin", "AttachStdout", "Cmd", "Domainname", "Entrypoint", "ExposedPorts", "Healthcheck", "Hostname", "Image",
	"MacAddress", "NetworkDisabled", "OnBuild", "OpenStdin", "Shell", "StdinOnce", "StopSignal", "StopTimeout", "Tty", "User", "Volumes", "WorkingDir",
}

// absentValues mean the same as no entry.
var absentValues = []string{"null", `""`, "[]", "{}", "false"}

// harmlessFiles are written anew by every build of an image, with what has to
// be known about their content. What the databases among them say about
// packages is compared as packages.
var harmlessFiles = map[string][]rootfs.ChangeKind{
	"/etc/apt/sources.list.d/debian.sources": {rootfs.OtherComments},
	"/etc/cloud/build.info":                  {rootfs.OtherText},
	"/etc/ld.so.cache":                       {rootfs.OtherGenerator},
	"/etc/shadow":                            {rootfs.OtherDates},
	"/etc/shadow-":                           {rootfs.OtherDates},
	"/lib/apk/db/installed":                  {rootfs.OtherText},
	"/var/cache/debconf/config.dat-old":      {rootfs.OtherText},
	"/var/cache/debconf/templates.dat-old":   {rootfs.OtherText},
	"/var/cache/debconf/tmp.ci":              {rootfs.AddedEmpty, rootfs.GoneEmpty},
	"/var/cache/ldconfig/aux-cache":          {rootfs.OtherLibraryScan},
	"/var/lib/dpkg/available":                {rootfs.OtherText},
	"/var/lib/dpkg/status":                   {rootfs.OtherText},
	"/var/lib/dpkg/status-old":               {rootfs.OtherText},
	rootfs.ReleaseInformation:                {rootfs.NoProgram},
	"/var/log/apk.log":                       {rootfs.OtherText},
	"/var/log/alternatives.log":              {rootfs.OtherText},
	"/var/log/apt/eipp.log.xz":               {rootfs.OtherArchive, rootfs.AddedArchive, rootfs.GoneArchive},
	"/var/log/apt/history.log":               {rootfs.OtherText},
	"/var/log/apt/term.log":                  {rootfs.OtherText},
	"/var/log/bootstrap.log":                 {rootfs.OtherText},
	"/var/log/dpkg.log":                      {rootfs.OtherText},
}

// packageRecord matches what dpkg keeps about one package, and the files a
// distroless image has in its place. The scripts of a package are programs, so
// they are not among them.
var packageRecord = regexp.MustCompile(`^/var/lib/dpkg/(?:info/([a-z0-9][a-z0-9+.-]*)(?::[a-z0-9]+)?\.(?:conffiles|list|md5sums|shlibs|symbols|templates|triggers)|status\.d/([a-z0-9][a-z0-9+.-]*?)(?:\.md5sums)?)$`)

// plainName matches a name that needs no quotes next to others.
var plainName = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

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
	result := &facts.Rebuild{Rules: rebuildRules, Identical: !slices.ContainsFunc(images, differs)}
	for _, image := range images {
		if !differs(image) {
			continue
		}
		found := rebuildFindings{platform: image.Platform, against: map[facts.ImageChangeKind][]string{}, harmless: map[facts.ImageChangeKind][]string{}}
		found.judgeSystem(image)
		found.judgePackages(image)
		found.judgePrograms(image)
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

// differs is false only if everything the worker compares is known and the
// same: every package, setting and file, also those peephole does not know or
// cannot judge. Then it does not matter which distribution it is.
func differs(image Image) bool {
	before, oldKnown := allSettings(image.Old.Settings)
	after, newKnown := allSettings(image.New.Settings)
	same := oldKnown && newKnown && maps.Equal(before, after) &&
		image.Old.System == image.New.System &&
		maps.Equal(versionsOf(image.Old.Packages), versionsOf(image.New.Packages)) &&
		image.Programs != nil && len(image.Programs.Gone) == 0 && image.Programs.MissingAtStart == "" &&
		image.Files != nil && image.Files.Total == 0 && image.Files.Replaced == 0
	return !same
}

// allSettings is not known without settings, or if one is listed twice.
func allSettings(settings []rootfs.Setting) (values map[string]string, known bool) {
	values = map[string]string{}
	for _, setting := range settings {
		values[settingKey(setting.Path...)] = setting.Value
	}
	return values, settings != nil && len(values) == len(settings)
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
		if old == version && (readable || image.Files != nil && slices.Contains(image.Files.Kept, name)) {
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

// changesSeries reports whether the epoch, the major or the minor version is another one. A
// distribution keeps both within a release and only adds fixes, so such a
// package probably comes from elsewhere, and its tag names no version of it. A
// version that starts with a year is a date.
func changesSeries(origin, old, current string) bool {
	if epochOf(old) != epochOf(current) {
		return true
	}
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

func epochOf(version string) string {
	epoch, _, _ := strings.Cut(version, epochSeparator)
	if epoch == version {
		return noEpoch
	}
	return cmp.Or(strings.TrimLeft(epoch, noEpoch), noEpoch)
}

func (r rebuildFindings) judgePrograms(image Image) {
	if image.Programs == nil {
		r.object(facts.ProgramsUnknown, notKnown)
		return
	}
	for _, program := range image.Programs.Gone {
		if program == rootfs.ReleaseInformation && image.Files != nil && slices.Contains(image.Files.Changed, rootfs.FileChange{Path: program, How: rootfs.NoProgram}) {
			continue
		}
		r.object(facts.ProgramsGone, program)
	}
}

func settingKey(path ...string) string {
	return strings.Join(path, pathSeparator)
}

// isFamiliar is true for every variable and label.
func isFamiliar(path []string) bool {
	switch {
	case len(path) == topLevel:
		return slices.Contains(familiarSettings, path[0])
	case path[0] != rootfs.ConfigurationKey:
		return false
	case len(path) == belowStart:
		return slices.Contains(familiarStart, path[1])
	default:
		return path[1] == rootfs.EnvironmentKey || path[1] == rootfs.LabelsKey
	}
}

// settingsByKey leaves out familiar entries without a value. It reports false
// if an entry has no name or is listed twice.
func settingsByKey(settings []rootfs.Setting) (map[string]rootfs.Setting, bool) {
	found := map[string]rootfs.Setting{}
	for _, setting := range settings {
		key := settingKey(setting.Path...)
		if _, twice := found[key]; twice || len(setting.Path) == 0 {
			return nil, false
		}
		found[key] = setting
	}
	maps.DeleteFunc(found, func(_ string, setting rootfs.Setting) bool {
		return len(setting.Path) <= belowStart && isFamiliar(setting.Path) && slices.Contains(absentValues, setting.Value)
	})
	return found, settings != nil
}

// nameOf quotes a part of a path that could look like several.
func nameOf(path []string) string {
	var names []string
	for _, name := range path {
		if !plainName.MatchString(name) {
			name = strconv.Quote(name)
		}
		names = append(names, name)
	}
	return strings.Join(names, ".")
}

func (r rebuildFindings) judgeSettings(oldSettings, newSettings []rootfs.Setting) {
	before, oldKnown := settingsByKey(oldSettings)
	after, newKnown := settingsByKey(newSettings)
	if !oldKnown || !newKnown {
		r.object(facts.SettingsUnknown, notKnown)
		return
	}
	settings := maps.Clone(before)
	maps.Copy(settings, after)
	for key, setting := range settings {
		old, existed := before[key]
		current, exists := after[key]
		familiar := isFamiliar(setting.Path)
		if familiar && existed == exists && old.Value == current.Value {
			continue
		}
		text := nameOf(setting.Path) + " " + shownValue(old.Value, existed) + versionStep + shownValue(current.Value, exists)
		switch {
		case !familiar:
			r.object(facts.SettingsUnfamiliar, text)
		case slices.Contains(harmlessSettings, key):
			r.harmless[facts.SettingsChanged] = append(r.harmless[facts.SettingsChanged], text)
		default:
			r.object(facts.SettingsChanged, text)
		}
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
	records := newPackageRecords(image)
	for _, change := range image.Files.Changed {
		list := r.against
		if records.allow(change) {
			list = r.harmless
		}
		list[facts.FilesDiffer] = append(list[facts.FilesDiffer], change.Path+" ("+string(change.How)+")")
	}
	if left := image.Files.Total - len(image.Files.Changed); left > 0 {
		r.object(facts.FilesUnknown, fmt.Sprintf(moreFiles, left))
	}
}

// packageRecords knows for which packages the package database has to change:
// those that are new or have another version.
type packageRecords struct {
	moved map[string]bool
	old   map[string]string
}

func newPackageRecords(image Image) packageRecords {
	return packageRecords{moved: Moved(image.Old.Packages, image.New.Packages), old: versionsOf(image.Old.Packages)}
}

func (p packageRecords) allow(change rootfs.FileChange) bool {
	if expected, listed := harmlessFiles[change.Path]; listed {
		return slices.Contains(expected, change.How)
	}
	if change.How == rootfs.Documentation {
		return strings.HasPrefix(change.Path, rootfs.DocumentationDirectory)
	}
	name := packageversion.Debian + kindSeparator + recordedPackage(change.Path)
	_, existed := p.old[name]
	return p.moved[name] && (change.How == rootfs.OtherText || change.How == rootfs.AddedText && !existed)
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
