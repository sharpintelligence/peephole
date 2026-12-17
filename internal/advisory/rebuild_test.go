package advisory_test

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/advisory"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/rootfs"
)

func setting(value string, path ...string) rootfs.Setting {
	return rootfs.Setting{Path: path, Value: value}
}

func rebuilt() advisory.Image {
	contents := func(created string, list ...string) advisory.Contents {
		return advisory.Contents{System: "debian 13.7", Packages: packages(list...), Settings: []rootfs.Setting{
			setting(`"linux"`, "os"), setting(`"nonroot"`, "config", "User"), setting(`["/bin/tini"]`, "config", "Entrypoint"), setting(`"/bin"`, "config", "Env", "PATH"),
			setting(created, "created"), setting("null", "config", "Cmd"),
		}}
	}
	next := contents(`"2026-02-01"`, "deb:libc6|2.41-12+deb13u5", "deb:bash|5.2.37-2", "deb:libnew|1", "python:pip|25.0")
	next.System = "debian 13.8"
	return advisory.Image{
		Platform: "linux/amd64", Programs: &advisory.Programs{Gone: []string{}},
		Old: contents(`"2026-01-01"`, "deb:libc6|2.41-12+deb13u4", "deb:bash|5.2.37-2", "python:pip|25.0"), New: next,
		Files: &advisory.ChangedFiles{Total: 1, Replaced: 9, Changed: []rootfs.FileChange{{Path: "/var/lib/dpkg/status", How: rootfs.OtherText}}},
	}
}

func TestAPlainRebuildIsExplained(t *testing.T) {
	t.Parallel()

	got := advisory.JudgeRebuild([]advisory.Image{rebuilt()})
	platform := []string{"linux/amd64"}
	want := &facts.Rebuild{Rules: 2, Replaced: 9, Harmless: []facts.ImageChange{
		{Kind: facts.FilesDiffer, Platforms: platform, Names: []string{"/var/lib/dpkg/status (text)"}, Total: 1},
		{Kind: facts.SettingsChanged, Platforms: platform, Names: []string{`created "2026-01-01".."2026-02-01"`}, Total: 1},
	}}
	if !got.Explained() || !reflect.DeepEqual(got, want) {
		t.Errorf("rebuild = %+v\nwant %+v", got, want)
	}
	if advisory.JudgeRebuild(nil).Explained() {
		t.Error("no image explains anything")
	}
}

func TestWhatKeepsARebuildFromBeingExplained(t *testing.T) {
	t.Parallel()

	replace := func(list ...string) func(*advisory.Image) {
		return func(image *advisory.Image) { image.New.Packages = packages(list...) }
	}
	set := func(value string, path ...string) func(*advisory.Image) {
		return func(image *advisory.Image) {
			image.New.Settings = slices.DeleteFunc(image.New.Settings, func(known rootfs.Setting) bool { return slices.Equal(known.Path, path) })
			image.New.Settings = append(image.New.Settings, setting(value, path...))
		}
	}
	systems := func(before, after string) func(*advisory.Image) {
		return func(image *advisory.Image) { image.Old.System, image.New.System = before, after }
	}
	file := func(path string, how rootfs.ChangeKind) func(*advisory.Image) {
		return func(image *advisory.Image) {
			image.Files = &advisory.ChangedFiles{Total: 1, Changed: []rootfs.FileChange{{Path: path, How: how}}}
		}
	}
	for name, test := range map[string]struct {
		change func(*advisory.Image)
		kind   facts.ImageChangeKind
		text   string
	}{
		"another release":                {systems("debian 12.9", "debian 13.0"), facts.SystemChanged, "debian 12.9..debian 13.0"},
		"another ubuntu release":         {systems("ubuntu 24.04", "ubuntu 24.10"), facts.SystemChanged, "ubuntu 24.04..ubuntu 24.10"},
		"another distribution":           {systems("debian 13", "ubuntu 13"), facts.SystemChanged, "debian 13..ubuntu 13"},
		"distribution without a version": {systems("debian", "debian"), facts.SystemUnknown, "debian"},
		"no distribution":                {systems("", ""), facts.SystemUnknown, "unknown"},
		"unfamiliar distribution":        {systems("busybox 1.37.0", "busybox 1.37.0"), facts.SystemUnknown, "busybox 1.37.0"},
		"package is gone":                {replace("deb:libc6|2.41-12+deb13u5", "python:pip|25.0"), facts.PackagesRemoved, "deb:bash@5.2.37-2"},
		"package went back":              {replace("deb:libc6|2.41-12+deb13u3", "deb:bash|5.2.37-2", "python:pip|25.0"), facts.PackagesLower, "deb:libc6@2.41-12+deb13u4..2.41-12+deb13u3"},
		"package of another series":      {replace("deb:libc6|2.42-1", "deb:bash|5.2.37-2", "python:pip|25.0"), facts.PackagesOtherSeries, "deb:libc6@2.41-12+deb13u4..2.42-1"},
		"package of another major":       {replace("deb:libc6|3.41-1", "deb:bash|5.2.37-2", "python:pip|25.0"), facts.PackagesOtherSeries, "deb:libc6@2.41-12+deb13u4..3.41-1"},
		"package with a new epoch":       {replace("deb:libc6|1:2.40-1", "deb:bash|5.2.37-2", "python:pip|25.0"), facts.PackagesOtherSeries, "deb:libc6@2.41-12+deb13u4..1:2.40-1"},
		"systemd of another major": {func(image *advisory.Image) {
			image.Old.Packages = append(image.Old.Packages, packages("deb:libudev1|257.13-1|systemd")...)
			image.New.Packages = append(image.New.Packages, packages("deb:libudev1|258.1-1|systemd")...)
		}, facts.PackagesOtherSeries, "deb:libudev1@257.13-1..258.1-1"},
		"package of another kind moved": {replace("deb:libc6|2.41-12+deb13u4", "deb:bash|5.2.37-2", "python:pip|25.1"), facts.PackagesNotOrdered, "python:pip@25.0..25.1"},
		"package became unreadable":     {replace("deb:libc6|", "deb:bash|5.2.37-2", "python:pip|25.0"), facts.PackagesNotOrdered, "deb:libc6@2.41-12+deb13u4.."},
		"package stays unreadable": {func(image *advisory.Image) {
			image.Old.Packages = append(image.Old.Packages, packages("go:x|")...)
			image.New.Packages = append(image.New.Packages, packages("go:x|")...)
		}, facts.PackagesNotOrdered, "go:x@.."},
		"new package is unreadable": {func(image *advisory.Image) { image.New.Packages = append(image.New.Packages, packages("go:x|")...) }, facts.PackagesNotOrdered, "go:x@"},
		"package in two versions": {func(image *advisory.Image) {
			image.New.Packages = append(image.New.Packages, packages("deb:libc6|2.42-1")...)
		}, facts.PackagesNotOrdered, "deb:libc6@2.41-12+deb13u4..2.41-12+deb13u5 and 2.42-1"},
		"program is gone":            {func(image *advisory.Image) { image.Programs.Gone = []string{"curl"} }, facts.ProgramsGone, "curl"},
		"programs are not known":     {func(image *advisory.Image) { image.Programs = nil }, facts.ProgramsUnknown, "unknown"},
		"user":                       {set(`"root"`, "config", "User"), facts.SettingsChanged, `config.User "nonroot".."root"`},
		"user is gone":               {set("null", "config", "User"), facts.SettingsChanged, `config.User "nonroot"..nothing`},
		"entrypoint":                 {set(`["/bin/sh"]`, "config", "Entrypoint"), facts.SettingsChanged, `config.Entrypoint ["/bin/tini"]..["/bin/sh"]`},
		"variable":                   {set(`"1"`, "config", "Env", "DEBUG"), facts.SettingsChanged, `config.Env.DEBUG nothing.."1"`},
		"unfamiliar setting":         {set(`"root"`, "config", "user"), facts.SettingsUnfamiliar, `config.user nothing.."root"`},
		"version label":              {set(`"2"`, "config", "Labels", "org.opencontainers.image.version"), facts.SettingsChanged, `config.Labels."org.opencontainers.image.version" nothing.."2"`},
		"top level name of another":  {set(`"nonroot"`, "config.User"), facts.SettingsUnfamiliar, `"config.User" nothing.."nonroot"`},
		"unfamiliar without a value": {set(`""`, "config", "user"), facts.SettingsUnfamiliar, `config.user nothing..""`},
		"unfamiliar parent":          {set(`1`, "other", "User"), facts.SettingsUnfamiliar, `other.User nothing..1`},
		"all variables in one":       {set(`"x"`, "config", "Env"), facts.SettingsUnfamiliar, `config.Env nothing.."x"`},
		"variable without a value":   {set(`""`, "config", "Env", "EMPTY"), facts.SettingsChanged, `config.Env.EMPTY nothing..""`},
		"unfamiliar in both": {func(image *advisory.Image) {
			image.Old.Settings = append(image.Old.Settings, setting("1", "moby.buildkit.cache.v0"))
			image.New.Settings = append(image.New.Settings, setting("1", "moby.buildkit.cache.v0"))
		}, facts.SettingsUnfamiliar, `"moby.buildkit.cache.v0" 1..1`},
		"setting listed twice":       {func(image *advisory.Image) { image.New.Settings = append(image.New.Settings, image.New.Settings[0]) }, facts.SettingsUnknown, "unknown"},
		"setting without a name":     {func(image *advisory.Image) { image.New.Settings = append(image.New.Settings, setting("1")) }, facts.SettingsUnknown, "unknown"},
		"same series, higher epoch":  {replace("deb:libc6|1:2.41-13", "deb:bash|5.2.37-2", "python:pip|25.0"), facts.PackagesOtherSeries, "deb:libc6@2.41-12+deb13u4..1:2.41-13"},
		"log with other content":     {file("/var/log/dpkg.log", rootfs.OtherContent), facts.FilesDiffer, "/var/log/dpkg.log (content)"},
		"log that is new":            {file("/var/log/dpkg.log", rootfs.AddedText), facts.FilesDiffer, "/var/log/dpkg.log (added-text)"},
		"log that is gone":           {file("/var/log/dpkg.log", rootfs.Removed), facts.FilesDiffer, "/var/log/dpkg.log (gone)"},
		"cache that is only text":    {file("/etc/ld.so.cache", rootfs.OtherText), facts.FilesDiffer, "/etc/ld.so.cache (text)"},
		"new record of a known one":  {file("/var/lib/dpkg/info/libc6.symbols", rootfs.AddedText), facts.FilesDiffer, "/var/lib/dpkg/info/libc6.symbols (added-text)"},
		"script of an updated one":   {file("/var/lib/dpkg/info/libc6.postinst", rootfs.OtherText), facts.FilesDiffer, "/var/lib/dpkg/info/libc6.postinst (text)"},
		"file claimed by another":    {file("/usr/bin/bash", rootfs.Claimed), facts.FilesDiffer, "/usr/bin/bash (claimed)"},
		"directory that comes":       {file("/var/cache/debconf/tmp.ci", rootfs.Added), facts.FilesDiffer, "/var/cache/debconf/tmp.ci (added)"},
		"documentation elsewhere":    {file("/usr/bin/verify", rootfs.Documentation), facts.FilesDiffer, "/usr/bin/verify (documentation)"},
		"another empty directory":    {file("/etc/cron.d", rootfs.AddedEmpty), facts.FilesDiffer, "/etc/cron.d (added-empty)"},
		"another archive":            {file("/var/log/x.xz", rootfs.AddedArchive), facts.FilesDiffer, "/var/log/x.xz (added-archive)"},
		"new settings are not known": {func(image *advisory.Image) { image.New.Settings = nil }, facts.SettingsUnknown, "unknown"},
		"old settings are not known": {func(image *advisory.Image) { image.Old.Settings = nil }, facts.SettingsUnknown, "unknown"},
		"files are not known":        {func(image *advisory.Image) { image.Files = nil }, facts.FilesUnknown, "unknown"},
		"files are left out":         {func(image *advisory.Image) { image.Files.Total = 3000 }, facts.FilesUnknown, "2999 more files differ"},
		"file of no package":         {file("/usr/local/lib/libpython3.12.so.1.0", rootfs.OtherContent), facts.FilesDiffer, "/usr/local/lib/libpython3.12.so.1.0 (content)"},
		"new file":                   {file("/usr/local/bin/x", rootfs.Added), facts.FilesDiffer, "/usr/local/bin/x (added)"},
		"mode of a known file":       {file("/var/lib/dpkg/status", rootfs.OtherProperties), facts.FilesDiffer, "/var/lib/dpkg/status (properties)"},
		"passwords":                  {file("/etc/shadow", rootfs.OtherContent), facts.FilesDiffer, "/etc/shadow (content)"},
		"dates somewhere else":       {file("/etc/passwd", rootfs.OtherDates), facts.FilesDiffer, "/etc/passwd (dates)"},
		"package sources":            {file("/etc/apt/sources.list.d/debian.sources", rootfs.OtherContent), facts.FilesDiffer, "/etc/apt/sources.list.d/debian.sources (content)"},
		"list of a kept package":     {file("/var/lib/dpkg/info/bash.list", rootfs.OtherText), facts.FilesDiffer, "/var/lib/dpkg/info/bash.list (text)"},
		"record of a kept package":   {file("/var/lib/dpkg/status.d/bash", rootfs.OtherText), facts.FilesDiffer, "/var/lib/dpkg/status.d/bash (text)"},
		"release file alone":         {file("/etc/debian_version", rootfs.OtherText), facts.FilesDiffer, "/etc/debian_version (text)"},
		"path that is too long":      {file(`"/var/lib/dpkg/status\x00" sha256:00`, rootfs.OtherContent), facts.FilesDiffer, `"/var/lib/dpkg/status\x00" sha256:00 (content)`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			image := rebuilt()
			test.change(&image)
			got := advisory.JudgeRebuild([]advisory.Image{rebuilt(), image})
			if got.Explained() || len(got.Against) != 1 || got.Against[0].Kind != test.kind || !slices.Equal(got.Against[0].Names, []string{test.text}) {
				t.Errorf("against = %+v, want %s %q", got.Against, test.kind, test.text)
			}
		})
	}
}

func TestHarmlessDifferences(t *testing.T) {
	t.Parallel()

	image := rebuilt()
	image.Old.Packages = append(image.Old.Packages, packages("deb:base-files|13.8+deb13u7")...)
	image.New.Packages = append(image.New.Packages, packages("deb:base-files|13.8+deb13u8")...)
	changed := []rootfs.FileChange{
		{Path: "/etc/shadow", How: rootfs.OtherDates},
		{Path: "/etc/shadow-", How: rootfs.OtherDates},
		{Path: "/etc/apt/sources.list.d/debian.sources", How: rootfs.OtherComments},
		{Path: "/etc/ld.so.cache", How: rootfs.OtherGenerator},
		{Path: "/var/cache/ldconfig/aux-cache", How: rootfs.OtherLibraryScan},
		{Path: "/var/log/apt/eipp.log.xz", How: rootfs.OtherArchive},
		{Path: "/var/log/apt/eipp.log.xz", How: rootfs.AddedArchive},
		{Path: "/var/log/apt/eipp.log.xz", How: rootfs.GoneArchive},
		{Path: "/usr/share/doc/apt/changelog.gz", How: rootfs.Documentation},
		{Path: "/var/cache/debconf/tmp.ci", How: rootfs.AddedEmpty},
		{Path: "/var/cache/debconf/tmp.ci", How: rootfs.GoneEmpty},
		{Path: "/var/lib/dpkg/info/libnew.list", How: rootfs.AddedText},
	}
	for _, path := range []string{
		"/etc/cloud/build.info", "/etc/debian_version", "/lib/apk/db/installed", "/var/cache/debconf/config.dat-old", "/var/cache/debconf/templates.dat-old",
		"/var/lib/dpkg/available", "/var/lib/dpkg/info/libc6:amd64.symbols", "/var/lib/dpkg/status",
		"/var/lib/dpkg/status-old", "/var/lib/dpkg/status.d/base-files", "/var/lib/dpkg/status.d/base-files.md5sums", "/var/log/alternatives.log", "/var/log/apk.log",
		"/var/log/apt/history.log", "/var/log/apt/term.log", "/var/log/bootstrap.log", "/var/log/dpkg.log",
	} {
		changed = append(changed, rootfs.FileChange{Path: path, How: rootfs.OtherText})
	}
	image.Files = &advisory.ChangedFiles{Changed: changed, Total: len(changed)}
	for _, path := range [][]string{
		{"container"},
		{"docker_version"},
		{"config", "Hostname"},
		{"config", "Image"},
		{"config", "Labels", "org.opencontainers.image.created"},
		{"config", "Labels", "org.opencontainers.image.revision"},
		{"config", "Labels", "org.opencontainers.image.base.digest"},
	} {
		image.New.Settings = append(image.New.Settings, setting(`"x"`, path...))
	}
	got := advisory.JudgeRebuild([]advisory.Image{image})
	if !got.Explained() || len(got.Harmless) != 2 || got.Harmless[0].Total != len(changed) || got.Harmless[1].Total != 8 {
		t.Errorf("rebuild = %+v", got)
	}
}

func TestOrdinaryRebuildsOfOtherDistributions(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		systems  [2]string
		packages [2]string
	}{
		"alpine":  {[2]string{"alpine 3.22.7", "alpine 3.22.8"}, [2]string{"apk:apk-tools|2.14.9-r0", "apk:apk-tools|2.14.13-r0"}},
		"systemd": {[2]string{"debian 13.1", "debian 13.2"}, [2]string{"deb:libudev1|257.8-1~deb13u2|systemd", "deb:libudev1|257.13-1~deb13u1|systemd"}},
		"dates":   {[2]string{"debian 12.13", "debian 12.14"}, [2]string{"deb:tzdata|2025b-0+deb12u2", "deb:tzdata|2026b-0+deb12u1"}},
		"ubuntu":  {[2]string{"ubuntu 22.04", "ubuntu 22.04"}, [2]string{"deb:apt|2.4.14", "deb:apt|2.4.15ubuntu0.1"}},
	} {
		image := rebuilt()
		image.Old.System, image.New.System = test.systems[0], test.systems[1]
		image.Old.Packages, image.New.Packages = packages(test.packages[0]), packages(test.packages[1])
		if got := advisory.JudgeRebuild([]advisory.Image{image}); !got.Explained() {
			t.Errorf("%s: %+v", name, got.Against)
		}
	}
}

func TestLongValuesAreCut(t *testing.T) {
	t.Parallel()

	image := rebuilt()
	image.New.Settings = append(image.New.Settings, setting(strings.Repeat("x", 400), "config", "Shell"))
	got := advisory.JudgeRebuild([]advisory.Image{image})
	if name := got.Against[0].Names[0]; len(name) > 450 || !strings.HasSuffix(name, "...") {
		t.Errorf("name = %q", name)
	}
}

func TestAPackageWithoutAVersionIsFineIfItsFilesAre(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		before, after string
		kept          []string
		want          bool
	}{
		"same files":                    {"go:cmd/go|UNKNOWN", "go:cmd/go|UNKNOWN", []string{"go:cmd/go"}, true},
		"no version at all":             {"go:cmd/go|", "go:cmd/go|", []string{"go:cmd/go"}, true},
		"files are not known":           {"go:cmd/go|UNKNOWN", "go:cmd/go|UNKNOWN", nil, false},
		"files of another package":      {"go:cmd/go|UNKNOWN", "go:cmd/go|UNKNOWN", []string{"go:cmd/vet"}, false},
		"it had a version":              {"go:cmd/go|1.27", "go:cmd/go|UNKNOWN", []string{"go:cmd/go"}, false},
		"it has another unusable one":   {"go:cmd/go|(devel)", "go:cmd/go|UNKNOWN", []string{"go:cmd/go"}, false},
		"it is new":                     {"go:a|1", "go:a|1 go:cmd/go|UNKNOWN", []string{"go:cmd/go"}, false},
		"a version does not need files": {"go:cmd/go|1.27", "go:cmd/go|1.27", nil, true},
	} {
		image := rebuilt()
		image.Old.Packages = append(image.Old.Packages, packages(strings.Fields(test.before)...)...)
		image.New.Packages = append(image.New.Packages, packages(strings.Fields(test.after)...)...)
		image.Files.Kept = test.kept
		if got := advisory.JudgeRebuild([]advisory.Image{image}); got.Explained() != test.want {
			t.Errorf("%s: against = %+v", name, got.Against)
		}
	}
}

func TestReleaseInformationThatIsNoProgramAnyMore(t *testing.T) {
	t.Parallel()

	const path = "/usr/lib/os-release"
	for name, test := range map[string]struct {
		change rootfs.FileChange
		gone   []string
		want   bool
	}{
		"only that":                {rootfs.FileChange{Path: path, How: rootfs.NoProgram}, []string{path}, true},
		"it was none before":       {rootfs.FileChange{Path: path, How: rootfs.NoProgram}, nil, true},
		"another program is gone":  {rootfs.FileChange{Path: path, How: rootfs.NoProgram}, []string{path, "/usr/bin/x"}, false},
		"it is gone itself":        {rootfs.FileChange{Path: path, How: rootfs.Removed}, []string{path}, false},
		"other properties":         {rootfs.FileChange{Path: path, How: rootfs.OtherProperties}, []string{path}, false},
		"said of another file":     {rootfs.FileChange{Path: "/usr/bin/x", How: rootfs.NoProgram}, []string{"/usr/bin/x"}, false},
		"said of another, is gone": {rootfs.FileChange{Path: "/var/log/dpkg.log", How: rootfs.OtherText}, []string{path}, false},
	} {
		image := rebuilt()
		image.Programs.Gone = test.gone
		image.Files.Changed = []rootfs.FileChange{test.change}
		got := advisory.JudgeRebuild([]advisory.Image{image})
		named := slices.ContainsFunc(got.Against, func(objection facts.ImageChange) bool { return objection.Kind == facts.ProgramsGone })
		changes := advisory.Changes([]advisory.Image{image})
		changed := slices.ContainsFunc(changes, func(change facts.ImageChange) bool { return change.Kind == facts.ProgramsGone })
		if got.Explained() != test.want || named == test.want || changed != named {
			t.Errorf("%s: against = %+v, changes = %+v", name, got.Against, changes)
		}
	}
}

func identical() advisory.Image {
	image := rebuilt()
	image.Old.System, image.Old.Packages = "busybox 1.37.0", append(packages("binary:busybox|1.37.0", "go:tool|"), image.Old.Packages...)
	image.Old.Settings = append(image.Old.Settings, setting("1", "moby.buildkit.cache.v0"))
	image.New = image.Old
	image.New.Packages, image.New.Settings = slices.Clone(image.Old.Packages), slices.Clone(image.Old.Settings)
	slices.Reverse(image.New.Packages)
	image.Files = &advisory.ChangedFiles{Changed: []rootfs.FileChange{}}
	return image
}

func TestNothingThatDiffersNeedsNoExplanation(t *testing.T) {
	t.Parallel()

	other := identical()
	other.Platform = "linux/arm64"
	if got := advisory.JudgeRebuild([]advisory.Image{identical(), other}); !got.Explained() || !got.Identical || len(got.Harmless) != 0 {
		t.Errorf("rebuild = %+v", got)
	}
	if got := advisory.JudgeRebuild([]advisory.Image{identical(), rebuilt()}); !got.Explained() || got.Identical {
		t.Errorf("one platform that differs: %+v", got)
	}
}

func TestOneDifferenceEndsThat(t *testing.T) {
	t.Parallel()

	for name, change := range map[string]func(*advisory.Image){
		"file": func(image *advisory.Image) {
			image.Files.Changed, image.Files.Total = []rootfs.FileChange{{Path: "/x", How: rootfs.OtherContent}}, 1
		},
		"harmless file": func(image *advisory.Image) {
			image.Files.Changed, image.Files.Total = []rootfs.FileChange{{Path: "/var/log/dpkg.log", How: rootfs.OtherText}}, 1
		},
		"file that is not named": func(image *advisory.Image) { image.Files.Total = 1 },
		"file of a package":      func(image *advisory.Image) { image.Files.Replaced = 1 },
		"files are not known":    func(image *advisory.Image) { image.Files = nil },
		"programs not known":     func(image *advisory.Image) { image.Programs = nil },
		"program is gone":        func(image *advisory.Image) { image.Programs.Gone = []string{"x"} },
		"program at start":       func(image *advisory.Image) { image.Programs.MissingAtStart = "x" },
		"date of the build":      func(image *advisory.Image) { image.New.Settings[4].Value = `"2027-01-01"` },
		"user":                   func(image *advisory.Image) { image.New.Settings[1].Value = `"root"` },
		"one setting less":       func(image *advisory.Image) { image.New.Settings = image.New.Settings[1:] },
		"one setting more": func(image *advisory.Image) {
			image.New.Settings = append(image.New.Settings, setting(`""`, "config", "user"))
		},
		"settings not known": func(image *advisory.Image) { image.Old.Settings, image.New.Settings = nil, nil },
		"setting listed twice": func(image *advisory.Image) {
			image.Old.Settings = append(image.Old.Settings, image.Old.Settings[0])
			image.New.Settings = append(image.New.Settings, image.New.Settings[0])
		},
		"version":          func(image *advisory.Image) { image.New.Packages[0].Version = "9" },
		"one package less": func(image *advisory.Image) { image.New.Packages = image.New.Packages[1:] },
		"one package more": func(image *advisory.Image) { image.New.Packages = append(image.New.Packages, packages("go:y|1")...) },
		"distribution":     func(image *advisory.Image) { image.New.System = "busybox 1.37.1" },
	} {
		image := identical()
		image.Programs, image.Files = &advisory.Programs{Gone: []string{}}, &advisory.ChangedFiles{Changed: []rootfs.FileChange{}}
		change(&image)
		if got := advisory.JudgeRebuild([]advisory.Image{image}); got.Explained() || got.Identical {
			t.Errorf("%s: %+v", name, got)
		}
	}
}
