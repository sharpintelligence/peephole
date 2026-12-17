package advisory_test

import (
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/advisory"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/rootfs"
)

func rebuilt() advisory.Image {
	contents := func(created string, list ...string) advisory.Contents {
		return advisory.Contents{System: "debian 13.7", Packages: packages(list...), Settings: map[string]string{
			"os": `"linux"`, "config.User": `"nonroot"`, "config.Entrypoint": `["/bin/tini"]`, "config.Env.PATH": `"/bin"`, "created": created,
		}}
	}
	next := contents(`"2026-02-01"`, "deb:libc6|2.41-12+deb13u5", "deb:bash|5.2.37-2", "deb:libnew|1", "python:pip|25.0")
	next.System = "debian 13.8"
	return advisory.Image{
		Platform: "linux/amd64", Programs: &advisory.Programs{Gone: []string{}},
		Old: contents(`"2026-01-01"`, "deb:libc6|2.41-12+deb13u4", "deb:bash|5.2.37-2", "python:pip|25.0"), New: next,
		Files: &advisory.ChangedFiles{Total: 1, Replaced: 9, Changed: []rootfs.FileChange{{Path: "/var/lib/dpkg/status", How: rootfs.OtherContent}}},
	}
}

func TestAPlainRebuildIsExplained(t *testing.T) {
	t.Parallel()

	got := advisory.JudgeRebuild([]advisory.Image{rebuilt()})
	platform := []string{"linux/amd64"}
	want := &facts.Rebuild{Replaced: 9, Harmless: []facts.ImageChange{
		{Kind: facts.FilesDiffer, Platforms: platform, Names: []string{"/var/lib/dpkg/status (content)"}, Total: 1},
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
	set := func(name, value string) func(*advisory.Image) {
		return func(image *advisory.Image) { image.New.Settings[name] = value }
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
		"user":                       {set("config.User", `"root"`), facts.SettingsChanged, `config.User "nonroot".."root"`},
		"user is gone":               {func(image *advisory.Image) { delete(image.New.Settings, "config.User") }, facts.SettingsChanged, `config.User "nonroot"..nothing`},
		"entrypoint":                 {set("config.Entrypoint", `["/bin/sh"]`), facts.SettingsChanged, `config.Entrypoint ["/bin/tini"]..["/bin/sh"]`},
		"variable":                   {set("config.Env.DEBUG", `"1"`), facts.SettingsChanged, `config.Env.DEBUG nothing.."1"`},
		"unfamiliar setting":         {set("config.user", `"root"`), facts.SettingsChanged, `config.user nothing.."root"`},
		"version label":              {set("config.Labels.org.opencontainers.image.version", `"2"`), facts.SettingsChanged, `config.Labels.org.opencontainers.image.version nothing.."2"`},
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
		"script of a kept package":   {file("/var/lib/dpkg/info/bash.postinst", rootfs.OtherContent), facts.FilesDiffer, "/var/lib/dpkg/info/bash.postinst (content)"},
		"record of a kept package":   {file("/var/lib/dpkg/status.d/bash", rootfs.OtherContent), facts.FilesDiffer, "/var/lib/dpkg/status.d/bash (content)"},
		"release file alone":         {file("/etc/debian_version", rootfs.OtherContent), facts.FilesDiffer, "/etc/debian_version (content)"},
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
		{Path: "/var/cache/debconf/tmp.ci", How: rootfs.Removed},
	}
	for _, path := range []string{
		"/etc/cloud/build.info", "/etc/debian_version", "/etc/ld.so.cache", "/lib/apk/db/installed", "/var/cache/debconf/config.dat-old", "/var/cache/debconf/templates.dat-old",
		"/var/cache/ldconfig/aux-cache", "/var/lib/dpkg/available", "/var/lib/dpkg/info/libc6:amd64.postinst", "/var/lib/dpkg/info/libnew.list", "/var/lib/dpkg/status",
		"/var/lib/dpkg/status-old", "/var/lib/dpkg/status.d/base-files", "/var/lib/dpkg/status.d/base-files.md5sums", "/var/log/alternatives.log", "/var/log/apt/eipp.log.xz",
		"/var/log/apt/history.log", "/var/log/apt/term.log", "/var/log/bootstrap.log", "/var/log/dpkg.log",
	} {
		changed = append(changed, rootfs.FileChange{Path: path, How: rootfs.OtherContent})
	}
	image.Files = &advisory.ChangedFiles{Changed: changed, Total: len(changed)}
	for _, name := range []string{
		"container", "docker_version", "config.Hostname", "config.Image", "config.Labels.org.opencontainers.image.created", "config.Labels.org.opencontainers.image.revision",
		"config.Labels.org.opencontainers.image.base.digest",
	} {
		image.New.Settings[name] = `"x"`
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
	image.New.Settings = maps.Clone(image.New.Settings)
	image.New.Settings["config.User"] = strings.Repeat("x", 400)
	got := advisory.JudgeRebuild([]advisory.Image{image})
	if name := got.Against[0].Names[0]; len(name) > 450 || !strings.HasSuffix(name, "...") {
		t.Errorf("name = %q", name)
	}
}
