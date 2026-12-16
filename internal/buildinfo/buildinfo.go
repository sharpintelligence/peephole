// Package buildinfo reports which build of peephole is running.
package buildinfo

import (
	"runtime"
	"runtime/debug"
	"strings"
)

const (
	developmentVersion = "dev"
	revisionSetting    = "vcs.revision"
	timeSetting        = "vcs.time"
	modifiedSetting    = "vcs.modified"
	modifiedValue      = "true"
	modifiedSuffix     = "-dirty"
	detailCount        = 3
)

var (
	version    = developmentVersion
	commit     = ""
	commitTime = ""
)

// Info describes a build. Version, Commit and CommitTime are set at link time
// with -ldflags -X; a plain go build falls back to the version control
// details Go embeds.
type Info struct {
	Version    string
	Commit     string
	CommitTime string
	GoVersion  string
	Modified   bool
}

type linked struct {
	version    string
	commit     string
	commitTime string
}

// Read returns the Info of the running binary.
func Read() Info {
	return read(linked{version: version, commit: commit, commitTime: commitTime}, debug.ReadBuildInfo)
}

func read(link linked, readBuildInfo func() (*debug.BuildInfo, bool)) Info {
	info := Info{
		Version:    link.version,
		Commit:     link.commit,
		CommitTime: link.commitTime,
		GoVersion:  runtime.Version(),
	}
	build, ok := readBuildInfo()
	if !ok || build == nil {
		return info
	}
	if build.GoVersion != "" {
		info.GoVersion = build.GoVersion
	}
	for _, setting := range build.Settings {
		switch setting.Key {
		case revisionSetting:
			if info.Commit == "" {
				info.Commit = setting.Value
			}
		case timeSetting:
			if info.CommitTime == "" {
				info.CommitTime = setting.Value
			}
		case modifiedSetting:
			info.Modified = setting.Value == modifiedValue
		}
	}
	return info
}

// String renders the build on one line, for example
// "peephole v0.1.0 (commit 0123abc, 2026-01-02T03:04:05Z, go1.27.5)".
func (info Info) String() string {
	details := make([]string, 0, detailCount)
	if info.Commit != "" {
		commit := info.Commit
		if info.Modified {
			commit += modifiedSuffix
		}
		details = append(details, "commit "+commit)
	}
	if info.CommitTime != "" {
		details = append(details, info.CommitTime)
	}
	details = append(details, info.GoVersion)
	return "peephole " + info.Version + " (" + strings.Join(details, ", ") + ")"
}
