// Package miselock compares two versions of a mise.toml file and of the
// mise.lock file beside it as text. It lists the tools that moved to another
// version when nothing else changed, and says what else changed otherwise. It
// never asks anybody whether a release has the files that the lock file names,
// and it is no TOML reader: near a tool that moves, a line that it does not
// know is a problem.
package miselock

import (
	"bytes"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/version"
)

// Limits beyond which a person is needed.
const (
	MaxBytes = 1 << 20
	MaxMoved = 10
)

const (
	maxProblems = 10
	lineBreak   = "\n"
	toolsHeader = "[tools]"
	oldFile     = "old "
	newFile     = "new "

	toolName    = `[a-z0-9][a-z0-9_-]{0,63}`
	toolVersion = `(?:0|[1-9][0-9]{0,17})(?:\.(?:0|[1-9][0-9]{0,17})){2}`
	plainText   = `"[ !#-\[\]-~]*"`
)

var (
	nameAlone   = regexp.MustCompile(`^` + toolName + `$`)
	versionLine = regexp.MustCompile(`^(` + toolName + `) = "(` + toolVersion + `)"$`)
	settingLine = regexp.MustCompile(`^[A-Za-z0-9_-]+ = ` + plainText + `$`)
	commentLine = regexp.MustCompile(`^#[^\x00-\x08\x0a-\x1f\x7f]*$`)
)

// Files are one version of the two files.
type Files struct {
	Config []byte
	Lock   []byte
}

// Tool is a tool that moved to another version. Artifacts are what the new
// lock file names for each platform.
type Tool struct {
	Name       string
	OldVersion string
	NewVersion string
	Artifacts  []facts.LockedArtifact
}

// Result is what a comparison found. Moved is empty when there is a problem.
// Problems hold no text of the files but the names of tools and platforms.
type Result struct {
	Moved    []Tool
	Problems []Problem
}

// Problem is a reason why a person is needed. File is the name of the file it
// is about.
type Problem struct {
	File string
	Text string
}

// Reads reports whether the package reads a file of this name.
func Reads(filePath string) bool {
	return path.Base(filePath) == facts.MiseConfig || path.Base(filePath) == facts.MiseLock
}

// ValidName reports whether a tool of this name can be read.
func ValidName(name string) bool {
	return nameAlone.MatchString(name)
}

// Update describes the tool as an update of the two files. Repository releases
// it, and tag and packages are what the policy says about its releases.
func (t Tool) Update(files []string, repository, tag string, packages []facts.AdvisoryPackage) facts.Update {
	return facts.Update{
		Datasource: facts.GitHubReleases, Package: repository, OldVersion: t.OldVersion, NewVersion: t.NewVersion,
		Kind: version.Classify(t.OldVersion, t.NewVersion), Files: slices.Clone(files), LockedArtifacts: slices.Clone(t.Artifacts),
		Tool: &facts.ToolInput{Manager: facts.Mise, Name: t.Name, ReleaseTag: tag, AdvisoryPackages: packages},
	}
}

type comparison struct {
	problems []Problem
}

func (c *comparison) refuse(file, format string, values ...any) {
	if len(c.problems) < maxProblems {
		c.problems = append(c.problems, Problem{File: file, Text: fmt.Sprintf(format, values...)})
	}
}

// Compare lists the tools among those listed that moved between two versions
// of the files. A tool may move only on a line of its own in the table of
// tools, and the lock file may differ only in what it says about the versions
// that moved. With these values put into the old texts, they must be the new
// ones byte for byte.
func Compare(before, after Files, listed []string) Result {
	var c comparison
	for _, side := range []struct {
		file        string
		first, last []byte
	}{{facts.MiseConfig, before.Config, after.Config}, {facts.MiseLock, before.Lock, after.Lock}} {
		for _, content := range [][]byte{side.first, side.last} {
			switch {
			case len(content) > MaxBytes:
				c.refuse(side.file, "it is larger than %d bytes", MaxBytes)
			case !utf8.Valid(content) || bytes.ContainsRune(content, 0):
				c.refuse(side.file, "it is not text")
			}
		}
	}
	if len(c.problems) > 0 {
		return Result{Problems: c.problems}
	}
	moved := c.movedTools(linesOf(before.Config), linesOf(after.Config), listed)
	if len(c.problems) == 0 {
		c.compareLocks(linesOf(before.Lock), linesOf(after.Lock), moved)
	}
	if len(c.problems) > 0 {
		return Result{Problems: c.problems}
	}
	return Result{Moved: moved}
}

func linesOf(content []byte) []string {
	return strings.Split(string(content), lineBreak)
}

// movedTools reads the lines of mise.toml that differ. All others are the same
// because they are compared as they are.
func (c *comparison) movedTools(before, after, listed []string) []Tool {
	if len(before) != len(after) {
		c.refuse(facts.MiseConfig, "lines were added or removed")
		return nil
	}
	var moved []Tool
	readable := plainLines(after)
	for index := range after {
		if before[index] == after[index] {
			continue
		}
		was, is := versionLine.FindStringSubmatch(before[index]), versionLine.FindStringSubmatch(after[index])
		switch {
		case was == nil || is == nil || was[1] != is[1]:
			c.refuse(facts.MiseConfig, "line %d: only the version of a tool may differ, written as three numbers in double quotes before and after", index+1)
		case index >= readable:
			c.refuse(facts.MiseConfig, "line %d: %s is read only in the table %s at the start of the file, below nothing but comments and lines that give a tool one text", index+1, is[1], toolsHeader)
		case !slices.Contains(listed, is[1]):
			c.refuse(facts.MiseConfig, "line %d: mise_tools of the policy does not say which repository releases %s", index+1, is[1])
		default:
			moved = append(moved, Tool{Name: is[1], OldVersion: was[2], NewVersion: is[2]})
		}
	}
	switch {
	case len(moved) > MaxMoved:
		c.refuse(facts.MiseConfig, "%d tools move, more than the %d that are compared", len(moved), MaxMoved)
	case len(moved) == 0 && len(c.problems) == 0:
		c.refuse(facts.MiseConfig, "no version of a tool differs")
	}
	return moved
}

// plainLines counts the lines from the start of the file on that can only be
// comments, the header of the table of tools, and tools in it.
func plainLines(lines []string) int {
	inTools := false
	for index, line := range lines {
		switch {
		case line == "" || commentLine.MatchString(line):
		case !inTools && line == toolsHeader:
			inTools = true
		case !inTools || !settingLine.MatchString(line):
			return index
		}
	}
	return len(lines)
}
