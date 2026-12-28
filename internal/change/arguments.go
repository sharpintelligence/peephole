package change

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/sharpintelligence/peephole/internal/facts"
)

const (
	maxDownloads  = 20
	maxAddress    = 4096
	argumentStart = "ARG "
	stageStart    = "FROM "
	commentStart  = "#"
	escapeMark    = `\`
	hereDocument  = "<<"
	scheme        = "https://"
	releaseHost   = scheme + "github.com/"

	argumentNamePattern = `[A-Za-z_][A-Za-z0-9_]*`
	numberPattern       = `(?:0|[1-9][0-9]{0,17})`
)

var (
	// plainNumbers is all that the value of an argument may be: a version of
	// three numbers without a v, none with a zero in front.
	plainNumbers = regexp.MustCompile(`^` + numberPattern + `(?:\.` + numberPattern + `){2}$`)
	// argumentLine is one argument with or without a plain default.
	argumentLine = regexp.MustCompile(`^ARG ` + argumentNamePattern + `(?:=[A-Za-z0-9._:/@+-]*)?$`)
	bareArgument = regexp.MustCompile(`^ARG ` + argumentNamePattern + `$`)
	// download is an ADD of one address with a checksum and no other flag. It
	// is one line whatever stands around it: it holds nothing that can go on in
	// the next one.
	download = regexp.MustCompile(`^(ADD --checksum=sha256:)([0-9a-f]{64}) (https://(?:[A-Za-z0-9._~%/+:@-]|\$\{` + argumentNamePattern + `\})+) /[A-Za-z0-9._/-]+$`)
	// plainPath is the path of a file on a listed host: no escape, no user, port
	// or query, and no part that begins with a dot.
	plainPath = regexp.MustCompile(`^(?:/[A-Za-z0-9_+~-][A-Za-z0-9._+~-]*)+$`)
	// plainComment is a comment, and directive one that can change how the
	// whole file is read.
	plainComment = regexp.MustCompile(`^#[^\x00-\x08\x0a-\x1f\x7f]*$`)
	directive    = regexp.MustCompile(`(?i)^\s*#\s*(?:escape|syntax)\s*=`)
)

// ToolArgument says that the argument Argument of a Dockerfile names a release
// of Repository on GitHub, whose tags follow ReleaseTag. The list comes from
// the operator and never from a pull request. Hosts are those other than
// github.com from which a line may download a file of the tool.
type ToolArgument struct {
	Argument         string
	Repository       string
	ReleaseTag       string
	AdvisoryPackages []facts.AdvisoryPackage
	Hosts            []string
}

func dockerfileReader(arguments []ToolArgument) reader {
	return func(before, after []byte) (pins []pin, problems []string) {
		old, next := strings.Split(string(before), lineBreak), strings.Split(string(after), lineBreak)
		pins = movedBases(old, next)
		if len(old) != len(next) {
			return pins, nil
		}
		for _, argument := range arguments {
			found, problem := movedArgument(argument, old, next)
			if problem != "" {
				problems = append(problems, problem)
			} else if found != nil {
				pins = append(pins, *found)
			}
		}
		return pins, problems
	}
}

// movedArgument reads an argument that went from one version to another
// together with the checksums of everything that is downloaded from an address
// with this version. Every line that has the name of the argument must be one
// of the known ones, and so must the lines around them, because a line inside
// of something longer is no instruction. It returns nothing if no line but that
// of the version changed: that change stays one that nobody can explain.
func movedArgument(argument ToolArgument, old, next []string) (*pin, string) {
	given := argumentStart + argument.Argument + "="
	var values, used []int
	for index, line := range next {
		switch {
		case strings.HasPrefix(line, given) || strings.HasPrefix(old[index], given):
			values = append(values, index)
		case strings.Contains(line, argument.Argument) || strings.Contains(old[index], argument.Argument):
			used = append(used, index)
		}
	}
	same := func(index int) bool { return old[index] == next[index] }
	if !slices.ContainsFunc(values, func(index int) bool { return !same(index) }) || !slices.ContainsFunc(used, func(index int) bool { return !same(index) }) {
		return nil, ""
	}
	refuse := func(index int, text string) (*pin, string) {
		return nil, fmt.Sprintf("line %d: the version and the checksums of %s are not compared: %s", index+1, argument.Argument, text)
	}
	if len(values) > 1 {
		return refuse(values[1], "it gets a value a second time")
	}
	at := values[0]
	from, wasGiven := strings.CutPrefix(old[at], given)
	to, isGiven := strings.CutPrefix(next[at], given)
	if !wasGiven || !isGiven || !plainNumbers.MatchString(from) || !plainNumbers.MatchString(to) {
		return refuse(at, "its value is not one version of three plain numbers before and after")
	}
	if from == to {
		return refuse(at, "its value did not change")
	}
	firstStage := slices.IndexFunc(next, func(line string) bool { return strings.HasPrefix(line, stageStart) })
	if firstStage < at {
		return refuse(at, "it does not get its value above the first FROM")
	}
	if index, problem := strangeLine(next, firstStage); problem != "" {
		return refuse(index, problem)
	}
	column := utf8.RuneCountInString(given)
	found := pin{
		datasource: facts.GitHubReleases, name: argument.Repository, before: reference{version: from}, after: reference{version: to},
		edits: []edit{{line: at, column: column, before: from, after: to}},
		tool:  &facts.ToolInput{Argument: argument.Argument, ReleaseTag: argument.ReleaseTag, AdvisoryPackages: argument.AdvisoryPackages},
	}
	for _, index := range used {
		if index < firstStage {
			return refuse(index, "this line above the first FROM has its name as well")
		}
		if next[index] == argumentStart+argument.Argument && same(index) {
			continue
		}
		if len(found.artifacts) == maxDownloads {
			return refuse(at, fmt.Sprintf("it is in more than %d downloads", maxDownloads))
		}
		changed, artifact, problem := movedDownload(argument, to, old[index], next[index])
		if problem == "" {
			problem = strangeStage(argument.Argument, next, index)
		}
		if problem != "" {
			return refuse(index, problem)
		}
		changed.line, artifact.Line = index, index+1
		found.edits, found.artifacts = append(found.edits, changed), append(found.artifacts, artifact)
	}
	return &found, ""
}

// movedDownload reads a line that downloads a file of the version, of which
// nothing but the checksum changed. The address is the one on the line with the
// version put in for the argument and is not looked at any further. That of
// another host than github.com must be on a listed one and of the plain form,
// and the old checksum is recorded with it, because GitHub states none that the
// new one could be compared with.
func movedDownload(argument ToolArgument, value, old, next string) (edit, facts.LockedArtifact, string) {
	reference := "${" + argument.Argument + "}"
	was, is := download.FindStringSubmatch(old), download.FindStringSubmatch(next)
	if was == nil || is == nil {
		return edit{}, facts.LockedArtifact{}, "this line uses it in another way than in the address of an ADD with one SHA-256 and no other option"
	}
	address := strings.ReplaceAll(is[3], reference, value)
	_, path, _ := strings.Cut(strings.TrimPrefix(address, scheme), "/")
	hosted := !strings.HasPrefix(is[3], releaseHost)
	switch {
	case hosted && len(argument.Hosts) == 0:
		return edit{}, facts.LockedArtifact{}, "this line downloads from another host than github.com"
	case hosted && (!onListedHost(argument.Hosts, is[3]) || !onListedHost(argument.Hosts, address)):
		return edit{}, facts.LockedArtifact{}, "this line downloads from a host that dockerfile_args does not list for it"
	case strings.Contains(address, "$"):
		return edit{}, facts.LockedArtifact{}, "the address on this line has another argument as well"
	case strings.Contains(strings.ReplaceAll(next, reference, ""), argument.Argument):
		return edit{}, facts.LockedArtifact{}, "this line has its name in another place than ${" + argument.Argument + "}"
	case len(address) > maxAddress:
		return edit{}, facts.LockedArtifact{}, fmt.Sprintf("the address on this line is longer than %d bytes", maxAddress)
	case hosted && !plainPath.MatchString("/"+path):
		return edit{}, facts.LockedArtifact{}, "the path on this line is not only letters, digits, dots, dashes, underscores, plus signs and tildes, or a part of it is empty or begins with a dot"
	case was[2] == is[2]:
		return edit{}, facts.LockedArtifact{}, "the checksum on this line did not change with the version"
	}
	artifact := facts.LockedArtifact{URL: address, Checksum: digestAlgorithm + is[2]}
	if hosted {
		artifact.OldChecksum = digestAlgorithm + was[2]
	}
	return edit{column: utf8.RuneCountInString(is[1]), before: was[2], after: is[2]}, artifact, ""
}

// onListedHost compares everything between the scheme and the first slash with
// the names of the hosts, so a port, a user or a longer name is another host.
func onListedHost(hosts []string, address string) bool {
	rest, secure := strings.CutPrefix(address, scheme)
	host, _, found := strings.Cut(rest, "/")
	return secure && found && slices.Contains(hosts, host)
}

// strangeLine looks for what could give the line of the version or any other
// line another meaning: a comment that changes how the file is read, a text
// that spans lines, or anything but arguments and comments above the first
// stage.
func strangeLine(lines []string, firstStage int) (int, string) {
	for index, line := range lines {
		if directive.MatchString(line) {
			return index, "this comment can change how the file is read"
		}
		if strings.Contains(line, hereDocument) {
			return index, "this line can begin a text that goes on below it"
		}
	}
	for index, line := range lines[:firstStage] {
		if line != "" && !argumentLine.MatchString(line) && !plainComment.MatchString(line) {
			return index, "above the first FROM this line is neither one plain ARG nor a comment"
		}
	}
	return 0, ""
}

// strangeStage says what else than arguments and downloads stands between a
// download and the start of its stage, which has to declare the argument, and
// whether the start could be a part of the instruction above it.
func strangeStage(name string, lines []string, at int) string {
	declared := false
	for index := at - 1; index >= 0; index-- {
		line := lines[index]
		switch {
		case strings.HasPrefix(line, stageStart):
			if !declared {
				return "its stage does not declare the argument above it with " + argumentStart + name
			}
			if !fromLine.MatchString(line) || strings.Contains(line, escapeMark) || goesOn(lines[:index]) {
				return "the FROM above it is not a plain one, or can belong to the instruction before"
			}
			return ""
		case line == argumentStart+name:
			declared = true
		case line != "" && !bareArgument.MatchString(line) && !download.MatchString(line):
			return "between it and the FROM above it stands something else than ARG without a value and ADD with one SHA-256"
		}
	}
	return ""
}

// goesOn reports whether the last line with an instruction can go on below.
// Empty lines and comments do not end an instruction.
func goesOn(lines []string) bool {
	for _, line := range slices.Backward(lines) {
		if text := strings.TrimSpace(line); text != "" && !strings.HasPrefix(text, commentStart) {
			return strings.Contains(text, escapeMark)
		}
	}
	return false
}
