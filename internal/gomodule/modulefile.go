package gomodule

import (
	"bytes"
	goversion "go/version"
	"io"
	"maps"
	"slices"
	"strings"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
)

const (
	goPrefix           = "go"
	requireVerb        = "require"
	firstPrunedVersion = "go1.17"
)

func openOnly(content []byte) func(string) (io.ReadCloser, error) {
	return func(string) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(content)), nil }
}

// requirement is one required version. Start and end enclose its statement
// in the text, which ends with the version.
type requirement struct {
	version  string
	indirect bool
	start    int
	end      int
}

// moduleFile is the go.mod file of the repository. Settings hold every
// statement that is not a requirement, word by word.
type moduleFile struct {
	name     string
	text     string
	goText   string
	requires map[string]requirement
	settings []string
}

func parseModuleFile(data []byte) (moduleFile, error) {
	parsed, err := modfile.Parse(moduleFileName, data, nil)
	if err != nil {
		return moduleFile{}, refuse("go.mod cannot be read: %v", err)
	}
	file := moduleFile{text: string(data), requires: map[string]requirement{}, settings: settings(parsed.Syntax)}
	switch {
	case parsed.Module == nil:
		return moduleFile{}, refuse("go.mod does not name its module")
	case parsed.Go == nil || goversion.Compare(goPrefix+parsed.Go.Version, firstPrunedVersion) < 0:
		return moduleFile{}, refuse("go.mod is for a Go version before 1.17, which does not list everything the build uses")
	case len(parsed.Replace)+len(parsed.Exclude) > 0:
		return moduleFile{}, refuse("go.mod replaces or excludes modules, and no check covers that yet")
	}
	file.name, file.goText = parsed.Module.Mod.Path, parsed.Go.Version
	for _, require := range parsed.Require {
		found := requirement{version: require.Mod.Version, indirect: require.Indirect, start: require.Syntax.Start.Byte, end: require.Syntax.End.Byte}
		if _, repeated := file.requires[require.Mod.Path]; repeated {
			return moduleFile{}, refuse("go.mod requires %s twice", require.Mod.Path)
		}
		if !strings.HasSuffix(file.text[found.start:found.end], " "+found.version) {
			return moduleFile{}, refuse("go.mod does not write the version of %s in full", require.Mod.Path)
		}
		file.requires[require.Mod.Path] = found
	}
	return file, nil
}

func settings(syntax *modfile.FileSyntax) []string {
	var found []string
	for _, statement := range syntax.Stmt {
		switch statement := statement.(type) {
		case *modfile.Line:
			if statement.Token[0] != requireVerb {
				found = append(found, strings.Join(statement.Token, " "))
			}
		case *modfile.LineBlock:
			for _, line := range statement.Line {
				if statement.Token[0] != requireVerb {
					found = append(found, strings.Join(append(slices.Clone(statement.Token), line.Token...), " "))
				}
			}
		}
	}
	return found
}

// explain puts the new versions into the old text and takes out the indirect
// requirements that are gone. Only if the result is exactly the new text are
// the versions all that changed.
func explain(before, after moduleFile) error {
	if !slices.Equal(before.settings, after.settings) {
		return refuse("go.mod changes more than required versions")
	}
	for _, path := range slices.Sorted(maps.Keys(after.requires)) {
		if _, known := before.requires[path]; !known {
			return refuse("go.mod requires %s, which is new", path)
		}
	}
	expected := before.text
	last := func(first, second string) int { return before.requires[second].start - before.requires[first].start }
	for _, path := range slices.SortedFunc(maps.Keys(before.requires), last) {
		old := before.requires[path]
		next, stays := after.requires[path]
		switch {
		case stays:
			expected = expected[:old.end-len(old.version)] + next.version + expected[old.end:]
		case old.indirect:
			expected = withoutLine(expected, old)
		default:
			return refuse("go.mod no longer requires %s, which the module uses itself", path)
		}
	}
	if expected != after.text {
		return refuse("go.mod differs in more than versions, for example in a comment or a space")
	}
	return nil
}

func withoutLine(text string, gone requirement) string {
	start := strings.LastIndex(text[:gone.start], lineBreak) + len(lineBreak)
	_, rest, _ := strings.Cut(text[gone.end:], lineBreak)
	return text[:start] + rest
}

// dependency is what the go.mod file of a required module says.
type dependency struct {
	requires []module.Version
	unpruned bool
	goText   string
}

func parseDependency(version module.Version, data []byte) (dependency, error) {
	parsed, err := modfile.ParseLax(moduleFileName, data, nil)
	if err != nil {
		return dependency{}, refuse("the go.mod file of %s cannot be read: %v", version, err)
	}
	if parsed.Module == nil || parsed.Module.Mod.Path != version.Path {
		return dependency{}, refuse("the go.mod file of %s names another module", version)
	}
	found := dependency{unpruned: true}
	if parsed.Go != nil {
		found.goText = parsed.Go.Version
		found.unpruned = goversion.Compare(goPrefix+parsed.Go.Version, firstPrunedVersion) < 0
	}
	for _, require := range parsed.Require {
		found.requires = append(found.requires, require.Mod)
	}
	return found, nil
}
