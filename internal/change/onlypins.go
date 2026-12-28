package change

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/sharpintelligence/peephole/internal/facts"
)

const (
	documentStart = "---"
	emptyTag      = "!!null"
)

const (
	goSourceExtension = ".go"
	vendoredModules   = "vendor/modules.txt"
)

// moduleLists are the files in which the go command keeps which modules and
// versions are used. No line of them says how a module is used.
var moduleLists = []string{"go.mod", "go.sum", "go.work", "go.work.sum"}

// packageLists are the files in which a Python project keeps which packages and
// versions it uses, beside those of pip, which pipList finds. No line of them counts as saying how a
// package is used, although pyproject.toml can have settings too.
var packageLists = []string{"uv.lock", "pyproject.toml"}

var pythonSourceExtensions = []string{".py", ".pyi"}

const importedName = `[\pL_][\pL\pN_]*(?:\s+as\s+[\pL_][\pL\pN_]*)?`

// labelKeys name a step without saying what it does.
var labelKeys = []string{nameKey, "id"}

var (
	// pipList matches the path of a list for pip: a text with requirements or
	// constraints in its name, or one below a directory named requirements.
	pipList = regexp.MustCompile(`(?i)(?:(?:requirements|constraints)[^/]*|(?:^|/)requirements/.*)\.(?:txt|in)$`)
	// pythonImport is a line of Python that begins an import, or one that has
	// nothing but names, as inside the brackets of an import.
	pythonImport = regexp.MustCompile(`^(?:import\s.*|from\s+\S+\s+import(?:[\s(*].*)?|from\s+\S+\s*\\|` + importedName + `(?:\s*,\s*` + importedName + `)*\s*,?\s*(?:\)|\\)?\s*(?:#.*)?)$`)
	anyFrom      = regexp.MustCompile(`(?i)^\s*FROM(\s+--platform=\S+)?\s+\S+(\s+AS\s+\S+)?\s*$`)
	// versionComment is a comment that repeats the version or talks to the update bot.
	versionComment = regexp.MustCompile(`^#\s*(?:v?\d\S*|renovate:.*)$`)
	// miseVersion is a header of mise.toml, or a line that gives one key a
	// version or a number, as a line of a tool does.
	miseVersion = regexp.MustCompile(`^(?:\[.*\]|[^=#]+=\s*["']v?[0-9][0-9A-Za-z.+-]*["'])$`)
	// buildVersion is a line of a Dockerfile that declares an argument, gives one
	// a version or a number, or adds one address with a checksum.
	buildVersion = regexp.MustCompile(`(?i)^(?:ARG\s+` + argumentNamePattern + `(?:=["']?(?:v?[0-9][0-9A-Za-z.+-]*)?["']?)?|ADD\s+(?:--\S+\s+)*--checksum=\S+\s+(?:--\S+\s+)*\S+\s+\S+)$`)
	// goImport is a line of Go that imports one package or opens a list of
	// imports, with any comment behind it.
	// plainVersion is a value that is a version and nothing else.
	plainVersion = regexp.MustCompile(`^v?[0-9]+(?:\.[0-9]+)+$`)
	goImport     = regexp.MustCompile("^(?:import\\s*\\(|(?:import\\s+)?(?:(?:[\\pL_][\\pL\\pN_]*|\\.)\\s+)?(?:\"[^\"]*\"|`[^`]*`))\\s*;?\\s*(?://.*|/\\*.*)?$")
)

// OnlyPins reports whether a line of a file is empty or says nothing but which
// image is used: its name, registry, tag or digest, under any key that ends in
// image or as a name with a path, as in kustomize, or which action a step uses. A comment with a version or
// for Renovate adds nothing. Such a line tells nothing about how the image is set up.
func OnlyPins(line string) bool {
	line = strings.TrimSpace(line)
	if line == "" || line == documentStart || versionComment.MatchString(line) || anyFrom.MatchString(line) {
		return true
	}
	var document yaml.Node
	if yaml.Unmarshal([]byte(line), &document) != nil || len(document.Content) == 0 || !commentsAreVersions(&document) {
		return false
	}
	return pinsOnly(document.Content[0])
}

// SaysNothing reports whether a line of a file is no proof for how anything is used.
// In a workflow that is also what every step has: a name, an id, or a key
// whose value stands on other lines, and a line that gives one key nothing but
// a version, as the input does that carries the version of a tool. For a Go module it is every line of
// go.mod, go.sum, go.work, go.work.sum and vendor/modules.txt, and a line of
// Go that only imports a package. For a package of pypi.org it is every line of
// uv.lock, of pyproject.toml and of a list for pip, and a line of Python that
// imports something. For mise it is every line of mise.lock, and a line of
// mise.toml that is a header or gives one key a version or a number. One line
// does not show its table, so that counts for every key and not only for tools.
// In a Dockerfile it is a line that declares an argument, gives one a version
// or a number, or adds one address with a checksum.
func SaysNothing(filePath, line string) bool {
	return OnlyPins(line) || IsWorkflow(filePath) && (onlyLabels(line) || onlyAVersion(line)) || onlyNamesModules(filePath, line) || onlyNamesPackages(filePath, line) || onlyNamesTools(filePath, line)
}

func onlyNamesPackages(filePath, line string) bool {
	name := path.Base(filePath)
	if slices.Contains(packageLists, name) || pipList.MatchString(filePath) {
		return true
	}
	return slices.Contains(pythonSourceExtensions, path.Ext(name)) && pythonImport.MatchString(strings.TrimSpace(line))
}

// onlyAVersion reports whether a line is one key with a version and nothing
// else. It says which version of something runs, and not how it is used.
func onlyAVersion(line string) bool {
	var document yaml.Node
	if yaml.Unmarshal([]byte(strings.TrimSpace(line)), &document) != nil || len(document.Content) == 0 || !commentsAreVersions(&document) {
		return false
	}
	node := document.Content[0]
	const keyAndValue = 2
	return node.Kind == yaml.MappingNode && len(node.Content) == keyAndValue && node.Content[1].Kind == yaml.ScalarNode && plainVersion.MatchString(node.Content[1].Value)
}

func onlyNamesModules(filePath, line string) bool {
	if slices.Contains(moduleLists, path.Base(filePath)) || filePath == vendoredModules || strings.HasSuffix(filePath, "/"+vendoredModules) {
		return true
	}
	return path.Ext(filePath) == goSourceExtension && goImport.MatchString(strings.TrimSpace(line))
}

func onlyNamesTools(filePath, line string) bool {
	if IsDockerfile(filePath) {
		return buildVersion.MatchString(strings.TrimSpace(line))
	}
	return path.Base(filePath) == facts.MiseLock || path.Base(filePath) == facts.MiseConfig && miseVersion.MatchString(strings.TrimSpace(line))
}

func onlyLabels(line string) bool {
	var document yaml.Node
	if yaml.Unmarshal([]byte(strings.TrimSpace(line)), &document) != nil || len(document.Content) == 0 || !commentsAreVersions(&document) {
		return false
	}
	node := document.Content[0]
	if node.Kind == yaml.SequenceNode && len(node.Content) == 1 {
		node = node.Content[0]
	}
	if node.Kind != yaml.MappingNode {
		return false
	}
	for key, value := range entries(node) {
		isLabel := slices.Contains(labelKeys, key) && value.Kind == yaml.ScalarNode
		if !isLabel && value.ShortTag() != emptyTag {
			return false
		}
	}
	return true
}

func pinsOnly(node *yaml.Node) bool {
	switch node.Kind {
	case yaml.SequenceNode:
		return !slices.ContainsFunc(node.Content, func(item *yaml.Node) bool { return !pinsOnly(item) })
	case yaml.MappingNode:
		pins := false
		for key, value := range entries(node) {
			isPin := key == usesKey || slices.Contains(partKeys, key) || strings.HasSuffix(strings.ToLower(key), imageKey)
			if key == nameKey {
				isPin = strings.Contains(value.Value, "/") && imageName.MatchString(value.Value)
			}
			if !isPin && key != nameKey || value.Kind != yaml.ScalarNode && !pinsOnly(value) {
				return false
			}
			pins = pins || isPin
		}
		return pins
	case yaml.ScalarNode:
		match := imageReference.FindStringSubmatch(node.Value)
		return match != nil && (match[2] != "" || match[3] != "")
	case yaml.DocumentNode, yaml.AliasNode:
	}
	return false
}

func commentsAreVersions(node *yaml.Node) bool {
	for _, comment := range []string{node.HeadComment, node.LineComment, node.FootComment} {
		if comment != "" && !versionComment.MatchString(comment) {
			return false
		}
	}
	return !slices.ContainsFunc(node.Content, func(child *yaml.Node) bool { return !commentsAreVersions(child) })
}
