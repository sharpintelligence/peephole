package change

import (
	"path"
	"regexp"
	"strings"
)

// carriageReturn breaks a line for everybody only before a line feed.
const (
	carriageReturn = "\r"
	onlyYAMLBreaks = carriageReturn + "\u0085\u2028\u2029"
)

var dockerfileName = regexp.MustCompile(`^(?:(?:Dockerfile|Containerfile)(?:\..+)?|.+\.Dockerfile)$`)

// IsYAML reports whether a file is YAML by its name.
func IsYAML(filePath string) bool {
	extension := path.Ext(filePath)
	return extension == ".yaml" || extension == ".yml"
}

// IsDockerfile reports whether a file is a Dockerfile by its name, which is
// Dockerfile or Containerfile, either of them with a dot and more behind it,
// or something with .Dockerfile behind it. A name that IsYAML knows, such as
// Dockerfile.yaml, is not one.
func IsDockerfile(filePath string) bool {
	return !IsYAML(filePath) && dockerfileName.MatchString(path.Base(filePath))
}

// LinesAgree reports whether the YAML parser counts the lines of a file as
// everybody else does. It breaks lines at some characters that others do not,
// and after one of them its line numbers belong to other lines of the text.
// Whoever uses the line number of a YAML value has to ask this first.
func LinesAgree(content []byte) bool {
	return !strings.ContainsAny(strings.ReplaceAll(string(content), carriageReturn+lineBreak, lineBreak), onlyYAMLBreaks)
}
