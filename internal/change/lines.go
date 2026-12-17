package change

import (
	"path"
	"strings"
)

// carriageReturn breaks a line for everybody only before a line feed.
const (
	carriageReturn = "\r"
	onlyYAMLBreaks = carriageReturn + "\u0085\u2028\u2029"
)

// IsYAML reports whether a file is YAML by its name.
func IsYAML(filePath string) bool {
	extension := path.Ext(filePath)
	return extension == ".yaml" || extension == ".yml"
}

// LinesAgree reports whether the YAML parser counts the lines of a file as
// everybody else does. It breaks lines at some characters that others do not,
// and after one of them its line numbers belong to other lines of the text.
// Whoever uses the line number of a YAML value has to ask this first.
func LinesAgree(content []byte) bool {
	return !strings.ContainsAny(strings.ReplaceAll(string(content), carriageReturn+lineBreak, lineBreak), onlyYAMLBreaks)
}
