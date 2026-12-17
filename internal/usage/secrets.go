package usage

import (
	"cmp"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// HiddenValue stands in place of a value that is not shown.
const HiddenValue = "(hidden by peephole: a value is set here, and it looks like a secret)"

var (
	secretName = regexp.MustCompile(`(?i)passw|passphrase|token|secret|credential|api_?key`)
	// secretWord finds short words that other names contain, such as monkey.
	secretWord = regexp.MustCompile(`(?:^|[^A-Za-z])(?i:key|keys|pass|pwd)(?:$|[^A-Za-z])|[a-z](?:Key|Keys|Pass|Pwd)(?:$|[^a-z])`)
	// namesPlace finds names of what says where a secret is, or of an image.
	namesPlace = regexp.MustCompile(`(?i)(?:name|ref|path|file|dir|image|repository|tag|digest|version)$|^existing`)
	assignment = regexp.MustCompile(`^(-{0,2}([A-Za-z_][A-Za-z0-9_.-]*)=)(?s:.+)$`)
	option     = regexp.MustCompile(`^--?([A-Za-z][A-Za-z0-9_-]*)$`)
	login      = regexp.MustCompile(`://[^/\s@]*:[^/\s@]+@`)
)

func looksSecret(name string) bool {
	return !namesPlace.MatchString(name) && (secretName.MatchString(name) || secretWord.MatchString(name))
}

// HideSecrets returns the lines of a YAML file, by number, that have a written
// value whose name looks like a secret, or an address with a password, with
// HiddenValue in its place. It knows names and values in one mapping, keys,
// NAME=value and an option followed by its value, not text inside a script.
func HideSecrets(file string, content []byte) map[int]string {
	if !isYAML(file) {
		return nil
	}
	found := &hiding{layout: layoutOf(content), lines: strings.Split(string(content), "\n")}
	for _, document := range found.documents {
		found.walk(document)
	}
	return found.changed()
}

type hiding struct {
	layout
	lines   []string
	secrets []secret
}

type secret struct {
	node *yaml.Node
	kept string
}

func (h *hiding) walk(node *yaml.Node) {
	switch node.Kind {
	case yaml.ScalarNode:
		h.scalar(node)
	case yaml.MappingNode:
		h.mapping(node)
	case yaml.SequenceNode:
		for index, item := range node.Content[:max(0, len(node.Content)-1)] {
			name := option.FindStringSubmatch(item.Value)
			if value := node.Content[index+1]; name != nil && looksSecret(name[1]) && !strings.HasPrefix(value.Value, "-") {
				h.hide(value, "")
			}
		}
	case yaml.DocumentNode, yaml.AliasNode:
	}
	for _, child := range node.Content {
		h.walk(child)
	}
}

func (h *hiding) scalar(node *yaml.Node) {
	if match := assignment.FindStringSubmatch(node.Value); match != nil && looksSecret(match[2]) {
		h.hide(node, match[1])
		return
	}
	if login.MatchString(node.Value) {
		h.hide(node, "")
	}
}

func (h *hiding) mapping(node *yaml.Node) {
	named := false
	for key, value := range pairs(node) {
		named = named || key == "name" && looksSecret(value.Value)
	}
	for key, value := range pairs(node) {
		if named && key == "value" || key != "key" && key != "keys" && looksSecret(key) {
			h.hide(value, "")
		}
	}
}

// hide notes a text to replace, and what of its start to keep.
func (h *hiding) hide(node *yaml.Node, kept string) {
	if node.Kind == yaml.AliasNode {
		node = node.Alias
	}
	if node.Kind == yaml.ScalarNode && node.Value != "" && !slices.Contains([]string{"!!bool", "!!null"}, node.Tag) && node.Line <= len(h.lines) {
		h.secrets = append(h.secrets, secret{node: node, kept: kept})
	}
}

// changed replaces the texts, the last of each line first. Where one is not
// written the way it is read, or goes over several lines, all of these lines
// are replaced up to the next value.
func (h *hiding) changed() map[int]string {
	slices.SortStableFunc(h.secrets, func(first, second secret) int {
		return cmp.Or(first.node.Line-second.node.Line, second.node.Column-first.node.Column)
	})
	h.secrets = slices.CompactFunc(h.secrets, func(first, second secret) bool { return first.node == second.node })
	changed := map[int]string{}
	for _, secret := range h.secrets {
		node := secret.node
		line, known := changed[node.Line]
		if !known {
			line = h.lines[node.Line-1]
		}
		characters := []rune(line)
		column := min(node.Column-1, len(characters))
		before, rest := string(characters[:column]), string(characters[column:])
		changed[node.Line] = before + HiddenValue
		whole := false
		for _, quote := range []string{"", `"`, "'"} {
			if after, found := strings.CutPrefix(rest, quote+node.Value+quote); found {
				changed[node.Line], whole = before+quote+secret.kept+HiddenValue+quote+after, true
			}
		}
		for number := node.Line + 1; !whole && number <= min(h.last[node], len(h.lines)); number++ {
			changed[number] = HiddenValue
		}
	}
	return changed
}
