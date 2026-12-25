package pinfix

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

const (
	mergeKey       = "<<"
	keySeparator   = "."
	urlSuffix      = "_url"
	checksumSuffix = "_sha256"
	versionSuffix  = "_version"
)

var (
	versionValue     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+~-]*$`)
	wholeNumber      = regexp.MustCompile(`^(?:0|[1-9][0-9]*)$`)
	checksumValue    = regexp.MustCompile(`^(?:sha256:)?([0-9a-f]{64})$`)
	checksumYAMLLine = regexp.MustCompile(`^(\s*(?:- )?[A-Za-z0-9_-]+:[ \t]+["']?(?:sha256:)?)([0-9a-f]{64})(["']?(?:[ \t]+#.*)?)$`)
	jinjaReference   = regexp.MustCompile(`\{\{-?[ \t]*([A-Za-z_][A-Za-z0-9_]*)[ \t]*-?\}\}`)
	jinjaMarkers     = []string{"{{", "}}", "{%", "%}", "{#", "#}"}
)

// YAMLFile reports whether a file is read as YAML.
func YAMLFile(name string) bool {
	extension := strings.ToLower(path.Ext(name))
	return extension == ".yml" || extension == ".yaml"
}

type entry struct {
	document int
	path     string
	key      *yaml.Node
	value    *yaml.Node
	parent   *yaml.Node
}

type move struct {
	entry
	from, to string
}

// FindYAML compares a YAML file before and after an update. Only a file in
// which nothing but single-line values of version keys changed qualifies.
//
// Without rules, a version key is one whose name ends in _version, and the
// checksums that belong to it are found in its own mapping: a key <name>_url
// whose address names the version and no other variable, as {{ <version key> }},
// next to a key <name>_sha256. Both are single values, or mappings with the
// same keys, for example one per architecture.
//
// With rules for the file, only the rules pair versions with checksums.
//
// More than 25 moved versions, or an address longer than 4096 bytes, is an
// error.
func FindYAML(name string, before, after []byte, rules []Rule) ([]Stale, error) {
	old, current := strings.Split(string(before), lineBreak), strings.Split(string(after), lineBreak)
	if len(old) != len(current) || bytes.Equal(before, after) {
		return nil, nil
	}
	oldDocuments, readable := documents(before)
	newDocuments, alsoReadable := documents(after)
	if !readable || !alsoReadable || len(oldDocuments) != len(newDocuments) {
		return nil, nil
	}
	oldValues, newValues := valuesByLine(oldDocuments), valuesByLine(newDocuments)
	var moves []move
	for index := range current {
		if old[index] == current[index] {
			continue
		}
		moved, ok := movedValue(oldValues[index+1], newValues[index+1], old[index], current[index])
		if !ok || !versionKey(moved, rules) {
			return nil, nil
		}
		moves = append(moves, moved)
	}
	if len(moves) > maxMoved {
		return nil, tooManyMoved(name)
	}
	var found []Stale
	for _, moved := range moves {
		stale := Stale{Path: name, Variable: moved.key.Value, From: moved.from, To: moved.to}
		var pins []Pin
		var err error
		if len(rules) > 0 {
			pins, err = rulePins(newDocuments, moved, rules, current)
		} else {
			pins, err = mappingPins(moved, current)
		}
		if err != nil {
			return nil, fmt.Errorf("%s line %d: %w", name, moved.key.Line, err)
		}
		if stale.Pins = pins; len(pins) > 0 {
			found = append(found, stale)
		}
	}
	return found, nil
}

func documents(data []byte) ([]*yaml.Node, bool) {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var found []*yaml.Node
	for {
		var document yaml.Node
		err := decoder.Decode(&document)
		if errors.Is(err, io.EOF) {
			return found, true
		}
		if err != nil {
			return nil, false
		}
		found = append(found, &document)
	}
}

func walk(document int, node *yaml.Node, prefix string, visit func(entry)) {
	join := func(segment string) string {
		if prefix == "" {
			return segment
		}
		return prefix + keySeparator + segment
	}
	switch node.Kind {
	case yaml.DocumentNode:
		for _, child := range node.Content {
			walk(document, child, prefix, visit)
		}
	case yaml.SequenceNode:
		for index, child := range node.Content {
			walk(document, child, join(strconv.Itoa(index)), visit)
		}
	case yaml.MappingNode:
		for index := 0; index+1 < len(node.Content); index += 2 {
			key, value := node.Content[index], node.Content[index+1]
			found := entry{document: document, path: join(key.Value), key: key, value: value, parent: node}
			visit(found)
			walk(document, value, found.path, visit)
		}
	case yaml.ScalarNode, yaml.AliasNode:
	}
}

func valuesByLine(documents []*yaml.Node) map[int]*entry {
	byLine := map[int]*entry{}
	seen := map[int]int{}
	for index, document := range documents {
		walk(index, document, "", func(found entry) {
			if found.value.Kind != yaml.ScalarNode || found.key.Line != found.value.Line {
				return
			}
			seen[found.value.Line]++
			byLine[found.value.Line] = &found
		})
	}
	for line, count := range seen {
		if count > 1 {
			delete(byLine, line)
		}
	}
	return byLine
}

func movedValue(was, is *entry, oldLine, newLine string) (move, bool) {
	if was == nil || is == nil || was.document != is.document || was.value.Style != is.value.Style || was.path != is.path || !plainKey(was.key) || !plainKey(is.key) {
		return move{}, false
	}
	if !versionText(was.value) || !versionText(is.value) || !ascii(oldLine) || !ascii(newLine) {
		return move{}, false
	}
	oldBefore, oldAfter, oldFound := splitAtValue(oldLine, was.value)
	newBefore, newAfter, newFound := splitAtValue(newLine, is.value)
	if !oldFound || !newFound || oldBefore != newBefore || oldAfter != newAfter || !single(is.parent, is.key.Value) {
		return move{}, false
	}
	return move{entry: *is, from: was.value.Value, to: is.value.Value}, true
}

func versionText(value *yaml.Node) bool {
	switch value.ShortTag() {
	case "!!str":
		return versionValue.MatchString(value.Value)
	case "!!int":
		return wholeNumber.MatchString(value.Value)
	}
	return false
}

func plainKey(key *yaml.Node) bool {
	return key.Kind == yaml.ScalarNode && key.Style == 0 && key.Anchor == ""
}

func plainValue(value *yaml.Node) bool {
	return value.Kind == yaml.ScalarNode && value.Anchor == "" && value.Style&^(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle) == 0
}

func ascii(line string) bool {
	for index := range len(line) {
		if line[index] >= 0x80 {
			return false
		}
	}
	return true
}

func splitAtValue(line string, value *yaml.Node) (string, string, bool) {
	if !plainValue(value) || value.Column < 1 || value.Column > len(line) {
		return "", "", false
	}
	token := value.Value
	switch value.Style {
	case yaml.DoubleQuotedStyle:
		token = `"` + token + `"`
	case yaml.SingleQuotedStyle:
		token = "'" + token + "'"
	case 0, yaml.TaggedStyle, yaml.LiteralStyle, yaml.FoldedStyle, yaml.FlowStyle:
	}
	start := value.Column - 1
	if !strings.HasPrefix(line[start:], token) {
		return "", "", false
	}
	return line[:start], line[start+len(token):], true
}

func single(mapping *yaml.Node, key string) bool {
	count := 0
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		switch mapping.Content[index].Value {
		case mergeKey:
			return false
		case key:
			count++
		}
	}
	return count == 1
}

func lookup(mapping *yaml.Node, key string) (*yaml.Node, bool) {
	if !single(mapping, key) {
		return nil, false
	}
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		if mapping.Content[index].Value == key {
			return mapping.Content[index+1], true
		}
	}
	return nil, false
}

func versionKey(moved move, rules []Rule) bool {
	if len(rules) == 0 {
		return strings.HasSuffix(strings.ToLower(moved.key.Value), versionSuffix)
	}
	return slices.ContainsFunc(rules, func(rule Rule) bool { return rule.Version == moved.path })
}

func mappingPins(moved move, lines []string) ([]Pin, error) {
	var pins []Pin
	mapping := moved.parent
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		key, address := mapping.Content[index], mapping.Content[index+1]
		stem, isURL := cutSuffix(key.Value, urlSuffix)
		if !isURL || !references(address, moved.key.Value) {
			continue
		}
		checksumKey := stem + matchCase(checksumSuffix, key.Value)
		if !single(mapping, key.Value) {
			return nil, fmt.Errorf("%w: %s is not one key", ErrUnplaced, key.Value)
		}
		sums, paired := lookup(mapping, checksumKey)
		if !paired {
			continue
		}
		found, err := pairPins(address, sums, moved, lines)
		if err != nil {
			return nil, fmt.Errorf("%s and %s: %w", key.Value, checksumKey, err)
		}
		pins = append(pins, found...)
	}
	return pins, nil
}

func cutSuffix(key, suffix string) (string, bool) {
	if strings.HasSuffix(key, suffix) {
		return strings.TrimSuffix(key, suffix), true
	}
	upper := strings.ToUpper(suffix)
	if strings.HasSuffix(key, upper) {
		return strings.TrimSuffix(key, upper), true
	}
	return "", false
}

func matchCase(suffix, like string) string {
	if strings.HasSuffix(like, strings.ToUpper(urlSuffix)) {
		return strings.ToUpper(suffix)
	}
	return suffix
}

func references(node *yaml.Node, variable string) bool {
	switch node.Kind {
	case yaml.ScalarNode:
		for _, match := range jinjaReference.FindAllStringSubmatch(node.Value, -1) {
			if match[1] == variable {
				return true
			}
		}
		return strings.Contains(node.Value, variable) && hasMarkers(jinjaReference.ReplaceAllString(node.Value, ""))
	case yaml.MappingNode:
		for index := 1; index < len(node.Content); index += 2 {
			if references(node.Content[index], variable) {
				return true
			}
		}
	case yaml.DocumentNode, yaml.SequenceNode, yaml.AliasNode:
	}
	return false
}

func hasMarkers(text string) bool {
	return slices.ContainsFunc(jinjaMarkers, func(marker string) bool { return strings.Contains(text, marker) })
}

func pairPins(address, sums *yaml.Node, moved move, lines []string) ([]Pin, error) {
	if address.Kind == yaml.ScalarNode && sums.Kind == yaml.ScalarNode {
		pin, err := scalarPin(address, sums, moved, lines)
		return []Pin{pin}, err
	}
	if address.Kind != yaml.MappingNode || sums.Kind != yaml.MappingNode || address.Style&yaml.FlowStyle != 0 || sums.Style&yaml.FlowStyle != 0 || len(address.Content) != len(sums.Content) {
		return nil, fmt.Errorf("%w: the addresses and checksums are not the same shape", ErrUnplaced)
	}
	var pins []Pin
	for index := 0; index+1 < len(address.Content); index += 2 {
		key := address.Content[index].Value
		sum, found := lookup(sums, key)
		if !found || !single(address, key) || key == mergeKey {
			return nil, fmt.Errorf("%w: %s is not one key of both", ErrUnplaced, key)
		}
		pin, err := scalarPin(address.Content[index+1], sum, moved, lines)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", key, err)
		}
		pins = append(pins, pin)
	}
	return pins, nil
}

func scalarPin(address, sum *yaml.Node, moved move, lines []string) (Pin, error) {
	if address.Kind != yaml.ScalarNode || address.Anchor != "" || address.Style&yaml.TaggedStyle != 0 {
		return Pin{}, fmt.Errorf("%w: the address is not a single value", ErrUnplaced)
	}
	template := address.Value
	if address.Style&(yaml.FoldedStyle|yaml.LiteralStyle) != 0 {
		template = strings.TrimSuffix(template, lineBreak)
	}
	named := jinjaReference.FindAllStringSubmatch(template, -1)
	for _, match := range named {
		if match[1] != moved.key.Value {
			return Pin{}, fmt.Errorf("%w: the address names %s", ErrUnplaced, match[1])
		}
	}
	if len(template)+len(named)*max(len(moved.from), len(moved.to)) > maxAddress {
		return Pin{}, errTooLong()
	}
	if rest := jinjaReference.ReplaceAllString(template, ""); hasMarkers(rest) || strings.ContainsAny(rest, " \t\n") {
		return Pin{}, fmt.Errorf("%w: the address %q is not a plain template", ErrUnplaced, template)
	}
	expand := func(version string) string { return jinjaReference.ReplaceAllLiteralString(template, version) }
	old, err := checksumAt(sum, lines)
	if err != nil {
		return Pin{}, err
	}
	return Pin{Line: sum.Line, Sum: old, URL: expand(moved.to), Previous: expand(moved.from)}, nil
}

func checksumAt(sum *yaml.Node, lines []string) (string, error) {
	if !plainValue(sum) || sum.Line < 1 || sum.Line > len(lines) {
		return "", fmt.Errorf("%w: the checksum is not a single value", ErrUnplaced)
	}
	value := checksumValue.FindStringSubmatch(sum.Value)
	line := checksumYAMLLine.FindStringSubmatch(lines[sum.Line-1])
	if value == nil || line == nil || line[2] != value[1] {
		return "", fmt.Errorf("%w: line %d is not a key with a SHA-256", ErrUnplaced, sum.Line)
	}
	return value[1], nil
}

func rulePins(documents []*yaml.Node, moved move, rules []Rule, lines []string) ([]Pin, error) {
	if len(documents) != 1 {
		return nil, fmt.Errorf("%w: a rule needs a file with one document", ErrUnplaced)
	}
	var pins []Pin
	for _, rule := range rules {
		if rule.Version != moved.path {
			continue
		}
		for _, key := range sortedKeys(rule.Checksums) {
			sum, found := at(documents[0], key)
			if !found {
				return nil, fmt.Errorf("%w: %s is not one value", ErrUnplaced, key)
			}
			old, err := checksumAt(sum, lines)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", key, err)
			}
			address, err := fillTemplate(rule.Checksums[key], moved.to)
			if err != nil {
				return nil, err
			}
			previous, err := fillTemplate(rule.Checksums[key], moved.from)
			if err != nil {
				return nil, err
			}
			pins = append(pins, Pin{Line: sum.Line, Sum: old, URL: address, Previous: previous})
		}
	}
	return pins, nil
}

func sortedKeys(values map[string]string) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

func at(document *yaml.Node, keys string) (*yaml.Node, bool) {
	node := document
	if node.Kind == yaml.DocumentNode && len(node.Content) == 1 {
		node = node.Content[0]
	}
	for segment := range strings.SplitSeq(keys, keySeparator) {
		switch node.Kind {
		case yaml.MappingNode:
			next, found := lookup(node, segment)
			if !found {
				return nil, false
			}
			node = next
		case yaml.SequenceNode:
			index, err := strconv.Atoi(segment)
			if err != nil || index < 0 || index >= len(node.Content) {
				return nil, false
			}
			node = node.Content[index]
		case yaml.DocumentNode, yaml.ScalarNode, yaml.AliasNode:
			return nil, false
		}
	}
	return node, true
}

// RewriteYAML replaces the SHA-256 on each numbered line with the one given
// for it, and changes nothing else. Every numbered line must be a key with a
// SHA-256 as its value.
func RewriteYAML(content []byte, sums map[int]string) ([]byte, error) {
	lines := strings.Split(string(content), lineBreak)
	for number, sum := range sums {
		if number < 1 || number > len(lines) {
			return nil, fmt.Errorf("line %d does not exist", number)
		}
		match := checksumYAMLLine.FindStringSubmatchIndex(lines[number-1])
		if match == nil || !sha256Hex.MatchString(sum) {
			return nil, fmt.Errorf("line %d holds no checksum to replace with %q", number, sum)
		}
		line := lines[number-1]
		lines[number-1] = line[:match[4]] + sum + line[match[5]:]
	}
	return []byte(strings.Join(lines, lineBreak)), nil
}
