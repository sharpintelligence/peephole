package usage_test

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/sharpintelligence/peephole/internal/usage"
)

// generator writes YAML in the layouts that people use in workflows.
type generator struct {
	random *rand.Rand
	lines  []string
	names  int
}

func (g *generator) write(indent int, text string) {
	if g.random.IntN(8) == 0 {
		g.lines = append(g.lines, g.pick("", "# note", strings.Repeat(" ", indent)+"# - note: 1", "# - 1"))
	}
	g.lines = append(g.lines, strings.Repeat(" ", indent)+text+g.pick("", "", "", " # v1.2.3"))
}

func (g *generator) raw(indent int, text string) {
	g.lines = append(g.lines, strings.Repeat(" ", indent)+text)
}

func (g *generator) pick(choices ...string) string {
	return choices[g.random.IntN(len(choices))]
}

func (g *generator) name() string {
	g.names++
	return fmt.Sprintf("k%d", g.names)
}

// mapping writes entries. The first one stands behind what start holds, such as a dash.
func (g *generator) mapping(indent, depth int, start string) {
	for index := range 1 + g.random.IntN(3) {
		key := strings.Repeat(" ", 2*strings.Count(start, "-")) + g.name() + ":"
		if index == 0 {
			key = start + g.name() + ":"
		}
		g.value(indent, indent+2*strings.Count(start, "-"), depth, key)
	}
}

func (g *generator) value(at, indent, depth int, key string) {
	kind := g.random.IntN(10)
	if depth == 0 {
		kind += 3
	}
	switch kind {
	case 0, 1:
		g.write(at, key)
		g.mapping(indent+2, depth-1, "")
	case 2:
		g.write(at, key)
		g.sequence(indent+2*g.random.IntN(2), depth-1)
	case 3:
		g.raw(at, key+g.pick(" |", " >-"))
		if g.random.IntN(4) == 0 {
			g.raw(0, "")
		}
		for index := range 1 + g.random.IntN(4) {
			g.raw(indent+2+2*g.random.IntN(2)*min(1, index), g.pick("text", "a: 1", "- b", "# no comment", "1.2.3"))
		}
	case 4:
		g.raw(at, key+" [a,")
		g.raw(indent+2, "b: 1.2.3,")
		g.raw(indent+2, "c]")
	case 5:
		quote := g.pick(`"`, "'")
		g.raw(at, key+" "+quote+"one")
		g.raw(indent+2, "1.2.3")
		g.raw(indent+2, "three"+quote)
	case 6:
		g.raw(at, key)
		g.raw(indent+2, "plain")
		g.raw(indent+2, "1.2.3")
	case 7:
		g.write(at, key)
	default:
		g.write(at, key+" "+g.pick("x", "1", "{a: 1, b: [c]}", "'q'"))
	}
}

func (g *generator) sequence(indent, depth int) {
	for range 1 + g.random.IntN(3) {
		switch g.random.IntN(5) {
		case 0:
			g.write(indent, "- "+g.pick("a", "1.2.3"))
		case 1:
			g.raw(indent, "-")
			g.mapping(indent+2, max(0, depth), "")
		case 2:
			g.mapping(indent, max(0, depth), "- - ")
		default:
			g.mapping(indent, max(0, depth), "- ")
		}
	}
}

// leaf is a scalar with the keys above it, and the list items it stands in.
type leaf struct {
	keys  string
	items []*yaml.Node
	line  int
	text  string
	whole bool
}

func leavesOf(t *testing.T, text string) ([]leaf, bool) {
	t.Helper()
	var document yaml.Node
	if err := yaml.Unmarshal([]byte(text), &document); err != nil {
		return nil, false
	}
	var found []leaf
	var walk func(node *yaml.Node, keys string, items []*yaml.Node)
	walk = func(node *yaml.Node, keys string, items []*yaml.Node) {
		for index, child := range node.Content {
			switch {
			case node.Kind == yaml.SequenceNode:
				walk(child, keys+"/[]", append(slices.Clone(items), child))
			case node.Kind == yaml.MappingNode && index%2 == 1:
				walk(child, keys+"/"+node.Content[index-1].Value, items)
			case node.Kind == yaml.DocumentNode:
				walk(child, keys, items)
			}
		}
		if node.Kind == yaml.ScalarNode && node.ShortTag() != "!!null" {
			whole := node.Style&(yaml.LiteralStyle|yaml.FoldedStyle) == 0 && !strings.Contains(node.Value, " ")
			found = append(found, leaf{keys: keys, items: items, line: node.Line, text: node.Value, whole: whole})
		}
	}
	walk(&document, "", nil)
	return found, true
}

func shared(first, second leaf) int {
	count := 0
	for count < min(len(first.items), len(second.items)) && first.items[count] == second.items[count] {
		count++
	}
	return count
}

// TestShownLinesKeepTheirPlace generates workflows and shows any of their
// lines. Read on its own, what is shown has every value under the same keys as
// in the whole file, and values of different list items stay apart. In every
// tenth one a comment has characters that only YAML takes for line breaks.
func TestShownLinesKeepTheirPlace(t *testing.T) {
	t.Parallel()

	for seed := range uint64(3000) {
		g := &generator{random: rand.New(rand.NewPCG(seed, 1))} //nolint:gosec // a repeatable test
		g.write(0, "on: push")
		g.write(0, "jobs:")
		g.mapping(2, 4, "")
		whole, readable := leavesOf(t, strings.Join(g.lines, "\n"))
		if !readable {
			t.Fatalf("seed %d is not YAML:\n%s", seed, strings.Join(g.lines, "\n"))
		}
		if breaks := []string{"\r", "\u0085", "\u2028", "\u2029"}; seed%10 == 0 {
			at := g.random.IntN(len(g.lines))
			g.lines[at] += " # a" + strings.Repeat(breaks[g.random.IntN(len(breaks))], 1+g.random.IntN(20)) + "# b"
			for line := range len(g.lines) + 2 {
				if got := usage.Keys([]byte(strings.Join(g.lines, "\n")), []int{line}); len(got) != 0 {
					t.Fatalf("seed %d: line %d of a file whose lines nobody can count has the keys %v", seed, line, got)
				}
			}
			continue
		}
		var wanted []int
		for range 1 + g.random.IntN(3) {
			wanted = append(wanted, 1+g.random.IntN(len(g.lines)))
		}
		lines := slices.Compact(slices.Sorted(slices.Values(slices.Concat(wanted, usage.Keys([]byte(strings.Join(g.lines, "\n")), wanted)))))
		var shown []string
		for _, line := range lines {
			shown = append(shown, g.lines[line-1])
		}
		failed := func(reason string) {
			t.Fatalf("seed %d, lines %v: %s\n%s\n\nfrom\n%s", seed, wanted, reason, strings.Join(shown, "\n"), strings.Join(g.lines, "\n"))
		}
		part, readable := leavesOf(t, strings.Join(shown, "\n"))
		if !readable {
			failed("what is shown is not YAML")
		}
		var expected []leaf
		for _, value := range whole {
			if slices.Contains(lines, value.line) {
				expected = append(expected, value)
			}
		}
		if len(part) != len(expected) {
			failed(fmt.Sprintf("%d values are shown, want %d", len(part), len(expected)))
		}
		for index, value := range part {
			if want := expected[index]; value.keys != want.keys || lines[value.line-1] != want.line || want.whole && value.text != want.text {
				failed(fmt.Sprintf("%s = %q became %s = %q", want.keys, want.text, value.keys, value.text))
			}
			for other := range index {
				if shared(value, part[other]) != shared(expected[index], expected[other]) {
					failed(fmt.Sprintf("%s and %s are together or apart by mistake", value.keys, part[other].keys))
				}
			}
		}
	}
}
