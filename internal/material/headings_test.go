package material_test

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/review"
)

func placesIn(lines []review.Mention, path string) []string {
	var places []string
	for _, line := range lines {
		if line.Path != path {
			continue
		}
		place := strconv.Itoa(line.Line)
		if line.Heading {
			place = "#" + place
		}
		if line.More.Above {
			place += "^"
		}
		if line.More.Below {
			place += "v"
		}
		places = append(places, place)
	}
	return places
}

func TestTheNearestHeadingIsShownAboveAParagraph(t *testing.T) {
	t.Parallel()

	const list = "\n\nThese are:\n\n- postgres\n"
	for name, test := range map[string]struct{ path, text, want string }{
		"above an introduction":      {"a.md", "## Do not update these" + list, "#1 3 4 5"},
		"without an introduction":    {"a.md", "## Do not update these\n\n- postgres\n", "#1 2 3"},
		"directly above":             {"a.md", "text\n\n## Wait\nfor postgres\n", "1 2 #3 4"},
		"far above":                  {"a.md", "# Hold" + strings.Repeat("\n\ntext", 100) + list, "#1 203 204 205"},
		"the nearest of two":         {"a.md", "# All\n\n## Hold\n\ntext" + list, "#3 7 8 9"},
		"one for two paragraphs":     {"a.md", "# Hold" + list + "\ntext\n\ntext" + list, "#1 3 4 5 11 12 13"},
		"one for each":               {"a.md", "# Hold" + list + "\n# Other\n\ntext" + list, "#1 3 4 5 #7 11 12 13"},
		"none":                       {"a.md", "text" + list, "3 4 5"},
		"below only":                 {"a.md", "text" + list + "\n# Other\n", "3 4 5"},
		"above a long paragraph":     {"a.md", "# Hold\n\n" + strings.Repeat("text\n", 60) + "postgres", "#1 23^ " + span(24, 63)},
		"on top of a long paragraph": {"a.md", "# Hold\n" + strings.Repeat("text\n", 60) + "postgres", "#1 22^ " + span(23, 62)},
		"windows line ends":          {"a.md", strings.ReplaceAll("# Hold\n\ntext"+list, "\n", "\r\n"), "#1 5 6 7"},
		"another ending":             {"A.MARKDOWN", "# Hold\n\ntext" + list, "#1 5 6 7"},
		"a comment, not a heading":   {"a.yaml", "# Hold\n\ntext" + list, "5 6 7"},
		"no space, no heading":       {"a.md", "# Hold\n\n#text" + list, "#1 5 6 7"},
		"seven marks, no heading":    {"a.md", "# Hold\n\n####### text" + list, "#1 5 6 7"},
		"in code":                    {"a.md", "# Hold\n\n```sh\n# install\n\n# run\n```" + list, "#1 9 10 11"},
		"in code in a list":          {"a.md", "# Hold\n\n- ```sh\n  x\n  ```\n\n## Wait\n\ntext" + list, "#7 11 12 13"},
		"in code with longer marks":  {"a.md", "# Hold\n\n````md\n```\n# text\n```\n# text\n````" + list, "#1 10 11 12"},
		"in code without an end":     {"a.md", "```sh\n# Hold\n\ntext" + list, "#2 6 7 8"},
		"after code in a line":       {"a.md", "```x```\n\n# Hold\n\ntext" + list, "#3 7 8 9"},
		"underlined":                 {"a.md", "text\n\nHold\n====\n\ntext" + list, "#3 8 9 10"},
		"underlined with dashes":     {"a.md", "Hold\n---\n\ntext" + list, "#1 6 7 8"},
		"underlined over two lines":  {"a.md", "Do not update\nthese\n---\n\ntext" + list, "#2^ 7 8 9"},
		"a line below a list":        {"a.md", "# Hold\n\n- text\nmore\n---\n\ntext" + list, "#1 9 10 11"},
		"a line between paragraphs":  {"a.md", "# Hold\n\ntext\n\n---\n\ntext" + list, "#1 9 10 11"},
		"front matter":               {"a.md", "---\ntitle: text\n---\n\n# Hold\n\ntext" + list, "#5 9 10 11"},
		"front matter alone":         {"a.md", "---\ntitle: text\n---\n\ntext" + list, "7 8 9"},
	} {
		for room, files := range map[string]map[string]string{"in one prompt": {}, "in parts": crowded("postgres", map[string]string{})} {
			files["compose.yaml"], files[test.path] = compose, test.text
			gitHub, update := database(t, "postgres", files)
			found := collect(t, gitHub, update)
			shown := found.Mentions
			if len(found.OtherLines) > 0 {
				shown = found.OtherLines
			}
			if got := strings.Join(placesIn(shown, test.path), " "); got != test.want || found.obstacles != "" {
				t.Errorf("%s, %s: shows %s, want %s, obstacles %q", name, room, got, test.want, found.obstacles)
			}
		}
	}
}

func span(first, last int) string {
	numbers := make([]string, 0, last-first+1)
	for number := first; number <= last; number++ {
		numbers = append(numbers, strconv.Itoa(number))
	}
	return strings.Join(numbers, " ")
}

func TestALongHeadingIsCut(t *testing.T) {
	t.Parallel()

	gitHub, update := database(t, "postgres", map[string]string{"compose.yaml": compose, "a.md": "# " + strings.Repeat("long ", 400) + "\n\ntext\n\n- postgres\n"})
	found := collect(t, gitHub, update)
	index := slices.IndexFunc(found.Mentions, func(line review.Mention) bool { return line.Heading })
	if index < 0 || !found.Mentions[index].More.Within || len(found.Mentions[index].Text) > 1010 {
		t.Errorf("mentions = %.500v", found.Mentions)
	}
}
