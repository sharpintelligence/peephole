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

func TestTheHeadingsAboveAParagraphAreShown(t *testing.T) {
	t.Parallel()

	const list = "\n\nThese are:\n\n- postgres\n"
	for name, test := range map[string]struct{ path, text, want string }{
		"above an introduction":       {"a.md", "## Do not update these" + list, "#1 3 4 5"},
		"without an introduction":     {"a.md", "## Do not update these\n\n- postgres\n", "#1 2 3"},
		"directly above":              {"a.md", "text\n\n## Wait\nfor postgres\n", "1 2 #3 4"},
		"far above":                   {"a.md", "# Hold" + strings.Repeat("\n\ntext", 100) + list, "#1 203 204 205"},
		"one inside another":          {"a.md", "# All\n\n## Hold\n\ntext" + list, "#1 #3 7 8 9"},
		"the nearest of one level":    {"a.md", "## All\n\n## Hold\n\ntext" + list, "#3 7 8 9"},
		"below one of a lower level":  {"a.md", "### All\n\n## Hold\n\ntext" + list, "#3 7 8 9"},
		"beside a section":            {"a.md", "# Hold\n\n## All\n\n### Any\n\n## Images\n\ntext" + list, "#1 #7 11 12 13"},
		"a level left out":            {"a.md", "## Hold\n\n#### Images\n\n### Others\n\ntext" + list, "#1 #5 9 10 11"},
		"all six levels":              {"a.md", "# 1\n\n## 2\n\n### 3\n\n#### 4\n\n##### 5\n\n###### 6\n\ntext" + list, "#1 #3 #5 #7 #9 #11 15 16 17"},
		"underlined ones":             {"a.md", "Hold\n===\n\nImages\n---\n\ntext" + list, "#1 #4 9 10 11"},
		"above one in the paragraph":  {"a.md", "# Hold\n\n## Any\n\n## Images\n- postgres\n", "#1 #3 4 #5 6"},
		"for two paragraphs":          {"a.md", "# Hold\n\n## Images" + list + "\n## Others\n\ntext" + list, "#1 #3 5 6 7 #9 13 14 15"},
		"in a comment between two":    {"a.md", "# Hold\n\n<!--\n# text\n-->\n\n## Images\n\ntext" + list, "#1 #7 11 12 13"},
		"one for two paragraphs":      {"a.md", "# Hold" + list + "\ntext\n\ntext" + list, "#1 3 4 5 11 12 13"},
		"one for each":                {"a.md", "# Hold" + list + "\n# Other\n\ntext" + list, "#1 3 4 5 #7 11 12 13"},
		"none":                        {"a.md", "text" + list, "3 4 5"},
		"below only":                  {"a.md", "text" + list + "\n# Other\n", "3 4 5"},
		"above a long paragraph":      {"a.md", "# Hold\n\n" + strings.Repeat("text\n", 60) + "postgres", "#1 23^ " + span(24, 63)},
		"on top of a long paragraph":  {"a.md", "# Hold\n" + strings.Repeat("text\n", 60) + "postgres", "#1 22^ " + span(23, 62)},
		"windows line ends":           {"a.md", strings.ReplaceAll("# Hold\n\ntext"+list, "\n", "\r\n"), "#1 5 6 7"},
		"another ending":              {"A.MARKDOWN", "# Hold\n\ntext" + list, "#1 5 6 7"},
		"a comment, not a heading":    {"a.yaml", "# Hold\n\ntext" + list, "5 6 7"},
		"no space, no heading":        {"a.md", "# Hold\n\n#text" + list, "#1 5 6 7"},
		"seven marks, no heading":     {"a.md", "# Hold\n\n####### text" + list, "#1 5 6 7"},
		"in code":                     {"a.md", "# Hold\n\n```sh\n# install\n\n# run\n```" + list, "#1 9 10 11"},
		"in code in a list":           {"a.md", "# Hold\n\n- ```sh\n  x\n  ```\n\n## Wait\n\ntext" + list, "#1 #7 11 12 13"},
		"in code with longer marks":   {"a.md", "# Hold\n\n````md\n```\n# text\n```\n# text\n````" + list, "#1 10 11 12"},
		"in code without an end":      {"a.md", "```sh\n# Hold\n\ntext" + list, "#2 6 7 8"},
		"after code in a line":        {"a.md", "```x```\n\n# Hold\n\ntext" + list, "#3 7 8 9"},
		"underlined":                  {"a.md", "text\n\nHold\n====\n\ntext" + list, "#3 8 9 10"},
		"underlined with dashes":      {"a.md", "Hold\n---\n\ntext" + list, "#1 6 7 8"},
		"underlined over two lines":   {"a.md", "Do not update\nthese\n---\n\ntext" + list, "#2^ 7 8 9"},
		"a line below a list":         {"a.md", "# Hold\n\n- text\nmore\n---\n\ntext" + list, "#1 9 10 11"},
		"a line between paragraphs":   {"a.md", "# Hold\n\ntext\n\n---\n\ntext" + list, "#1 9 10 11"},
		"front matter":                {"a.md", "---\ntitle: text\n---\n\n# Hold\n\ntext" + list, "#5 9 10 11"},
		"code ends with a quotation":  {"a.md", "## Any time\n\n> ```sh\n> x\n\n## Hold\n\ntext" + list + "\n```\nx\n```\n", "#6 10 11 12"},
		"code ends with a list":       {"a.md", "## Any time\n\n- ```sh\n  x\n\n## Hold\n\ntext" + list + "\n```\nx\n```\n", "#6 10 11 12"},
		"code below a list item":      {"a.md", "## Any time\n\n1. text\n\n   ```sh\n   x\n\n## Hold\n\ntext" + list + "\n```\nx\n```\n", "#8 12 13 14"},
		"code deep in a list":         {"a.md", "# Hold\n\n- text\n  - text\n\n    ```sh\n# text\n    ```\n\n  ```sh\n  # text\n  ```" + list, "#7 14 15 16"},
		"code in a list with tabs":    {"a.md", "# Hold\n\n-\ttext\n\n\t```sh\n\tx\n\n  # text\n" + list + "\n```\nx\n```\n", "#8 11 12 13"},
		"next code after a quotation": {"a.md", "> ```\n> x\n\n```\n# text\n```\n\n## Hold\n\ntext" + list + "\n```\nx\n```\n", "#8 12 13 14"},
		"marks in an indented block":  {"a.md", "## Any time\n\n    ```\n\n## Hold\n\ntext" + list + "\n```\nx\n```\n", "#5 9 10 11"},
		"marks of a list in code":     {"a.md", "# Hold\n\n```md\n- ```\n# text\n```" + list, "#1 8 9 10"},
		"code that is indented":       {"a.md", "# Hold\n\n  ```sh\n# text\n  ```" + list, "#1 7 8 9"},
		"indented marks in code":      {"a.md", "# Hold\n\n```md\n    ```\n# text\n```" + list, "#1 8 9 10"},
		"code far from its item":      {"a.md", "# Hold\n\n-      text\n\n  ```sh\n  # text\n  ```" + list, "#1 9 10 11"},
		"in a comment":                {"a.md", "## Hold\n\n<!--\n# text\n-->" + list, "#1 7 8 9"},
		"in a comment in a list":      {"a.md", "## Hold\n\n- <!-- text\n  # text\n  -->" + list, "#1 7 8 9"},
		"after a comment in a line":   {"a.md", "# Any time\n\n<!-- text -->\n## Hold\n\ntext" + list, "#1 #4 8 9 10"},
		"in a second comment":         {"a.md", "## Hold\n\n<!-- a --> <!-- b\n# text\n-->" + list, "#1 7 8 9"},
		"in the comment after one":    {"a.md", "## Hold\n\n<!-- a\n--> <!-- b\n# text\n-->" + list, "#1 8 9 10"},
		"after two comments":          {"a.md", "# Any time\n\n<!-- a --> <!-- b -->\n## Hold\n\ntext" + list, "#1 #4 8 9 10"},
		"after an empty comment":      {"a.md", "# Any time\n\n<!-->\n## Hold\n\ntext" + list, "#1 #4 8 9 10"},
		"comment marks after text":    {"a.md", "# Any time\n\nWrite `<!--` first.\n\n## Hold\n\ntext" + list, "#1 #5 9 10 11"},
		"in a comment without an end": {"a.md", "<!-- text\n# Hold\n\ntext" + list, "#2 6 7 8"},
		"comment marks in code":       {"a.md", "```html\n<!--\n```\n\n# Hold\n\ntext" + list, "#5 9 10 11"},
		"front matter alone":          {"a.md", "---\ntitle: text\n---\n\ntext" + list, "7 8 9"},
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

func TestAHeadingHasItsLevel(t *testing.T) {
	t.Parallel()

	gitHub, update := database(t, "postgres", map[string]string{"compose.yaml": compose, "a.md": "Hold\n====\n\nImages\n---\n\n  ### Data #\n\ntext\n\n- postgres\n"})
	var got []int
	for _, line := range collect(t, gitHub, update).Mentions {
		if line.Path == "a.md" {
			got = append(got, line.Level)
		}
	}
	if want := []int{1, 2, 3, 0, 0, 0}; !slices.Equal(got, want) {
		t.Errorf("levels = %v, want %v", got, want)
	}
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

func TestNoLineOfAHeadingIsProof(t *testing.T) {
	t.Parallel()

	const path = "a.md"
	gitHub, update := database(t, "postgres", map[string]string{"compose.yaml": compose, path: "The store is\nmysql\n=====\npostgres is not used\n"})
	found := collect(t, gitHub, update)
	for source, accepted := range map[string]bool{path + ":1": false, path + ":2": false, path + ":3": false, path + ":1-3": false, path + ":4": true} {
		report := review.Report{Recommendation: review.Approve, Answers: map[review.Question]review.Answer{
			review.Migrations: {Reply: review.NotHere, Claims: []review.Claim{{Text: "x", Sources: []string{source}}}},
		}}
		if err := report.CheckPlaces(found.Mentions); (err == nil) != accepted {
			t.Errorf("%s: %v", source, err)
		}
	}
}
