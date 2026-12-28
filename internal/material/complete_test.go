package material_test

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/review"
)

const reach = 40

// inventedFile has names, versions, paragraphs and blank lines in any order.
func inventedFile(random *rand.Rand, lines int) []string {
	const namesAnImage = 40
	kinds := []string{"", "", "", "other text", "other text", "# a remark", "## a remark", "### a remark", "about postgres", "postgres:"}
	places := []string{"image: postgres:17.2", "library/postgres", "tag: 3.4", "postgres 18"}
	text := make([]string, lines)
	for index := range text {
		text[index] = kinds[random.IntN(len(kinds))]
		if random.IntN(namesAnImage) == 0 {
			text[index] = places[random.IntN(len(places))]
		}
		if text[index] != "" {
			text[index] += fmt.Sprintf(" %d of this file %s", index, strings.Repeat("z", 1+random.IntN(60)))
		}
	}
	return text
}

// expected returns the places that have to be read: every line with the name
// and the lines around it up to a blank one, and the paragraph before those.
func expected(files map[string][]string) map[string]string {
	places := map[string]string{}
	for path, lines := range files {
		for index, line := range lines {
			if !strings.Contains(line, "postgres") {
				continue
			}
			first := index
			for first > 0 && lines[first-1] != "" {
				first--
			}
			for before := first - 1; before >= 0 && index-first <= reach; before-- {
				if lines[before] == "" {
					continue
				}
				for near := before; near >= 0 && lines[near] != "" && before-near < reach; near-- {
					places[path+":"+strconv.Itoa(near+1)] = lines[near]
				}
				break
			}
			for _, step := range []int{-1, 1} {
				for near := index; near >= 0 && near < len(lines) && lines[near] != "" && (near-index)*step <= reach; near += step {
					places[path+":"+strconv.Itoa(near+1)] = lines[near]
				}
			}
		}
	}
	return places
}

// readIn returns the places that the prompts of a question show.
func readIn(bundles []review.Bundle, question review.Question) map[string]string {
	places := map[string]string{}
	for _, bundle := range bundles {
		for _, prompt := range bundle.Questions {
			if prompt.Question != question {
				continue
			}
			file := ""
			for line := range strings.Lines(prompt.Text) {
				line = strings.TrimSuffix(line, "\n")
				if name, isFile := strings.CutPrefix(line, "file: "); isFile {
					file = name + ":"
				}
				if place, text, found := strings.Cut(line, ": "); found {
					if _, err := strconv.Atoi(place); err == nil {
						place = file + place
					}
					places[place] = text
				}
			}
		}
	}
	return places
}

// withoutHeading returns the place of a line that is shown without the nearest
// heading above it or one of a higher level above that.
func withoutHeading(files map[string][]string, shown []review.Mention) string {
	for _, line := range shown {
		if !strings.HasSuffix(line.Path, ".md") {
			continue
		}
		const lowest = 6
		nearest := lowest + 1
		for above := line.Line; above > 0; above-- {
			marks, _, _ := strings.Cut(files[line.Path][above-1], " ")
			level := strings.Count(marks, "#")
			if level == 0 || level >= nearest {
				continue
			}
			nearest = level
			if !slices.ContainsFunc(shown, func(other review.Mention) bool {
				return other.Path == line.Path && other.Line == above && other.Heading && other.Level == level
			}) {
				return fmt.Sprintf("%s:%d", line.Path, line.Line)
			}
		}
	}
	return ""
}

func shownTwice(lines []review.Mention) string {
	seen := map[string]bool{}
	for _, line := range lines {
		place := fmt.Sprintf("%s:%d", line.Path, line.Line)
		if seen[place] {
			return place
		}
		seen[place] = true
	}
	return ""
}

func TestEveryLineAroundANameIsReadInSomePart(t *testing.T) {
	t.Parallel()

	repositories := 4
	if *large {
		repositories = 40
	}
	most := 0
	for seed := range uint64(repositories) {
		random := rand.New(rand.NewPCG(seed, 1)) //nolint:gosec // an invented repository needs no secret numbers
		files, texts := map[string][]string{}, map[string]string{"compose.yaml": compose}
		for index := range 1 + random.IntN(12) {
			path := fmt.Sprintf("d%d/file%s", index, []string{".txt", ".md"}[index%2])
			files[path] = inventedFile(random, 1+random.IntN(700))
			texts[path] = strings.Join(files[path], "\n")
		}
		gitHub, update := database(t, "postgres", texts)
		found := collect(t, gitHub, update)
		if found.obstacles != "" {
			t.Fatalf("seed %d: obstacles = %.300q", seed, found.obstacles)
		}
		bundles, err := review.NewBundles(facts.Snapshot{Updates: []facts.Update{update}}, found.Material)
		if err != nil {
			t.Fatal(err)
		}
		most = max(most, len(bundles))
		for _, bundle := range bundles {
			if twice := shownTwice(slices.Concat(bundle.Material.Mentions, bundle.Material.OtherLines)); twice != "" {
				t.Fatalf("seed %d, part %d of %d: %s is shown twice", seed, bundle.Part, len(bundles), twice)
			}
			paragraphs := bundle.Material.OtherLines
			if len(found.OtherLines) == 0 {
				paragraphs = bundle.Material.Mentions
			}
			if place := withoutHeading(files, paragraphs); place != "" {
				t.Fatalf("seed %d, part %d of %d: %s has no heading", seed, bundle.Part, len(bundles), place)
			}
		}
		shown := readIn(bundles, review.ShouldExist)
		for place, text := range expected(files) {
			if shown[place] != text {
				t.Fatalf("seed %d, %d parts: %s is %q, want %q", seed, len(bundles), place, shown[place], text)
			}
		}
	}
	if most < 3 {
		t.Errorf("at most %d parts were needed", most)
	}
}
