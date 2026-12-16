package change_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
	"go.yaml.in/yaml/v3"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
)

func TestEveryFormatAcceptsAGenuineUpdate(t *testing.T) {
	t.Parallel()

	for name, sources := range genuineChanges() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if decision, result := judge(t, files(sources)); decision.CodeOutcome != policy.Merge {
				t.Errorf("reasons = %+v\n%s", decision.Reasons, explain(result))
			}
		})
	}
}

// describesUpdate lists, by format, the lines that only describe the package
// version around them: changing one of them changes nothing that is installed.
var describesUpdate = map[string]*regexp.Regexp{
	"package-lock.json": regexp.MustCompile(`"license"|"helper": "|deleted: "resolved": .*/ui-1`),
	"pnpm-lock.yaml":    regexp.MustCompile(`: react: \^19|: peerDependencies:|: dependencies:|: react: 19`),
	"yarn.lock":         regexp.MustCompile(`: lodash "|: dependencies:`),
	"Cargo.lock":        regexp.MustCompile(`: "hash 2\.0\.0"|swapped with the next: "`),
	"uv.lock":           regexp.MustCompile(`size = |name = "base" \}`),
	"poetry.lock":       regexp.MustCompile(`: (?:description|optional|python-versions|groups|content-hash|base) = |: \[package\.dep|repeated: \{file = "click`),
}

func meaning(filePath, text string) any {
	var document map[string]any
	switch path.Ext(filePath) {
	case ".json":
		if json.Unmarshal([]byte(text), &document) == nil {
			return document
		}
	case ".yaml":
		var documents []any
		for decoder := yaml.NewDecoder(strings.NewReader(text)); ; {
			var next any
			if err := decoder.Decode(&next); errors.Is(err, io.EOF) {
				return documents
			} else if err != nil {
				return text
			}
			documents = append(documents, next)
		}
	case ".toml":
		if toml.Unmarshal([]byte(text), &document) == nil {
			return document
		}
	case ".lock":
		if path.Base(filePath) != "yarn.lock" && toml.Unmarshal([]byte(text), &document) == nil {
			return document
		}
	}
	switch path.Base(filePath) {
	case "yarn.lock":
		blocks := slices.DeleteFunc(strings.Split(yarnComment.ReplaceAllString(text, ""), "\n\n"), func(block string) bool { return strings.TrimSpace(block) == "" })
		for index, block := range blocks {
			entry := strings.Split(strings.TrimSpace(block), "\n")
			slices.Sort(entry)
			blocks[index] = strings.Join(entry, "\n")
		}
		return blocks
	case "go.sum", "go.mod":
		sums := strings.Split(text, "\n")
		slices.Sort(sums)
		return slices.Compact(sums)
	}
	kept := slices.DeleteFunc(strings.Split(text, "\n"), func(line string) bool {
		trimmed := strings.TrimSpace(line)
		return trimmed == "" || trimmed == `\` || strings.HasPrefix(trimmed, "#")
	})
	return strings.Join(strings.Fields(strings.ReplaceAll(strings.Join(kept, "\n"), "\\\n", " ")), " ")
}

var yarnComment = regexp.MustCompile(`(?m)^#.*$`)

const swapped = "swapped with the next"

var word = regexp.MustCompile(`[A-Za-z0-9+/.^=-]+`)

func mutations(text string) map[string]string {
	original := lines(text)
	found := map[string]string{}
	build := func(name string, index int, replacement ...string) {
		replaced := 1
		if name == swapped {
			replaced = len(replacement)
		}
		next := slices.Concat(original[:index], replacement, original[index+replaced:])
		found[fmt.Sprintf("line %d %s: %s", index+1, name, strings.TrimSpace(original[index]))] = strings.Join(next, "\n") + "\n"
	}
	for index, line := range original {
		build("deleted", index)
		build("repeated", index, line, line)
		if index+1 < len(original) {
			build(swapped, index, original[index+1], line)
		}
		for position, span := range word.FindAllStringIndex(line, -1) {
			for _, other := range []string{"evil", "0.0.1", "1.2.5", "1.2.3", "99"} {
				build(fmt.Sprintf("word %d became %s", position, other), index, line[:span[0]]+other+line[span[1]:])
			}
		}
	}
	return found
}

// TestNoMutationIsSilent changes every line of every genuine change in many
// ways. The registry of the test confirms only genuine content. Whatever is
// changed must lead to a person or be recorded as a verified update or a
// removal, unless the file still means the same or the line merely describes
// the updated package.
func TestNoMutationIsSilent(t *testing.T) {
	t.Parallel()

	for name, sources := range genuineChanges() {
		for index, target := range sources {
			t.Run(name+"/"+target.path, func(t *testing.T) {
				t.Parallel()

				_, genuineResult := judge(t, files(sources))
				after := fill(target.after)
				allowed := describesUpdate[path.Base(target.path)]
				for label, text := range mutations(after) {
					if reflect.DeepEqual(meaning(target.path, text), meaning(target.path, after)) {
						continue
					}
					mutated := slices.Clone(sources)
					mutated[index].after = text
					decision, result := judge(t, files(mutated))
					if decision.CodeOutcome != policy.Merge {
						continue
					}
					if !recordsMore(result, genuineResult) && (allowed == nil || !allowed.MatchString(label)) {
						t.Errorf("%s passed\n%s", label, explain(result))
					}
				}
			})
		}
	}
}

// recordsMore reports whether a result names everything the genuine one does and something besides.
func recordsMore(result, genuineResult change.Result) bool {
	for _, wanted := range genuineResult.Updates {
		if !slices.ContainsFunc(result.Updates, func(update facts.Update) bool { return reflect.DeepEqual(update, wanted) }) {
			return false
		}
	}
	return len(result.Updates) > len(genuineResult.Updates) || len(result.Removed) > len(genuineResult.Removed)
}
