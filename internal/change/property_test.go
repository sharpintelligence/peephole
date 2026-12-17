package change_test

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/policy"
)

func TestGenuineUpdatesPass(t *testing.T) {
	t.Parallel()

	for name, entry := range genuineChanges() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if decision, result := judge(t, []change.File{entry.file()}); decision.CodeOutcome != policy.Merge {
				t.Errorf("reasons = %+v\n%s", decision.Reasons, explain(result))
			}
		})
	}
}

var word = regexp.MustCompile(`[A-Za-z0-9+/.:@=_-]+`)

func mutations(text string) map[string]string {
	original := strings.Split(text, "\n")
	found := map[string]string{}
	build := func(name string, index, replaced int, replacement ...string) {
		next := slices.Concat(original[:index], replacement, original[index+replaced:])
		found[fmt.Sprintf("line %d %s: %s", index+1, name, strings.TrimSpace(original[index]))] = strings.Join(next, "\n")
	}
	for index, line := range original {
		build("deleted", index, 1)
		build("repeated", index, 1, line, line)
		for number, inserted := range []string{"", "# note", "evil: true", line + " # note", "          image: evil:6.6.6@" + genuineDigest("evil:6.6.6"), "FROM evil:6.6.6@" + genuineDigest("evil:6.6.6"), "---", "# a\rimage: evil", "# a\\"} {
			build(fmt.Sprintf("preceded by %d", number), index, 0, inserted)
		}
		for number, ending := range []string{" ", "\r", "\t", " # x", "\f", "\u2028evil: true", "\\"} {
			build(fmt.Sprintf("followed by %d", number), index, 1, line+ending)
		}
		build("indented", index, 1, " "+line)
		if index+1 < len(original) {
			build("swapped", index, 2, original[index+1], line)
			build("joined", index, 2, line+original[index+1])
		}
		for position, span := range word.FindAllStringIndex(line, -1) {
			for _, other := range []string{"evil", "1.2.4@" + genuineDigest("evil:1.2.4"), "@" + genuineDigest("evil:6.6.6"), strings.TrimPrefix(genuineDigest("evil:6.6.6"), "sha256:"), "0.0.1", "1.2.5", "1.2.3", "99", "", "*a", "&a x", "evil:6.6.6@" + genuineDigest("evil:6.6.6")} {
				build(fmt.Sprintf("word %d became %s", position, other), index, 1, line[:span[0]]+other+line[span[1]:])
			}
		}
	}
	return found
}

// TestNoMutationPasses changes every line of every genuine change in many
// ways. The registry of the test confirms only genuine content. There is no
// exception: a file that is not exactly the old one with genuine newer pins
// must never be approved.
func TestNoMutationPasses(t *testing.T) {
	t.Parallel()

	for name, entry := range genuineChanges() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			genuine := entry.file()
			tried := 0
			for label, text := range mutations(string(genuine.After)) {
				if text == string(genuine.After) {
					continue
				}
				tried++
				mutated := genuine
				mutated.After = []byte(text)
				if decision, result := judge(t, []change.File{mutated}); decision.CodeOutcome != policy.NeedsPerson {
					t.Errorf("%s passed\n%s", label, explain(result))
				}
			}
			if tried < 100 {
				t.Errorf("only %d mutations were tried", tried)
			}
		})
	}
}

// TestASecondReadingIsNeverGuessed adds a line to a mapping that holds an
// image in parts, in the old and the new text alike. The change itself stays
// genuine, but what the file means is open.
func TestASecondReadingIsNeverGuessed(t *testing.T) {
	t.Parallel()

	const mapping = "repository: registry.example/acme/web\ntag: 1.2.3@{registry.example/acme/web:1.2.3}"
	if decision, result := judge(t, []change.File{bumped("values.yaml", mapping).file()}); decision.CodeOutcome != policy.Merge {
		t.Fatalf("reasons = %+v\n%s", decision.Reasons, explain(result))
	}
	for _, added := range []string{
		"registry: registry.example", "registry: other.example:5000", "registry: {host: other.example}", "registry: 5",
		"image: registry.example/acme/other", "image: web", "image: {name: web}",
		"newTag: 1.2.4", "newTag: 1.0.0", "newName: registry.example/acme/other",
		"digest: {registry.example/acme/other:1.0.0}", "digest: {bare|registry.example/acme/other:1.0.0}", "digest: none", "digest: {algorithm: sha256}",
	} {
		t.Run(added, func(t *testing.T) {
			t.Parallel()

			if decision, result := judge(t, []change.File{bumped("values.yaml", mapping+"\n"+added).file()}); decision.CodeOutcome != policy.NeedsPerson {
				t.Errorf("a person is not asked\n%s", explain(result))
			}
		})
	}
	for _, added := range []string{"registry: ''", "registry:", "registry: ~", "digest: ''", "name: web", "image: registry.example/acme/web", "pullPolicy: Always"} {
		t.Run(added, func(t *testing.T) {
			t.Parallel()

			if decision, result := judge(t, []change.File{bumped("values.yaml", mapping+"\n"+added).file()}); decision.CodeOutcome != policy.Merge {
				t.Errorf("reasons = %+v\n%s", decision.Reasons, explain(result))
			}
		})
	}
}
