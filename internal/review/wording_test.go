package review_test

import (
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/review"
)

const (
	wordingVersion = 6
	wordingDigest  = "5b0efc72c75049886e869823cb7e865d0b8857da158d924d91d61ebf03c2c1a1"
)

var kinds = []facts.Datasource{facts.Container, facts.GitHubActions, facts.Go, facts.GitHubReleases, facts.PyPI}

// TestTheVersionOfTheQuestionsIsRaisedWithTheirWording covers the templates and
// how the prompts speak of every combination of kinds of update.
func TestTheVersionOfTheQuestionsIsRaisedWithTheirWording(t *testing.T) {
	t.Parallel()

	sum := sha256.New()
	templates, err := filepath.Glob("questions/*.md.tmpl")
	if err != nil || len(templates) != len(review.Questions())+1 {
		t.Fatalf("templates %q, %v", templates, err)
	}
	for _, name := range templates {
		content, err := os.ReadFile(name) //nolint:gosec // the names are those of this directory
		if err != nil {
			t.Fatal(err)
		}
		addTo(t, sum, name, string(content))
	}
	for combination := range 1 << len(kinds) {
		var updates []facts.Update
		for index, kind := range kinds {
			if combination&(1<<index) != 0 {
				updates = append(updates, facts.Update{Datasource: kind, Package: "acme/web"})
			}
		}
		bundle, err := newBundle(facts.Snapshot{Updates: updates}, review.Material{})
		if err != nil {
			t.Fatal(err)
		}
		for _, prompt := range bundle.Questions {
			addTo(t, sum, string(prompt.Question), withoutFence(prompt.Text))
		}
	}
	if digest := hex.EncodeToString(sum.Sum(nil)); review.QuestionsVersion != wordingVersion || digest != wordingDigest {
		t.Errorf("The wording of the prompts or their version changed. A replay takes results of one version for answers to the same prompts, "+
			"so raise review.QuestionsVersion above that of the main branch, and set wordingVersion to %d and wordingDigest to %q.", review.QuestionsVersion, digest)
	}
}

func addTo(t *testing.T, sum hash.Hash, parts ...string) {
	t.Helper()
	for _, part := range parts {
		if _, err := io.WriteString(sum, part+"\x00"); err != nil {
			t.Fatal(err)
		}
	}
}

var fence = regexp.MustCompile(`BEGIN UNTRUSTED (\w+)`)

func withoutFence(prompt string) string {
	return strings.ReplaceAll(prompt, fence.FindStringSubmatch(prompt)[1], "FENCE")
}

// TestTheMigrationsPromptNamesTheLinesOfAWorkflowThatCodeRefuses keeps what the
// prompt says together with what makes code refuse a verdict.
func TestTheMigrationsPromptNamesTheLinesOfAWorkflowThatCodeRefuses(t *testing.T) {
	t.Parallel()

	for _, line := range []string{"version: v1.2.3", "node-version: 24.1.0", "- name: Build the site", "id: build", "with:"} {
		if !change.SaysNothing(".github/workflows/ci.yml", line) {
			t.Errorf("%q counts, and the prompt says that it does not", line)
		}
	}
	const refused = "in a workflow, a line is not enough either if it only gives one key a version, has only a name or an id, or has a key whose value stands on other lines: code refuses it."
	for _, kind := range kinds {
		for question, own := range written(t, review.Material{}, facts.Update{Datasource: kind, Package: "acme/web"}) {
			if strings.Contains(own, refused) != (question == review.Migrations) {
				t.Errorf("%s about %s:\n%s", question, kind, own)
			}
		}
	}
}
