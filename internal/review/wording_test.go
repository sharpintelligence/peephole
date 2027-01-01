package review_test

import (
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/review"
)

const (
	wordingVersion = 17
	wordingDigest  = "19253c1ae06dbe8c60999aff7e6a810e378fbb5ae695b1fe26559a90dca2d516"
)

// tooLong does not fit a prompt.
var tooLong = strings.Repeat("word ", promptBytes/4)

var kinds = []facts.Datasource{facts.Container, facts.GitHubActions, facts.Go, facts.GitHubReleases, facts.PyPI}

// TestTheVersionOfTheQuestionsIsRaisedWithTheirWording covers the templates and
// what the prompts say about every combination of kinds of update and about
// every kind of material, whole and cut.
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
		addPrompts(t, sum, review.NewBundles, facts.Snapshot{Updates: updates}, review.Material{})
		if len(updates) == 1 {
			addPrompts(t, sum, review.NewBundles, facts.Snapshot{Title: tooLong, Updates: updates}, review.Material{Contents: []review.Content{{Text: "something", Names: []string{tooLong}, Total: 1}}})
		}
	}
	for _, update := range []facts.Update{miseTool(), toolInBoth(), builtTool(), toolEverywhere(), hostedTool(), toolOfTwoHosts()} {
		addPrompts(t, sum, review.NewBundles, facts.Snapshot{Updates: []facts.Update{update}}, review.Material{})
		addPrompts(t, sum, review.NewBundlesWithoutCode, facts.Snapshot{Updates: []facts.Update{update}}, review.Material{})
	}
	for _, material := range everyMaterial() {
		addPrompts(t, sum, review.NewBundles, everyUpdate(), material)
		addPrompts(t, sum, review.NewBundlesWithoutCode, everyUpdate(), material)
		material.Unread = []string{"uv.lock: not read", tooLong}
		addPrompts(t, sum, review.NewBundles, everyUpdate(), material)
		addPrompts(t, sum, review.NewBundles, facts.Snapshot{}, material)
	}
	if digest := hex.EncodeToString(sum.Sum(nil)); review.QuestionsVersion != wordingVersion || digest != wordingDigest {
		t.Errorf("The wording of the prompts or their version changed. A replay takes results of one version for answers to the same prompts, "+
			"so raise review.QuestionsVersion above that of the main branch, and set wordingVersion to %d and wordingDigest to %q.", review.QuestionsVersion, digest)
	}
}

// everyUpdate has all that the list of updates and that of newer versions can
// say, with an action inside another one.
func everyUpdate() facts.Snapshot {
	action := facts.Update{Datasource: facts.GitHubActions, Package: "acme/setup", NewDigest: "new", Files: []string{".github/workflows/ci.yml"}}
	inner := facts.Update{Datasource: facts.GitHubActions, Package: "acme/cache", Inside: &facts.InnerUse{Action: "acme/setup", Commit: "new"}}
	stray := facts.Update{Datasource: facts.GitHubActions, Package: "acme/cache", Inside: &facts.InnerUse{Action: "acme/other", Commit: "new", Step: 1}}
	return facts.Snapshot{Title: "Update all", Updates: []facts.Update{
		{Datasource: facts.Container, Package: "web", Files: []string{"web.yaml"}}, action, inner, stray, goModule("example.org/lib"), toolVersion(), miseTool(), builtTool(), lockedPackage(),
	}}
}

// everyMaterial has one that is whole and others in which each part is cut,
// divided or missing.
func everyMaterial() []review.Material {
	const line = "a line"
	more := review.More{Above: true, Below: true, Within: true}
	whole := review.Material{
		Diff:         []review.FileDiff{{Path: "web.yaml", Patch: "+image: web"}},
		ReleaseNotes: releases(noteBytes/4, noteBytes/4),
		Mentions:     []review.Mention{{Path: "web.yaml", Line: 3, Text: line, Setting: true}, {Path: "docs/web.md", Line: 9, Text: line}},
		Mounted:      []review.MountedFile{{Path: "web.conf", Text: "listen 80\n"}},
		Contents:     []review.Content{{Text: "image 1: something", Names: []string{"openssl"}, Total: 3}, {Text: "image 1: nothing"}},
		Rebuilt:      []int{1}, Unbuilt: []int{5},
	}
	for _, question := range review.Questions() {
		whole.Findings = append(whole.Findings, review.Finding{Question: question, Text: "something is established"})
	}
	marked := whole
	marked.ReleaseNotes = releases(noteBytes*2, noteBytes*2)
	marked.Mentions = []review.Mention{{Path: "web.yaml", Line: 3, Text: line, More: more}}
	marked.OtherLines = append(otherLines(250), review.Mention{Path: "docs/more.md", Line: 7, Text: line, More: more})
	marked.ReleaseNotes[0].From, marked.ReleaseNotes[0].File = "1.1.9", "NEWS.md"
	marked.NotShown = []review.NotShown{{Path: "web.bin", Reason: "it is not text"}}
	marked.Mounted = []review.MountedFile{{Path: "keys.env", Withheld: "it is encrypted"}}

	cut := review.Material{
		Diff:         []review.FileDiff{{Path: "web.yaml", Patch: tooLong}},
		ReleaseNotes: releases(promptBytes * 2),
		Mentions:     []review.Mention{{Path: "web.yaml", Line: 3, Text: tooLong}},
		NotShown:     []review.NotShown{{Path: "web.bin", Reason: tooLong}},
		Mounted:      []review.MountedFile{{Path: "web.conf", Text: tooLong}, {Path: "keys.env", Withheld: tooLong}},
		Contents:     []review.Content{{Text: "image 1: something", Names: []string{tooLong}, Total: 1}},
	}
	for _, section := range []review.Section{review.DiffSection, review.NotesSection, review.MentionsSection, review.MountedSection} {
		cut.Gaps = append(cut.Gaps, review.Gap{Section: section, Reason: "something is missing", Detail: "web"})
	}
	return []review.Material{
		whole, marked, cut,
		{ReleaseNotes: releases(slices.Repeat([]int{promptBytes - noteBytes}, mostNotes+1)...)},
		{OtherLines: otherLines(100 * 2 * (mostParts + 1))},
	}
}

func addPrompts(t *testing.T, sum hash.Hash, prepare func(facts.Snapshot, review.Material) ([]review.Bundle, error), snapshot facts.Snapshot, material review.Material) {
	t.Helper()
	bundles, err := prepare(snapshot, material)
	if err != nil {
		t.Fatal(err)
	}
	for _, bundle := range bundles {
		for _, prompt := range bundle.Questions {
			addTo(t, sum, string(prompt.Question), withoutFence(prompt.Text))
		}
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
