package review_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/review"
)

const (
	lookForImages  = "Look for images that still have the old version or digest, also where the tag is kept apart from the image name, such as in a variable or a template"
	lookForActions = "actions that still have the old commit or the old tag, another action of the same project that has to have the same version, or a tool whose version an input of the action sets"
	lookForModules = "another Go module of the same project that has to have the same version, or a tool of the old version that a workflow, a Dockerfile or a script installs"
	checkedInside  = "Code has checked it like every other action, but allows it no new input. "
)

var (
	fenceOfPrompt   = regexp.MustCompile(`UNTRUSTED [A-Z2-7]{20,}`)
	checkedByCode   = regexp.MustCompile(`(?m)^Code has already checked [^\n]*\n`)
	searchedByCode  = regexp.MustCompile(`(?m)^Code has (?:not )?searched for [^\n]*? Look for those, and for `)
	saidAboutChecks = []string{"Code has already checked", "the required checks of this commit passed", "Code has searched", "Code has not searched", "It has not searched", "Code has checked it like every other action", "Code does not know", "found none", "It cannot recognise"}
)

// TestPromptsWithoutCodeLeaveOutOnlyWhatCodeChecked holds the prompts of the
// replay against those of production, which must keep every statement.
func TestPromptsWithoutCodeLeaveOutOnlyWhatCodeChecked(t *testing.T) {
	t.Parallel()

	image, action := facts.Update{Datasource: facts.Container, Package: "web", OldVersion: "1.2.3", NewVersion: "1.2.4"}, facts.Update{Datasource: facts.GitHubActions, Package: "acme/tools", OldVersion: "v1", NewVersion: "v2"}
	inner := facts.Update{Datasource: facts.GitHubActions, Package: "acme/attest", OldVersion: "v2.0.0", NewVersion: "v2.0.1", Inside: &facts.InnerUse{Action: "acme/tools", Commit: "new", Step: 2, Line: 14}}
	module := goModule("example.com/tool")
	long := strings.Repeat("long ", noteBytes)
	for name, test := range map[string]struct {
		updates []facts.Update
		notes   []review.ReleaseNote
		parts   int
		look    string
	}{
		"images":                   {[]facts.Update{image}, nil, 1, lookForImages},
		"actions":                  {[]facts.Update{action}, nil, 1, "Look for " + lookForActions},
		"both":                     {[]facts.Update{image, action}, nil, 1, lookForImages + ", and for " + lookForActions},
		"modules":                  {[]facts.Update{module}, nil, 1, "Look for " + lookForModules},
		"images and modules":       {[]facts.Update{image, module}, nil, 1, lookForImages + ", and for " + lookForModules},
		"actions and modules":      {[]facts.Update{action, module}, nil, 1, "Look for " + lookForActions + ", and for " + lookForModules},
		"all three":                {[]facts.Update{image, action, module}, nil, 1, lookForImages + ", and for " + lookForActions + ", and for " + lookForModules},
		"an action inside another": {[]facts.Update{action, inner}, nil, 1, "Look for " + lookForActions},
		"in three parts":           {[]facts.Update{image}, []review.ReleaseNote{{URL: "https://example.com/1", Text: long}, {URL: "https://example.com/2", Text: long}, {URL: "https://example.com/3", Text: long}}, 3, lookForImages},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			snapshot := facts.Snapshot{Updates: test.updates}
			searched := slices.ContainsFunc(test.updates, func(update facts.Update) bool { return update.Datasource != facts.Go })
			material := review.Material{ReleaseNotes: test.notes, Mentions: []review.Mention{{Path: "deploy/web.yaml", Line: 3, Text: "image: web:1.2.4"}}, Rebuilt: []int{1}, Contents: []review.Content{{Text: "1 thing", Names: []string{"thing"}, Total: 1}}}
			production, err := review.NewBundles(snapshot, material)
			if err != nil {
				t.Fatal(err)
			}
			alone, err := review.NewBundlesWithoutCode(snapshot, material)
			if err != nil {
				t.Fatal(err)
			}
			if len(production) != test.parts || len(alone) != test.parts {
				t.Fatalf("%d parts in production, %d alone, want %d", len(production), len(alone), test.parts)
			}
			for part, bundle := range production {
				if len(alone[part].Questions) != len(bundle.Questions) {
					t.Fatalf("part %d asks %v alone and %v in production", part+1, alone[part].Asked(), bundle.Asked())
				}
				for index, prompt := range bundle.Questions {
					sent, reduced := fenceOfPrompt.ReplaceAllString(prompt.Text, ""), fenceOfPrompt.ReplaceAllString(alone[part].Questions[index].Text, "")
					if !strings.Contains(sent, "Code has already checked") || !strings.Contains(sent, "the required checks of this commit passed") {
						t.Errorf("production does not say what code checked in %s:\n%s", prompt.Question, sent)
					}
					if prompt.Question == review.CompanionPins && searched && !strings.Contains(sent, "found none") {
						t.Errorf("production does not say that code found no old pin:\n%s", sent)
					}
					if want := strings.ReplaceAll(searchedByCode.ReplaceAllString(checkedByCode.ReplaceAllString(sent, ""), test.look+", and for "), checkedInside, ""); reduced != want {
						t.Errorf("%s alone:\n%s\nwant:\n%s", prompt.Question, reduced, want)
					}
					for _, statement := range saidAboutChecks {
						if strings.Contains(reduced, statement) {
							t.Errorf("%s alone says %q", prompt.Question, statement)
						}
					}
					if (prompt.Question == review.CompanionPins) != strings.Contains(reduced, test.look) {
						t.Errorf("%s alone:\n%s", prompt.Question, reduced)
					}
				}
			}
		})
	}
}

// TestOnlyTheReplayAsksWithoutCode keeps the reduced prompts out of everything
// that runs in production.
func TestOnlyTheReplayAsksWithoutCode(t *testing.T) {
	t.Parallel()

	const (
		root    = "../.."
		name    = "NewBundlesWithoutCode"
		defined = "internal/review/"
		used    = "internal/replay/"
	)
	found := 0
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() && strings.HasPrefix(entry.Name(), ".") && path != root {
			return filepath.SkipDir
		}
		if entry.IsDir() || filepath.Ext(path) != ".go" {
			return nil
		}
		content, err := os.ReadFile(path) //nolint:gosec // a source file of this repository
		if err != nil || !strings.Contains(string(content), name) {
			return err
		}
		found++
		relative := filepath.ToSlash(strings.TrimPrefix(path, root+"/"))
		if !strings.HasPrefix(relative, defined) && !strings.HasPrefix(relative, used) {
			t.Errorf("%s uses %s, which is for the replay only", relative, name)
		}
		return nil
	})
	if err != nil || found == 0 {
		t.Errorf("%d files name %s, error = %v", found, name, err)
	}
}
