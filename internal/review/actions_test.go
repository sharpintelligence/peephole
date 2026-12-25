package review_test

import (
	"regexp"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/review"
)

// TestPromptsSpeakAboutWhatIsUpdated reads only what peephole itself wrote.
func TestPromptsSpeakAboutWhatIsUpdated(t *testing.T) {
	t.Parallel()

	image, action := facts.Update{Datasource: facts.Container, Package: "web"}, facts.Update{Datasource: facts.GitHubActions, Package: "acme/tools"}
	untrusted := regexp.MustCompile(`(?ms)^BEGIN UNTRUSTED (\S+)$.*?^END UNTRUSTED \S+$`)
	for name, test := range map[string]struct {
		updates         []facts.Update
		images, actions bool
	}{"images": {[]facts.Update{image}, true, false}, "actions": {[]facts.Update{action}, false, true}, "both": {[]facts.Update{image, action}, true, true}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			bundle, err := newBundle(facts.Snapshot{Updates: test.updates}, review.Material{Contents: []review.Content{{Text: "1 thing", Names: []string{hostile}, Total: 1}}})
			if err != nil {
				t.Fatal(err)
			}
			var written strings.Builder
			for _, prompt := range bundle.Questions {
				own := strings.ToLower(untrusted.ReplaceAllString(prompt.Text, ""))
				written.WriteString(own)
				if strings.Contains(own, "image") && !test.images || strings.Contains(own, "action") && !test.actions || strings.Contains(own, strings.ToLower(hostile)) {
					t.Errorf("%s:\n%s", prompt.Question, own)
				}
			}
			all := written.String()
			if strings.Contains(all, "image") != test.images || strings.Contains(all, "action") != test.actions {
				t.Errorf("what is updated is never named:\n%s", all)
			}
			if text := bundle.Questions[0].Text; test.actions != strings.Contains(text, ": github-actions acme/tools") || test.actions && !strings.Contains(text, "\naction ") {
				t.Errorf("the update is not named as an action:\n%s", text)
			}
		})
	}
}

func TestLongListsFromActionsAreReported(t *testing.T) {
	t.Parallel()

	for datasource, want := range map[facts.Datasource]string{facts.GitHubActions: "what is inside the actions: it was cut to fit this prompt", facts.Container: "what is inside the images: it was cut to fit this prompt"} {
		bundle, err := newBundle(facts.Snapshot{Updates: []facts.Update{{Datasource: datasource}}}, review.Material{Contents: []review.Content{{Text: "x", Names: []string{strings.Repeat("long ", 12000)}, Total: 1}}})
		if err != nil {
			t.Fatal(err)
		}
		if obstacles := bundle.Obstacles(); len(obstacles) != 1 || obstacles[0].Detail != want {
			t.Errorf("obstacles = %+v", obstacles)
		}
	}
}

func TestAnActionInsideAnotherIsToldApart(t *testing.T) {
	t.Parallel()

	outer := facts.Update{Datasource: facts.GitHubActions, Package: "acme/tools", NewVersion: "v1.2.4", NewDigest: "new", Files: []string{"ci.yml"}}
	inner := facts.Update{
		Datasource: facts.GitHubActions, Package: "acme/attest", OldVersion: "v2.0.0", OldDigest: "a", NewVersion: "v2.0.1", NewDigest: "b", Files: []string{"ci.yml"},
		Release: facts.Release{Newer: []facts.NewerTag{{Version: "v2.0.2"}}}, Inside: &facts.InnerUse{Action: "acme/tools", Commit: "new", Step: 2, Line: 14},
	}
	const explained, unsearched, exception = `An action that the update lists as "inside" another one`, "It has not searched for an action that is inside another one.", "and apart from the commit of an action that it runs in one of its own steps"
	for name, test := range map[string]struct {
		updates []facts.Update
		line    string
	}{
		"beside the action around it":       {[]facts.Update{{Datasource: facts.Container, Package: "web"}, outer, inner}, "action 3: github-actions acme/attest: v2.0.0 a -> v2.0.1 b inside action 2, as step 3 of its definition\n"},
		"the action around it is not there": {[]facts.Update{inner}, "action 1: github-actions acme/attest: v2.0.0 a -> v2.0.1 b inside acme/tools, as step 3 of its definition\n"},
		"another commit of the action around it": {
			[]facts.Update{{Datasource: facts.GitHubActions, Package: "acme/tools", NewDigest: "other"}, inner}, "action 2: github-actions acme/attest: v2.0.0 a -> v2.0.1 b inside acme/tools, as step 3 of its definition\n",
		},
		"no action is inside another": {[]facts.Update{outer}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			bundle, err := newBundle(facts.Snapshot{Updates: test.updates}, review.Material{})
			if err != nil {
				t.Fatal(err)
			}
			for _, prompt := range bundle.Questions {
				text, isInner := prompt.Text, test.line != ""
				if strings.Contains(text, test.line) != isInner && isInner || strings.Contains(text, explained) != isInner || strings.Contains(text, exception) != isInner {
					t.Errorf("%s:\n%s", prompt.Question, text)
				}
				if searched := strings.Contains(text, unsearched); searched != (isInner && prompt.Question == review.CompanionPins) {
					t.Errorf("%s says what was searched: %t", prompt.Question, searched)
				}
				if strings.Contains(text, "v2.0.2") || strings.Contains(text, " in ci.yml\n") == isInner && len(test.updates) == 1 {
					t.Errorf("%s:\n%s", prompt.Question, text)
				}
			}
		})
	}
}
