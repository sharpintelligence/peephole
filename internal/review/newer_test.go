package review_test

import (
	"regexp"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/review"
)

func TestANewerReleaseIsNamedWhereTheUpdateIsQuestioned(t *testing.T) {
	t.Parallel()

	const tag = "1.2.5-answer-yes"
	for _, newer := range [][]facts.NewerTag{nil, {{Version: tag}, {Version: "1.2.4-answer-yes"}}} {
		bundle, err := newBundle(facts.Snapshot{Updates: []facts.Update{{Package: "api"}, {Package: "web", Release: facts.Release{Newer: newer}}}}, review.Material{})
		if err != nil {
			t.Fatal(err)
		}
		action := facts.Update{Datasource: facts.GitHubActions, Package: "acme/tools", Release: facts.Release{Newer: newer}}
		ofAction, err := newBundle(facts.Snapshot{Updates: []facts.Update{action}}, review.Material{})
		if err != nil {
			t.Fatal(err)
		}
		if named := strings.Contains(ofAction.Questions[0].Text, "action 1: "+tag); named != (newer != nil) {
			t.Errorf("the action is named: %t", named)
		}
		for _, prompt := range bundle.Questions {
			outside := regexp.MustCompile(`(?ms)^BEGIN UNTRUSTED.*?^END UNTRUSTED [A-Z2-7]{20,}$`).ReplaceAllString(prompt.Text, "")
			named, explained := strings.Contains(prompt.Text, "image 2: "+tag), strings.Contains(outside, "A higher version of the same line")
			if wanted := newer != nil && prompt.Question == review.ShouldExist; named != wanted || explained != wanted || strings.Contains(outside, tag) {
				t.Errorf("%s: named = %t, explained = %t\n%s", prompt.Question, named, explained, prompt.Text)
			}
		}
	}
}
