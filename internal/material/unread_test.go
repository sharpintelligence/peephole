package material_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
)

func TestAReviewerGetsWhatCodeCouldNotJudge(t *testing.T) {
	t.Parallel()

	patch := "@@ -1 +1 @@\n-\"version\": \"2.3.0\"\n+\"version\": \"2.4.0\""
	for name, test := range map[string]struct {
		policy, description string
		asked               []review.Question
		obstacle, unread    string
	}{
		"not switched on":   {policyText, "ui 2.4.0 is faster.", usual(), "no update is recognised", ""},
		"switched on":       {policyText + "reviewers_judge_unread_changes: [{repository: acme/shop}]\n", "ui 2.4.0 is faster.", []review.Question{review.UnreadChanges}, "", "package-lock.json"},
		"no description":    {policyText + "reviewers_judge_unread_changes: [{repository: acme/shop}]\n", " ", []review.Question{review.UnreadChanges}, "no update is recognised", "package-lock.json"},
		"a long one is cut": {policyText + "reviewers_judge_unread_changes: [{repository: acme/shop}]\n", strings.Repeat("a b ", facts.MaxDescription/4), []review.Question{review.UnreadChanges}, "", "longer than what is shown"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			desk := newDesk(t, &fakeGitHub{files: []change.File{{Path: "package-lock.json", Patch: patch}}}, &fakeStore{})
			rules, err := policy.Parse([]byte(test.policy))
			if err != nil {
				t.Fatal(err)
			}
			desk.Policy = rules
			snapshot := facts.Snapshot{
				Subject: facts.Subject{Repository: "acme/shop", Number: 7}, URL: "https://github.com/acme/shop/pull/7", Description: test.description,
				Files: []string{"package-lock.json"}, Unexpected: []facts.Line{{Path: "package-lock.json", Text: "(file modified)"}},
			}
			prepared, err := desk.Prepare(t.Context(), snapshot)
			if err != nil || len(prepared.Bundles) != 1 || !slices.Equal(prepared.Bundles[0].Asked(), test.asked) {
				t.Fatalf("%+v, %v", prepared.Bundles, err)
			}
			if found := len(prepared.Obstacles) > 0; found != (test.obstacle != "") || found && !strings.Contains(prepared.Obstacles[0].Detail, test.obstacle) {
				t.Errorf("obstacles = %v", prepared.Obstacles)
			}
			if got := strings.Join(prepared.Material.Unread, "\n"); !strings.Contains(got, test.unread) || (got == "") != (test.unread == "") {
				t.Errorf("unread = %q", got)
			}
		})
	}
}

func usual() []review.Question {
	return []review.Question{review.ShouldExist, review.Migrations, review.BreakingChanges, review.CompanionPins}
}
