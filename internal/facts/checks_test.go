package facts_test

import (
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
)

func TestACheckIsReportedByTheAccountGitHubNames(t *testing.T) {
	t.Parallel()

	bot := facts.Account{ID: 4242, Login: "update-bot[bot]"}
	workflows := facts.Account{ID: 41898282, Login: "github-actions[bot]"}
	for name, test := range map[string]struct {
		check   facts.Check
		account facts.Account
		want    bool
	}{
		"status of the account":     {facts.Check{CreatorID: 4242}, bot, true},
		"status of another account": {facts.Check{CreatorID: 7}, bot, false},
		"run of its App":            {facts.Check{AppSlug: "update-bot"}, bot, true},
		"run of another App":        {facts.Check{AppSlug: "update"}, bot, false},
		"App named as a person":     {facts.Check{AppSlug: "update-bot"}, facts.Account{ID: 7, Login: "update-bot"}, false},
		"status of any workflow":    {facts.Check{CreatorID: 41898282}, workflows, false},
		"run of any workflow":       {facts.Check{AppSlug: "github-actions"}, workflows, false},
		"nobody named":              {facts.Check{Name: "update-bot[bot]"}, facts.Account{Login: "[bot]"}, false},
	} {
		if got := test.check.ReportedBy(test.account); got != test.want {
			t.Errorf("%s: %t, want %t", name, got, test.want)
		}
	}
}
