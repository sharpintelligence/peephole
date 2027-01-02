package controller_test

import (
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
)

const ownID = 5151

func repairing(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t)
	f.options.Repairs, f.options.RepairRepositories = f.database, []string{strings.ToUpper(repository)}
	return f
}

func TestAnUpdateThatFailsItsChecksIsHandedToAnAgent(t *testing.T) {
	t.Parallel()

	f := repairing(t)
	f.poll(t)
	if wanted, err := f.database.WantedRepairs(t.Context()); err != nil || len(wanted) != 0 {
		t.Fatalf("wanted %+v, %v: %+v", wanted, err, f.decisions(t))
	}
	f.gitHub.checks[0].State = facts.CheckFailed
	f.poll(t)
	f.poll(t)
	wanted, err := f.database.WantedRepairs(t.Context())
	if err != nil || len(wanted) != 1 {
		t.Fatalf("wanted %+v, %v: %+v", wanted, err, f.decisions(t))
	}
	if order := wanted[0].Order; order.Number != 7 || order.HeadSHA != head || order.BaseBranch != "main" || order.Title != "Update web to v1.2.4" || len(order.Reasons) != 1 {
		t.Errorf("order = %+v", order)
	}
}

func TestARepairGoesThroughTheSameStepsAsAnUpdate(t *testing.T) {
	t.Parallel()

	f := repairing(t)
	f.options.Verdicts = verdicts{recommendation: review.Approve}
	f.gitHub.checks[0].State = facts.CheckFailed
	f.soaked(t)
	wanted, err := f.database.WantedRepairs(t.Context())
	if err != nil || len(wanted) != 1 {
		t.Fatalf("wanted %+v, %v: %+v", wanted, err, f.decisions(t))
	}
	const made = "3333333333333333333333333333333333333333"
	own := facts.Account{ID: ownID, Login: "peephole[bot]"}
	pull := f.gitHub.pulls[0]
	pull.Number, pull.HeadSHA, pull.Author, pull.HeadBranch, pull.Description = 9, made, own, "agent/peephole/repair-7", "The agent's words"
	f.gitHub.pulls[0].Description = "The bot's words"
	f.gitHub.pulls = append(f.gitHub.pulls, pull)
	f.gitHub.checks[0].State = facts.CheckPassed
	f.gitHub.comparison.Commits = []facts.Commit{{SHA: made, Verified: true, Origin: facts.OriginForge, Author: ownID}}
	f.gitHub.pushes = []facts.Push{{Actor: own, Action: "branch_creation", After: made}}
	f.gitHub.comparison.Files[0].SHA = made + " deploy/values.yaml"
	f.gitHub.contents[made+" deploy/values.yaml"] = webImage("1.2.4", "b")
	f.poll(t)
	for _, entry := range f.decisions(t) {
		if entry.number == 9 {
			t.Fatalf("judged without a record: %+v", entry)
		}
	}
	if err := f.database.RepairProposed(t.Context(), wanted[0].ID, 9, made, "done"); err != nil {
		t.Fatal(err)
	}
	f.poll(t)
	if latest := f.latest(t); latest.number != 9 || latest.outcome != policy.Merge {
		t.Fatalf("latest = %+v", latest)
	}
	var description string
	if err := f.pool.QueryRow(t.Context(), `SELECT coalesce(facts->>'unverified_description', '') FROM decisions WHERE number = 9 ORDER BY id DESC LIMIT 1`).Scan(&description); err != nil || description != "The bot's words" {
		t.Errorf("described as %q, %v", description, err)
	}
	f.gitHub.checks[0].State = facts.CheckFailed
	f.poll(t)
	if wanted, err := f.database.WantedRepairs(t.Context()); err != nil || len(wanted) != 1 || wanted[0].PullRequest != 9 || wanted[0].Order.HeadSHA != made {
		t.Fatalf("a failing repair does not go back: %+v, %v", wanted, err)
	}
	f.gitHub.checks[0].State = facts.CheckPassed
	f.gitHub.gone = []github.PullRequest{{Number: 7}}
	f.gitHub.pulls = f.gitHub.pulls[1:]
	f.poll(t)
	if latest := f.latest(t); latest.number != 9 || latest.outcome != policy.Hold || latest.codes != "repair-outdated" {
		t.Errorf("latest = %+v", latest)
	}
	last := &f.gitHub.pulls[len(f.gitHub.pulls)-1]
	last.Mergeable = nil
	f.poll(t)
	if standing, err := f.database.StandingRepairs(t.Context()); err != nil || len(standing) != 1 || standing[0].Leftover != "" {
		t.Errorf("left before GitHub looked at it: %+v, %v", standing, err)
	}
	conflict := false
	last.Mergeable = &conflict
	f.poll(t)
	if standing, err := f.database.StandingRepairs(t.Context()); err != nil || len(standing) != 1 || standing[0].Leftover == "" {
		t.Errorf("standing = %+v, %v", standing, err)
	}
}
