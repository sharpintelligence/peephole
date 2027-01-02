package repairjobs_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/jobs"
	"github.com/sharpintelligence/peephole/internal/metrics"
	"github.com/sharpintelligence/peephole/internal/repair"
	"github.com/sharpintelligence/peephole/internal/repairjobs"
	"github.com/sharpintelligence/peephole/internal/store"
	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

const (
	shop     = "acme/shop"
	botHead  = "0123456789abcdef0123456789abcdef01234567"
	repaired = `{"repaired": true, "commit": "agenthead", "summary": "Renamed the call."}`
)

// bench is a repository with one broken update, and a job service.
type bench struct {
	database *store.Store
	desk     *repairjobs.Desk

	requests  []jobs.Request
	jobs      []jobs.Job
	cancelled []string
	busy      bool

	live        github.PullRequest
	pushed      bool
	head        string
	whole       github.Comparison
	compareFail error
	startFail   error
	now         time.Time
	shared      string

	pulls              []github.ProposedPull
	squashed           []string
	pointed, described []string
	branch             string
	opened             []string
	openFail           error
	retired            []string
}

func (b *bench) List(context.Context) ([]jobs.Job, error) { return b.jobs, nil }

func (b *bench) Get(_ context.Context, id string) (jobs.Job, error) {
	index, err := strconv.Atoi(id)
	return b.jobs[index], err
}

func (b *bench) Start(_ context.Context, request jobs.Request) (jobs.Job, error) {
	if b.busy {
		return jobs.Job{}, jobs.ErrBusy
	}
	if b.startFail != nil && request.Repository == shop {
		return jobs.Job{}, b.startFail
	}
	job := jobs.Job{ID: strconv.Itoa(len(b.jobs)), Key: request.Key, State: "queued"}
	b.jobs, b.requests = append(b.jobs, job), append(b.requests, request)
	return job, nil
}

func (b *bench) Cancel(_ context.Context, id string) error {
	b.cancelled = append(b.cancelled, id)
	return nil
}

func (b *bench) PullRequest(_ context.Context, _ string, number int) (github.PullRequest, error) {
	if number == 9 {
		return github.PullRequest{Open: true, HeadSHA: b.branch, BaseBranch: "main"}, nil
	}
	return b.live, nil
}

func (b *bench) BranchHead(_ context.Context, _, branch string) (string, error) {
	if branch == "main" {
		return "basehead", nil
	}
	if !b.pushed || !strings.HasPrefix(branch, "agent/jobs/") {
		return "", github.ErrNotFound
	}
	return b.head, nil
}

func (b *bench) Compare(_ context.Context, _, base, _ string) (github.Comparison, error) {
	if base != "basehead" {
		return github.Comparison{}, errors.New("compared with something else than the base branch")
	}
	return b.whole, b.compareFail
}

func (b *bench) MergeBase(context.Context, string, string, string) (string, error) {
	return b.shared, nil
}

func (b *bench) Head(context.Context, string, string) (github.BranchHead, bool, error) {
	return github.BranchHead{SHA: b.branch}, b.branch != "", nil
}

func (b *bench) Pulls(context.Context, string, string) ([]github.ProposedPull, error) {
	return b.pulls, nil
}

func (b *bench) Point(_ context.Context, _, branch, commit string, replace bool) error {
	b.branch = commit
	b.pointed = append(b.pointed, fmt.Sprintf("%s %s %t", branch, commit, replace))
	return nil
}

func (b *bench) Describe(_ context.Context, _, _ string, number int, _, _, body string) (bool, error) {
	b.described = append(b.described, fmt.Sprintf("%d %s", number, body))
	return true, nil
}

func (b *bench) Squash(_ context.Context, _, parent, source, message string) (string, error) {
	b.squashed = append(b.squashed, parent+" "+source+"\n"+message)
	return "commit" + strconv.Itoa(len(b.squashed)), nil
}

func (b *bench) Open(_ context.Context, _, branch, base, title, body string) (github.ProposedPull, error) {
	if b.openFail != nil {
		return github.ProposedPull{}, b.openFail
	}
	b.opened = append(b.opened, branch+" "+base+" "+title+"\n"+body)
	return github.ProposedPull{Number: 9, Open: true}, nil
}

func (b *bench) Retire(_ context.Context, _, branch string, number int, _, reason string, closed bool) (bool, error) {
	b.retired = append(b.retired, fmt.Sprintf("%s %d %t %s", branch, number, closed, reason))
	return true, nil
}

func newBench(t *testing.T) *bench {
	t.Helper()
	b := &bench{
		database: storetest.Open(t), pushed: true, head: "agenthead", now: time.Now(),
		whole:  github.Comparison{MergeBase: "start"},
		live:   github.PullRequest{Open: true, HeadSHA: botHead, BaseBranch: "main"},
		shared: botHead,
	}
	order := repair.Order{Repository: shop, Number: 7, Title: "Update web to 2", HeadSHA: botHead, BaseBranch: "main", Reasons: []string{"the check `pytest` failed"}}
	if _, err := b.database.WantRepair(t.Context(), order); err != nil {
		t.Fatal(err)
	}
	b.desk = repairjobs.New(repairjobs.Options{
		Store: b.database, Jobs: b, Reader: b, Branches: b, Prefix: "agent/peephole/", Repositories: []string{"Acme/Shop", "acme/other"}, Now: func() time.Time { return b.now }, Agent: "pi", TimeLimit: 3600e9, AtOnce: 1, Owner: "test",
		Logger: slog.New(slog.DiscardHandler), Metrics: &metrics.Registry{},
	})
	return b
}

func (b *bench) once(t *testing.T) {
	t.Helper()
	if err := b.desk.Once(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func (b *bench) end(state jobs.State, result string) {
	last := &b.jobs[len(b.jobs)-1]
	last.State, last.Result = state, []byte(result)
}

func (b *bench) wanted(t *testing.T) int {
	t.Helper()
	wanted, err := b.database.WantedRepairs(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return len(wanted)
}

func TestABrokenUpdateBecomesAPullRequestOfPeephole(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	b.once(t)
	b.once(t)
	if len(b.requests) != 1 {
		t.Fatalf("%d jobs", len(b.requests))
	}
	if request := b.requests[0]; request.Access != jobs.Repository || request.Repository != shop || request.Commit != botHead || request.TimeLimitSeconds != 3600 || !strings.Contains(request.Task, botHead) {
		t.Errorf("request = %+v", request)
	}
	b.end(jobs.Succeeded, repaired)
	b.once(t)
	if len(b.squashed) != 1 || b.pointed[0] != "agent/peephole/repair-7-1 commit1 false" || b.squashed[0] != "start agenthead\nUpdate web to 2\n\nRenamed the call.\n\nCarries and repairs #7." {
		t.Fatalf("squashed = %q", b.squashed)
	}
	if len(b.opened) != 1 || !strings.HasPrefix(b.opened[0], "agent/peephole/repair-7-1 main Update web to 2\nThis is #7 ") || !strings.Contains(b.opened[0], "`the check 'pytest' failed`") {
		t.Errorf("opened = %q", b.opened)
	}
	found, known, err := b.database.RepairAt(t.Context(), shop, 9, "commit1")
	if err != nil || !known || found.Carried != 7 || found.CarriedSHA != botHead || b.wanted(t) != 0 {
		t.Errorf("%+v, %t, %v", found, known, err)
	}
}

func TestAFailedJobIsTriedAgainAFewTimes(t *testing.T) {
	t.Parallel()

	for name, spoil := range map[string]func(*bench){
		"the job failed":     func(b *bench) { b.end(jobs.Failed, "") },
		"no proper result":   func(b *bench) { b.end(jobs.Succeeded, `"done"`) },
		"nothing was pushed": func(b *bench) { b.pushed = false; b.end(jobs.Succeeded, repaired) },
		"nothing was added": func(b *bench) {
			b.head = botHead
			b.end(jobs.Succeeded, strings.Replace(repaired, "agenthead", botHead, 1))
		},
		"somebody else pushed":  func(b *bench) { b.head = "foreign"; b.end(jobs.Succeeded, repaired) },
		"no full comparison":    func(b *bench) { b.compareFail = github.ErrIncomplete; b.end(jobs.Succeeded, repaired) },
		"the update is missing": func(b *bench) { b.shared = "start"; b.end(jobs.Succeeded, repaired) },
		"a workflow changed": func(b *bench) {
			b.whole.Files = []change.File{{Path: "ci.yml", Previous: ".github/workflows/ci.yml"}}
			b.end(jobs.Succeeded, repaired)
		},
		"too much changed": func(b *bench) {
			b.whole.Files = make([]change.File, 101)
			b.end(jobs.Succeeded, repaired)
		},
		"a person closed it": func(b *bench) { b.pulls = []github.ProposedPull{{Number: 8}}; b.end(jobs.Succeeded, repaired) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			b := newBench(t)
			for range repairjobs.MaxAttempts {
				b.once(t)
				spoil(b)
				b.once(t)
			}
			b.once(t)
			if len(b.requests) != repairjobs.MaxAttempts || b.wanted(t) != 0 || len(b.squashed)+len(b.opened) != 0 {
				t.Errorf("%d jobs, %d wanted, wrote %q", len(b.requests), b.wanted(t), b.squashed)
			}
		})
	}
}

func TestAnAgentThatGivesUpIsBelieved(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	b.once(t)
	b.end(jobs.Succeeded, `{"repaired": false, "summary": "It needs Python 4."}`)
	b.once(t)
	b.once(t)
	if len(b.requests) != 1 || b.wanted(t) != 0 {
		t.Errorf("%d jobs, %d wanted", len(b.requests), b.wanted(t))
	}
}

func TestARepairThatNobodyNeedsEnds(t *testing.T) {
	t.Parallel()

	for name, move := range map[string]func(*github.PullRequest){
		"closed":       func(live *github.PullRequest) { live.Open = false },
		"a new commit": func(live *github.PullRequest) { live.HeadSHA = "other" },
		"a new base":   func(live *github.PullRequest) { live.BaseBranch = "next" },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			b := newBench(t)
			b.once(t)
			move(&b.live)
			b.once(t)
			if len(b.cancelled) != 1 || b.wanted(t) != 0 {
				t.Errorf("cancelled %v, %d wanted", b.cancelled, b.wanted(t))
			}
		})
	}
}

func TestAFailureToWriteKeepsTheWork(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	b.once(t)
	b.end(jobs.Succeeded, repaired)
	b.openFail = errors.New("GitHub is away")
	b.once(t)
	if b.wanted(t) != 1 {
		t.Fatal("the order was settled")
	}
	b.openFail = nil
	b.once(t)
	if len(b.requests) != 1 || len(b.opened) != 1 || len(b.squashed) != 1 || b.wanted(t) != 0 {
		t.Errorf("%d jobs, opened %d, %q", len(b.requests), len(b.opened), b.squashed)
	}
}

func TestABusyServiceIsWaitedFor(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	b.busy = true
	b.once(t)
	b.busy = false
	b.once(t)
	if len(b.requests) != 1 {
		t.Errorf("%d jobs", len(b.requests))
	}
}

func TestARepairIsClosedOnceNobodyNeedsIt(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		change func(*testing.T, *bench)
		want   string
	}{
		"the bot closed its own": {func(_ *testing.T, b *bench) { b.live.Open = false }, "`#7 is no longer open`"},
		"the base branch moved on": {func(t *testing.T, b *bench) {
			t.Helper()
			if err := b.database.LeaveRepair(t.Context(), shop, 9, "commit1", "uv.lock changed"); err != nil {
				t.Fatal(err)
			}
		}, "`uv.lock changed`"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			b := newBench(t)
			b.once(t)
			b.end(jobs.Succeeded, repaired)
			b.once(t)
			b.live.HeadSHA = "rebased"
			b.once(t)
			if len(b.retired) != 0 {
				t.Fatalf("closed early: %q", b.retired)
			}
			test.change(t, b)
			b.once(t)
			b.once(t)
			if len(b.retired) != 1 || b.retired[0] != "agent/peephole/repair-7-1 9 true "+test.want {
				t.Errorf("retired = %q", b.retired)
			}
		})
	}
}

func TestAnOrderThatIsRefusedHoldsUpNoOther(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	b.startFail = errors.New("not for this repository")
	for _, repository := range []string{"acme/other", "acme/removed"} {
		order := repair.Order{Repository: repository, Number: 3, Title: "Update cli", HeadSHA: botHead, BaseBranch: "main", Reasons: []string{"lint failed"}}
		if _, err := b.database.WantRepair(t.Context(), order); err != nil {
			t.Fatal(err)
		}
	}
	b.once(t)
	b.once(t)
	if len(b.requests) != 1 || b.requests[0].Repository != "acme/other" {
		t.Fatalf("requests = %+v", b.requests)
	}
	b.now = b.now.Add(8 * 24 * time.Hour)
	b.once(t)
	if b.wanted(t) != 2 {
		t.Errorf("%d wanted", b.wanted(t))
	}
}

func TestNoMoreJobsRunThanAllowed(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	b.once(t)
	order := repair.Order{Repository: "acme/other", Number: 3, Title: "Update cli", HeadSHA: botHead, BaseBranch: "main", Reasons: []string{"lint failed"}}
	if _, err := b.database.WantRepair(t.Context(), order); err != nil {
		t.Fatal(err)
	}
	b.end(jobs.Failed, "")
	b.once(t)
	if len(b.requests) != 2 || b.requests[1].Repository != "acme/other" {
		t.Fatalf("requests = %+v", b.requests)
	}
	b.once(t)
	if len(b.requests) != 2 {
		t.Errorf("another job started while one ran: %+v", b.requests[2])
	}
}

func TestAnotherRepairGoesToTheSamePullRequest(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	b.once(t)
	b.end(jobs.Succeeded, repaired)
	b.once(t)
	if wanted, err := b.database.RepairAgain(t.Context(), shop, 9, "commit1", []string{"lint failed"}); err != nil || !wanted {
		t.Fatalf("%t, %v", wanted, err)
	}
	b.pulls, b.shared = []github.ProposedPull{{Number: 9, Open: true}}, "commit1"
	b.once(t)
	if len(b.requests) != 2 || b.requests[1].Commit != "commit1" || b.requests[1].Key == b.requests[0].Key || !strings.Contains(b.requests[1].Task, "lint failed") {
		t.Fatalf("requests = %+v", b.requests)
	}
	b.end(jobs.Succeeded, repaired)
	b.once(t)
	if len(b.opened) != 1 || len(b.squashed) != 2 || b.pointed[1] != "agent/peephole/repair-7-1 commit2 true" || len(b.described) != 1 || !strings.Contains(b.described[0], "lint failed") {
		t.Errorf("opened %d, squashed %q", len(b.opened), b.squashed)
	}
	if _, known, err := b.database.RepairAt(t.Context(), shop, 9, "commit2"); err != nil || !known {
		t.Errorf("the new commit is not recorded: %t, %v", known, err)
	}
}

func TestARestartAfterThePushLosesNothing(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	b.once(t)
	b.end(jobs.Succeeded, repaired)
	b.once(t)
	if _, err := b.database.RepairAgain(t.Context(), shop, 9, "commit1", []string{"lint failed"}); err != nil {
		t.Fatal(err)
	}
	b.pulls, b.shared = []github.ProposedPull{{Number: 9, Open: true}}, "commit1"
	b.once(t)
	b.end(jobs.Succeeded, repaired)
	if err := b.database.RepairPushing(t.Context(), 1, "commit2"); err != nil {
		t.Fatal(err)
	}
	b.branch = "commit2"
	b.once(t)
	if _, known, err := b.database.RepairAt(t.Context(), shop, 9, "commit2"); err != nil || !known || len(b.squashed) != 1 {
		t.Errorf("recorded %t, %v, squashed %q", known, err, b.squashed)
	}
}

func TestAStrangersPushToARepairEndsTheWorkOnIt(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	b.once(t)
	b.end(jobs.Succeeded, repaired)
	b.once(t)
	if _, err := b.database.RepairAgain(t.Context(), shop, 9, "commit1", []string{"lint failed"}); err != nil {
		t.Fatal(err)
	}
	b.once(t)
	b.branch = "foreign"
	b.once(t)
	if len(b.cancelled) != 1 || b.wanted(t) != 0 || b.branch != "foreign" || len(b.retired) != 0 {
		t.Errorf("cancelled %v, %d wanted, %s, %v", b.cancelled, b.wanted(t), b.branch, b.retired)
	}
	b.live.Open = false
	b.once(t)
	if len(b.retired) != 1 {
		t.Errorf("not closed after the bot's: %v", b.retired)
	}
}

func TestAJobThatNobodyWaitsForIsCancelled(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	b.once(t)
	b.jobs[0].Key = "repair-99-0"
	b.jobs = append(b.jobs, jobs.Job{ID: "1", Key: "review-5"})
	b.once(t)
	if len(b.cancelled) != 1 || b.cancelled[0] != "0" {
		t.Errorf("cancelled = %v", b.cancelled)
	}
}
