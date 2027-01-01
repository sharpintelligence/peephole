package controller_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/controller"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/pinfix"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/store"
)

// fakeFixes answers every proposal alike. Each of the first proposals, as
// many as blocking says, tells that it began and then waits until it is
// released or cancelled. With lingering, a cancelled one returns only when
// that is closed.
type fakeFixes struct {
	mutex     sync.Mutex
	asked     []pinfix.Pull
	cancelled int
	blocking  int
	outcome   pinfix.Outcome
	err       error
	retired   []pinfix.Leftover
	baseHas   bool
	unwritten bool
	retireErr error
	panics    bool
	started   chan int
	release   chan struct{}
	lingering chan struct{}
}

func blockingFixes(proposals int) *fakeFixes {
	return &fakeFixes{blocking: proposals, started: make(chan int), release: make(chan struct{})}
}

func (f *fakeFixes) begin(pull pinfix.Pull) (blocks bool) {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	f.asked = append(f.asked, pull)
	if f.blocking == 0 {
		return false
	}
	f.blocking--
	return true
}

func (f *fakeFixes) Propose(ctx context.Context, pull pinfix.Pull) (pinfix.Outcome, error) {
	blocks := f.begin(pull)
	if f.panics {
		panic("broken fix")
	}
	if !blocks {
		return f.outcome, f.err
	}
	select {
	case f.started <- pull.Number:
	case <-ctx.Done():
	}
	select {
	case <-f.release:
		return f.outcome, f.err
	case <-ctx.Done():
		if f.lingering != nil {
			<-f.lingering
		}
		f.mutex.Lock()
		defer f.mutex.Unlock()
		f.cancelled++
		return pinfix.Outcome{}, ctx.Err()
	}
}

func (f *fakeFixes) Carried(branch, description string) (int, bool) {
	return (&pinfix.Proposer{Planner: pinfix.Planner{Prefix: "agent/peephole/"}}).Carried(branch, description)
}

func (f *fakeFixes) Retire(_ context.Context, left pinfix.Leftover) (pinfix.Retired, error) {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	if f.panics {
		panic("broken fix")
	}
	f.retired = append(f.retired, left)
	if f.unwritten || f.retireErr != nil {
		return pinfix.Retired{}, f.retireErr
	}
	return pinfix.Retired{Written: true, Closed: !left.Merged || f.baseHas}, nil
}

func (f *fakeFixes) wasCancelled() int {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	return f.cancelled
}

func (f *fakeFixes) numbers() []int {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	var numbers []int
	for _, pull := range f.asked {
		numbers = append(numbers, pull.Number)
	}
	return numbers
}

// working runs the worker beside the test and returns what stops it and
// waits for its end.
func working(t *testing.T, watcher *controller.Controller) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		watcher.ProposeQueued(ctx)
	}()
	stop = func() {
		cancel()
		<-ended
	}
	t.Cleanup(stop)
	return stop
}

func mustPoll(t *testing.T, watcher *controller.Controller) {
	t.Helper()
	if err := watcher.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestFixesAreProposedOnlyForTheBotsOwnWork(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	fixes := &fakeFixes{outcome: pinfix.Outcome{Pull: github.ProposedPull{Number: 9, URL: "https://github.com/acme/shop/pull/9", Open: true}, Pushed: "fix", Opened: true}}
	var logs bytes.Buffer
	f.options.Fixes, f.options.FixRepositories = fixes, []string{"Acme/Shop"}
	f.options.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	watcher := controller.New(f.options)
	mustPoll(t, watcher)
	if len(fixes.asked) != 0 {
		t.Fatalf("the poll itself asked %+v", fixes.asked)
	}
	watcher.ProposeWaiting(t.Context())
	want := pinfix.Pull{Repository: repository, Number: 7, Title: "Update web to v1.2.4", HeadSHA: head, HeadBranch: "bot/web", BaseSHA: "base", BaseBranch: "main"}
	if len(fixes.asked) != 1 || fixes.asked[0] != want {
		t.Fatalf("asked %+v", fixes.asked)
	}
	if !strings.Contains(logs.String(), "proposed a fix") || !strings.Contains(logs.String(), "https://github.com/acme/shop/pull/9") {
		t.Errorf("logs = %s", logs.String())
	}
	watcher.ProposeWaiting(t.Context())
	if len(fixes.asked) != 1 {
		t.Fatalf("asked again without a poll: %+v", fixes.asked)
	}

	f.gitHub.pushes = append([]facts.Push{{Actor: facts.Account{ID: 777, Login: "person"}, After: head}}, f.gitHub.pushes...)
	watcher = controller.New(f.options)
	mustPoll(t, watcher)
	watcher.ProposeWaiting(t.Context())
	if len(fixes.asked) != 1 {
		t.Fatalf("a branch somebody else pushed to was carried: %+v", fixes.asked)
	}
}

func TestFixesAreOffUnlessTheRepositoryIsListed(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	fixes := &fakeFixes{}
	for name, listed := range map[string]struct {
		fixes        controller.Fixes
		repositories []string
	}{"another repository": {fixes, []string{"acme/other"}}, "no fixes": {nil, []string{repository}}} {
		f.options.Fixes, f.options.FixRepositories = listed.fixes, listed.repositories
		watcher := controller.New(f.options)
		mustPoll(t, watcher)
		watcher.ProposeWaiting(t.Context())
		if len(fixes.asked) != 0 {
			t.Fatalf("%s: asked %+v", name, fixes.asked)
		}
	}
}

func TestFixesAreProposedInTheOrderOfThePoll(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.twoPulls()
	third := f.gitHub.pulls[0]
	third.Number = 3
	f.gitHub.pulls = append(f.gitHub.pulls, third)
	fixes := &fakeFixes{}
	f.options.Fixes, f.options.FixRepositories = fixes, []string{repository}
	watcher := controller.New(f.options)
	mustPoll(t, watcher)
	watcher.ProposeWaiting(t.Context())
	if got := fixes.numbers(); !slices.Equal(got, []int{7, 9, 3}) {
		t.Fatalf("asked for %v", got)
	}
}

func TestAFailedFixStopsNothing(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		fixes *fakeFixes
		want  string
	}{
		"an error":             {&fakeFixes{err: errors.New("no checksum file")}, "transient=false"},
		"an error that passes": {&fakeFixes{err: &github.StatusError{Status: http.StatusBadGateway}}, "transient=true"},
		"a panic":              {&fakeFixes{panics: true}, "transient=false"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			f.twoPulls()
			var logs bytes.Buffer
			f.options.Fixes, f.options.FixRepositories = test.fixes, []string{repository}
			f.options.Logger = slog.New(slog.NewTextHandler(&logs, nil))
			watcher := controller.New(f.options)
			mustPoll(t, watcher)
			watcher.ProposeWaiting(t.Context())
			if len(f.decisions(t)) != 2 || strings.Count(logs.String(), "no fix proposed") != 2 || strings.Count(logs.String(), test.want) != 2 {
				t.Fatalf("decisions %+v, logs %s", f.decisions(t), logs.String())
			}
			if got := test.fixes.numbers(); !slices.Equal(got, []int{7, 9}) {
				t.Fatalf("asked for %v", got)
			}
		})
	}
}

func TestAFixThatTakesLongHoldsNeitherThePollNorTheMerge(t *testing.T) {
	t.Parallel()

	m := newMerging(t)
	fixes := blockingFixes(1)
	m.options.Fixes, m.options.FixRepositories = fixes, []string{repository}
	watcher := controller.New(m.options)
	stop := working(t, watcher)
	mustPoll(t, watcher)
	if number := <-fixes.started; number != 7 {
		t.Fatalf("a fix for %d began", number)
	}
	if asked := m.doorstep.Asked(); len(asked) != 1 || m.requests(t) != "merged:merged" || m.latest(t).outcome != policy.Merge {
		t.Fatalf("while the fix is worked out: asked %+v, requests %s, decision %+v", asked, m.requests(t), m.latest(t))
	}
	fixes.release <- struct{}{}
	stop()
	if got := fixes.numbers(); !slices.Equal(got, []int{7}) || fixes.wasCancelled() != 0 {
		t.Fatalf("asked for %v, cancelled %d", got, fixes.wasCancelled())
	}
}

func TestPollsWhileAFixIsWorkedOutAskOncePerCommit(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.twoPulls()
	fixes := blockingFixes(3)
	f.options.Fixes, f.options.FixRepositories = fixes, []string{repository}
	watcher := controller.New(f.options)
	stop := working(t, watcher)
	mustPoll(t, watcher)
	if number := <-fixes.started; number != 7 {
		t.Fatalf("a fix for %d began", number)
	}
	mustPoll(t, watcher)
	mustPoll(t, watcher)
	fixes.release <- struct{}{}
	if number := <-fixes.started; number != 9 {
		t.Fatalf("a fix for %d began", number)
	}
	mustPoll(t, watcher)
	fixes.release <- struct{}{}
	if number := <-fixes.started; number != 7 {
		t.Fatalf("a fix for %d began after the first one ended and a poll asked again", number)
	}
	fixes.release <- struct{}{}
	stop()
	if got := fixes.numbers(); !slices.Equal(got, []int{7, 9, 7}) {
		t.Fatalf("asked for %v", got)
	}
}

func TestAFixThatIsNoLongerWantedLeavesTheQueue(t *testing.T) {
	t.Parallel()

	for name, change := range map[string]func(t *testing.T, f *fixture){
		"the pull request was closed": func(_ *testing.T, f *fixture) {
			f.gitHub.pulls = slices.DeleteFunc(f.gitHub.pulls, func(pull github.PullRequest) bool { return pull.Number == 9 })
		},
		"a person pushed to the branch": func(_ *testing.T, f *fixture) {
			f.gitHub.pushes = append([]facts.Push{{Actor: facts.Account{ID: 777, Login: "person"}, After: head}}, f.gitHub.pushes...)
		},
		"another replica has the repository": func(t *testing.T, f *fixture) {
			t.Helper()
			if _, err := f.pool.Exec(t.Context(), `UPDATE leases SET owner = 'other'`); err != nil {
				t.Fatal(err)
			}
		},
		"the lease is lost before the poll writes": func(t *testing.T, f *fixture) {
			t.Helper()
			f.gitHub.afterList = func() {
				if _, err := f.pool.Exec(t.Context(), `UPDATE leases SET owner = 'other'`); err != nil {
					t.Error(err)
				}
			}
		},
		"the lease is lost during the poll": func(t *testing.T, f *fixture) {
			t.Helper()
			reads := f.gitHub.reads
			f.gitHub.afterRead = func(read int, _ *github.PullRequest) {
				if read == reads+1 {
					if _, err := f.pool.Exec(t.Context(), `UPDATE leases SET owner = 'other'`); err != nil {
						t.Error(err)
					}
				}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			f.twoPulls()
			fixes := blockingFixes(1)
			f.options.Fixes, f.options.FixRepositories = fixes, []string{repository}
			watcher := controller.New(f.options)
			stop := working(t, watcher)
			mustPoll(t, watcher)
			if number := <-fixes.started; number != 7 {
				t.Fatalf("a fix for %d began", number)
			}
			change(t, f)
			_ = watcher.Poll(t.Context())
			fixes.release <- struct{}{}
			stop()
			watcher.ProposeWaiting(t.Context())
			if got := fixes.numbers(); !slices.Equal(got, []int{7}) || fixes.wasCancelled() != 0 {
				t.Fatalf("asked for %v, cancelled %d", got, fixes.wasCancelled())
			}
		})
	}
}

func TestAFixWaitsNoLongerThanALeaseLasts(t *testing.T) {
	t.Parallel()

	const interval = time.Minute
	lease := interval + controller.LeaseReserve
	for name, test := range map[string]struct {
		polls   []time.Duration
		at      time.Duration
		failing bool
		asked   int
	}{
		"at once":                                {polls: []time.Duration{0}, asked: 1},
		"as old as a lease":                      {polls: []time.Duration{0}, at: lease, asked: 1},
		"older than a lease":                     {polls: []time.Duration{0}, at: lease + time.Second},
		"confirmed again by a later poll":        {polls: []time.Duration{0, 8 * time.Minute}, at: 8*time.Minute + lease, asked: 1},
		"older than a lease after the last poll": {polls: []time.Duration{0, 8 * time.Minute}, at: 8*time.Minute + lease + time.Second},
		"left over after polls that failed":      {polls: []time.Duration{0, lease + time.Second}, at: lease + time.Second, failing: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			fixes := &fakeFixes{}
			var logs bytes.Buffer
			var passed time.Duration
			start := time.Now()
			f.options.Fixes, f.options.FixRepositories, f.options.Interval = fixes, []string{repository}, interval
			f.options.Logger = slog.New(slog.NewTextHandler(&logs, nil))
			f.options.Now = func() time.Time { return start.Add(passed) }
			watcher := controller.New(f.options)
			for index, at := range test.polls {
				passed = at
				if index > 0 && test.failing {
					f.gitHub.failures["list"] = errDown
				}
				if err := watcher.Poll(t.Context()); (err != nil) != (index > 0 && test.failing) {
					t.Fatalf("poll %d: %v", index, err)
				}
			}
			passed = test.at
			watcher.ProposeWaiting(t.Context())
			if len(fixes.asked) != test.asked || strings.Contains(logs.String(), "fix left out") != (test.asked == 0) || strings.Contains(logs.String(), "no fix proposed") {
				t.Fatalf("asked %+v, logs %s", fixes.asked, logs.String())
			}
			watcher.ProposeWaiting(t.Context())
			if len(fixes.asked) != test.asked {
				t.Fatalf("a job that was left out came back: %+v", fixes.asked)
			}
		})
	}
}

func TestRunEndsWhileAFixIsWorkedOut(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	fixes := blockingFixes(1)
	fixes.lingering = make(chan struct{})
	var log lockedLog
	f.options.Fixes, f.options.FixRepositories, f.options.Interval = fixes, []string{repository}, time.Hour
	f.options.Logger = slog.New(slog.NewTextHandler(&log, nil))
	ctx, cancel := context.WithCancel(t.Context())
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		controller.New(f.options).Run(ctx)
	}()
	<-fixes.started
	cancel()
	select {
	case <-ended:
		t.Fatal("Run ended while a fix was still worked out")
	case <-time.After(50 * time.Millisecond):
	}
	close(fixes.lingering)
	<-ended
	var leases int
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM leases`).Scan(&leases); err != nil || leases != 0 {
		t.Errorf("%d leases are left, %v", leases, err)
	}
	if text := log.text.String(); fixes.wasCancelled() != 1 || strings.Contains(text, "no fix proposed") || strings.Contains(text, "level=WARN") {
		t.Errorf("cancelled %d, log:\n%s", fixes.wasCancelled(), text)
	}
	if err := f.database.Release(t.Context(), store.Lease{Name: store.RepositoryLease + repository, Owner: f.options.Owner}); err != nil {
		t.Errorf("release after the end: %v", err)
	}
}

const fixNumber, carriedNumber = 20, 5

// leftFix puts an open fix into the listing whose bot pull request is closed.
func (f *fixture) leftFix() {
	at := time.Date(2026, 12, 20, 11, 0, 0, 0, time.UTC)
	closed := f.gitHub.pulls[0]
	closed.Number, closed.Open, closed.ClosedAt = carriedNumber, false, &at
	f.gitHub.gone = append(f.gitHub.gone, closed)
	f.gitHub.pulls = append(f.gitHub.pulls, github.PullRequest{
		Number: fixNumber, Title: "Update web to v1.2.4, with its checksums", Description: "The fix.", Open: true, Author: facts.Account{ID: 900, Login: "peephole-fixes[bot]"},
		HeadBranch: "agent/peephole/pins-5", HeadRepository: "Acme/Shop", BaseBranch: "main", BaseRepository: repository,
	})
}

func TestAFixIsRetiredWhenItsPullRequestIsNoLongerOpen(t *testing.T) {
	t.Parallel()

	merged := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	left := pinfix.Leftover{Repository: repository, Branch: "agent/peephole/pins-5", Number: fixNumber, Base: "main", Carried: carriedNumber, Head: head, Description: "The fix."}
	leftMerged := left
	leftMerged.Merged = true
	for name, test := range map[string]struct {
		change  func(f *fixture, fixes *fakeFixes)
		off     bool
		retired []pinfix.Leftover
		unread  bool
		logged  string
		warned  bool
	}{
		"closed without a merge": {change: func(*fixture, *fakeFixes) {}, retired: []pinfix.Leftover{left}, logged: `msg="closed a fix" repository=acme/shop fix=20 number=5 reason="the pull request it carries was closed without a merge"`},
		"closed, of another bot": {
			change: func(f *fixture, _ *fakeFixes) {
				f.options.Policy.UpdateBots, f.options.Policy.UpdateBot = []policy.Bot{*f.options.Policy.UpdateBot, {ID: 778, Login: "other-bot[bot]"}}, nil
				f.gitHub.gone[0].Author = facts.Account{ID: 778, Login: "other-bot[bot]"}
			},
			retired: []pinfix.Leftover{left}, logged: `msg="closed a fix"`,
		},
		"merged without the fix": {
			change:  func(f *fixture, _ *fakeFixes) { f.gitHub.gone[0].MergedAt = &merged },
			retired: []pinfix.Leftover{leftMerged}, logged: `msg="marked a fix" repository=acme/shop fix=20 number=5 reason="the pull request it carries was merged without it"`,
		},
		"merged, and the base branch has the fix": {
			change:  func(f *fixture, fixes *fakeFixes) { f.gitHub.gone[0].MergedAt, fixes.baseHas = &merged, true },
			retired: []pinfix.Leftover{leftMerged}, logged: `msg="closed a fix" repository=acme/shop fix=20 number=5 reason="the pull request it carries was merged, and the base branch has its files"`,
		},
		"open after all, though the listing lacked it":            {change: func(f *fixture, _ *fakeFixes) { f.gitHub.gone[0].Open = true }, logged: "fix left open, it carries no closed pull request of the update bot"},
		"an answer that says neither open nor when it was closed": {change: func(f *fixture, _ *fakeFixes) { f.gitHub.gone[0].ClosedAt = nil }, logged: "fix left open, it carries no closed pull request of the update bot"},
		"a person's pull request": {
			change: func(f *fixture, _ *fakeFixes) { f.gitHub.gone[0].Author = facts.Account{ID: 777, Login: "person"} },
			logged: "fix left open, it carries no closed pull request of the update bot",
		},
		"an open pull request of a person": {
			change: func(f *fixture, _ *fakeFixes) {
				f.gitHub.gone = nil
				f.gitHub.pulls[1].Number = carriedNumber
			},
			logged: "fix left open, it carries no closed pull request of the update bot",
		},
		"no such pull request":         {change: func(f *fixture, _ *fakeFixes) { f.gitHub.gone = nil }, logged: "fix left open, it carries no closed pull request of the update bot"},
		"the pull request is not read": {change: func(f *fixture, _ *fakeFixes) { f.gitHub.failures["read gone"] = errDown }, logged: `msg="fix left open" repository=acme/shop fix=20 number=5 error=down`, warned: true},
		"the bot's pull request is open": {
			change: func(f *fixture, _ *fakeFixes) { f.gitHub.pulls[2].HeadBranch = "agent/peephole/pins-7" }, unread: true,
		},
		"already marked":          {change: func(f *fixture, _ *fakeFixes) { f.gitHub.pulls[2].Description = pinfix.StaleMark + "\n\nA reason." }, unread: true},
		"a fix from a fork":       {change: func(f *fixture, _ *fakeFixes) { f.gitHub.pulls[2].HeadRepository = "stranger/shop" }, unread: true},
		"not the branch of a fix": {change: func(f *fixture, _ *fakeFixes) { f.gitHub.pulls[2].HeadBranch = "agent/peephole/pins-05" }, unread: true},
		"fixes are off here":      {change: func(*fixture, *fakeFixes) {}, off: true, unread: true},
		"the fix is not written":  {change: func(_ *fixture, fixes *fakeFixes) { fixes.unwritten = true }, retired: []pinfix.Leftover{left}},
		"retiring fails":          {change: func(_ *fixture, fixes *fakeFixes) { fixes.retireErr = errDown }, retired: []pinfix.Leftover{left}, logged: `msg="fix left open" repository=acme/shop fix=20 number=5 error=down`, warned: true},
		"retiring panics":         {change: func(_ *fixture, fixes *fakeFixes) { fixes.panics = true }, logged: `msg="fix left open"`, warned: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			f.leftFix()
			fixes := &fakeFixes{}
			test.change(f, fixes)
			var logs bytes.Buffer
			f.options.Fixes, f.options.FixRepositories = fixes, []string{repository}
			if test.off {
				f.options.FixRepositories = []string{"acme/other"}
			}
			f.options.Logger = slog.New(slog.NewTextHandler(&logs, nil))
			watcher := controller.New(f.options)
			mustPoll(t, watcher)
			if f.gitHub.goneReads != 0 || len(fixes.retired) != 0 {
				t.Fatalf("the poll itself read %d times and retired %+v", f.gitHub.goneReads, fixes.retired)
			}
			reads := f.gitHub.reads
			watcher.ProposeWaiting(t.Context())
			if !slices.Equal(fixes.retired, test.retired) {
				t.Fatalf("retired %+v", fixes.retired)
			}
			if unread := f.gitHub.goneReads+f.gitHub.reads-reads == 0; unread != test.unread {
				t.Errorf("read nothing = %v", unread)
			}
			text := logs.String()
			if !strings.Contains(text, test.logged) || strings.Contains(text, "level=WARN") != test.warned || strings.Contains(text, " a fix\"") != (len(test.retired) == 1 && strings.Contains(test.logged, " a fix\"")) {
				t.Errorf("logs = %s", text)
			}
			if got := fixes.numbers(); len(got) != 1 && !test.off || len(got) != 0 && test.off {
				t.Errorf("proposed for %v", got)
			}
			watcher.ProposeWaiting(t.Context())
			if len(fixes.retired) != len(test.retired) {
				t.Fatalf("retired again without a poll: %+v", fixes.retired)
			}
		})
	}
}

func TestALeftoverFixLeavesTheQueue(t *testing.T) {
	t.Parallel()

	const interval = time.Minute
	lease := interval + controller.LeaseReserve
	for name, test := range map[string]struct {
		change  func(t *testing.T, f *fixture)
		polls   []time.Duration
		at      time.Duration
		failing bool
		retired int
	}{
		"as old as a lease":                      {polls: []time.Duration{0}, at: lease, retired: 1},
		"older than a lease":                     {polls: []time.Duration{0}, at: lease + time.Second},
		"confirmed again by a later poll":        {polls: []time.Duration{0, 8 * time.Minute}, at: 8*time.Minute + lease, retired: 1},
		"older than a lease after the last poll": {polls: []time.Duration{0, 8 * time.Minute}, at: 8*time.Minute + lease + time.Second},
		"the next poll no longer lists the fix": {polls: []time.Duration{0, time.Minute}, at: time.Minute, change: func(_ *testing.T, f *fixture) {
			f.gitHub.pulls = f.gitHub.pulls[:2]
		}},
		"another replica has the repository": {polls: []time.Duration{0, time.Minute}, at: time.Minute, change: func(t *testing.T, f *fixture) {
			t.Helper()
			if _, err := f.pool.Exec(t.Context(), `UPDATE leases SET owner = 'other'`); err != nil {
				t.Fatal(err)
			}
		}},
		"the lease is lost during the poll": {polls: []time.Duration{0, time.Minute}, at: time.Minute, failing: true, change: func(t *testing.T, f *fixture) {
			t.Helper()
			f.gitHub.afterList = func() {
				if _, err := f.pool.Exec(t.Context(), `UPDATE leases SET owner = 'other'`); err != nil {
					t.Error(err)
				}
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			f.leftFix()
			f.gitHub.pulls[0].Author = facts.Account{ID: 777, Login: "person"}
			fixes := &fakeFixes{}
			var logs bytes.Buffer
			var passed time.Duration
			start := time.Now()
			f.options.Fixes, f.options.FixRepositories, f.options.Interval = fixes, []string{repository}, interval
			f.options.Logger = slog.New(slog.NewTextHandler(&logs, nil))
			f.options.Now = func() time.Time { return start.Add(passed) }
			watcher := controller.New(f.options)
			for index, at := range test.polls {
				passed = at
				if index > 0 && test.change != nil {
					test.change(t, f)
				}
				if err := watcher.Poll(t.Context()); (err != nil) != (index > 0 && test.failing) {
					t.Fatalf("poll %d: %v", index, err)
				}
			}
			passed = test.at
			watcher.ProposeWaiting(t.Context())
			if len(fixes.retired) != test.retired || strings.Contains(logs.String(), "fix left open, no poll confirmed it lately") != (test.retired == 0 && test.change == nil) {
				t.Fatalf("retired %+v, logs %s", fixes.retired, logs.String())
			}
		})
	}
}

func TestProposalsComeBeforeLeftovers(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.leftFix()
	fixes := blockingFixes(1)
	f.options.Fixes, f.options.FixRepositories = fixes, []string{repository}
	watcher := controller.New(f.options)
	stop := working(t, watcher)
	mustPoll(t, watcher)
	if number := <-fixes.started; number != 7 {
		t.Fatalf("a fix for %d began", number)
	}
	if f.gitHub.goneReads != 0 {
		t.Fatal("a leftover was retired before the fix that waited")
	}
	fixes.release <- struct{}{}
	stop()
	watcher.ProposeWaiting(t.Context())
	if len(fixes.retired) != 1 {
		t.Fatalf("retired %+v", fixes.retired)
	}
}

func TestTheCommentLinksAFixOnlyWhileItIsOpenForTheCommit(t *testing.T) {
	t.Parallel()

	const address = "https://github.com/acme/shop/pull/20"
	open := github.ProposedPull{Number: fixNumber, URL: address, Open: true}
	current := pinfix.Outcome{Pull: open, Current: true}
	for name, test := range map[string]struct {
		outcome pinfix.Outcome
		err     error
		off     bool
		change  func(f *fixture, fixes *fakeFixes)
		first   bool
		then    bool
	}{
		"open for the commit":                     {outcome: current, first: true, then: true},
		"proposing failed":                        {outcome: current, err: errDown},
		"fixes are off":                           {outcome: current, off: true},
		"open for an older commit, or a person's": {outcome: pinfix.Outcome{Pull: open}},
		"closed by a person": {outcome: current, first: true, change: func(f *fixture, _ *fakeFixes) {
			f.gitHub.pulls = f.gitHub.pulls[:2]
		}},
		"marked": {outcome: current, first: true, change: func(f *fixture, _ *fakeFixes) {
			f.gitHub.pulls[2].Description = pinfix.StaleMark
		}},
		"from a fork": {outcome: current, first: true, change: func(f *fixture, _ *fakeFixes) {
			f.gitHub.pulls[2].HeadRepository = "stranger/shop"
		}},
		"proposing failed later": {outcome: current, first: true, change: func(_ *fixture, fixes *fakeFixes) { fixes.err = errDown }},
		"the bot pushed another commit": {outcome: current, first: true, change: func(f *fixture, _ *fakeFixes) {
			f.gitHub.pulls[0].HeadSHA = "newer"
			f.gitHub.pushes[0].After = "newer"
			f.gitHub.comparison.Commits[0].SHA = "newer"
			f.gitHub.contents["newer "+toolsDockerfile] = f.gitHub.contents[head+" "+toolsDockerfile]
			f.gitHub.comparison.Files[0].SHA = "newer " + toolsDockerfile
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			moved := released()
			moved.lantern = "2.5.0"
			f.gitHub = gitHubWith(edit{path: toolsDockerfile, before: released().dockerfile(), after: moved.dockerfile()})
			fixes := &fakeFixes{outcome: test.outcome, err: test.err}
			f.options.GitHub, f.options.Fixes, f.options.FixRepositories = f.gitHub, fixes, []string{"Acme/Shop"}
			if test.off {
				f.options.FixRepositories = nil
			}
			watcher := controller.New(f.options)
			linked := func(when string, want bool) {
				t.Helper()
				text := f.gitHub.comments[101]
				lines := strings.Split(text, "\n")
				at := slices.IndexFunc(lines, func(line string) bool { return strings.Contains(line, "]("+address+")") })
				if (at >= 0) != want || strings.Contains(text, address) != want || !strings.Contains(text, pairedText) || want && !strings.HasPrefix(lines[at-1], "- unexpected-change ") {
					t.Fatalf("%s:\n%s", when, text)
				}
			}
			mustPoll(t, watcher)
			linked("before the fix is worked out", false)
			watcher.ProposeWaiting(t.Context())
			f.gitHub.pulls = append(f.gitHub.pulls, github.PullRequest{Number: fixNumber, Description: "The fix.", Open: true, HeadBranch: "agent/peephole/pins-7", HeadRepository: repository})
			mustPoll(t, watcher)
			linked("once it is", test.first)
			if test.change != nil {
				test.change(f, fixes)
			}
			if fixes.err != nil {
				watcher.ProposeWaiting(t.Context())
			}
			mustPoll(t, watcher)
			linked("afterwards", test.then)
		})
	}
}

func TestAFixThatProposeRetiredIsLogged(t *testing.T) {
	t.Parallel()

	fix := github.ProposedPull{Number: 9, URL: "https://github.com/acme/shop/pull/9"}
	for name, test := range map[string]struct {
		outcome pinfix.Outcome
		err     error
		want    string
	}{
		"none left behind": {outcome: pinfix.Outcome{Pull: fix, Planned: pinfix.NoneLeftBehind, Closed: true}, want: `msg="closed a fix" %s reason="nothing to fix at the commit"`},
		"not fixable":      {outcome: pinfix.Outcome{Pull: fix, Planned: pinfix.NotFixable, Closed: true}, want: `msg="closed a fix" %s reason="the commit changes a file in a way that gets no fix"`},
		"refused":          {outcome: pinfix.Outcome{Pull: fix, Marked: true}, err: pinfix.ErrMismatch, want: `msg="marked a fix" %s reason="no fix could be made for the commit"`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			fixes := &fakeFixes{outcome: test.outcome, err: test.err}
			var logs bytes.Buffer
			f.options.Fixes, f.options.FixRepositories = fixes, []string{repository}
			f.options.Logger = slog.New(slog.NewTextHandler(&logs, nil))
			watcher := controller.New(f.options)
			mustPoll(t, watcher)
			watcher.ProposeWaiting(t.Context())
			want := fmt.Sprintf(test.want, "repository=acme/shop number=7 head="+head+" fix=https://github.com/acme/shop/pull/9")
			if text := logs.String(); !strings.Contains(text, want) || strings.Contains(text, "proposed a fix") {
				t.Errorf("logs = %s", text)
			}
		})
	}
}

func exported(t *testing.T, registry http.Handler) string {
	t.Helper()
	recorder := httptest.NewRecorder()
	registry.ServeHTTP(recorder, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", http.NoBody))
	return recorder.Body.String()
}

func TestProposalsAreCountedByResult(t *testing.T) {
	t.Parallel()

	fix := github.ProposedPull{Number: 9, Open: true}
	for name, test := range map[string]struct {
		outcome pinfix.Outcome
		err     error
		age     time.Duration
		want    string
	}{
		"opened":                {outcome: pinfix.Outcome{Pull: fix, Planned: pinfix.Fixable, Pushed: "fix", Opened: true, Current: true}, want: "opened"},
		"brought up to date":    {outcome: pinfix.Outcome{Pull: fix, Planned: pinfix.Fixable, Pushed: "fix", Current: true}, want: "pushed"},
		"none left behind":      {outcome: pinfix.Outcome{Planned: pinfix.NoneLeftBehind}, want: "nothing_to_fix"},
		"closed as not fixable": {outcome: pinfix.Outcome{Pull: fix, Planned: pinfix.NotFixable, Closed: true}, want: "nothing_to_fix"},
		"refused":               {err: pinfix.ErrMismatch, want: "refused"},
		"refused and marked":    {outcome: pinfix.Outcome{Pull: fix, Marked: true}, err: pinfix.ErrMismatch, want: "refused"},
		"failed after the push": {outcome: pinfix.Outcome{Pull: fix, Planned: pinfix.Fixable, Pushed: "fix"}, err: &github.StatusError{Status: http.StatusBadGateway}, want: "temporary_failure"},
		"no poll confirmed it":  {age: time.Hour, want: "too_old"},
		"up to date already":    {outcome: pinfix.Outcome{Pull: fix, Current: true}},
		"left alone for now":    {},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			var passed time.Duration
			start := time.Now()
			f.options.Fixes, f.options.FixRepositories = &fakeFixes{outcome: test.outcome, err: test.err}, []string{repository}
			f.options.Now = func() time.Time { return start.Add(passed) }
			watcher := controller.New(f.options)
			if text := exported(t, f.registry); !strings.Contains(text, "\npeephole_fixes_waiting 0\n") {
				t.Fatalf("before the first poll:\n%s", text)
			}
			mustPoll(t, watcher)
			if text := exported(t, f.registry); !strings.Contains(text, "\npeephole_fixes_waiting 1\n") || strings.Contains(text, "peephole_fix_proposals_total{") {
				t.Fatalf("after the poll:\n%s", text)
			}
			passed = test.age
			watcher.ProposeWaiting(t.Context())
			text := exported(t, f.registry)
			if !strings.Contains(text, "\npeephole_fixes_waiting 0\n") || strings.Count(text, "peephole_fix_proposals_total{") != min(len(test.want), 1) {
				t.Fatalf("after the work:\n%s", text)
			}
			if test.want != "" && !strings.Contains(text, `peephole_fix_proposals_total{result="`+test.want+`"} 1`) {
				t.Fatalf("want %s:\n%s", test.want, text)
			}
		})
	}
}

func TestNoFixesAreSaidToWaitWhereFixesAreOff(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	mustPoll(t, controller.New(f.options))
	if text := exported(t, f.registry); strings.Contains(text, "\npeephole_fixes_waiting ") {
		t.Errorf("exported:\n%s", text)
	}
}
