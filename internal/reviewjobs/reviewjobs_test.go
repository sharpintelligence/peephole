package reviewjobs_test

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/jobs"
	"github.com/sharpintelligence/peephole/internal/metrics"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/reviewjobs"
	"github.com/sharpintelligence/peephole/internal/store"
	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

const (
	source = "deploy/web.yaml:1"
	fine   = "1.2.4 only fixes a crash."
)

type fakeJobs struct {
	mutex     sync.Mutex
	requests  []jobs.Request
	jobs      []jobs.Job
	room      int
	cancelled []string
	reads     int
	away      error
}

func (f *fakeJobs) List(context.Context) ([]jobs.Job, error) {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	if f.away != nil {
		return nil, f.away
	}
	listed := make([]jobs.Job, len(f.jobs))
	for index, job := range f.jobs {
		job.Result = nil
		listed[index] = job
	}
	return listed, nil
}

func (f *fakeJobs) Get(_ context.Context, id string) (jobs.Job, error) {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	f.reads++
	for _, job := range f.jobs {
		if job.ID == id {
			return job, nil
		}
	}
	return jobs.Job{}, errors.New("no such job")
}

func (f *fakeJobs) Start(_ context.Context, request jobs.Request) (jobs.Job, error) {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	if f.room == 0 {
		return jobs.Job{}, jobs.ErrBusy
	}
	f.room--
	job := jobs.Job{ID: strconv.Itoa(len(f.jobs)), Key: request.Key, State: "queued"}
	f.jobs, f.requests = append(f.jobs, job), append(f.requests, request)
	return job, nil
}

func (f *fakeJobs) Cancel(_ context.Context, id string) error {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	f.cancelled = append(f.cancelled, id)
	for index := range f.jobs {
		if f.jobs[index].ID == id {
			f.jobs[index].State = jobs.Cancelled
		}
	}
	return nil
}

// finish ends every job that waits, as decided by what its title asks.
func (f *fakeJobs) finish(end func(question string, job *jobs.Job)) {
	for index := range f.jobs {
		if job := &f.jobs[index]; !job.State.Ended() {
			_, question, _ := strings.Cut(f.requests[index].Title, ": ")
			end(question, job)
		}
	}
}

func answered(job *jobs.Job, reply, text string) {
	job.State = jobs.Succeeded
	job.Result, _ = json.Marshal(map[string]any{"answer": reply, "claims": []any{map[string]any{"text": text, "sources": []string{source}}}})
}

func allow(question string, job *jobs.Job) {
	answered(job, string(review.Question(question).AllowsMerge()), fine)
}

type fakeGitHub struct{ head string }

func (f fakeGitHub) PullRequest(context.Context, string, int) (github.PullRequest, error) {
	return github.PullRequest{HeadSHA: f.head, BaseBranch: "main", Open: true}, nil
}

type bench struct {
	*testing.T
	database *store.Store
	pool     *pgxpool.Pool
	jobs     *fakeJobs
	desk     *reviewjobs.Desk
	now      time.Time
}

func newBench(t *testing.T) *bench {
	t.Helper()
	database, address := storetest.OpenWithURL(t)
	storetest.Offer(t, database, storetest.Snapshot(7))
	b := &bench{T: t, database: database, pool: storetest.Pool(t, address), jobs: &fakeJobs{room: 20}, now: time.Now()}
	b.desk = reviewjobs.New(reviewjobs.Options{
		Store: database, Jobs: b.jobs, GitHub: fakeGitHub{storetest.Head}, Agent: "pi", TimeLimit: time.Minute, Reviews: 4, MaxAttempts: 3, VerdictLifetime: time.Hour,
		Owner: "test", Logger: slog.New(slog.DiscardHandler), Metrics: &metrics.Registry{}, Now: func() time.Time { return b.now },
	})
	return b
}

func (b *bench) once() {
	b.Helper()
	if err := b.desk.Once(b.Context()); err != nil {
		b.Fatal(err)
	}
}

func TestAServiceThatIsAwayIsCounted(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	b.jobs.away = errors.New("connection refused")
	if err := b.desk.Once(t.Context()); !errors.Is(err, b.jobs.away) {
		t.Errorf("error = %v", err)
	}
	if text := b.metrics(); !strings.Contains(text, `{result="error"} 1`) {
		t.Errorf("metrics = %s", text)
	}
}

func (b *bench) metrics() string {
	b.Helper()
	recorder := httptest.NewRecorder()
	b.desk.Metrics.ServeHTTP(recorder, httptest.NewRequestWithContext(b.Context(), http.MethodGet, "/metrics", nil))
	return recorder.Body.String()
}

func (b *bench) verdict() *review.Verdict {
	b.Helper()
	verdict, err := b.database.Verdict(b.Context(), storetest.Snapshot(7).Subject)
	if err != nil {
		b.Fatal(err)
	}
	return verdict
}

func TestAnswersBecomeAVerdict(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	b.once()
	b.once()
	if len(b.jobs.requests) != 4 || b.verdict() != nil {
		t.Fatalf("%d jobs", len(b.jobs.requests))
	}
	for _, request := range b.jobs.requests {
		if request.Access != jobs.ModelOnly || request.Agent != "pi" || request.TimeLimitSeconds != 60 || !strings.HasPrefix(request.Key, "review-") || len(request.ResultSchema) == 0 {
			t.Errorf("request = %+v", request)
		}
	}
	b.jobs.finish(allow)
	b.once()
	verdict := b.verdict()
	if verdict == nil || verdict.Recommendation != review.Approve || verdict.Runner != reviewjobs.RunnerName || verdict.Model != "pi in agent jobs" {
		t.Fatalf("verdict = %+v", verdict)
	}
	b.once()
	if len(b.jobs.requests) != 4 || len(b.jobs.cancelled) != 0 {
		t.Errorf("%d jobs, cancelled %v", len(b.jobs.requests), b.jobs.cancelled)
	}
}

func TestAnObjectionHoldsAlsoBesideAFault(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	b.once()
	b.jobs.finish(func(question string, job *jobs.Job) {
		answered(job, "yes", "It drops a table.")
		if question != string(review.Migrations) {
			job.State, job.Result, job.Error = jobs.Failed, nil, "the model is away"
		}
	})
	b.once()
	if verdict := b.verdict(); verdict == nil || verdict.Recommendation != review.Hold {
		t.Errorf("verdict = %+v", verdict)
	}
}

func TestAFailedJobIsNoVerdictAndRests(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	b.once()
	b.jobs.finish(func(_ string, job *jobs.Job) { job.State, job.Error = jobs.Failed, "the model is away" })
	b.once()
	b.once()
	if b.verdict() != nil || len(b.jobs.requests) != 4 {
		t.Fatalf("%d jobs, verdict %+v", len(b.jobs.requests), b.verdict())
	}
	if silent, err := b.database.Unanswered(t.Context(), storetest.Snapshot(7).Subject, time.Now()); err != nil || silent.Claims != 1 {
		t.Errorf("unanswered = %+v, %v", silent, err)
	}
	b.now = b.now.Add(16 * time.Minute)
	b.once()
	if len(b.jobs.requests) != 8 {
		t.Fatalf("%d jobs after the rest", len(b.jobs.requests))
	}
	reads := b.jobs.reads
	b.once()
	if b.jobs.reads != reads {
		t.Errorf("%d jobs of the earlier attempt were read again", b.jobs.reads-reads)
	}
	if text := b.metrics(); !strings.Contains(text, `{result="fault"} 1`) || strings.Contains(text, `{result="error"}`) {
		t.Errorf("metrics = %s", text)
	}
	b.jobs.finish(allow)
	b.once()
	if verdict := b.verdict(); verdict == nil || verdict.Recommendation != review.Approve {
		t.Errorf("verdict = %+v", verdict)
	}
}

func TestAnAnswerThatDoesNotCountIsAskedForOnceMore(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		first, second func(string, *jobs.Job)
		approved      bool
	}{
		"better":        {func(q string, j *jobs.Job) { answered(j, string(review.Question(q).AllowsMerge()), "Looks fine.") }, allow, true},
		"still no good": {func(q string, j *jobs.Job) { answered(j, string(review.Question(q).AllowsMerge()), "Looks fine.") }, func(q string, j *jobs.Job) { answered(j, string(review.Question(q).AllowsMerge()), "Looks fine.") }, false},
		"not an answer": {func(_ string, j *jobs.Job) { answered(j, "maybe", fine) }, allow, true},
		"unreadable":    {func(_ string, j *jobs.Job) { j.State, j.Result = jobs.Succeeded, []byte(`"sorry"`) }, allow, true},
		"an unreadable objection": {func(q string, j *jobs.Job) {
			reply := string(review.Question(q).SpeaksAgainst())
			j.State, j.Result = jobs.Succeeded, []byte(`{"answer": "`+reply+`", "claims": "none"}`)
		}, allow, false},
		"then unknown": {func(q string, j *jobs.Job) { answered(j, string(review.Question(q).AllowsMerge()), "Looks fine.") }, func(_ string, j *jobs.Job) { answered(j, string(review.Unknown), fine) }, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			b := newBench(t)
			b.once()
			b.jobs.finish(test.first)
			b.once()
			if len(b.jobs.requests) != 8 || !strings.Contains(b.jobs.requests[7].Task, "was refused before") {
				t.Fatalf("%d jobs", len(b.jobs.requests))
			}
			b.jobs.finish(test.second)
			b.once()
			if verdict := b.verdict(); (verdict != nil) != test.approved {
				t.Errorf("verdict = %+v", verdict)
			}
		})
	}
}

func TestAFullQueueIsWaitedFor(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	b.jobs.room = 1
	b.once()
	b.jobs.room = 20
	b.once()
	if len(b.jobs.requests) != 4 {
		t.Errorf("%d jobs", len(b.jobs.requests))
	}
}

func TestJobsNobodyWaitsForAreCancelled(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	b.once()
	b.jobs.jobs = append(b.jobs.jobs, jobs.Job{ID: "4", Key: "fix-1", State: "running"})
	if _, err := b.pool.Exec(t.Context(), `UPDATE reviews SET offered = false`); err != nil {
		t.Fatal(err)
	}
	b.once()
	if len(b.jobs.cancelled) != 4 {
		t.Errorf("cancelled = %v", b.jobs.cancelled)
	}
	if _, err := b.pool.Exec(t.Context(), `UPDATE reviews SET offered = true`); err != nil {
		t.Fatal(err)
	}
	b.once()
	if len(b.jobs.requests) != 8 {
		t.Fatalf("%d jobs after the review was offered again", len(b.jobs.requests))
	}
	b.jobs.jobs = append(b.jobs.jobs[:4], b.jobs.jobs[5:]...)
	b.jobs.finish(allow)
	b.once()
	if verdict := b.verdict(); verdict == nil || verdict.Recommendation != review.Approve {
		t.Errorf("verdict = %+v", verdict)
	}
}

type failingStore struct {
	*store.Store
	failures int
}

func (f *failingStore) SubmitVerdict(ctx context.Context, secret string, reviewID int64, report review.Report, live store.LiveHead, lifetime time.Duration) (store.Recorded, error) {
	if f.failures > 0 {
		f.failures--
		return store.Recorded{}, errors.New("the database is away")
	}
	return f.Store.SubmitVerdict(ctx, secret, reviewID, report, live, lifetime)
}

func TestAnObjectionOutlivesAVerdictThatCouldNotBeStored(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	b.desk.Store = &failingStore{Store: b.database, failures: 1}
	b.once()
	b.jobs.finish(func(question string, job *jobs.Job) {
		answered(job, string(review.Question(question).SpeaksAgainst()), " ")
	})
	b.once()
	if b.verdict() != nil {
		t.Fatal("the verdict was stored")
	}
	storetest.ExpireClaims(t, b.pool)
	b.now = b.now.Add(16 * time.Minute)
	for range 2 {
		b.once()
		b.jobs.finish(allow)
	}
	if verdict := b.verdict(); verdict == nil || verdict.Recommendation != review.Hold {
		t.Errorf("verdict = %+v", verdict)
	}
}

func TestTheBuiltInRunnerUsesUpNoNumbers(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	for range 5 {
		b.once()
	}
	runner, err := b.database.BuiltInRunner(t.Context(), reviewjobs.RunnerName)
	if err != nil {
		t.Fatal(err)
	}
	if token, _, err := b.database.CreateRunnerToken(t.Context(), "next"); err != nil || token.ID != runner+1 {
		t.Errorf("token = %+v after runner %d, %v", token, runner, err)
	}
}

func TestEachPartIsAskedAbout(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	storetest.LongNotes(t, b.pool, "1.2.3", "1.2.4")
	rounds := 0
	for ; b.verdict() == nil && rounds < 6; rounds++ {
		b.once()
		b.jobs.finish(func(question string, job *jobs.Job) {
			allow(question, job)
			if rounds == 0 {
				job.Result = []byte(strings.ReplaceAll(string(job.Result), "1.2.4", "1.2.3"))
			}
		})
	}
	if verdict := b.verdict(); verdict == nil || verdict.Recommendation != review.Approve {
		t.Errorf("verdict = %+v after %d rounds and %d jobs", verdict, rounds, len(b.jobs.requests))
	}
}

func TestAnotherHeadVoidsTheReview(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	b.desk.GitHub = fakeGitHub{strings.Repeat("2", 40)}
	b.once()
	b.jobs.finish(allow)
	b.once()
	if offers, err := b.database.Offers(t.Context(), store.ClaimLimits{MaxAttempts: 9}); err != nil || len(offers) != 0 || b.verdict() != nil {
		t.Errorf("offers = %+v, %v", offers, err)
	}
}

func TestOneReplicaWorks(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	if _, held, err := b.database.Acquire(t.Context(), "review-jobs", "other", time.Hour); err != nil || !held {
		t.Fatal(held, err)
	}
	b.once()
	if len(b.jobs.requests) != 0 {
		t.Errorf("%d jobs", len(b.jobs.requests))
	}
}

func TestARevokedRunnerStartsOver(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	first, err := b.database.BuiltInRunner(t.Context(), reviewjobs.RunnerName)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := b.database.BuiltInRunner(t.Context(), reviewjobs.RunnerName); err != nil || again != first {
		t.Errorf("again = %d, %v", again, err)
	}
	if err := b.database.RevokeToken(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	if other, err := b.database.BuiltInRunner(t.Context(), reviewjobs.RunnerName); err != nil || other == first {
		t.Errorf("other = %d, %v", other, err)
	}
	if _, _, err := b.database.CreateRunnerToken(t.Context(), reviewjobs.RunnerName); !errors.Is(err, store.ErrTokenName) {
		t.Errorf("a token with the name of the built-in runner: %v", err)
	}
}

func TestRunGoesOnUntilItIsStopped(t *testing.T) {
	t.Parallel()

	b := newBench(t)
	b.desk.Tick = time.Millisecond
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		b.desk.Run(ctx)
	}()
	for {
		listed, _ := b.jobs.List(ctx)
		if len(listed) == 4 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
}
