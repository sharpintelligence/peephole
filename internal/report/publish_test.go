package report_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/report"
	"github.com/sharpintelligence/peephole/internal/store"
	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

const issueRepository = "acme/reports"

type fakeIssues struct {
	mutex    sync.Mutex
	created  []string
	bodies   []string
	attempts int
	finds    int
	updates  int
	pause    time.Duration
	failing  bool
	hidden   bool
}

func (f *fakeIssues) CreateIssue(_ context.Context, _, title, body string) (github.Issue, error) {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	f.attempts++
	if f.failing {
		return github.Issue{}, errors.New("forbidden")
	}
	f.created = append(f.created, title)
	f.bodies = append(f.bodies, body)
	return github.Issue{Number: len(f.created), URL: "https://github.example/acme/reports/issues/" + strconv.Itoa(len(f.created))}, nil
}

func (f *fakeIssues) FindIssue(_ context.Context, _, title, marker string, _ time.Time) (github.Issue, bool, error) {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	f.finds++
	if f.hidden {
		return github.Issue{}, false, errors.New("search failed")
	}
	for index, created := range f.created {
		if created == title && strings.HasPrefix(f.bodies[index], marker) {
			return github.Issue{Number: index + 1, URL: "https://github.example/acme/reports/issues/" + strconv.Itoa(index+1)}, true, nil
		}
	}
	return github.Issue{}, false, nil
}

func (f *fakeIssues) FindOpenIssue(ctx context.Context, repository, title, prefix string) (github.Issue, bool, error) {
	found, exists, err := f.findOpen(ctx, repository, title, prefix)
	time.Sleep(f.pause)
	return found, exists, err
}

func (f *fakeIssues) findOpen(_ context.Context, _, title, prefix string) (github.Issue, bool, error) {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	f.finds++
	if f.hidden {
		return github.Issue{}, false, errors.New("search failed")
	}
	for index, created := range f.created {
		if created == title && strings.HasPrefix(f.bodies[index], prefix) {
			return github.Issue{Number: index + 1, URL: "https://github.example/acme/reports/issues/" + strconv.Itoa(index+1), Body: f.bodies[index]}, true, nil
		}
	}
	return github.Issue{}, false, nil
}

func (f *fakeIssues) UpdateIssue(_ context.Context, _ string, number int, title, body string) (github.Issue, error) {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	f.attempts++
	if f.failing {
		return github.Issue{}, errors.New("forbidden")
	}
	f.updates++
	f.created[number-1], f.bodies[number-1] = title, body
	return github.Issue{Number: number, URL: "https://github.example/acme/reports/issues/" + strconv.Itoa(number)}, nil
}

func (f *fakeIssues) count() int {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	return len(f.created)
}

type hook struct {
	server   *httptest.Server
	received atomic.Int32
	payloads chan []byte
	status   atomic.Int32
	onArrive func()
}

func newHook(t *testing.T) *hook {
	t.Helper()
	h := &hook{payloads: make(chan []byte, 100)}
	h.status.Store(http.StatusOK)
	h.server = httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, _ := io.ReadAll(request.Body)
		h.received.Add(1)
		h.payloads <- body
		if h.onArrive != nil {
			h.onArrive()
		}
		writer.WriteHeader(int(h.status.Load()))
	}))
	t.Cleanup(h.server.Close)
	return h
}

func (h *hook) webhook() *report.Webhook {
	return &report.Webhook{URL: h.server.URL, Client: h.server.Client()}
}

func sendSummary(t *testing.T, webhook *report.Webhook) error {
	t.Helper()
	request, err := webhook.Prepare(t.Context(), quietReport(), report.IssueNote{})
	if err != nil {
		return err
	}
	return webhook.Send(request)
}

type payload struct {
	Text   string
	Week   string
	Health string
	URL    string
}

func (h *hook) next(t *testing.T) payload {
	t.Helper()
	var decoded payload
	select {
	case body := <-h.payloads:
		if err := json.Unmarshal(body, &decoded); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatal("no summary was sent")
	}
	return decoded
}

func quietReport() report.Report {
	return report.Report{
		Period: weekFiftyOne, GeneratedAt: publishedAt, Repositories: []string{shop},
		Health: report.Health{Status: report.Healthy, Repositories: []report.RepositoryHealth{{Repository: shop}}},
	}
}

type buildCounter struct{ calls atomic.Int32 }

func (b *buildCounter) build(context.Context) (report.Report, error) {
	b.calls.Add(1)
	return quietReport(), nil
}

func newPublisher(claims report.Claims, owner string, issues report.Issues, webhook *report.Webhook) *report.Publisher {
	publisher := &report.Publisher{Claims: claims, Webhook: webhook, Owner: owner, Logger: slog.New(slog.DiscardHandler)}
	if issues != nil {
		publisher.Issues, publisher.IssueRepository = issues, issueRepository
	}
	return publisher
}

func claim(t *testing.T, database *store.Store, name string) {
	t.Helper()
	if _, held, err := database.Acquire(t.Context(), name, "someone else", time.Hour); err != nil || !held {
		t.Fatalf("claim %s: %v %v", name, held, err)
	}
}

const issueClaim = "report:2026-W51:issue:" + issueRepository

func TestPublishingTwiceSendsOneIssueAndOneSummary(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	issues, hook, counter := &fakeIssues{}, newHook(t), &buildCounter{}
	publisher := newPublisher(database, "first", issues, hook.webhook())
	for range 3 {
		if err := publisher.Publish(t.Context(), weekFiftyOne, counter.build); err != nil {
			t.Fatal(err)
		}
	}
	if issues.count() != 1 || hook.received.Load() != 1 || counter.calls.Load() != 1 {
		t.Errorf("issues = %d, webhooks = %d, builds = %d", issues.count(), hook.received.Load(), counter.calls.Load())
	}
	sent := hook.next(t)
	if sent.Week != "2026-W51" || sent.Health != "healthy" || sent.URL != "https://github.example/acme/reports/issues/1" || !strings.Contains(sent.Text, sent.URL) {
		t.Errorf("payload = %+v", sent)
	}
	if missing, err := publisher.Missing(t.Context(), weekFiftyOne); err != nil || len(missing) != 0 {
		t.Errorf("missing = %v, %v", missing, err)
	}
}

func TestPublishingAfterARestartSendsNothingAgain(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	issues, hook, counter := &fakeIssues{}, newHook(t), &buildCounter{}
	if err := newPublisher(database, "before the restart", issues, hook.webhook()).Publish(t.Context(), weekFiftyOne, counter.build); err != nil {
		t.Fatal(err)
	}
	if err := newPublisher(database, "after the restart", issues, hook.webhook()).Publish(t.Context(), weekFiftyOne, counter.build); err != nil {
		t.Fatal(err)
	}
	if issues.count() != 1 || hook.received.Load() != 1 || counter.calls.Load() != 1 {
		t.Errorf("issues = %d, webhooks = %d, builds = %d", issues.count(), hook.received.Load(), counter.calls.Load())
	}
}

func TestTwoReplicasPublishingTogetherSendOneOfEach(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	issues, hook, counter := &fakeIssues{}, newHook(t), &buildCounter{}
	var group sync.WaitGroup
	for index := range 8 {
		group.Go(func() {
			publisher := newPublisher(database, "replica "+strconv.Itoa(index), issues, hook.webhook())
			if err := publisher.Publish(t.Context(), weekFiftyOne, counter.build); err != nil {
				t.Error(err)
			}
		})
	}
	group.Wait()
	if issues.count() != 1 || hook.received.Load() != 1 {
		t.Errorf("issues = %d, webhooks = %d", issues.count(), hook.received.Load())
	}
}

type failingClaims struct {
	*store.Store
	failOn string
}

func (f failingClaims) Acquire(ctx context.Context, name, owner string, duration time.Duration) (store.Lease, bool, error) {
	if strings.HasSuffix(name, f.failOn) {
		return store.Lease{}, false, errors.New("database went away")
	}
	return f.Store.Acquire(ctx, name, owner, duration)
}

func TestACrashAfterCreatingTheIssueDoesNotCreateAnother(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	issues, counter := &fakeIssues{}, &buildCounter{}
	crashing := newPublisher(failingClaims{Store: database, failOn: ":done"}, "crashes", issues, nil)
	if err := crashing.Publish(t.Context(), weekFiftyOne, counter.build); err == nil {
		t.Fatal("the crash must be reported")
	}
	if err := newPublisher(database, "recovers", issues, nil).Publish(t.Context(), weekFiftyOne, counter.build); err != nil {
		t.Fatal(err)
	}
	if issues.count() != 1 || issues.finds != 1 {
		t.Errorf("issues = %d, searches = %d", issues.count(), issues.finds)
	}
	if err := newPublisher(database, "later", issues, nil).Publish(t.Context(), weekFiftyOne, counter.build); err != nil || issues.finds != 1 {
		t.Errorf("a finished week is searched for again: %v, %d", err, issues.finds)
	}
}

func TestADifferentWeekGetsItsOwnReport(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	issues := &fakeIssues{}
	publisher := newPublisher(database, "only", issues, nil)
	for _, period := range []report.Period{weekFiftyOne, weekFiftyOne.Previous()} {
		builder := func(context.Context) (report.Report, error) {
			made := quietReport()
			made.Period = period
			return made, nil
		}
		if err := publisher.Publish(t.Context(), period, builder); err != nil {
			t.Fatal(err)
		}
	}
	if issues.count() != 2 {
		t.Errorf("issues = %d", issues.count())
	}
}

func TestARetriedSummaryStillLinksToTheIssue(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	issues, hook, counter := &fakeIssues{}, newHook(t), &buildCounter{}
	hook.status.Store(http.StatusBadGateway)
	publisher := newPublisher(database, "only", issues, hook.webhook())
	if err := publisher.Publish(t.Context(), weekFiftyOne, counter.build); err == nil || !strings.Contains(err.Error(), "webhook: ") {
		t.Fatalf("error = %v", err)
	}
	hook.next(t)
	if err := database.Release(t.Context(), store.Lease{Name: "report:2026-W51:webhook:backoff", Owner: "only"}); err != nil {
		t.Fatal(err)
	}
	hook.status.Store(http.StatusOK)
	if err := publisher.Publish(t.Context(), weekFiftyOne, counter.build); err != nil {
		t.Fatal(err)
	}
	retried := hook.next(t)
	if retried.URL != "https://github.example/acme/reports/issues/1" || !strings.Contains(retried.Text, "Full report: "+retried.URL) || issues.count() != 1 {
		t.Errorf("the retried summary = %+v", retried)
	}
}

func TestTheSummaryWaitsWhileAnotherReplicaCreatesTheIssue(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	claim(t, database, issueClaim+":lock")
	issues, hook := &fakeIssues{}, newHook(t)
	if err := newPublisher(database, "me", issues, hook.webhook()).Publish(t.Context(), weekFiftyOne, (&buildCounter{}).build); err != nil {
		t.Fatal(err)
	}
	if issues.count() != 0 || hook.received.Load() != 0 {
		t.Errorf("issues = %d, webhooks = %d: the summary must wait for the issue", issues.count(), hook.received.Load())
	}
}

func TestTheSummaryFindsAnIssueThatWasPublishedEarlier(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	issues, hook, counter := &fakeIssues{}, newHook(t), &buildCounter{}
	if err := newPublisher(database, "first", issues, nil).Publish(t.Context(), weekFiftyOne, counter.build); err != nil {
		t.Fatal(err)
	}
	if err := newPublisher(database, "second", issues, hook.webhook()).Publish(t.Context(), weekFiftyOne, counter.build); err != nil {
		t.Fatal(err)
	}
	if sent := hook.next(t); sent.URL != "https://github.example/acme/reports/issues/1" {
		t.Errorf("payload = %+v", sent)
	}
	hidden := &fakeIssues{created: issues.created, bodies: issues.bodies, hidden: true}
	other := weekFiftyOne.Previous()
	database2 := storetest.Open(t)
	claim(t, database2, "report:2026-W50:issue:"+issueRepository+":done")
	err := newPublisher(database2, "third", hidden, hook.webhook()).Publish(t.Context(), other, counter.build)
	if err == nil || hook.received.Load() != 1 {
		t.Errorf("a failing search must hold the summary back: %v, %d", err, hook.received.Load())
	}
}

func TestAnIssueThatKeepsFailingIsNamedInTheSummaryAndKeepsBeingTried(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	for failure := 1; failure <= 6; failure++ {
		claim(t, database, issueClaim+":failure-"+strconv.Itoa(failure))
	}
	issues, hook := &fakeIssues{failing: true}, newHook(t)
	_ = newPublisher(database, "me", issues, hook.webhook()).Publish(t.Context(), weekFiftyOne, (&buildCounter{}).build)
	sent := hook.next(t)
	if issues.attempts != 1 || sent.URL != "" || !strings.Contains(sent.Text, "The issue with the full report could not be published.") {
		t.Errorf("attempts = %d, payload = %+v", issues.attempts, sent)
	}
	if missing, _ := newPublisher(database, "me", issues, hook.webhook()).Missing(t.Context(), weekFiftyOne); len(missing) != 1 || missing[0] != "issue" {
		t.Errorf("missing = %v", missing)
	}
}

func TestAFailingIssueIsRetriedWithADelayForAsLongAsTheWeekIsWanted(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	issues, counter := &fakeIssues{failing: true}, &buildCounter{}
	publisher := newPublisher(database, "me", issues, nil)
	if err := publisher.Publish(t.Context(), weekFiftyOne, counter.build); err == nil {
		t.Fatal("the failure must be reported")
	}
	for range 3 {
		if err := publisher.Publish(t.Context(), weekFiftyOne, counter.build); err != nil {
			t.Fatal(err)
		}
	}
	if issues.attempts != 1 {
		t.Errorf("a failing issue was attempted %d times within the retry delay", issues.attempts)
	}
	for range 9 {
		if err := database.Release(t.Context(), store.Lease{Name: issueClaim + ":backoff", Owner: "me"}); err != nil {
			t.Fatal(err)
		}
		_ = publisher.Publish(t.Context(), weekFiftyOne, counter.build)
	}
	issues.mutex.Lock()
	issues.failing = false
	issues.mutex.Unlock()
	if err := database.Release(t.Context(), store.Lease{Name: issueClaim + ":backoff", Owner: "me"}); err != nil {
		t.Fatal(err)
	}
	if err := publisher.Publish(t.Context(), weekFiftyOne, counter.build); err != nil || issues.count() != 1 || issues.attempts != 11 {
		t.Errorf("after the outage: %d issues, %d attempts, %v", issues.count(), issues.attempts, err)
	}
}

func TestAFailingWebhookIsGivenUpOnAfterSixAttempts(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	hook := newHook(t)
	hook.status.Store(http.StatusBadGateway)
	var output bytes.Buffer
	publisher := newPublisher(database, "me", nil, hook.webhook())
	publisher.Logger = slog.New(slog.NewTextHandler(&output, nil))
	counter := &buildCounter{}
	for attempt := range 9 {
		endWebhookDelay(t, database)
		if err := publisher.Publish(t.Context(), weekFiftyOne, counter.build); (err != nil) != (attempt < 6) {
			t.Errorf("publish %d: %v", attempt+1, err)
		}
	}
	if hook.received.Load() != 6 || counter.calls.Load() != 6 {
		t.Errorf("sent %d times and built %d times, want the limit of 6", hook.received.Load(), counter.calls.Load())
	}
	if logged := strings.Count(output.String(), "report given up on"); logged != 1 {
		t.Errorf("giving up was logged %d times: %s", logged, output.String())
	}
	if missing, _ := publisher.Missing(t.Context(), weekFiftyOne); len(missing) != 1 {
		t.Errorf("missing = %v", missing)
	}
}

func endWebhookDelay(t *testing.T, database *store.Store) {
	t.Helper()
	if err := database.Release(t.Context(), store.Lease{Name: "report:2026-W51:webhook:backoff", Owner: "me"}); err != nil {
		t.Fatal(err)
	}
}

func TestAWebhookWhoseLastAttemptWasInterruptedIsGivenUpOnWithoutAReport(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	for attempt := range 6 {
		claim(t, database, "report:2026-W51:webhook:attempt-"+strconv.Itoa(attempt+1))
	}
	hook, counter := newHook(t), &buildCounter{}
	var output bytes.Buffer
	publisher := newPublisher(database, "me", nil, hook.webhook())
	publisher.Logger = slog.New(slog.NewTextHandler(&output, nil))
	for range 3 {
		if err := publisher.Publish(t.Context(), weekFiftyOne, counter.build); err != nil {
			t.Fatal(err)
		}
	}
	if hook.received.Load() != 0 || counter.calls.Load() != 0 {
		t.Errorf("sent %d times and built %d times", hook.received.Load(), counter.calls.Load())
	}
	if logged := strings.Count(output.String(), "report given up on"); logged != 1 {
		t.Errorf("giving up was logged %d times: %s", logged, output.String())
	}
}

func TestAttemptsUsedUpWhileTheReportIsBuiltAreNotExceeded(t *testing.T) {
	t.Parallel()

	database, hook := storetest.Open(t), newHook(t)
	publisher := newPublisher(database, "me", nil, hook.webhook())
	err := publisher.Publish(t.Context(), weekFiftyOne, func(ctx context.Context) (report.Report, error) {
		for attempt := range 6 {
			if _, _, err := database.Acquire(ctx, "report:2026-W51:webhook:attempt-"+strconv.Itoa(attempt+1), "someone else", time.Hour); err != nil {
				return report.Report{}, err
			}
		}
		return quietReport(), nil
	})
	if err == nil || !strings.Contains(err.Error(), "no attempt is left") || hook.received.Load() != 0 {
		t.Errorf("sent %d times, %v", hook.received.Load(), err)
	}
}

func TestAnUnusableTokenFileUsesUpNoAttempt(t *testing.T) {
	t.Parallel()

	for name, prepare := range map[string]func(path string) error{
		"missing":           func(string) error { return nil },
		"empty":             func(path string) error { return os.WriteFile(path, []byte("\n"), 0o600) },
		"two lines":         func(path string) error { return os.WriteFile(path, []byte("first\nsecond\n"), 0o600) },
		"control character": func(path string) error { return os.WriteFile(path, []byte("first\x00second"), 0o600) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			database, hook := storetest.Open(t), newHook(t)
			webhook := hook.webhook()
			webhook.TokenFile = filepath.Join(t.TempDir(), "token")
			if err := prepare(webhook.TokenFile); err != nil {
				t.Fatal(err)
			}
			publisher, counter := newPublisher(database, "me", nil, webhook), &buildCounter{}
			for range 8 {
				endWebhookDelay(t, database)
				err := publisher.Publish(t.Context(), weekFiftyOne, counter.build)
				if err == nil || !strings.Contains(err.Error(), "token") {
					t.Fatalf("the unusable token file must be reported: %v", err)
				}
				if strings.Contains(err.Error(), "first") || strings.Contains(err.Error(), "second") {
					t.Fatalf("the error holds the token: %v", err)
				}
			}
			if err := publisher.Publish(t.Context(), weekFiftyOne, counter.build); err != nil || counter.calls.Load() != 8 {
				t.Errorf("the retry delay must hold: %d builds, %v", counter.calls.Load(), err)
			}
			if used, err := database.Held(t.Context(), "report:2026-W51:webhook:attempt-1"); err != nil || used {
				t.Errorf("attempt used = %v, %v", used, err)
			}
			if err := os.WriteFile(webhook.TokenFile, []byte("secret"), 0o600); err != nil {
				t.Fatal(err)
			}
			endWebhookDelay(t, database)
			if err := publisher.Publish(t.Context(), weekFiftyOne, counter.build); err != nil || hook.received.Load() != 1 {
				t.Errorf("sent %d times once the token was there, %v", hook.received.Load(), err)
			}
		})
	}
}

type cancelAfterAnswer struct {
	http.RoundTripper
	cancel context.CancelFunc
}

func (c cancelAfterAnswer) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := c.RoundTripper.RoundTrip(request)
	c.cancel()
	return response, err
}

func TestAShutdownAfterTheWebhookAnsweredStillRecordsIt(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	hook := newHook(t)
	ctx, shutdown := context.WithCancel(t.Context())
	webhook := &report.Webhook{URL: hook.server.URL, Client: &http.Client{Transport: cancelAfterAnswer{hook.server.Client().Transport, shutdown}}}
	if err := newPublisher(database, "before", nil, webhook).Publish(ctx, weekFiftyOne, (&buildCounter{}).build); err != nil {
		t.Fatal(err)
	}
	if err := newPublisher(database, "after", nil, hook.webhook()).Publish(t.Context(), weekFiftyOne, (&buildCounter{}).build); err != nil {
		t.Fatal(err)
	}
	if hook.received.Load() != 1 {
		t.Errorf("the summary went out %d times", hook.received.Load())
	}
}

func TestAReceiverThatKeepsFailingIsNotSentTheSameSummaryAgainAndAgain(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	hook := newHook(t)
	hook.status.Store(http.StatusGatewayTimeout)
	publisher := newPublisher(database, "me", nil, hook.webhook())
	for range 5 {
		_ = publisher.Publish(t.Context(), weekFiftyOne, (&buildCounter{}).build)
	}
	if hook.received.Load() != 1 {
		t.Errorf("sent %d times within the retry delay", hook.received.Load())
	}
}

func TestSomeoneElseHoldingTheLockMeansNothingIsSent(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	claim(t, database, issueClaim+":lock")
	issues, counter := &fakeIssues{}, &buildCounter{}
	if err := newPublisher(database, "me", issues, nil).Publish(t.Context(), weekFiftyOne, counter.build); err != nil {
		t.Fatal(err)
	}
	if issues.count() != 0 || counter.calls.Load() != 0 {
		t.Errorf("issues = %d, builds = %d", issues.count(), counter.calls.Load())
	}
}

func TestPublishingReportsWhatGoesWrong(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	failing := func(context.Context) (report.Report, error) { return report.Report{}, errors.New("no data") }
	if err := newPublisher(database, "me", &fakeIssues{}, nil).Publish(t.Context(), weekFiftyOne, failing); err == nil {
		t.Error("a report that cannot be built must be an error")
	}
	period := weekFiftyOne
	for _, failOn := range []string{":done", ":started", ":lock"} {
		period = period.Previous()
		publisher := newPublisher(failingClaims{Store: database, failOn: failOn}, "me", &fakeIssues{}, nil)
		if err := publisher.Publish(t.Context(), period, func(context.Context) (report.Report, error) { return quietReport(), nil }); err == nil {
			t.Errorf("a database that fails on %s must be an error", failOn)
		}
	}
	searching := &fakeIssues{hidden: true}
	previous := period.Previous()
	claim(t, database, "report:"+previous.Key()+":issue:"+issueRepository+":started")
	if err := newPublisher(database, "me", searching, nil).Publish(t.Context(), previous, func(context.Context) (report.Report, error) {
		made := quietReport()
		made.Period = previous
		return made, nil
	}); err == nil {
		t.Error("a search that fails must be an error")
	}
}

func TestMissingNamesOutputsThatLackTheirReport(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	publisher := newPublisher(database, "me", &fakeIssues{}, newHook(t).webhook())
	missing, err := publisher.Missing(t.Context(), weekFiftyOne)
	if err != nil || len(missing) != 2 {
		t.Errorf("missing = %v, %v", missing, err)
	}
	if _, err := newPublisher(failingReads{database}, "me", &fakeIssues{}, nil).Missing(t.Context(), weekFiftyOne); err == nil {
		t.Error("a database that cannot be read must be an error")
	}
}

type failingReads struct{ *store.Store }

func (failingReads) Held(context.Context, string) (bool, error) {
	return false, errors.New("database went away")
}

func TestPublishWithoutOutputsDoesNothing(t *testing.T) {
	t.Parallel()

	counter := &buildCounter{}
	if err := (&report.Publisher{Logger: slog.New(slog.DiscardHandler)}).Publish(t.Context(), weekFiftyOne, counter.build); err != nil || counter.calls.Load() != 0 {
		t.Errorf("%v, %d builds", err, counter.calls.Load())
	}
}

func TestWebhookSendsTheTokenFromItsFile(t *testing.T) {
	t.Parallel()

	var header http.Header
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		header = request.Header.Clone()
		writer.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("  s3cret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	webhook := &report.Webhook{URL: server.URL, TokenFile: tokenFile, Client: server.Client()}
	if err := sendSummary(t, webhook); err != nil {
		t.Fatal(err)
	}
	if header.Get("Authorization") != "Bearer s3cret" || header.Get("Content-Type") != "application/json" {
		t.Errorf("headers = %v", header)
	}
	withoutToken := &report.Webhook{URL: server.URL, Client: server.Client()}
	if err := sendSummary(t, withoutToken); err != nil || header.Get("Authorization") != "" {
		t.Errorf("without a token file: %v, %q", err, header.Get("Authorization"))
	}
}

func TestWebhookSendsPlainHTTPToAClusterService(t *testing.T) {
	t.Parallel()

	var host, authorization string
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		host, authorization = request.Host, request.Header.Get("Authorization")
		writer.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("s3cret"), 0o600); err != nil {
		t.Fatal(err)
	}
	toServer := &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, network, server.Listener.Addr().String())
	}}
	t.Cleanup(toServer.CloseIdleConnections)
	webhook := &report.Webhook{URL: "http://ntfy.notify.svc.cluster.local/peephole", TokenFile: tokenFile, Client: &http.Client{Transport: toServer}}
	if err := sendSummary(t, webhook); err != nil {
		t.Fatal(err)
	}
	if host != "ntfy.notify.svc.cluster.local" || authorization != "Bearer s3cret" {
		t.Errorf("host %q, authorization %q", host, authorization)
	}
}

func TestWebhookRefuses(t *testing.T) {
	t.Parallel()

	var elsewhere atomic.Int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere.Add(1) }))
	t.Cleanup(target.Close)
	redirecting := httptest.NewTLSServer(http.RedirectHandler(target.URL, http.StatusTemporaryRedirect))
	t.Cleanup(redirecting.Close)
	closed := httptest.NewTLSServer(http.NotFoundHandler())
	closed.Close()
	empty := filepath.Join(t.TempDir(), "empty")
	if err := os.WriteFile(empty, []byte(" \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name    string
		webhook *report.Webhook
		want    string
	}{
		{"redirect", &report.Webhook{URL: redirecting.URL, Client: redirecting.Client()}, "answered 307"},
		{"unreachable", &report.Webhook{URL: closed.URL, Client: closed.Client()}, "could not be reached"},
		{"bad address", &report.Webhook{URL: "https://[::1", Client: http.DefaultClient}, "invalid"},
		{"missing token", &report.Webhook{URL: target.URL, TokenFile: filepath.Join(t.TempDir(), "none"), Client: target.Client()}, "read the webhook token"},
		{"empty token", &report.Webhook{URL: target.URL, TokenFile: empty, Client: target.Client()}, "empty"},
		{"plain http elsewhere", &report.Webhook{URL: strings.Replace(target.URL, "https:", "http:", 1), Client: target.Client()}, "must be https, or http to a cluster Service"},
		{"plain http to a name", &report.Webhook{URL: "http://chat.example/hook", Client: target.Client()}, "must be https, or http to a cluster Service"},
		{"another scheme", &report.Webhook{URL: "ftp://ntfy.notify.svc.cluster.local/hook", Client: target.Client()}, "must be https, or http to a cluster Service"},
	} {
		err := sendSummary(t, test.webhook)
		if err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: %v", test.name, err)
		}
	}
	if elsewhere.Load() != 0 {
		t.Error("a redirect was followed with the token")
	}
	defaultClient := &report.Webhook{URL: "https://127.0.0.1:1"}
	if err := sendSummary(t, defaultClient); err == nil {
		t.Error("nothing listens there")
	}
}

func TestAFailureToRecordTheRetryDelayIsOnlyLogged(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	issues := &fakeIssues{failing: true}
	publisher := newPublisher(failingClaims{Store: database, failOn: ":backoff"}, "me", issues, nil)
	for range 2 {
		if err := publisher.Publish(t.Context(), weekFiftyOne, (&buildCounter{}).build); err == nil {
			t.Fatal("the failure must be reported")
		}
	}
	if issues.attempts != 2 {
		t.Errorf("attempts = %d", issues.attempts)
	}
}

func TestAnOutageDoesNotUseUpTheAttemptsToPublish(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	issues, hook := &fakeIssues{}, newHook(t)
	publisher := newPublisher(database, "me", issues, hook.webhook())
	var builds int
	outage := func(context.Context) (report.Report, error) {
		builds++
		if builds <= 10 {
			return report.Report{}, errors.New("no data")
		}
		return quietReport(), nil
	}
	for range 11 {
		for _, name := range []string{issueClaim + ":backoff", "report:2026-W51:webhook:backoff"} {
			if err := database.Release(t.Context(), store.Lease{Name: name, Owner: "me"}); err != nil {
				t.Fatal(err)
			}
		}
		_ = publisher.Publish(t.Context(), weekFiftyOne, outage)
	}
	if issues.count() != 1 || hook.received.Load() != 1 {
		t.Errorf("issues = %d, webhooks = %d after the outage ended", issues.count(), hook.received.Load())
	}
}

func TestAFailureToRecordGivingUpIsOnlyLogged(t *testing.T) {
	t.Parallel()

	database, hook, counter := storetest.Open(t), newHook(t), &buildCounter{}
	claim(t, database, "report:2026-W51:webhook:attempt-6")
	var output bytes.Buffer
	publisher := newPublisher(failingClaims{Store: database, failOn: ":given-up"}, "me", nil, hook.webhook())
	publisher.Logger = slog.New(slog.NewTextHandler(&output, nil))
	if err := publisher.Publish(t.Context(), weekFiftyOne, counter.build); err != nil || counter.calls.Load() != 0 || hook.received.Load() != 0 {
		t.Errorf("%d builds, sent %d times, %v", counter.calls.Load(), hook.received.Load(), err)
	}
	for _, want := range []string{"report giving up not recorded", "report given up on"} {
		if !strings.Contains(output.String(), want) {
			t.Errorf("the log lacks %q: %s", want, output.String())
		}
	}
}

func TestStoppingTheProcessIsNotAFailureOfTheOutput(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	issues := &fakeIssues{}
	publisher := newPublisher(database, "me", issues, nil)
	stopped, stop := context.WithCancel(t.Context())
	stop()
	for range 8 {
		_ = publisher.Publish(stopped, weekFiftyOne, (&buildCounter{}).build)
	}
	if err := publisher.Publish(t.Context(), weekFiftyOne, (&buildCounter{}).build); err != nil || issues.count() != 1 {
		t.Errorf("issues = %d, %v", issues.count(), err)
	}
}

type failingHeld struct {
	*store.Store
	suffix string
}

func (f failingHeld) Held(ctx context.Context, name string) (bool, error) {
	if strings.HasSuffix(name, f.suffix) {
		return false, errors.New("database went away")
	}
	return f.Store.Held(ctx, name)
}

func TestAFailedReadOfTheRecordIsUnknownNotDone(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	issues, hook := &fakeIssues{}, newHook(t)
	publisher := newPublisher(failingHeld{Store: database, suffix: ":" + issueRepository + ":done"}, "me", issues, hook.webhook())
	if err := publisher.Publish(t.Context(), weekFiftyOne, (&buildCounter{}).build); err == nil {
		t.Error("the failed read must be reported")
	}
	if hook.received.Load() != 0 || issues.count() != 0 {
		t.Errorf("issues = %d, webhooks = %d: a failed read must not count as done", issues.count(), hook.received.Load())
	}
}

func TestEveryFailureOfTheClaimsIsReportedAndNeverCountsAsDone(t *testing.T) {
	t.Parallel()

	type wrap func(*store.Store) report.Claims
	acquireFails := func(suffix string) wrap {
		return func(database *store.Store) report.Claims { return failingClaims{Store: database, failOn: suffix} }
	}
	heldFails := func(suffix string) wrap {
		return func(database *store.Store) report.Claims { return failingHeld{Store: database, suffix: suffix} }
	}
	for name, test := range map[string]struct {
		claims         wrap
		issueFailing   bool
		webhookFailing bool
		webhookOnly    bool
	}{
		"issue lock":              {claims: acquireFails(":lock")},
		"issue started":           {claims: acquireFails(":started")},
		"issue started read":      {claims: heldFails(":started")},
		"issue delay read":        {claims: heldFails(":backoff")},
		"issue delay record":      {claims: acquireFails(":backoff"), issueFailing: true},
		"issue failure record":    {claims: acquireFails(":failure-1"), issueFailing: true},
		"issue failure count":     {claims: heldFails(":failure-6"), issueFailing: true},
		"issue failure read":      {claims: heldFails(":failure-1"), issueFailing: true},
		"webhook attempt":         {claims: acquireFails(":attempt-1"), webhookOnly: true},
		"webhook attempt read":    {claims: heldFails(":attempt-1"), webhookOnly: true},
		"webhook delay record":    {claims: acquireFails(":backoff"), webhookOnly: true, webhookFailing: true},
		"webhook done":            {claims: acquireFails(":done"), webhookOnly: true},
		"webhook done read":       {claims: heldFails(":done"), webhookOnly: true},
		"webhook lock":            {claims: acquireFails(":lock"), webhookOnly: true},
		"webhook started":         {claims: acquireFails(":started"), webhookOnly: true},
		"webhook delay read":      {claims: heldFails(":backoff"), webhookOnly: true},
		"webhook given up read":   {claims: heldFails(":given-up"), webhookOnly: true},
		"webhook last read":       {claims: heldFails(":attempt-6"), webhookOnly: true},
		"webhook started read":    {claims: heldFails(":started"), webhookOnly: true},
		"webhook failure details": {claims: acquireFails(":attempt-2"), webhookOnly: true, webhookFailing: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			database := storetest.Open(t)
			issues, hook := &fakeIssues{failing: test.issueFailing}, newHook(t)
			if test.webhookFailing {
				hook.status.Store(http.StatusBadGateway)
			}
			var issueOutput report.Issues = issues
			if test.webhookOnly {
				issueOutput = nil
			}
			publisher := newPublisher(test.claims(database), "me", issueOutput, hook.webhook())
			err := publisher.Publish(t.Context(), weekFiftyOne, (&buildCounter{}).build)
			if err == nil && !test.webhookFailing && !strings.Contains(name, "failure") {
				t.Error("the failure of the claims must be reported")
			}
			if missing, _ := newPublisher(database, "me", issueOutput, hook.webhook()).Missing(t.Context(), weekFiftyOne); !test.webhookFailing && len(missing) == 0 && err != nil {
				t.Errorf("a failed publish must not leave the week done: %v", err)
			}
		})
	}
}

func reportOf(period report.Period) func(context.Context) (report.Report, error) {
	return func(context.Context) (report.Report, error) {
		made := quietReport()
		made.Period = period
		return made, nil
	}
}

func inPlacePublisher(database *store.Store, owner string, issues *fakeIssues, webhook *report.Webhook) *report.Publisher {
	publisher := newPublisher(database, owner, issues, webhook)
	publisher.IssueInPlace = true
	return publisher
}

func TestInPlaceRewritesOneIssueEveryWeek(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	issues, hook := &fakeIssues{}, newHook(t)
	publisher := inPlacePublisher(database, "only", issues, hook.webhook())
	for _, period := range []report.Period{weekFiftyOne.Previous(), weekFiftyOne} {
		if err := publisher.Publish(t.Context(), period, reportOf(period)); err != nil {
			t.Fatal(err)
		}
		if sent := hook.next(t); sent.URL != "https://github.example/acme/reports/issues/1" || sent.Week != period.Key() {
			t.Errorf("payload = %+v", sent)
		}
	}
	if issues.count() != 1 || issues.updates != 1 || issues.created[0] != report.StandingTitle {
		t.Fatalf("issues = %v, updates = %d", issues.created, issues.updates)
	}
	if !strings.HasPrefix(issues.bodies[0], "<!-- peephole-report:2026-W51 -->\n# peephole weekly report 2026-W51\n") {
		t.Errorf("body = %.80q", issues.bodies[0])
	}
}

func TestInPlaceLeavesANewerWeekAlone(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	issues, hook := &fakeIssues{}, newHook(t)
	publisher := inPlacePublisher(database, "only", issues, hook.webhook())
	for _, period := range []report.Period{weekFiftyOne, weekFiftyOne.Previous()} {
		if err := publisher.Publish(t.Context(), period, reportOf(period)); err != nil {
			t.Fatal(err)
		}
		if sent := hook.next(t); sent.URL != "https://github.example/acme/reports/issues/1" {
			t.Errorf("payload = %+v", sent)
		}
	}
	if issues.count() != 1 || issues.updates != 0 || !strings.HasPrefix(issues.bodies[0], "<!-- peephole-report:2026-W51 -->") {
		t.Errorf("issues = %d, updates = %d, body = %.40q", issues.count(), issues.updates, issues.bodies[0])
	}
	if missing, err := publisher.Missing(t.Context(), weekFiftyOne.Previous()); err != nil || len(missing) != 0 {
		t.Errorf("missing = %v, %v", missing, err)
	}
}

func TestInPlaceACrashAfterCreatingTheIssueDoesNotCreateAnother(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	issues := &fakeIssues{}
	crashing := inPlacePublisher(database, "crashes", issues, nil)
	crashing.Claims = failingClaims{Store: database, failOn: ":done"}
	if err := crashing.Publish(t.Context(), weekFiftyOne, reportOf(weekFiftyOne)); err == nil {
		t.Fatal("the crash must be reported")
	}
	if err := inPlacePublisher(database, "recovers", issues, nil).Publish(t.Context(), weekFiftyOne, reportOf(weekFiftyOne)); err != nil {
		t.Fatal(err)
	}
	if issues.count() != 1 || issues.updates != 1 {
		t.Errorf("issues = %d, updates = %d", issues.count(), issues.updates)
	}
}

func TestInPlaceASummaryWaitsForTheIssueAndThenLinksIt(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	issues, hook := &fakeIssues{}, newHook(t)
	if err := inPlacePublisher(database, "issue", issues, nil).Publish(t.Context(), weekFiftyOne, reportOf(weekFiftyOne)); err != nil {
		t.Fatal(err)
	}
	if err := inPlacePublisher(database, "summary", issues, hook.webhook()).Publish(t.Context(), weekFiftyOne, reportOf(weekFiftyOne)); err != nil {
		t.Fatal(err)
	}
	if sent := hook.next(t); sent.URL != "https://github.example/acme/reports/issues/1" {
		t.Errorf("payload = %+v", sent)
	}
}

func TestInPlaceReplicasOnDifferentWeeksShareOneIssue(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	issues := &fakeIssues{pause: 20 * time.Millisecond}
	weeks := []report.Period{weekFiftyOne, weekFiftyOne.Previous(), weekFiftyOne.Previous().Previous()}
	var group sync.WaitGroup
	for index := range 8 {
		group.Go(func() {
			publisher := inPlacePublisher(database, "replica "+strconv.Itoa(index), issues, nil)
			for _, period := range weeks {
				if err := publisher.Publish(t.Context(), period, reportOf(period)); err != nil {
					t.Error(err)
				}
			}
		})
	}
	group.Wait()
	for _, period := range weeks {
		if err := inPlacePublisher(database, "after", issues, nil).Publish(t.Context(), period, reportOf(period)); err != nil {
			t.Fatal(err)
		}
	}
	if issues.count() != 1 || !strings.HasPrefix(issues.bodies[0], "<!-- peephole-report:2026-W51 -->") {
		t.Errorf("issues = %d, body = %.40q", issues.count(), issues.bodies)
	}
}

func TestInPlaceReplacesAMarkerItCannotTrust(t *testing.T) {
	t.Parallel()

	for _, planted := range []string{
		"<!-- peephole-report:2099-W01 -->",
		"<!-- peephole-report:2026-W52 -->",
		"<!-- peephole-report:2027-W51\nno end",
		"<!-- peephole-report:someday -->",
	} {
		t.Run(planted, func(t *testing.T) {
			t.Parallel()

			database := storetest.Open(t)
			issues := &fakeIssues{created: []string{report.StandingTitle}, bodies: []string{planted}}
			if err := inPlacePublisher(database, "only", issues, nil).Publish(t.Context(), weekFiftyOne, reportOf(weekFiftyOne)); err != nil {
				t.Fatal(err)
			}
			if issues.count() != 1 || issues.updates != 1 || !strings.HasPrefix(issues.bodies[0], "<!-- peephole-report:2026-W51 -->") {
				t.Errorf("issues = %d, updates = %d, body = %.40q", issues.count(), issues.updates, issues.bodies[0])
			}
		})
	}
}

func TestAFailedAttemptIsLoggedWithoutTheQueryOrToken(t *testing.T) {
	t.Parallel()

	secret := "s3cr3t-query-token"
	closed := httptest.NewTLSServer(http.NotFoundHandler())
	closed.Close()
	var output bytes.Buffer
	publisher := newPublisher(storetest.Open(t), "me", nil, &report.Webhook{URL: closed.URL + "/hook?auth=" + secret, Client: closed.Client()})
	publisher.Logger = slog.New(slog.NewTextHandler(&output, nil))
	if err := publisher.Publish(t.Context(), weekFiftyOne, (&buildCounter{}).build); err == nil {
		t.Fatal("nothing listens there")
	}
	logged := output.String()
	for _, want := range []string{"report attempt failed", "week=2026-W51", "target=webhook", "attempt=1", "could not be reached", "connection refused"} {
		if !strings.Contains(logged, want) {
			t.Errorf("the log lacks %q: %s", want, logged)
		}
	}
	if strings.Contains(logged, secret) || strings.Contains(logged, "auth=") {
		t.Errorf("the log leaks the query: %s", logged)
	}
}
