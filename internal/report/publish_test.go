package report_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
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
	finds    int
	failNext error
	hidden   bool
}

func (f *fakeIssues) CreateIssue(_ context.Context, _, title, body string) (github.Issue, error) {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	if f.failNext != nil {
		err := f.failNext
		f.failNext = nil
		return github.Issue{}, err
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
			return github.Issue{Number: index + 1, URL: "https://github.example/found"}, true, nil
		}
	}
	return github.Issue{}, false, nil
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
}

func newHook(t *testing.T) *hook {
	t.Helper()
	h := &hook{payloads: make(chan []byte, 100)}
	h.status.Store(http.StatusOK)
	h.server = httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, _ := io.ReadAll(request.Body)
		h.received.Add(1)
		h.payloads <- body
		writer.WriteHeader(int(h.status.Load()))
	}))
	t.Cleanup(h.server.Close)
	return h
}

func (h *hook) webhook(t *testing.T) *report.Webhook {
	t.Helper()
	return &report.Webhook{URL: h.server.URL, Client: h.server.Client()}
}

func quietReport() report.Report {
	return report.Report{
		Period: weekFiftyOne, GeneratedAt: publishedAt, Repositories: []string{shop},
		Health: []report.RepositoryHealth{{Repository: shop, LastSuccessAt: ptr(publishedAt)}},
	}
}

type buildCounter struct{ calls atomic.Int32 }

func (b *buildCounter) build(context.Context) (report.Report, error) {
	b.calls.Add(1)
	return quietReport(), nil
}

func newPublisher(claims report.Claims, owner string, issues report.Issues, webhook *report.Webhook) *report.Publisher {
	return &report.Publisher{
		Claims: claims, Issues: issues, IssueRepository: issueRepository, Webhook: webhook, Owner: owner,
		Logger: slog.New(slog.DiscardHandler),
	}
}

func TestPublishingTwiceSendsOneIssueAndOneSummary(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	issues, hook, counter := &fakeIssues{}, newHook(t), &buildCounter{}
	publisher := newPublisher(database, "first", issues, hook.webhook(t))
	for range 3 {
		if err := publisher.Publish(t.Context(), weekFiftyOne, counter.build); err != nil {
			t.Fatal(err)
		}
	}
	if issues.count() != 1 || hook.received.Load() != 1 || counter.calls.Load() != 1 {
		t.Errorf("issues = %d, webhooks = %d, builds = %d", issues.count(), hook.received.Load(), counter.calls.Load())
	}
	var payload struct {
		Text, Week, URL string
		Healthy         bool
	}
	if err := json.Unmarshal(<-hook.payloads, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Week != "2026-W51" || !payload.Healthy || payload.URL != "https://github.example/acme/reports/issues/1" || !strings.Contains(payload.Text, payload.URL) {
		t.Errorf("payload = %+v", payload)
	}
}

func TestPublishingAfterARestartSendsNothingAgain(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	issues, hook, counter := &fakeIssues{}, newHook(t), &buildCounter{}
	if err := newPublisher(database, "before the restart", issues, hook.webhook(t)).Publish(t.Context(), weekFiftyOne, counter.build); err != nil {
		t.Fatal(err)
	}
	if err := newPublisher(database, "after the restart", issues, hook.webhook(t)).Publish(t.Context(), weekFiftyOne, counter.build); err != nil {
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
			publisher := newPublisher(database, "replica "+strconv.Itoa(index), issues, hook.webhook(t))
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

func TestAFailedOutputIsTriedAgainAndTheOtherIsNotBlocked(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	issues, hook, counter := &fakeIssues{failNext: errors.New("forbidden")}, newHook(t), &buildCounter{}
	publisher := newPublisher(database, "only", issues, hook.webhook(t))
	if err := publisher.Publish(t.Context(), weekFiftyOne, counter.build); err == nil || !strings.Contains(err.Error(), "issue: ") {
		t.Fatalf("error = %v", err)
	}
	if hook.received.Load() != 1 {
		t.Error("a failing issue must not stop the webhook")
	}
	if err := publisher.Publish(t.Context(), weekFiftyOne, counter.build); err != nil {
		t.Fatal(err)
	}
	if issues.count() != 1 || hook.received.Load() != 1 {
		t.Errorf("issues = %d, webhooks = %d", issues.count(), hook.received.Load())
	}

	hook.status.Store(http.StatusInternalServerError)
	other := weekFiftyOne.Previous()
	builder := func(context.Context) (report.Report, error) {
		made := quietReport()
		made.Period = other
		return made, nil
	}
	if err := publisher.Publish(t.Context(), other, builder); err == nil || !strings.Contains(err.Error(), "webhook: ") {
		t.Fatalf("error = %v", err)
	}
	hook.status.Store(http.StatusOK)
	if err := publisher.Publish(t.Context(), other, builder); err != nil || hook.received.Load() != 3 {
		t.Errorf("retry: %v, %d webhooks", err, hook.received.Load())
	}
}

func TestSomeoneElseHoldingTheLockMeansNothingIsSent(t *testing.T) {
	t.Parallel()

	database := storetest.Open(t)
	name := "report:2026-W51:issue:" + issueRepository + ":lock"
	if _, held, err := database.Acquire(t.Context(), name, "another replica", time.Hour); err != nil || !held {
		t.Fatalf("setup: %v %v", err, held)
	}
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
	for _, failOn := range []string{":done", ":started", ":lock"} {
		publisher := newPublisher(failingClaims{Store: database, failOn: failOn}, "me", &fakeIssues{}, nil)
		if err := publisher.Publish(t.Context(), weekFiftyOne.Previous(), func(context.Context) (report.Report, error) { return quietReport(), nil }); err == nil {
			t.Errorf("a database that fails on %s must be an error", failOn)
		}
	}
	searching := &fakeIssues{hidden: true}
	if _, _, err := database.Acquire(t.Context(), "report:2026-W50:issue:"+issueRepository+":started", "crashed", time.Hour); err != nil {
		t.Fatal(err)
	}
	previous := weekFiftyOne.Previous()
	if err := newPublisher(database, "me", searching, nil).Publish(t.Context(), previous, func(context.Context) (report.Report, error) {
		made := quietReport()
		made.Period = previous
		return made, nil
	}); err == nil {
		t.Error("a search that fails must be an error")
	}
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
	if err := webhook.Send(t.Context(), quietReport(), ""); err != nil {
		t.Fatal(err)
	}
	if header.Get("Authorization") != "Bearer s3cret" || header.Get("Content-Type") != "application/json" {
		t.Errorf("headers = %v", header)
	}
	withoutToken := &report.Webhook{URL: server.URL, Client: server.Client()}
	if err := withoutToken.Send(t.Context(), quietReport(), ""); err != nil || header.Get("Authorization") != "" {
		t.Errorf("without a token file: %v, %q", err, header.Get("Authorization"))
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
	} {
		err := test.webhook.Send(t.Context(), quietReport(), "")
		if err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: %v", test.name, err)
		}
	}
	if elsewhere.Load() != 0 {
		t.Error("a redirect was followed with the token")
	}
	defaultClient := &report.Webhook{URL: "https://127.0.0.1:1"}
	if err := defaultClient.Send(t.Context(), quietReport(), ""); err == nil {
		t.Error("nothing listens there")
	}
}
