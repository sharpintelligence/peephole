package runnerapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/metrics"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/runnerapi"
	"github.com/sharpintelligence/peephole/internal/store"
	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

type fakeGitHub struct {
	mutex sync.Mutex
	pull  github.PullRequest
	err   error
	hook  func()
}

func (f *fakeGitHub) PullRequest(context.Context, string, int) (github.PullRequest, error) {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	if f.hook != nil {
		f.hook()
	}
	return f.pull, f.err
}

type fixture struct {
	database *store.Store
	pool     *pgxpool.Pool
	gitHub   *fakeGitHub
	server   *httptest.Server
	logs     *bytes.Buffer
	token    string
	tokenID  int64
}

func newFixture(t *testing.T, pulls ...int) *fixture {
	t.Helper()
	database, databaseURL := storetest.OpenWithURL(t)
	f := &fixture{
		database: database, pool: storetest.Pool(t, databaseURL), logs: &bytes.Buffer{},
		gitHub: &fakeGitHub{pull: github.PullRequest{HeadSHA: storetest.Head, BaseBranch: "main", Open: true}},
	}
	for _, number := range pulls {
		storetest.Offer(t, database, storetest.Snapshot(number))
	}
	f.server = httptest.NewServer(runnerapi.New(runnerapi.Options{
		Store: database, GitHub: f.gitHub, Limits: store.ClaimLimits{Lifetime: 45 * time.Minute, MaxAttempts: 3, PerRunner: 2},
		VerdictLifetime: time.Hour, Logger: slog.New(slog.NewTextHandler(f.logs, nil)), Metrics: &metrics.Registry{}, Now: time.Now,
	}))
	t.Cleanup(f.server.Close)
	f.tokenID, f.token = f.newToken(t, "first")
	return f
}

func (f *fixture) newToken(t *testing.T, name string) (int64, string) {
	t.Helper()
	token, secret, err := f.database.CreateRunnerToken(t.Context(), name)
	if err != nil {
		t.Fatal(err)
	}
	return token.ID, secret
}

func (f *fixture) execute(t *testing.T, statement string) {
	t.Helper()
	if _, err := f.pool.Exec(t.Context(), statement); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) count(t *testing.T, query string) int {
	t.Helper()
	var count int
	if err := f.pool.QueryRow(t.Context(), query).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

type response struct {
	status int
	code   review.RefusalCode
	header http.Header
	body   []byte
}

func (f *fixture) call(t *testing.T, method, path, token string, body []byte) response {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), method, f.server.URL+"/runner/v1/"+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	answer, err := f.server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = answer.Body.Close() }()
	content, err := io.ReadAll(answer.Body)
	if err != nil {
		t.Fatal(err)
	}
	result := response{status: answer.StatusCode, header: answer.Header, body: content}
	var problem runnerapi.Problem
	if json.Unmarshal(content, &problem) == nil && problem.Error != nil {
		result.code = problem.Error.Code
	}
	return result
}

func (f *fixture) offers(t *testing.T, token string) []review.Offer {
	t.Helper()
	answer := f.call(t, http.MethodGet, "reviews", token, nil)
	var list runnerapi.OfferList
	if err := json.Unmarshal(answer.body, &list); err != nil || answer.status != http.StatusOK || list.Reviews == nil {
		t.Fatalf("list: %d %s %v", answer.status, answer.body, err)
	}
	return list.Reviews
}

func (f *fixture) claim(t *testing.T, id int64) review.Assignment {
	t.Helper()
	answer := f.call(t, http.MethodPost, fmt.Sprintf("reviews/%d/claim", id), f.token, nil)
	var assignment review.Assignment
	if err := json.Unmarshal(answer.body, &assignment); err != nil || answer.status != http.StatusOK {
		t.Fatalf("claim: %d %s %v", answer.status, answer.body, err)
	}
	return assignment
}

func (f *fixture) submit(t *testing.T, id int64, token string, document any) response {
	t.Helper()
	encoded, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	return f.call(t, http.MethodPost, fmt.Sprintf("reviews/%d/verdict", id), token, encoded)
}

func (f *fixture) wantRefused(t *testing.T, got response, status int, code review.RefusalCode) {
	t.Helper()
	if got.status != status || got.code != code {
		t.Errorf("answer = %d %s, want %d %s", got.status, got.body, status, code)
	}
	if recorded := f.count(t, `SELECT count(*) FROM verdicts`); recorded != 0 {
		t.Errorf("%d verdicts were recorded", recorded)
	}
	verdict, err := f.database.Verdict(t.Context(), storetest.Snapshot(7).Subject)
	if err != nil || verdict != nil {
		t.Errorf("verdict = %+v, %v", verdict, err)
	}
}

func TestReviewFromClaimToVerdict(t *testing.T) {
	t.Parallel()

	f := newFixture(t, 7)
	offers := f.offers(t, f.token)
	if len(offers) != 1 || offers[0].Subject != storetest.Snapshot(7).Subject || offers[0].Attempts != 0 {
		t.Fatalf("offers = %+v", offers)
	}
	assignment := f.claim(t, offers[0].ID)
	if left := time.Until(assignment.ExpiresAt); left < 44*time.Minute || left > 46*time.Minute {
		t.Errorf("the claim lasts %s", left)
	}
	if assignment.Subject != offers[0].Subject || assignment.Bundle.Facts.Title == "" || len(assignment.Bundle.Material.Diff) != 1 || len(assignment.Bundle.Questions) != 4 {
		t.Errorf("assignment = %+v", assignment)
	}
	if remaining := f.offers(t, f.token); len(remaining) != 0 {
		t.Errorf("a claimed review is still offered: %+v", remaining)
	}
	answer := f.submit(t, assignment.ReviewID, assignment.VerdictToken, storetest.Report())
	var receipt review.Receipt
	if err := json.Unmarshal(answer.body, &receipt); err != nil || answer.status != http.StatusCreated || receipt.Recommendation != review.Approve {
		t.Fatalf("submit: %d %s %v", answer.status, answer.body, err)
	}
	verdict, err := f.database.Verdict(t.Context(), assignment.Subject)
	if err != nil || verdict == nil || verdict.Subject != assignment.Subject || verdict.Recommendation != review.Approve || verdict.Runner != "first" ||
		verdict.Model != "test-model" || verdict.Questions != review.QuestionsVersion || !verdict.ExpiresAt.Equal(receipt.ExpiresAt) || len(verdict.Report.Answers) != 4 {
		t.Errorf("verdict = %+v, %v", verdict, err)
	}
	for _, secret := range []string{f.token, assignment.VerdictToken} {
		if strings.Contains(f.logs.String(), secret) {
			t.Error("the log holds a token")
		}
		if f.count(t, `SELECT (SELECT count(*) FROM api_tokens t WHERE t::text LIKE '%`+secret+`%') + (SELECT count(*) FROM review_claims c WHERE c::text LIKE '%`+secret+`%')`) != 0 {
			t.Error("the database holds a token in the clear")
		}
	}
}

func TestTheReceiptSaysHowManyPartsAreLeft(t *testing.T) {
	t.Parallel()

	f := newFixture(t, 7)
	storetest.LongNotes(t, f.pool, "1.2.5", "1.2.4")
	for left := 1; left >= 0; left-- {
		assignment := f.claim(t, f.offers(t, f.token)[0].ID)
		document := storetest.Report()
		answers, _ := document["answers"].(map[string]any)
		maps.DeleteFunc(answers, func(question string, _ any) bool {
			return !slices.Contains(assignment.Bundle.Asked(), review.Question(question))
		})
		answer := f.submit(t, assignment.ReviewID, assignment.VerdictToken, document)
		var receipt review.Receipt
		if err := json.Unmarshal(answer.body, &receipt); err != nil || answer.status != http.StatusCreated || receipt.PartsLeft != left || receipt.ExpiresAt.IsZero() {
			t.Fatalf("submit: %d %s %v, want %d parts left", answer.status, answer.body, err, left)
		}
		verdict, err := f.database.Verdict(t.Context(), assignment.Subject)
		if err != nil || (verdict != nil) != (left == 0) {
			t.Errorf("%d parts left: verdict = %+v, %v", left, verdict, err)
		}
	}
}

func TestReplayedVerdictIsRefused(t *testing.T) {
	t.Parallel()

	f := newFixture(t, 7)
	assignment := f.claim(t, f.offers(t, f.token)[0].ID)
	held := storetest.Report()
	held["recommendation"] = "hold"
	if first := f.submit(t, assignment.ReviewID, assignment.VerdictToken, held); first.status != http.StatusCreated {
		t.Fatalf("submit: %d %s", first.status, first.body)
	}
	again := f.submit(t, assignment.ReviewID, assignment.VerdictToken, storetest.Report())
	if again.status != http.StatusConflict || again.code != review.TokenUsed {
		t.Errorf("replay: %d %s", again.status, again.body)
	}
	verdict, err := f.database.Verdict(t.Context(), assignment.Subject)
	if err != nil || verdict.Recommendation != review.Hold || f.count(t, `SELECT count(*) FROM verdicts`) != 1 {
		t.Errorf("the replay changed the verdict to %+v, %v", verdict, err)
	}
}

func TestExpiredVerdictIsRefused(t *testing.T) {
	t.Parallel()

	f := newFixture(t, 7)
	assignment := f.claim(t, f.offers(t, f.token)[0].ID)
	f.execute(t, `UPDATE review_claims SET expires_at = clock_timestamp()`)
	f.wantRefused(t, f.submit(t, assignment.ReviewID, assignment.VerdictToken, storetest.Report()), http.StatusForbidden, review.TokenExpired)
}

func TestVerdictThatExpiresWhileItIsCheckedIsRefused(t *testing.T) {
	t.Parallel()

	f := newFixture(t, 7)
	assignment := f.claim(t, f.offers(t, f.token)[0].ID)
	f.gitHub.hook = func() { f.execute(t, `UPDATE review_claims SET expires_at = clock_timestamp()`) }
	f.wantRefused(t, f.submit(t, assignment.ReviewID, assignment.VerdictToken, storetest.Report()), http.StatusForbidden, review.TokenExpired)
}

func TestVerdictForAnotherCommitIsRefused(t *testing.T) {
	t.Parallel()

	f := newFixture(t, 7)
	assignment := f.claim(t, f.offers(t, f.token)[0].ID)
	document := storetest.Report()
	document["head_sha"] = strings.Repeat("2", 40)
	f.wantRefused(t, f.submit(t, assignment.ReviewID, assignment.VerdictToken, document), http.StatusConflict, review.WrongCommit)
}

func TestVerdictForAnotherReviewIsRefused(t *testing.T) {
	t.Parallel()

	f := newFixture(t, 7, 8)
	offers := f.offers(t, f.token)
	first, second := f.claim(t, offers[0].ID), f.claim(t, offers[1].ID)
	f.wantRefused(t, f.submit(t, first.ReviewID, second.VerdictToken, storetest.Report()), http.StatusForbidden, review.WrongReview)
}

func TestVerdictAfterTheHeadMovedIsRefused(t *testing.T) {
	t.Parallel()

	for name, move := range map[string]func(*github.PullRequest){
		"push":     func(p *github.PullRequest) { p.HeadSHA = strings.Repeat("2", 40) },
		"new base": func(p *github.PullRequest) { p.BaseBranch = "release" },
		"closed":   func(p *github.PullRequest) { p.Open = false },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newFixture(t, 7)
			assignment := f.claim(t, f.offers(t, f.token)[0].ID)
			move(&f.gitHub.pull)
			f.wantRefused(t, f.submit(t, assignment.ReviewID, assignment.VerdictToken, storetest.Report()), http.StatusConflict, review.HeadMoved)
			f.gitHub.pull = github.PullRequest{HeadSHA: storetest.Head, BaseBranch: "main", Open: true}
			f.wantRefused(t, f.submit(t, assignment.ReviewID, assignment.VerdictToken, storetest.Report()), http.StatusConflict, review.ReviewVoid)
		})
	}
}

func TestVerdictIsRefusedWhenTheHeadIsUnknown(t *testing.T) {
	t.Parallel()

	f := newFixture(t, 7)
	assignment := f.claim(t, f.offers(t, f.token)[0].ID)
	f.gitHub.err = errors.New("down")
	for range 12 {
		f.wantRefused(t, f.submit(t, assignment.ReviewID, assignment.VerdictToken, storetest.Report()), http.StatusServiceUnavailable, review.HeadUnknown)
	}
	f.gitHub.err = nil
	if retried := f.submit(t, assignment.ReviewID, assignment.VerdictToken, storetest.Report()); retried.status != http.StatusCreated {
		t.Errorf("retry: %d %s", retried.status, retried.body)
	}
}

func TestMalformedVerdictIsRefused(t *testing.T) {
	t.Parallel()

	f := newFixture(t, 7)
	assignment := f.claim(t, f.offers(t, f.token)[0].ID)
	document := storetest.Report()
	document["approved"] = true
	f.wantRefused(t, f.submit(t, assignment.ReviewID, assignment.VerdictToken, document), http.StatusUnprocessableEntity, review.Malformed)
}

func TestOversizedVerdictIsRefused(t *testing.T) {
	t.Parallel()

	f := newFixture(t, 7)
	assignment := f.claim(t, f.offers(t, f.token)[0].ID)
	document := storetest.Report()
	document["summary"] = strings.Repeat("x", review.MaxReportBytes)
	f.wantRefused(t, f.submit(t, assignment.ReviewID, assignment.VerdictToken, document), http.StatusRequestEntityTooLarge, review.TooLarge)
}

func TestUnsourcedVerdictIsRefused(t *testing.T) {
	t.Parallel()

	f := newFixture(t, 7)
	assignment := f.claim(t, f.offers(t, f.token)[0].ID)
	document := storetest.Report()
	document["answers"].(map[string]any)["migrations"] = map[string]any{"answer": "no", "claims": []any{map[string]any{"text": "Trust me.", "sources": []string{}}}}
	f.wantRefused(t, f.submit(t, assignment.ReviewID, assignment.VerdictToken, document), http.StatusUnprocessableEntity, review.UnsupportedMerge)
}

func TestForgedTokensAreRefused(t *testing.T) {
	t.Parallel()

	f := newFixture(t, 7)
	id := f.offers(t, f.token)[0].ID
	assignment := f.claim(t, id)
	f.wantRefused(t, f.submit(t, id, "peephole_verdict_GUESS", storetest.Report()), http.StatusUnauthorized, review.Unauthorized)
	f.wantRefused(t, f.submit(t, id, f.token, storetest.Report()), http.StatusUnauthorized, review.Unauthorized)
	f.wantRefused(t, f.submit(t, id, "", storetest.Report()), http.StatusUnauthorized, review.Unauthorized)
	f.wantRefused(t, f.call(t, http.MethodGet, "reviews", assignment.VerdictToken, nil), http.StatusUnauthorized, review.Unauthorized)
	f.wantRefused(t, f.call(t, http.MethodGet, "reviews", "peephole_runner_GUESS", nil), http.StatusUnauthorized, review.Unauthorized)
}

func TestRevokedRunnerStopsAtOnce(t *testing.T) {
	t.Parallel()

	f := newFixture(t, 7, 8)
	offers := f.offers(t, f.token)
	assignment, delivered := f.claim(t, offers[0].ID), f.claim(t, offers[1].ID)
	if answer := f.submit(t, delivered.ReviewID, delivered.VerdictToken, storetest.Report()); answer.status != http.StatusCreated {
		t.Fatalf("submit: %d %s", answer.status, answer.body)
	}
	if err := f.database.RevokeToken(t.Context(), f.tokenID); err != nil {
		t.Fatal(err)
	}
	for name, answer := range map[string]response{
		"list":   f.call(t, http.MethodGet, "reviews", f.token, nil),
		"claim":  f.call(t, http.MethodPost, fmt.Sprintf("reviews/%d/claim", offers[1].ID), f.token, nil),
		"submit": f.submit(t, assignment.ReviewID, assignment.VerdictToken, storetest.Report()),
	} {
		if answer.status != http.StatusUnauthorized || answer.code != review.Unauthorized {
			t.Errorf("%s: %d %s", name, answer.status, answer.body)
		}
	}
	if verdict, err := f.database.Verdict(t.Context(), delivered.Subject); err != nil || verdict != nil {
		t.Errorf("the verdict of a revoked runner still counts: %+v, %v", verdict, err)
	}
	if _, err := f.database.Claim(t.Context(), f.tokenID, offers[0].ID, store.ClaimLimits{Lifetime: time.Minute, MaxAttempts: 9, PerRunner: 9}); err == nil {
		t.Error("a runner revoked after it authenticated could claim")
	}
}

func TestParallelClaimsNeverShareAReview(t *testing.T) {
	t.Parallel()

	f := newFixture(t, 7, 8)
	offers := f.offers(t, f.token)
	const runners = 6
	var mutex sync.Mutex
	won := map[int64]int{}
	var group sync.WaitGroup
	for index := range runners {
		_, token := f.newToken(t, fmt.Sprintf("parallel-%d", index))
		for _, offer := range offers {
			group.Go(func() {
				answer := f.call(t, http.MethodPost, fmt.Sprintf("reviews/%d/claim", offer.ID), token, nil)
				mutex.Lock()
				defer mutex.Unlock()
				switch {
				case answer.status == http.StatusOK:
					won[offer.ID]++
				case answer.code != review.ReviewTaken:
					t.Errorf("claim: %d %s", answer.status, answer.body)
				}
			})
		}
	}
	group.Wait()
	for _, offer := range offers {
		if won[offer.ID] != 1 {
			t.Errorf("review %d went to %d runners", offer.ID, won[offer.ID])
		}
	}
}

func TestParallelSubmissionsRecordOneVerdict(t *testing.T) {
	t.Parallel()

	f := newFixture(t, 7)
	assignment := f.claim(t, f.offers(t, f.token)[0].ID)
	var group sync.WaitGroup
	for range 6 {
		group.Go(func() { f.submit(t, assignment.ReviewID, assignment.VerdictToken, storetest.Report()) })
	}
	group.Wait()
	if recorded := f.count(t, `SELECT count(*) FROM verdicts`); recorded != 1 {
		t.Errorf("%d verdicts were recorded", recorded)
	}
}

func TestExpiredClaimIsOfferedAgainUntilAttemptsRunOut(t *testing.T) {
	t.Parallel()

	f := newFixture(t, 7)
	for attempt := range 3 {
		offers := f.offers(t, f.token)
		if len(offers) != 1 || offers[0].Attempts != attempt {
			t.Fatalf("attempt %d: offers = %+v", attempt, offers)
		}
		f.claim(t, offers[0].ID)
		f.execute(t, `UPDATE review_claims SET expires_at = clock_timestamp()`)
	}
	if offers := f.offers(t, f.token); len(offers) != 0 {
		t.Errorf("offered after the last attempt: %+v", offers)
	}
	if answer := f.call(t, http.MethodPost, "reviews/1/claim", f.token, nil); answer.code != review.ReviewTaken {
		t.Errorf("claim: %d %s", answer.status, answer.body)
	}
	f.execute(t, `UPDATE reviews SET last_claimed_at = last_claimed_at - interval '25 hours'`)
	if offers := f.offers(t, f.token); len(offers) != 1 {
		t.Fatalf("not offered a day later: %+v", offers)
	}
	f.claim(t, 1)
	if attempts := f.count(t, `SELECT attempts FROM reviews`); attempts != 1 {
		t.Errorf("attempts = %d, want a new count", attempts)
	}
}

func TestOneRunnerCannotHoldEverything(t *testing.T) {
	t.Parallel()

	f := newFixture(t, 7, 8, 9)
	offers := f.offers(t, f.token)
	f.claim(t, offers[0].ID)
	f.claim(t, offers[1].ID)
	if answer := f.call(t, http.MethodPost, fmt.Sprintf("reviews/%d/claim", offers[2].ID), f.token, nil); answer.status != http.StatusConflict || answer.code != review.TooManyClaims {
		t.Errorf("third claim: %d %s", answer.status, answer.body)
	}
}

func TestUnknownReviews(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	for _, path := range []string{"reviews/99/claim", "reviews/x/claim", "reviews/-1/claim", "reviews/x/verdict"} {
		if answer := f.call(t, http.MethodPost, path, f.token, nil); answer.status != http.StatusNotFound || answer.code != review.ReviewUnknown {
			t.Errorf("%s: %d %s", path, answer.status, answer.body)
		}
	}
}

func TestWrongTokensAreSlowedDown(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	for range 10 {
		if answer := f.call(t, http.MethodGet, "reviews", "wrong", nil); answer.status != http.StatusUnauthorized {
			t.Fatalf("answer = %d", answer.status)
		}
	}
	answer := f.call(t, http.MethodGet, "reviews", "wrong", nil)
	if answer.status != http.StatusTooManyRequests || answer.code != review.TooManyFailures || answer.header.Get("Retry-After") == "" {
		t.Errorf("answer = %d %s", answer.status, answer.body)
	}
}

func TestOneTokenCannotTakeEveryPlace(t *testing.T) {
	t.Parallel()

	f := newFixture(t, 7)
	held := f.claim(t, f.offers(t, f.token)[0].ID)
	_, other := f.newToken(t, "other")
	blocking := &blockingStore{Store: f.database, arrived: make(chan struct{}), release: make(chan struct{})}
	handler := runnerapi.New(runnerapi.Options{
		Store: blocking, GitHub: f.gitHub, Logger: slog.New(slog.DiscardHandler), Metrics: &metrics.Registry{}, Now: time.Now,
	})
	request := func(ctx context.Context, token string) *httptest.ResponseRecorder {
		recorder := httptest.NewRecorder()
		incoming := httptest.NewRequestWithContext(ctx, http.MethodGet, "/runner/v1/reviews", nil)
		incoming.Header.Set("Authorization", "Bearer "+token)
		handler.ServeHTTP(recorder, incoming)
		return recorder
	}
	var group sync.WaitGroup
	occupy := func(token string) {
		for range 4 {
			group.Go(func() { request(t.Context(), token) })
			<-blocking.arrived
		}
	}
	occupy(f.token)
	if recorder := request(t.Context(), f.token); recorder.Code != http.StatusServiceUnavailable || recorder.Header().Get("Retry-After") == "" {
		t.Errorf("answer = %d %s", recorder.Code, recorder.Body.String())
	}
	occupy(other)
	for index := range 2 {
		_, token := f.newToken(t, fmt.Sprintf("more-%d", index))
		occupy(token)
	}
	_, waiting := f.newToken(t, "waiting")
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	if recorder := request(ctx, waiting); recorder.Code != http.StatusServiceUnavailable {
		t.Errorf("answer = %d %s", recorder.Code, recorder.Body.String())
	}
	delivery, stop := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer stop()
	verdict := httptest.NewRequestWithContext(delivery, http.MethodPost, fmt.Sprintf("/runner/v1/reviews/%d/verdict", held.ReviewID), strings.NewReader("{}"))
	verdict.Header.Set("Authorization", "Bearer "+held.VerdictToken)
	recorder := httptest.NewRecorder()
	if handler.ServeHTTP(recorder, verdict); recorder.Code != http.StatusServiceUnavailable || f.count(t, `SELECT submissions FROM review_claims`) != 0 {
		t.Errorf("answer = %d %s, and the try was counted", recorder.Code, recorder.Body.String())
	}
	close(blocking.release)
	group.Wait()
}

type blockingStore struct {
	*store.Store
	arrived chan struct{}
	release chan struct{}
}

func (b *blockingStore) Offers(context.Context, store.ClaimLimits) ([]review.Offer, error) {
	b.arrived <- struct{}{}
	<-b.release
	return nil, nil
}

func TestDatabaseFailureIsAnInternalError(t *testing.T) {
	t.Parallel()

	for _, table := range []string{"verdicts", "review_claims", "heads", "api_tokens"} {
		t.Run(table, func(t *testing.T) {
			t.Parallel()

			f := newFixture(t, 7, 8)
			offers := f.offers(t, f.token)
			assignment := f.claim(t, offers[0].ID)
			f.execute(t, `ALTER TABLE `+table+` RENAME TO gone`)
			internal := 0
			for _, answer := range []response{
				f.call(t, http.MethodGet, "reviews", f.token, nil),
				f.call(t, http.MethodPost, fmt.Sprintf("reviews/%d/claim", offers[1].ID), f.token, nil),
				f.submit(t, assignment.ReviewID, assignment.VerdictToken, storetest.Report()),
			} {
				if answer.code == review.Internal && answer.status == http.StatusInternalServerError && !strings.Contains(string(answer.body), table) {
					internal++
				}
			}
			if internal == 0 {
				t.Error("no request failed")
			}
		})
	}
}

func TestBrokenBodyIsRefused(t *testing.T) {
	t.Parallel()

	f := newFixture(t, 7)
	assignment := f.claim(t, f.offers(t, f.token)[0].ID)
	handler := runnerapi.New(runnerapi.Options{Store: f.database, GitHub: f.gitHub, Logger: slog.New(slog.DiscardHandler), Metrics: &metrics.Registry{}, Now: time.Now})
	incoming := httptest.NewRequestWithContext(t.Context(), http.MethodPost, fmt.Sprintf("/runner/v1/reviews/%d/verdict", assignment.ReviewID), io.MultiReader(strings.NewReader("{"), brokenReader{}))
	incoming.Header.Set("Authorization", "Bearer "+assignment.VerdictToken)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, incoming)
	if recorder.Code != http.StatusUnprocessableEntity {
		t.Errorf("answer = %d %s", recorder.Code, recorder.Body.String())
	}
}

type brokenReader struct{}

func (brokenReader) Read([]byte) (int, error) { return 0, errors.New("connection reset") }
