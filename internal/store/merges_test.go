package store_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/merger"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/store"
	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

const baseCommit = "2222222222222222222222222222222222222222"

// approvals makes requests for pull requests of acme/shop.
type approvals struct {
	database *store.Store
	pool     *pgxpool.Pool
	lease    store.Lease
}

func newApprovals(t *testing.T) approvals {
	t.Helper()
	database, databaseURL := storetest.OpenWithURL(t)
	return approvals{database, storetest.Pool(t, databaseURL), storetest.Lease(t, database)}
}

func (a approvals) approve(t *testing.T, number int, change func(*policy.Decision, *facts.Snapshot)) (int64, merger.Request) {
	t.Helper()
	snapshot := storetest.Snapshot(number)
	snapshot.Rollback = &facts.RollbackReport{Result: facts.Reversible}
	expires := time.Now().Add(time.Minute)
	approved := policy.Decision{Subject: snapshot.Subject, Outcome: policy.Merge, CodeOutcome: policy.Merge, PolicyVersion: "sha256:p", DecidedAt: time.Now(), ExpiresAt: &expires, SearchedBase: baseCommit}
	if change != nil {
		change(&approved, &snapshot)
	}
	id, _, err := a.database.Record(t.Context(), a.lease, approved, snapshot, build)
	if err != nil {
		t.Fatal(err)
	}
	return id, merger.Request{
		Repository: repository, Number: number, HeadSHA: snapshot.Subject.HeadSHA, BaseSHA: baseCommit, Reason: "reviewed", PolicyVersion: "sha256:p", EvidenceURL: "https://github.example/7#issuecomment-1",
	}
}

func (a approvals) authorise(t *testing.T, decisionID int64, request merger.Request) (int64, error) {
	t.Helper()
	return a.database.AuthoriseMerge(t.Context(), a.lease, decisionID, "main", request, storetest.Snapshot(request.Number).Updates)
}

func (a approvals) mustAuthorise(t *testing.T, decisionID int64, request merger.Request) int64 {
	t.Helper()
	id, err := a.authorise(t, decisionID, request)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func (a approvals) last(t *testing.T, number int) store.MergeRequest {
	t.Helper()
	found, known, err := a.database.LastMergeRequest(t.Context(), storetest.Snapshot(number).Subject)
	if err != nil || !known {
		t.Fatalf("no request: %t, %v", known, err)
	}
	return found
}

func TestARequestIsBoundToItsApproval(t *testing.T) {
	t.Parallel()

	past := time.Now().Add(-time.Second)
	for name, test := range map[string]struct {
		decision func(*policy.Decision, *facts.Snapshot)
		request  func(*merger.Request)
		later    bool
		approved bool
	}{
		"as approved":                    {approved: true},
		"a migration although it is not": {request: func(r *merger.Request) { r.Migration = true }, approved: true},
		"another head":                   {request: func(r *merger.Request) { r.HeadSHA = baseCommit }},
		"another base":                   {request: func(r *merger.Request) { r.BaseSHA = storetest.Head }},
		"another policy":                 {request: func(r *merger.Request) { r.PolicyVersion = "sha256:q" }},
		"a hold":                         {decision: func(d *policy.Decision, _ *facts.Snapshot) { d.Outcome = policy.Hold }},
		"expired":                        {decision: func(d *policy.Decision, _ *facts.Snapshot) { d.ExpiresAt = &past }},
		"without an end":                 {decision: func(d *policy.Decision, _ *facts.Snapshot) { d.ExpiresAt = nil }},
		"base never searched":            {decision: func(d *policy.Decision, _ *facts.Snapshot) { d.SearchedBase = "" }},
		"not the latest decision":        {later: true},
		"no rollback report":             {decision: func(_ *policy.Decision, s *facts.Snapshot) { s.Rollback = nil }},
		"rollback unknown":               {decision: func(_ *policy.Decision, s *facts.Snapshot) { s.Rollback.Result = facts.Undetermined }},
		"rollback with a reason":         {decision: func(_ *policy.Decision, s *facts.Snapshot) { s.Rollback.Reasons = []facts.RollbackReason{{Code: "x"}} }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			a := newApprovals(t)
			id, request := a.approve(t, 7, test.decision)
			if test.request != nil {
				test.request(&request)
			}
			if test.later {
				a.approve(t, 7, func(d *policy.Decision, _ *facts.Snapshot) { d.Outcome, d.ExpiresAt = policy.Hold, nil })
			}
			_, err := a.authorise(t, id, request)
			if test.approved != (err == nil) || !test.approved && !errors.Is(err, store.ErrNotApproved) {
				t.Errorf("error = %v", err)
			}
		})
	}
}

func TestACommitThatAReviewerHoldsIsNeverRequested(t *testing.T) {
	t.Parallel()

	d := newDesk(t)
	assignment := d.claim(t)
	a := approvals{d.database, d.pool, storetest.Lease(t, d.database)}
	id, request := a.approve(t, 7, nil)
	held := review.Report{HeadSHA: storetest.Head, Recommendation: review.Hold, Model: "test"}
	if _, err := d.database.SubmitVerdict(t.Context(), assignment.VerdictToken, assignment.ReviewID, held, store.LiveHead{}, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := a.authorise(t, id, request); !errors.Is(err, store.ErrNotApproved) || !strings.Contains(err.Error(), "holds commit") {
		t.Errorf("error = %v", err)
	}
}

func TestARequestWithoutTheLeaseIsNotWritten(t *testing.T) {
	t.Parallel()

	a := newApprovals(t)
	id, request := a.approve(t, 7, nil)
	a.lease.Owner = "somebody else"
	if _, err := a.authorise(t, id, request); !errors.Is(err, store.ErrLeaseLost) {
		t.Errorf("error = %v", err)
	}
}

func TestAnOpenRequestIsRepeatedOrLeftAlone(t *testing.T) {
	t.Parallel()

	a := newApprovals(t)
	first, request := a.approve(t, 7, nil)
	id := a.mustAuthorise(t, first, request)
	if err := a.database.SaveMergeAnswer(t.Context(), id, merger.Answer{State: merger.Unanswered, Status: 503, Code: "unavailable"}); err != nil {
		t.Fatal(err)
	}
	second, _ := a.approve(t, 7, nil)
	if again := a.mustAuthorise(t, second, request); again != id {
		t.Errorf("the same request got the number %d and %d", id, again)
	}
	if last := a.last(t, 7); last.State != store.MergeOpen || last.DecisionID != second || last.Request != request || last.BaseBranch != "main" || last.Answer.State != merger.Unanswered || last.Answer.Code != "unavailable" {
		t.Errorf("request = %+v", last)
	}
	other := request
	other.Migration = true
	if _, err := a.authorise(t, second, other); !errors.Is(err, store.ErrUnsettled) {
		t.Errorf("other values: %v", err)
	}
	if _, err := a.pool.Exec(t.Context(), `ALTER TABLE merge_requests DISABLE TRIGGER USER; UPDATE merge_requests SET last_sent_at = last_sent_at - interval '6 minutes'; ALTER TABLE merge_requests ENABLE TRIGGER USER`); err != nil {
		t.Fatal(err)
	}
	if next := a.mustAuthorise(t, second, other); next == id {
		t.Error("other values became an attempt of the old request")
	}
	var states string
	if err := a.pool.QueryRow(t.Context(), `SELECT string_agg(state || attempts, ' ' ORDER BY id) FROM merge_requests`).Scan(&states); err != nil || states != "abandoned2 open1" {
		t.Errorf("requests = %q, %v", states, err)
	}
	if open, err := a.database.OpenMergeRequests(t.Context(), repository); err != nil || len(open) != 1 || !open[0].Request.Migration {
		t.Errorf("open = %+v, %v", open, err)
	}
}

func TestAnAnswerSettlesARequestForGood(t *testing.T) {
	t.Parallel()

	a := newApprovals(t)
	decision, request := a.approve(t, 7, nil)
	id := a.mustAuthorise(t, decision, request)
	merged := merger.Answer{State: merger.Merged, Status: 200, MergeCommit: baseCommit, MergedOnto: baseCommit, AlreadyMerged: true, Migration: true}
	for _, given := range []merger.Answer{merged, {State: merger.Refused, Code: "late", Message: "a\x00b"}} {
		if err := a.database.SaveMergeAnswer(t.Context(), id, given); err != nil {
			t.Fatal(err)
		}
		if last := a.last(t, 7); last.State != merger.Merged || given.State == merger.Merged && last.Answer != merged {
			t.Errorf("request = %+v", last)
		}
	}
	for _, statement := range []string{
		`UPDATE merge_requests SET state = 'open'`, `DELETE FROM merge_requests`, `TRUNCATE merge_requests CASCADE`,
		`UPDATE merge_answers SET code = ''`, `DELETE FROM merge_answers`, `TRUNCATE merge_answers`,
	} {
		if _, err := a.pool.Exec(t.Context(), statement); err == nil {
			t.Errorf("%s was possible", statement)
		}
	}
	next, request := a.approve(t, 8, nil)
	a.mustAuthorise(t, next, request)
	if _, err := a.pool.Exec(t.Context(), `UPDATE merge_requests SET base_sha = head_sha WHERE state = 'open'`); err == nil {
		t.Error("the values of an open request can be changed")
	}
}

func TestWhatWasMergedBefore(t *testing.T) {
	t.Parallel()

	a := newApprovals(t)
	subject, update := storetest.Snapshot(8).Subject, storetest.Snapshot(8).Updates[0]
	look := func(when string, change func(*facts.Update), want int) {
		t.Helper()
		changed := update
		if change != nil {
			change(&changed)
		}
		if got, err := a.database.MergedBefore(t.Context(), subject, changed); err != nil || got != want {
			t.Errorf("%s: %d, %v, want %d", when, got, err, want)
		}
	}
	decision, request := a.approve(t, 7, nil)
	id := a.mustAuthorise(t, decision, request)
	look("while it is open", nil, 0)
	if err := a.database.SaveMergeAnswer(t.Context(), id, merger.Answer{State: merger.Merged}); err != nil {
		t.Fatal(err)
	}
	look("after the merge", nil, 7)
	look("another version", func(u *facts.Update) { u.NewVersion = "1.2.5" }, 0)
	look("other content", func(u *facts.Update) { u.NewDigest = "sha256:other" }, 0)
	look("another file", func(u *facts.Update) { u.Files = []string{"other.yaml"} }, 0)
	look("one more file", func(u *facts.Update) { u.Files = append([]string{"other.yaml"}, u.Files...) }, 7)
	look("another package", func(u *facts.Update) { u.Package = "registry.example/acme/api" }, 0)
	subject.Number = 7
	look("the same pull request", nil, 0)
	subject.Number, subject.Repository = 8, "acme/other"
	look("another repository", nil, 0)
}

func TestMergeRequestsWithoutADatabase(t *testing.T) {
	t.Parallel()

	a := newApprovals(t)
	if _, found, err := a.database.LastMergeRequest(t.Context(), storetest.Snapshot(7).Subject); found || err != nil {
		t.Errorf("found = %t, %v", found, err)
	}
	a.database.Close()
	_, _, lastErr := a.database.LastMergeRequest(t.Context(), storetest.Snapshot(7).Subject)
	_, openErr := a.database.OpenMergeRequests(t.Context(), repository)
	_, beforeErr := a.database.MergedBefore(t.Context(), storetest.Snapshot(7).Subject, storetest.Snapshot(7).Updates[0])
	_, authoriseErr := a.authorise(t, 1, merger.Request{Number: 7})
	for name, err := range map[string]error{"last": lastErr, "open": openErr, "before": beforeErr, "authorise": authoriseErr, "save": a.database.SaveMergeAnswer(t.Context(), 1, merger.Answer{State: merger.Merged})} {
		if err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
