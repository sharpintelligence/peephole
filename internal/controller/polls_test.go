package controller_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/controller"
	"github.com/sharpintelligence/peephole/internal/github"
)

type recordedPoll struct {
	repository string
	outcome    string
}

type fakeRecorder struct {
	mutex sync.Mutex
	polls []recordedPoll
	err   error
}

func (f *fakeRecorder) RecordPoll(_ context.Context, repository string, _ time.Time, outcome string) error {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	f.polls = append(f.polls, recordedPoll{repository, outcome})
	return f.err
}

func TestEveryPollIsRecordedAsAFixedCategory(t *testing.T) {
	t.Parallel()

	leaking := `Get "http://token-issuer.internal:8443/path?key=abc&repo=owner%2Fname": dial tcp 10.1.2.3:8443: connect: connection refused`
	for name, test := range map[string]struct {
		failure error
		want    string
	}{
		"success":      {nil, "ok"},
		"credentials":  {fmt.Errorf("%w: %s", github.ErrCredentials, leaking), "credentials"},
		"rate limited": {&github.RateLimitError{Until: time.Now()}, "rate limited"},
		"status":       {&github.StatusError{Status: 502, Message: leaking}, "GitHub error"},
		"incomplete":   {fmt.Errorf("%w: %s", github.ErrIncomplete, leaking), "GitHub error"},
		"timeout":      {fmt.Errorf("%s: %w", leaking, context.DeadlineExceeded), "timeout"},
		"database":     {&pgconn.PgError{Message: leaking}, "database"},
		"connection":   {&pgconn.ConnectError{}, "database"},
		"unknown":      {errors.New(leaking), "other"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newFixture(t)
			recorder := &fakeRecorder{}
			f.options.Polls = recorder
			f.gitHub.failures["list"] = test.failure
			_ = controller.New(f.options).Poll(t.Context())
			if len(recorder.polls) != 1 || recorder.polls[0] != (recordedPoll{repository, test.want}) {
				t.Errorf("polls = %+v, want %q", recorder.polls, test.want)
			}
			if strings.Contains(recorder.polls[0].outcome, "internal") || strings.Contains(recorder.polls[0].outcome, "10.1.2.3") {
				t.Errorf("the outcome leaks the error: %q", recorder.polls[0].outcome)
			}
		})
	}
}

func TestAPollAnotherReplicaIsDoingIsNotRecorded(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	recorder := &fakeRecorder{}
	f.options.Polls = recorder
	if _, err := f.pool.Exec(t.Context(), `INSERT INTO leases (name, owner, expires_at) VALUES ('repository:acme/shop', 'another', now() + interval '1 hour')`); err != nil {
		t.Fatal(err)
	}
	if err := controller.New(f.options).Poll(t.Context()); err != nil || len(recorder.polls) != 0 {
		t.Errorf("polls = %+v, %v", recorder.polls, err)
	}
}

func TestARecorderThatFailsDoesNotFailThePoll(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	recorder := &fakeRecorder{err: errDown}
	f.options.Polls = recorder
	if err := controller.New(f.options).Poll(t.Context()); err != nil || len(recorder.polls) != 1 {
		t.Errorf("polls = %+v, %v", recorder.polls, err)
	}
}

func TestAPullRequestWithoutImageUpdatesCanBeReported(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.gitHub.comparison.Files = []change.File{{
		Path: "package.json", Status: "modified",
		Patch: "@@ -1 +1 @@\n-  \"left-pad\": \"1.0.0\"\n+  \"left-pad\": \"1.0.1\"",
	}}
	if err := controller.New(f.options).Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := f.pool.QueryRow(t.Context(), `SELECT facts->'updates' FROM decisions LIMIT 1`).Scan(&stored); err != nil || stored != "[]" {
		t.Errorf("updates are stored as %q, %v", stored, err)
	}
	open, err := f.database.OpenAt(t.Context(), time.Now().Add(time.Minute))
	if err != nil || len(open) != 1 || len(open[0].Scans) != 0 {
		t.Fatalf("open = %+v, %v", open, err)
	}
}
