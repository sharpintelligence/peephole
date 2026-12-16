package controller_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/controller"
)

type recordedPoll struct {
	repository string
	failure    string
}

type fakeRecorder struct {
	mutex sync.Mutex
	polls []recordedPoll
	err   error
}

func (f *fakeRecorder) RecordPoll(_ context.Context, repository string, _ time.Time, failure string) error {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	f.polls = append(f.polls, recordedPoll{repository, failure})
	return f.err
}

func TestEveryPollIsRecordedForTheReport(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		failure error
		want    recordedPoll
	}{
		"success":      {nil, recordedPoll{repository, ""}},
		"failure":      {errDown, recordedPoll{repository, "down"}},
		"empty reason": {errors.New(""), recordedPoll{repository, "the poll failed"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newFixture(t)
			recorder := &fakeRecorder{}
			f.options.Polls = recorder
			f.gitHub.failures["list"] = test.failure
			_ = controller.New(f.options).Poll(t.Context())
			if len(recorder.polls) != 1 || recorder.polls[0] != test.want {
				t.Errorf("polls = %+v, want %+v", recorder.polls, test.want)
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
