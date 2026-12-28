package controller

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/pinfix"
)

func TestFixQueue(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	pull := func(repository string, number int, head string) pinfix.Pull {
		return pinfix.Pull{Repository: repository, Number: number, HeadSHA: head}
	}
	for name, test := range map[string]struct {
		act    func(q *fixQueue)
		want   []string
		awoken bool
	}{
		"empty": {act: func(*fixQueue) {}},
		"in the order they were added": {act: func(q *fixQueue) {
			q.add(pull("acme/shop", 9, "a"), start)
			q.add(pull("acme/shop", 7, "a"), start)
			q.add(pull("acme/other", 7, "a"), start)
		}, want: []string{"acme/shop#9@a +0s", "acme/shop#7@a +0s", "acme/other#7@a +0s"}, awoken: true},
		"a pull request waits once, in its place, with its newest commit and time": {act: func(q *fixQueue) {
			q.add(pull("acme/shop", 7, "a"), start)
			q.add(pull("acme/shop", 9, "a"), start)
			q.add(pull("Acme/Shop", 7, "b"), start.Add(time.Minute))
		}, want: []string{"Acme/Shop#7@b +1m0s", "acme/shop#9@a +0s"}, awoken: true},
		"the commit in flight is not queued again": {act: func(q *fixQueue) {
			q.add(pull("acme/shop", 7, "a"), start)
			q.next()
			<-q.wake
			q.add(pull("ACME/shop", 7, "a"), start.Add(time.Minute))
		}},
		"a newer commit than the one in flight is queued": {act: func(q *fixQueue) {
			q.add(pull("acme/shop", 7, "a"), start)
			q.next()
			q.add(pull("acme/shop", 7, "b"), start.Add(time.Minute))
		}, want: []string{"acme/shop#7@b +1m0s"}, awoken: true},
		"a commit is queued again after it was worked on": {act: func(q *fixQueue) {
			q.add(pull("acme/shop", 7, "a"), start)
			q.next()
			q.done()
			q.add(pull("acme/shop", 7, "a"), start.Add(time.Minute))
		}, want: []string{"acme/shop#7@a +1m0s"}, awoken: true},
		"keep drops the others of one repository": {act: func(q *fixQueue) {
			q.add(pull("acme/shop", 7, "a"), start)
			q.add(pull("acme/shop", 8, "a"), start)
			q.add(pull("acme/shop", 9, "a"), start)
			q.add(pull("acme/other", 8, "a"), start)
			q.keep("Acme/Shop", []int{9, 7, 12})
		}, want: []string{"acme/shop#7@a +0s", "acme/shop#9@a +0s", "acme/other#8@a +0s"}, awoken: true},
		"drop empties one repository": {act: func(q *fixQueue) {
			q.add(pull("acme/shop", 7, "a"), start)
			q.add(pull("acme/other", 8, "a"), start)
			q.add(pull("acme/shop", 9, "a"), start)
			q.drop("ACME/SHOP")
		}, want: []string{"acme/other#8@a +0s"}, awoken: true},
		"adding to a queue that has woken its worker does not block": {act: func(q *fixQueue) {
			for number := range 5 {
				q.add(pull("acme/shop", number, "a"), start)
			}
			q.keep("acme/shop", []int{4})
		}, want: []string{"acme/shop#4@a +0s"}, awoken: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			reported := 0
			q := newFixQueue(func(jobs int) { reported = jobs })
			test.act(q)
			if awoken := len(q.wake) == 1; awoken != test.awoken {
				t.Errorf("awoken = %v", awoken)
			}
			if reported != len(test.want) {
				t.Errorf("reported %d waiting, want %d", reported, len(test.want))
			}
			var got []string
			for job, waiting := q.next(); waiting; job, waiting = q.next() {
				got = append(got, fmt.Sprintf("%s#%d@%s +%s", job.pull.Repository, job.pull.Number, job.pull.HeadSHA, job.confirmed.Sub(start)))
			}
			if reported != 0 {
				t.Errorf("reported %d waiting in the empty queue", reported)
			}
			if !slices.Equal(got, test.want) {
				t.Errorf("waiting %v, want %v", got, test.want)
			}
		})
	}
}

func TestFixQueueLeftovers(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	left := func(repository string, numbers ...int) []pinfix.Leftover {
		var found []pinfix.Leftover
		for _, number := range numbers {
			found = append(found, pinfix.Leftover{Repository: repository, Number: number})
		}
		return found
	}
	for name, test := range map[string]struct {
		act    func(q *fixQueue)
		want   []string
		awoken bool
	}{
		"in the order of the poll": {act: func(q *fixQueue) {
			q.leave("acme/shop", left("acme/shop", 20, 12), start)
			q.leave("acme/other", left("acme/other", 20), start)
		}, want: []string{"acme/shop#20 +0s", "acme/shop#12 +0s", "acme/other#20 +0s"}, awoken: true},
		"each poll replaces what its repository left": {act: func(q *fixQueue) {
			q.leave("acme/shop", left("acme/shop", 20, 12), start)
			q.leave("acme/other", left("acme/other", 20), start)
			q.leave("Acme/Shop", left("Acme/Shop", 12, 31), start.Add(time.Minute))
		}, want: []string{"acme/other#20 +0s", "Acme/Shop#12 +1m0s", "Acme/Shop#31 +1m0s"}, awoken: true},
		"a poll that finds none empties its repository": {act: func(q *fixQueue) {
			q.leave("acme/shop", left("acme/shop", 20), start)
			q.leave("acme/other", left("acme/other", 20), start)
			<-q.wake
			q.leave("acme/shop", nil, start.Add(time.Minute))
		}, want: []string{"acme/other#20 +0s"}},
		"drop empties one repository": {act: func(q *fixQueue) {
			q.leave("acme/shop", left("acme/shop", 20), start)
			q.leave("acme/other", left("acme/other", 20), start)
			q.drop("ACME/SHOP")
		}, want: []string{"acme/other#20 +0s"}, awoken: true},
		"keep leaves them": {act: func(q *fixQueue) {
			q.leave("acme/shop", left("acme/shop", 20), start)
			q.keep("acme/shop", nil)
		}, want: []string{"acme/shop#20 +0s"}, awoken: true},
		"one that was taken is not there twice": {act: func(q *fixQueue) {
			q.leave("acme/shop", left("acme/shop", 20, 12), start)
			q.nextLeftover()
		}, want: []string{"acme/shop#12 +0s"}, awoken: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			reported := 0
			q := newFixQueue(func(jobs int) { reported = jobs })
			test.act(q)
			if awoken := len(q.wake) == 1; awoken != test.awoken {
				t.Errorf("awoken = %v", awoken)
			}
			if reported != len(test.want) {
				t.Errorf("reported %d waiting, want %d", reported, len(test.want))
			}
			var got []string
			for job, waiting := q.nextLeftover(); waiting; job, waiting = q.nextLeftover() {
				got = append(got, fmt.Sprintf("%s#%d +%s", job.left.Repository, job.left.Number, job.confirmed.Sub(start)))
			}
			if reported != 0 {
				t.Errorf("reported %d waiting in the empty queue", reported)
			}
			if !slices.Equal(got, test.want) {
				t.Errorf("waiting %v, want %v", got, test.want)
			}
			if _, waiting := q.next(); waiting {
				t.Error("a leftover waits as a proposal")
			}
		})
	}
}
