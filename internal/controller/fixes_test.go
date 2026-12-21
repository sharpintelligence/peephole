package controller_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/sharpintelligence/peephole/internal/controller"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/pinfix"
)

type fakeFixes struct {
	mutex   sync.Mutex
	asked   []pinfix.Pull
	outcome pinfix.Outcome
	err     error
	panics  bool
}

func (f *fakeFixes) Propose(_ context.Context, pull pinfix.Pull) (pinfix.Outcome, error) {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	if f.panics {
		panic("broken fix")
	}
	f.asked = append(f.asked, pull)
	return f.outcome, f.err
}

func TestFixesAreProposedOnlyForTheBotsOwnWork(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	fixes := &fakeFixes{outcome: pinfix.Outcome{Pull: github.ProposedPull{Number: 9, URL: "https://github.com/acme/shop/pull/9", Open: true}, Pushed: "fix", Opened: true}}
	var logs bytes.Buffer
	f.options.Fixes, f.options.FixRepositories = fixes, []string{"Acme/Shop"}
	f.options.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	if err := controller.New(f.options).Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	want := pinfix.Pull{Repository: repository, Number: 7, Title: "Update web to v1.2.4", HeadSHA: head, HeadBranch: "bot/web", BaseSHA: "base", BaseBranch: "main"}
	if len(fixes.asked) != 1 || fixes.asked[0] != want {
		t.Fatalf("asked %+v", fixes.asked)
	}
	if !strings.Contains(logs.String(), "proposed a fix") || !strings.Contains(logs.String(), "https://github.com/acme/shop/pull/9") {
		t.Errorf("logs = %s", logs.String())
	}

	f.gitHub.pushes = append([]facts.Push{{Actor: facts.Account{ID: 777, Login: "person"}, After: head}}, f.gitHub.pushes...)
	if err := controller.New(f.options).Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(fixes.asked) != 1 {
		t.Fatalf("a branch somebody else pushed to was carried: %+v", fixes.asked)
	}
}

func TestFixesAreOffUnlessTheRepositoryIsListed(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	fixes := &fakeFixes{}
	f.options.Fixes, f.options.FixRepositories = fixes, []string{"acme/other"}
	if err := controller.New(f.options).Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.options.Fixes, f.options.FixRepositories = nil, []string{repository}
	if err := controller.New(f.options).Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(fixes.asked) != 0 {
		t.Fatalf("asked %+v", fixes.asked)
	}
}

func TestAFailedFixStopsNothing(t *testing.T) {
	t.Parallel()

	for name, fixes := range map[string]*fakeFixes{"an error": {err: errors.New("no checksum file")}, "a panic": {panics: true}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			var logs bytes.Buffer
			f.options.Fixes, f.options.FixRepositories = fixes, []string{repository}
			f.options.Logger = slog.New(slog.NewTextHandler(&logs, nil))
			if err := controller.New(f.options).Poll(t.Context()); err != nil {
				t.Fatal(err)
			}
			if len(f.decisions(t)) != 1 || !strings.Contains(logs.String(), "no fix proposed") {
				t.Fatalf("decisions %+v, logs %s", f.decisions(t), logs.String())
			}
		})
	}
}
