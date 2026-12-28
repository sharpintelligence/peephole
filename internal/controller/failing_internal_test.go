package controller

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/store"
)

// noting keeps the failed steps that it is given.
type noting struct {
	Store
	noted []facts.FailedStep
}

func (n *noting) NoteFailures(_ context.Context, _ store.Lease, _ facts.Subject, failed []facts.FailedStep, _ time.Time) (facts.Failing, error) {
	n.noted = failed
	return facts.Failing{Steps: failed}, nil
}

func TestNoCauseIsNotedAsItCame(t *testing.T) {
	t.Parallel()

	kept := &noting{}
	controller := &Controller{options: Options{Store: kept}}
	failed := []facts.FailedStep{{Step: "list of tags for web 1.2.4", Cause: "Get \"https://registry.example/list?last=secret\":\n down"}, {Step: "lookup", Cause: strings.Repeat("a", 500)}}
	if _, err := controller.addFailures(t.Context(), store.Lease{}, policy.Decision{}, failed); err != nil {
		t.Fatal(err)
	}
	want := []facts.FailedStep{{Step: "list of tags for web 1.2.4", Cause: `Get "https://registry.example/list?…": down`}, {Step: "lookup", Cause: describeCause(strings.Repeat("a", 500))}}
	if !slices.Equal(kept.noted, want) || len([]rune(want[1].Cause)) != maxCause {
		t.Errorf("noted %+v, want %+v", kept.noted, want)
	}
}

func TestAnErrorIsWordedForPeople(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct{ text, want string }{
		"short":        {"down", "down"},
		"lines":        {"first\n\tsecond", "first second"},
		"signature":    {`Get "https://a.example/b?token=secret&x=1": down`, `Get "https://a.example/b?…": down`},
		"two queries":  {"https://a.example/?a=1 and https://b.example/?b=2", "https://a.example/?… and https://b.example/?…"},
		"as long":      {strings.Repeat("é", 200), strings.Repeat("é", 200)},
		"one too long": {strings.Repeat("a", 70) + strings.Repeat("b", 4) + strings.Repeat("c", 127), strings.Repeat("a", 70) + " … " + strings.Repeat("c", 127)},
	} {
		if got := describeCause(test.text); got != test.want {
			t.Errorf("%s: %q, want %q", name, got, test.want)
		}
	}
}
