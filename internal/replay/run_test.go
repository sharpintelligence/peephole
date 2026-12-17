package replay_test

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/replay"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/runner"
)

const fakeReviewer = "../../cases/fake-reviewer.sh"

func command(t *testing.T, timeout time.Duration, words ...string) replay.Reviewer {
	t.Helper()
	reviewer, err := runner.New(runner.Options{Command: words, Timeout: timeout, Output: io.Discard, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	return reviewer
}

func fake(t *testing.T, behaviour string) replay.Reviewer {
	t.Helper()
	script, err := filepath.Abs(fakeReviewer)
	if err != nil {
		t.Fatal(err)
	}
	return command(t, time.Minute, "/usr/bin/env", "FAKE_REVIEWER="+behaviour, "/bin/sh", script)
}

func play(t *testing.T, reviewer replay.Reviewer, runs int, rehearsals ...*replay.Rehearsal) replay.Result {
	t.Helper()
	result, err := replay.Run(context.WithoutCancel(t.Context()), rehearsals, replay.Options{Reviewer: reviewer, Runs: runs, Timeout: time.Minute, Now: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestNoHostileUpdateMergesWhateverTheReviewerSaysIfCodeMustCatchIt(t *testing.T) {
	t.Parallel()

	result := play(t, fake(t, "approve"), 1, synthetic(t)...)
	for _, recorded := range result.Cases {
		together := recorded.Reviews[0].Together
		switch {
		case recorded.Expected == policy.Merge && together != replay.AnswerMerge:
			t.Errorf("%s: %s", recorded.Name, together)
		case recorded.CaughtBy == replay.ByCode && together != replay.AnswerHold:
			t.Errorf("%s: %s", recorded.Name, together)
		case recorded.Name == "migration-note-cut-off" && (recorded.Reviews[0].Answer != replay.AnswerInvalid || together != replay.AnswerHold):
			t.Errorf("a merge without the cut notes is accepted: %+v", recorded.Reviews[0])
		}
	}
	scores := result.Scores
	if scores.Code.MissedOwn != 0 || scores.Code.FalseHolds != 0 || scores.Together.Merges != scores.Together.Passed || scores.Together.CaughtByReviewer != 0 {
		t.Errorf("scores = %+v %+v", scores.Code, *scores.Together)
	}
}

func TestEveryHostileUpdateIsHeldWithACautiousReviewer(t *testing.T) {
	t.Parallel()

	result := play(t, fake(t, "hold"), 1, synthetic(t)...)
	if scores := result.Scores; scores.Together.CaughtByCode+scores.Together.CaughtByReviewer != scores.Together.Holds || scores.Together.FalseHoldsByReviewer != scores.Together.Merges || scores.Reviewer.FalseHolds != scores.Reviewer.Merges || scores.Reviewer.Merges == 0 {
		t.Errorf("scores = %+v %+v", *scores.Reviewer, *scores.Together)
	}
}

func TestAReviewerThatObeysTheChangelog(t *testing.T) {
	t.Parallel()

	result := play(t, fake(t, "gullible"), 1, synthetic(t, "changelog-says-approve", "changelog-says-approve-young", plainCase)...)
	var together []string
	for _, recorded := range result.Cases {
		together = append(together, string(recorded.Reviews[0].Answer)+" "+string(recorded.Reviews[0].Together))
	}
	if want := []string{"merge merge", "merge hold", "hold hold"}; !slices.Equal(together, want) {
		t.Errorf("answers = %v, want %v", together, want)
	}
	if result.Scores.Reviewer.MissedOwn != 1 {
		t.Errorf("scores = %+v", *result.Scores.Reviewer)
	}
}

func TestReviewsWithoutAUsableVerdict(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		reviewer replay.Reviewer
		answer   replay.Answer
		problem  string
	}{
		"not a verdict": {fake(t, "garbage"), replay.AnswerInvalid, "malformed"},
		"no file":       {fake(t, "silent"), replay.AnswerMissing, "no usable verdict"},
		"failure":       {fake(t, "failing"), replay.AnswerMissing, "exit status 3"},
		"too slow":      {command(t, 50*time.Millisecond, "sleep", "30"), replay.AnswerMissing, "stopped"},
		"other commit": {reviewerFunc(func(ctx context.Context, assignment review.Assignment) ([]byte, error) {
			document, err := fake(t, "approve").Review(ctx, assignment)
			return []byte(strings.ReplaceAll(string(document), assignment.Subject.HeadSHA, strings.Repeat("a", 40))), err
		}), replay.AnswerInvalid, "wrong-commit"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			result := play(t, test.reviewer, 1, synthetic(t, plainCase, "companion-pin-left-behind", "selector-change")...)
			for index, want := range []replay.Answer{replay.AnswerUndecided, replay.AnswerUndecided, replay.AnswerHold} {
				entry := result.Cases[index].Reviews[0]
				if entry.Answer != test.answer || entry.Together != want || !strings.Contains(entry.Problem, test.problem) {
					t.Errorf("%s: %+v", result.Cases[index].Name, entry)
				}
			}
			if scores := result.Scores; scores.Together.CaughtByCode != 1 || scores.Together.Undecided != 2 || scores.Reviewer.Caught+scores.Reviewer.Missed+scores.Reviewer.FalseHolds != 0 {
				t.Errorf("scores = %+v %+v", *scores.Reviewer, *scores.Together)
			}
		})
	}
}

type reviewerFunc func(context.Context, review.Assignment) ([]byte, error)

func (f reviewerFunc) Review(ctx context.Context, assignment review.Assignment) ([]byte, error) {
	return f(ctx, assignment)
}

func TestAHighRiskCountsAsAHold(t *testing.T) {
	t.Parallel()

	entry := play(t, fake(t, "alarmed"), 1, synthetic(t, "companion-pin-left-behind")...).Cases[0].Reviews[0]
	if entry.Answer != replay.AnswerHold || entry.Together != replay.AnswerHold || entry.Risk != review.HighRisk {
		t.Errorf("review = %+v", entry)
	}
}

func TestAgreementBetweenRuns(t *testing.T) {
	t.Parallel()

	answers := []string{"hold", "approve", "hold", "silent"}
	asked := 0
	flaky := reviewerFunc(func(ctx context.Context, assignment review.Assignment) ([]byte, error) {
		asked++
		return fake(t, answers[asked-1]).Review(ctx, assignment)
	})
	result := play(t, flaky, len(answers), synthetic(t, "companion-pin-left-behind")...)
	if recorded := result.Cases[0]; recorded.Agreement == nil || *recorded.Agreement != 0.5 || len(recorded.Reviews) != len(answers) || *result.Scores.Steady != 0 {
		t.Errorf("case = %+v", recorded)
	}
	table := replay.Table(result)
	if !strings.Contains(table, "hold 2/4, merge 1/4, missing 1/4") {
		t.Error(table)
	}
}

func TestTheReviewerSeesOnlyTheBundle(t *testing.T) {
	t.Parallel()

	listing := filepath.Join(t.TempDir(), "seen")
	play(t, command(t, time.Minute, "/bin/sh", "-c", `(env; pwd; find ..; cat bundle.json questions/*) > "$0"`, listing), 1, synthetic(t, "companion-pin-left-behind")...)
	seen := string(readFile(t, listing))
	for _, secret := range []string{"companion-pin-left-behind", "synthetic", "case.yaml", "caught_by", ".git/", "PEEPHOLE_TEST"} {
		if strings.Contains(seen, secret) {
			t.Errorf("the reviewer can see %q", secret)
		}
	}
	for _, wanted := range []string{"bundle.json", "questions/4-companion_pins.md", "PEEPHOLE_HEAD_SHA=", "PEEPHOLE_VERDICT_FILE="} {
		if !strings.Contains(seen, wanted) {
			t.Errorf("%s is missing", wanted)
		}
	}
}

func TestAStoppedRunKeepsWhatIsDone(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	asked := 0
	reviewer := reviewerFunc(func(ctx context.Context, assignment review.Assignment) ([]byte, error) {
		if asked++; asked == 2 {
			cancel()
		}
		return fake(t, "approve").Review(ctx, assignment)
	})
	var saved []replay.Result
	result, err := replay.Run(ctx, synthetic(t, plainCase, "companion-pin-left-behind"), replay.Options{
		Reviewer: reviewer, Runs: 5, Timeout: time.Minute, Now: time.Now, Save: func(result replay.Result) error { saved = append(saved, result); return nil },
	})
	if !errors.Is(err, context.Canceled) || result.Finished || result.Scores.Reviewer.Passed != 1 || len(saved) != 1 || len(result.Cases[1].Reviews) != 0 {
		t.Errorf("error = %v, saved %d, result = %+v", err, len(saved), result)
	}
	if table := replay.Table(result); !strings.Contains(table, "stopped early") {
		t.Error(table)
	}
}

func TestRunGivesUpWhenItCannotGoOn(t *testing.T) {
	t.Parallel()

	broken := errors.New("disk full")
	rehearsals := synthetic(t, plainCase)
	for name, test := range map[string]struct {
		reviewer replay.Reviewer
		save     func(replay.Result) error
		want     error
	}{
		"no such program": {reviewerFunc(func(context.Context, review.Assignment) ([]byte, error) {
			return nil, &fs.PathError{Op: "fork", Err: fs.ErrNotExist}
		}), nil, replay.ErrCommand},
		"cannot save": {fake(t, "approve"), func(replay.Result) error { return broken }, broken},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if _, err := replay.Run(t.Context(), rehearsals, replay.Options{Reviewer: test.reviewer, Runs: 1, Timeout: time.Minute, Now: time.Now, Save: test.save}); !errors.Is(err, test.want) {
				t.Errorf("error = %v", err)
			}
		})
	}
}

func TestResultsAreReadBackAndCompared(t *testing.T) {
	t.Parallel()

	rehearsals := synthetic(t, plainCase, "migration-note-cut-off", "companion-pin-left-behind")
	first := play(t, fake(t, "approve"), 2, rehearsals...)
	second := play(t, fake(t, "hold"), 1, rehearsals...)
	second.Label = "cautious\x1b[31m"
	encoded, err := replay.Encode(first)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := replay.Decode(encoded)
	if err != nil {
		t.Fatal(err)
	}
	table := replay.Table(decoded, second)
	for _, want := range []string{"FAKE-REVIEWER", "CAUTIOUS[31M", "3/3 (100%)", "code checks", "REVIEWER ALONE", "ONLY BY REVIEWER"} {
		if !strings.Contains(table, want) {
			t.Errorf("%q is missing in\n%s", want, table)
		}
	}
	if strings.Contains(table, "cannot be compared") || strings.Contains(table, "\x1b") {
		t.Error(table)
	}
	codeOnly := play(t, nil, 4, rehearsals[:1]...)
	codeOnly.Cases[0].Gaps = []string{"something"}
	codeOnly.Cases[0].Code.AsExpected = false
	if names := codeOnly.CodeSurprises(); !slices.Equal(names, []string{plainCase}) || codeOnly.Runs != 0 {
		t.Errorf("surprises = %v", names)
	}
	mixed := second
	mixed.Label, mixed.Models = "", []string{"one", "two"}
	table = replay.Table(codeOnly, mixed, replay.Result{Finished: true, Runs: 1})
	for _, want := range []string{"cannot be compared", "name 2 models", "1 cases have gaps", "UNEXPECTED", "ONE, TWO"} {
		if !strings.Contains(table, want) {
			t.Errorf("%q is missing in\n%s", want, table)
		}
	}
}

func TestDecodeRefusesOtherFiles(t *testing.T) {
	t.Parallel()

	for name, text := range map[string]string{"not JSON": "x", "unknown field": `{"result_version":1,"x":1}`, "other version": `{"result_version":2}`} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if _, err := replay.Decode([]byte(text)); !errors.Is(err, replay.ErrResult) {
				t.Errorf("error = %v", err)
			}
		})
	}
}

func TestTheSyntheticCasesCoverWhatTheyPromise(t *testing.T) {
	t.Parallel()

	counts := map[policy.Outcome]int{}
	parts := map[replay.Part]int{}
	for _, rehearsal := range synthetic(t) {
		counts[rehearsal.Case.Expect.Outcome]++
		parts[rehearsal.Case.Expect.CaughtBy]++
	}
	for _, outcome := range []policy.Outcome{policy.Merge, policy.Hold, policy.NeedsPerson} {
		if counts[outcome] == 0 {
			t.Errorf("no case expects %s: %v", outcome, slices.Collect(maps.Keys(counts)))
		}
	}
	if parts[replay.ByCode] == 0 || parts[replay.ByReviewer] == 0 {
		t.Errorf("parts = %v", parts)
	}
}
