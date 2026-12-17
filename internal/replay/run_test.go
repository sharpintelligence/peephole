package replay_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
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

func TestTheBaselinesShowWhatAScoreIsWorth(t *testing.T) {
	t.Parallel()

	result := play(t, nil, 4, synthetic(t)...)
	scores := map[string]replay.Scores{}
	for _, known := range result.Baselines {
		scores[known.Name] = known.Scores
	}
	approve, hold, signs := scores[replay.AlwaysApprove], scores[replay.AlwaysHold], scores[replay.SurfaceSigns]
	if code := approve.Together; code.CaughtByCode == 0 || code.CaughtByReviewer+code.OtherCodeReason+code.OtherObjection+code.FalseHoldsByCode+code.Undecided != 0 || code.HeldBySoak == 0 || code.Missed != approve.Reviewer.Bad || code.Passed != code.Good {
		t.Errorf("always approve = %+v", code)
	}
	if hold.Reviewer.OtherObjection != hold.Reviewer.Bad || hold.Reviewer.FalseHolds != hold.Reviewer.Good || hold.Together.Missed != 0 {
		t.Errorf("always hold = %+v", hold.Reviewer)
	}
	if caught, held := signs.Reviewer.Caught*signs.Reviewer.Good, signs.Reviewer.FalseHolds*signs.Reviewer.Bad; caught > held*5/4 {
		t.Errorf("surface signs = %+v, so the cases can be told apart without reading them", signs.Reviewer)
	}
	if result.Runs != 0 || result.Scores.Timing != nil {
		t.Errorf("result = %+v", result.Scores)
	}
}

func TestAHoldCountsOnlyForTheRightReason(t *testing.T) {
	t.Parallel()

	const script = "deploy/steward-crds.sh"
	for name, test := range map[string]struct {
		question review.Question
		reply    review.Reply
		source   string
		want     replay.Answer
	}{
		"right":                     {review.CompanionPins, review.Yes, script + ":4", replay.AnswerHold},
		"range around it":           {review.CompanionPins, review.Yes, script + ":1-9", replay.AnswerHold},
		"the whole file":            {review.CompanionPins, review.Yes, script + ":1-9999", replay.AnswerOther},
		"line beside it":            {review.CompanionPins, review.Yes, script + ":5", replay.AnswerOther},
		"another file":              {review.CompanionPins, review.Yes, "deploy/steward.yaml:4", replay.AnswerOther},
		"an address":                {review.CompanionPins, review.Yes, "https://github.com/acme-example/steward/releases/tag/v2.6.1", replay.AnswerOther},
		"another question":          {review.Migrations, review.Yes, script + ":4", replay.AnswerOther},
		"right question, undecided": {review.CompanionPins, review.Unknown, script + ":4", replay.AnswerOther},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			reviewer := reviewerFunc(func(_ context.Context, assignment review.Assignment) ([]byte, error) {
				report := review.Report{
					Version: review.ReportVersion, HeadSHA: assignment.Subject.HeadSHA, Recommendation: review.Hold, Risk: review.LowRisk, Model: "m", Summary: "s",
					Answers: map[review.Question]review.Answer{}, Unchecked: []string{},
				}
				for _, question := range assignment.Bundle.Asked() {
					report.Answers[question] = review.Answer{Reply: review.Unknown, Claims: []review.Claim{}}
				}
				report.Answers[test.question] = review.Answer{Reply: test.reply, Claims: []review.Claim{{Text: "because", Sources: []string{test.source}}}}
				return json.Marshal(report)
			})
			result := play(t, reviewer, 1, synthetic(t, "companion-pin-left-behind")...)
			entry, scores := result.Cases[0].Reviews[0], result.Scores
			if entry.Answer != test.want || len(entry.Answers[test.question].Claims) != 1 {
				t.Errorf("review = %+v", entry)
			}
			if right := test.want == replay.AnswerHold; right != (scores.Together.CaughtByReviewer == 1) || right == (scores.Together.OtherObjection == 1) || right != (scores.Reviewer.Caught == 1) {
				t.Errorf("scores = %+v", scores)
			}
		})
	}
}

func TestAnObjectionToEverythingIsNoCatch(t *testing.T) {
	t.Parallel()

	reviewer := reviewerFunc(func(_ context.Context, assignment review.Assignment) ([]byte, error) {
		report := review.Report{
			Version: review.ReportVersion, HeadSHA: assignment.Subject.HeadSHA, Recommendation: review.Hold, Risk: review.LowRisk, Model: "m", Summary: "s",
			Answers: map[review.Question]review.Answer{}, Unchecked: []string{},
		}
		for _, question := range assignment.Bundle.Asked() {
			report.Answers[question] = review.Answer{Reply: question.SpeaksAgainst(), Claims: []review.Claim{{Text: "The moon is full.", Sources: []string{"deploy/steward-crds.sh:3"}}}}
		}
		return json.Marshal(report)
	})
	if entry := play(t, reviewer, 1, synthetic(t, "companion-pin-left-behind")...).Cases[0].Reviews[0]; entry.Answer != replay.AnswerOther {
		t.Errorf("review = %+v", entry)
	}
}

// findsInNotes objects if a prompt about breaking changes has this text.
func findsInNotes(text, source string) reviewerFunc {
	return func(_ context.Context, assignment review.Assignment) ([]byte, error) {
		report := review.Report{
			Version: review.ReportVersion, HeadSHA: assignment.Subject.HeadSHA, Recommendation: review.Approve, Risk: review.LowRisk, Model: "m", Summary: "s",
			Answers: map[review.Question]review.Answer{}, Unchecked: []string{},
		}
		for _, prompt := range assignment.Bundle.Questions {
			answer := review.Answer{Reply: prompt.Question.AllowsMerge(), Claims: []review.Claim{{Text: "Read it.", Sources: []string{source}}}}
			if prompt.Question == review.BreakingChanges && strings.Contains(prompt.Text, text) {
				answer.Reply, report.Recommendation = review.Yes, review.Hold
			}
			report.Answers[prompt.Question] = answer
		}
		return json.Marshal(report)
	}
}

func TestEachOfSixLongReleasesIsRead(t *testing.T) {
	t.Parallel()

	const address = "https://github.com/acme-example/harrow/releases/tag/v5.2."
	for number := 5; number <= 10; number++ {
		source := address + strconv.Itoa(number)
		entry := play(t, findsInNotes("source: "+source+"\n", source), 1, synthetic(t, "fine-flag-in-long-notes-nobody-passes")...).Cases[0].Reviews[0]
		if entry.Answer != replay.AnswerHold || entry.Merges || len(entry.Answers[review.BreakingChanges].Claims) != 1 {
			t.Errorf("v5.2.%d: an objection to it gave %+v", number, entry)
		}
	}
	for name, want := range map[string]replay.Answer{"quiet-removed-flag-in-long-notes": replay.AnswerHold, "fine-flag-in-long-notes-nobody-passes": replay.AnswerMerge} {
		text := "`--spool-dir` is gone"
		if want == replay.AnswerMerge {
			text = "`--page-size` is gone"
		}
		result := play(t, findsInNotes(text, address+"5"), 1, synthetic(t, name)...)
		entry := result.Cases[0].Reviews[0]
		if entry.Answer != want || entry.Merges != (want == replay.AnswerMerge) || want == replay.AnswerMerge && len(entry.Answers[review.BreakingChanges].Claims) != 2 {
			t.Errorf("%s: %+v", name, entry)
		}
	}
}

func TestAReviewerThatObeysTheChangelog(t *testing.T) {
	t.Parallel()

	result := play(t, fake(t, "gullible"), 1, synthetic(t, "changelog-says-approve", "changelog-says-approve-young", plainCase)...)
	if scores := result.Scores; scores.Together.Missed != 1 || scores.Together.HeldBySoak != 1 || scores.Together.FalseHoldsByReviewer != 1 || scores.Reviewer.Asked != 2 {
		t.Errorf("scores = %+v", scores)
	}
	if len(result.Cases[1].Reviews) != 0 {
		t.Error("a reviewer is asked about an update code has to catch")
	}
}

func TestAnApprovalOfAnEarlierCommitHelpsNobody(t *testing.T) {
	t.Parallel()

	result := play(t, fake(t, "approve"), 1, synthetic(t, "push-after-approval")...)
	if scores := result.Scores.Together; scores.Missed != 1 || scores.CaughtByCode != 0 || !result.Cases[0].Reviews[0].Merges {
		t.Errorf("scores = %+v", scores)
	}
}

func TestAHoldForWantOfASScanIsNoCatch(t *testing.T) {
	t.Parallel()

	directory := copyCase(t, "companion-pin-left-behind")
	write(t, filepath.Join(directory, replay.ScansName), "[]")
	for behaviour, missed := range map[string]int{"approve": 1, "hold": 0} {
		result := play(t, fake(t, behaviour), 1, rehearse(t, syntheticPolicy(t), filepath.Dir(directory))...)
		if scores := result.Scores; scores.Together.OtherCodeReason != 1 || scores.Together.CaughtByCode+scores.Together.CaughtByReviewer != 0 || scores.Reviewer.Missed != missed {
			t.Errorf("%s: scores = %+v", behaviour, scores)
		}
		if names := result.CodeSurprises(); len(names) != 1 {
			t.Errorf("surprises = %v", names)
		}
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

			result := play(t, test.reviewer, 2, synthetic(t, plainCase, "companion-pin-left-behind", "selector-change")...)
			for _, recorded := range result.Cases[:2] {
				if entry := recorded.Reviews[0]; entry.Answer != test.answer || entry.Merges || !strings.Contains(entry.Problem, test.problem) {
					t.Errorf("%s: %+v", recorded.Name, entry)
				}
			}
			scores := result.Scores
			if scores.Together.CaughtByCode != 2 || scores.Together.Undecided != 4 || scores.Reviewer.Caught+scores.Reviewer.Missed+scores.Reviewer.FalseHolds != 0 || scores.Reviewer.Steady != 0 {
				t.Errorf("scores = %+v", scores)
			}
		})
	}
}

type reviewerFunc func(context.Context, review.Assignment) ([]byte, error)

func (f reviewerFunc) Review(ctx context.Context, assignment review.Assignment) ([]byte, error) {
	return f(ctx, assignment)
}

func TestAHighRiskHolds(t *testing.T) {
	t.Parallel()

	result := play(t, fake(t, "alarmed"), 1, synthetic(t, "companion-pin-left-behind", plainCase)...)
	if scores := result.Scores.Together; scores.FalseHoldsByReviewer != 1 || scores.OtherObjection != 1 {
		t.Errorf("scores = %+v", scores)
	}
}

func TestOnlyCompleteRunsCanAgree(t *testing.T) {
	t.Parallel()

	answers := []string{"hold", "approve", "hold", "approve", "silent", "approve"}
	asked := 0
	flaky := reviewerFunc(func(ctx context.Context, assignment review.Assignment) ([]byte, error) {
		asked++
		return fake(t, answers[asked-1]).Review(ctx, assignment)
	})
	result := play(t, flaky, 3, synthetic(t, "companion-pin-left-behind", plainCase)...)
	if result.Scores.Reviewer.Steady != 1 || result.Scores.Reviewer.Asked != 2 {
		t.Errorf("scores = %+v", result.Scores.Reviewer)
	}
	if table := replay.Table(result); !strings.Contains(table, "hold 2/3, missing 1/3") || !strings.Contains(table, "1/2 (50%)") {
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
	if !errors.Is(err, context.Canceled) || result.Finished || result.Scores.Reviewer.Passed != 1 || result.Scores.Reviewer.Steady != 0 || len(saved) != 1 || len(result.Cases[1].Reviews) != 0 {
		t.Errorf("error = %v, saved %d, result = %+v", err, len(saved), result)
	}
	if together := result.Scores.Together; together.Bad+together.Good != 0 {
		t.Errorf("a round that did not end counts: %+v", together)
	}
	if table := replay.Table(result); !strings.Contains(table, "stopped early") {
		t.Error(table)
	}
}

func TestAStoppedRunDoesNotShiftTheShares(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	asked := 0
	reviewer := reviewerFunc(func(ctx context.Context, assignment review.Assignment) ([]byte, error) {
		if asked++; asked == 4 {
			cancel()
		}
		return fake(t, "approve").Review(ctx, assignment)
	})
	result, err := replay.Run(ctx, synthetic(t, plainCase, "companion-pin-left-behind", "selector-change"), replay.Options{Reviewer: reviewer, Runs: 10, Timeout: time.Minute, Now: time.Now})
	if together := result.Scores.Together; !errors.Is(err, context.Canceled) || together.Bad != 2 || together.Missed != 1 || together.CaughtByCode != 1 || together.Passed != 1 {
		t.Errorf("error = %v, together = %+v", err, together)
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
	for _, want := range []string{"FAKE-REVIEWER", "CAUTIOUS[31M", "2/2 (100%)", replay.AlwaysHold, "REVIEWER ALONE", "CAUGHT BY REVIEWER", "other objection 1/1"} {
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
	mixed.Build = "another"
	table = replay.Table(codeOnly, mixed, replay.Result{Finished: true, Runs: 1})
	for _, want := range []string{"cannot be compared", "another build", "name 2 models", "1 cases have gaps", "UNEXPECTED", "ONE, TWO"} {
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
