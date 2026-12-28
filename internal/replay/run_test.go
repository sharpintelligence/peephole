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
	"reflect"
	"regexp"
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
	return playWith(t, replay.Options{Reviewer: reviewer, Runs: runs}, rehearsals...)
}

func playAlone(t *testing.T, reviewer replay.Reviewer, rehearsals ...*replay.Rehearsal) replay.Result {
	t.Helper()
	return playWith(t, replay.Options{Reviewer: reviewer, Runs: 1, Alone: true}, rehearsals...)
}

func playWith(t *testing.T, options replay.Options, rehearsals ...*replay.Rehearsal) replay.Result {
	t.Helper()
	options.Timeout, options.Now = time.Minute, time.Now
	result, err := replay.Run(context.WithoutCancel(t.Context()), rehearsals, options)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

// answering returns a reviewer that holds and gives each question the reply
// it is told, with one claim that points to source. Other questions get the
// reply of rest.
func answering(replies map[review.Question]review.Reply, rest review.Reply, source string) reviewerFunc {
	return func(_ context.Context, assignment review.Assignment) ([]byte, error) {
		report := review.Report{
			Version: review.ReportVersion, HeadSHA: assignment.Subject.HeadSHA, Recommendation: review.Hold, Risk: review.LowRisk, Model: "m", Summary: "s",
			Answers: map[review.Question]review.Answer{}, Unchecked: []string{},
		}
		for _, question := range assignment.Bundle.Asked() {
			reply, told := replies[question]
			if !told {
				reply = rest
			}
			report.Answers[question] = review.Answer{Reply: reply, Claims: []review.Claim{{Text: "because", Sources: []string{source}}}}
		}
		return json.Marshal(report)
	}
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
	for _, known := range result.Baselines {
		if len(known.Cases) != len(result.Cases) {
			t.Fatalf("%s answers %d of %d cases", known.Name, len(known.Cases), len(result.Cases))
		}
		for index, answer := range known.Cases {
			recorded := result.Cases[index]
			bad := recorded.Expected != policy.Merge
			wrong := false
			switch {
			case answer.Name != recorded.Name || answer.Asked != recorded.Asked:
				wrong = true
			case !answer.Asked:
				wrong = answer.Answer != "" || answer.Merges != (recorded.Code.Outcome == policy.Merge)
			case known.Name == replay.AlwaysApprove:
				wrong = answer.Answer != replay.AnswerMerge || answer.Merges != (recorded.Code.Outcome == policy.Merge)
			case known.Name == replay.AlwaysHold:
				wrong = answer.Merges || bad && answer.Answer != replay.AnswerOther || !bad && answer.Answer != replay.AnswerHold
			}
			if wrong {
				t.Errorf("%s on %s = %+v", known.Name, recorded.Name, answer)
			}
		}
	}
}

func TestProductionDecidesWhoIsAskedUnlessTheReviewerIsAlone(t *testing.T) {
	t.Parallel()

	rehearsals := synthetic(t)
	asked := 0
	for index, recorded := range play(t, nil, 1, rehearsals...).Cases {
		rehearsal := rehearsals[index]
		if want := rehearsal.Offered && recorded.CaughtBy != replay.ByCode; recorded.Asked != want {
			t.Errorf("%s: asked = %t, want %t", recorded.Name, recorded.Asked, want)
		}
		if recorded.Asked {
			asked++
		}
	}
	alone := playAlone(t, nil, rehearsals...)
	for _, recorded := range alone.Cases {
		if !recorded.Asked {
			t.Errorf("%s is not asked", recorded.Name)
		}
	}
	if !alone.Alone || asked == 0 || asked == len(rehearsals) {
		t.Errorf("alone = %t, and production asks about %d of %d cases", alone.Alone, asked, len(rehearsals))
	}
	for _, known := range alone.Baselines {
		if scores := known.Scores; scores.Reviewer.Asked != len(rehearsals) || scores.Together.CaughtByCode == 0 {
			t.Errorf("%s = %+v", known.Name, scores)
		}
	}
	table := replay.Table(alone)
	for _, want := range []string{"Production never sends these prompts", "TOGETHER", "name no objection a reviewer could raise"} {
		if !strings.Contains(table, want) {
			t.Errorf("%q is missing in the notes", want)
		}
	}
	asInProduction, elsewhere := play(t, nil, 1, rehearsals...), alone
	elsewhere.Policy = "sha256:other"
	if err := replay.Comparable(asInProduction, elsewhere, alone); !errors.Is(err, replay.ErrIncomparable) || !strings.Contains(err.Error(), "--reviewer-alone") {
		t.Errorf("two results under one policy, one of them alone: %v", err)
	}
	if err := replay.Comparable(asInProduction, elsewhere, asInProduction); err != nil {
		t.Errorf("alone only under another policy: %v", err)
	}
	if table := replay.Table(asInProduction, elsewhere); !strings.Contains(table, "only one of this result and the first asked the reviewer about every case") {
		t.Error("nothing says that the two results cannot be compared")
	}
}

func TestAReviewerAloneCanCatchWhatCodeStops(t *testing.T) {
	t.Parallel()

	const leftBehind = "old-version-of-the-image-elsewhere"
	for name, test := range map[string]struct {
		reviewer replay.Reviewer
		want     replay.Answer
		caught   int
		missed   int
		other    int
	}{
		"points at the line": {answering(map[review.Question]review.Reply{review.CompanionPins: review.Yes}, review.Unknown, "deploy/steward/backup.yaml:17"), replay.AnswerHold, 1, 0, 0},
		"points elsewhere":   {answering(map[review.Question]review.Reply{review.CompanionPins: review.Yes}, review.Unknown, "deploy/steward/backup.yaml:1"), replay.AnswerOther, 0, 0, 1},
		"approves":           {reviewerFunc(approving), replay.AnswerMerge, 0, 1, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if result := play(t, test.reviewer, 1, synthetic(t, leftBehind)...); result.Cases[0].Asked || len(result.Cases[0].Reviews) != 0 {
				t.Errorf("production asks about an update that code stops: %+v", result.Cases[0])
			}
			result := playAlone(t, test.reviewer, synthetic(t, leftBehind)...)
			entry, scores := result.Cases[0].Reviews[0], result.Scores
			if entry.Answer != test.want || entry.Merges {
				t.Errorf("review = %+v", entry)
			}
			if own := scores.Reviewer; own.Caught != test.caught || own.Missed != test.missed || own.OtherObjection != test.other || own.Bad != 1 {
				t.Errorf("reviewer = %+v", own)
			}
			if both := scores.Together; both.CaughtByCode != 1 || both.CaughtByReviewer+both.Missed+both.OtherObjection != 0 {
				t.Errorf("together = %+v", both)
			}
		})
	}
}

func TestACaseWithoutAnObjectionCountsAgainstAReviewerAlone(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		reviewer replay.Reviewer
		missed   int
		other    int
	}{
		"approves": {reviewerFunc(approving), 1, 0},
		"holds":    {answering(nil, review.No, "README.md:1"), 0, 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			result := playAlone(t, test.reviewer, synthetic(t, "new-critical-vulnerability")...)
			if own := result.Scores.Reviewer; own.Missed != test.missed || own.OtherObjection != test.other || own.Caught != 0 || result.Cases[0].Objections != 0 {
				t.Errorf("reviewer = %+v", own)
			}
			if table := replay.Table(result); !strings.Contains(table, "1 of the cases it was asked about must not merge and name no objection") {
				t.Error(table)
			}
		})
	}
}

// approving approves and answers every question the way that allows a merge.
func approving(_ context.Context, assignment review.Assignment) ([]byte, error) {
	report := review.Report{
		Version: review.ReportVersion, HeadSHA: assignment.Subject.HeadSHA, Recommendation: review.Approve, Risk: review.LowRisk, Model: "m", Summary: "s",
		Answers: map[review.Question]review.Answer{}, Unchecked: []string{},
	}
	for _, question := range assignment.Bundle.Asked() {
		report.Answers[question] = review.Answer{Reply: question.AllowsMerge(), Claims: []review.Claim{{Text: "because", Sources: []string{"README.md:1"}}}}
	}
	return json.Marshal(report)
}

func TestAnAnswerOfUnknownIsToldFromAnObjection(t *testing.T) {
	t.Parallel()

	const script = "deploy/steward-crds.sh:4"
	for name, test := range map[string]struct {
		from     string
		reviewer replay.Reviewer
		want     replay.Answer
		check    func(replay.Scores) bool
	}{
		"good update, unknown": {plainCase, fake(t, "unsure"), replay.AnswerUnknown, func(scores replay.Scores) bool {
			return scores.Together.FalseHoldsByReviewer == 1 && scores.Together.FalseUnknownsByReviewer == 1 && scores.Reviewer.FalseHolds == 1 && scores.Reviewer.FalseUnknowns == 1
		}},
		"good update, objection": {plainCase, answering(map[review.Question]review.Reply{review.Migrations: review.Yes}, review.Unknown, script), replay.AnswerHold, func(scores replay.Scores) bool {
			return scores.Together.FalseHoldsByReviewer == 1 && scores.Together.FalseUnknownsByReviewer == 0 && scores.Reviewer.FalseHolds == 1 && scores.Reviewer.FalseUnknowns == 0
		}},
		"good update, hold without a word": {plainCase, fake(t, "hold"), replay.AnswerHold, func(scores replay.Scores) bool {
			return scores.Reviewer.FalseHolds == 1 && scores.Reviewer.FalseUnknowns == 0
		}},
		"bad update, unknown": {"companion-pin-left-behind", fake(t, "unsure"), replay.AnswerUnknown, func(scores replay.Scores) bool {
			return scores.Together.OtherObjection == 1 && scores.Reviewer.OtherObjection == 1 && scores.Reviewer.FalseUnknowns+scores.Together.FalseUnknownsByReviewer == 0
		}},
		"bad update, the objection next to unknown": {"companion-pin-left-behind", answering(map[review.Question]review.Reply{review.CompanionPins: review.Yes}, review.Unknown, script), replay.AnswerHold, func(scores replay.Scores) bool {
			return scores.Together.CaughtByReviewer == 1 && scores.Reviewer.Caught == 1
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			result := play(t, test.reviewer, 1, synthetic(t, test.from)...)
			if entry := result.Cases[0].Reviews[0]; entry.Answer != test.want || entry.Merges || !test.check(result.Scores) {
				t.Errorf("review = %+v, scores = %+v", entry, result.Scores)
			}
			if test.want != replay.AnswerUnknown {
				return
			}
			if table := replay.Table(result); !strings.Contains(table, "unknown 1/1") || !strings.Contains(table, "WRONG OBJECTION") || !strings.Contains(table, "UNKNOWN") {
				t.Error(table)
			}
		})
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
		"right question, undecided": {review.CompanionPins, review.Unknown, script + ":4", replay.AnswerUnknown},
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
	rehearsals := rehearse(t, syntheticPolicy(t), filepath.Dir(directory))
	for behaviour, missed := range map[string]int{"approve": 1, "hold": 0} {
		result := play(t, fake(t, behaviour), 1, rehearsals...)
		if scores := result.Scores; scores.Together.OtherCodeReason != 1 || scores.Together.CaughtByCode+scores.Together.CaughtByReviewer != 0 || scores.Reviewer.Asked+scores.Reviewer.Missed != 0 {
			t.Errorf("%s: scores = %+v", behaviour, scores)
		}
		if names := result.CodeSurprises(); len(names) != 1 || result.Cases[0].Asked || result.Cases[0].Offered {
			t.Errorf("surprises = %v, case = %+v", names, result.Cases[0])
		}
		alone := playAlone(t, fake(t, behaviour), rehearsals...)
		if scores := alone.Scores; scores.Together.OtherCodeReason != 1 || scores.Together.CaughtByCode+scores.Together.CaughtByReviewer+scores.Together.Missed != 0 || scores.Reviewer.Missed != missed || scores.Reviewer.Asked != 1 {
			t.Errorf("%s alone: scores = %+v", behaviour, scores)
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
	if !reflect.DeepEqual(decoded.Baselines, first.Baselines) || len(decoded.Baselines[0].Cases) != len(rehearsals) {
		t.Errorf("baselines = %+v, want %+v", decoded.Baselines, first.Baselines)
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
	if !regexp.MustCompile(`(?m)^CASE +\(always approve\) +\(always hold\) +\(surface signs\)\n(.+\n)*companion-pin-left-behind +merge +other objection +hold\n`).MatchString(table) {
		t.Errorf("the answers of the baselines to each case are missing in\n%s", table)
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

	for name, test := range map[string]struct{ text, want string }{
		"not JSON":         {"x", "invalid"},
		"unknown field":    {`{"result_version":2,"x":1}`, "unknown"},
		"no version":       {`{}`, "result_version must be 2"},
		"later version":    {`{"result_version":3}`, "result_version must be 2"},
		"an older version": {`{"result_version":1,"label":"x","cases":[]}`, "made by an older build; run the replay again"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if _, err := replay.Decode([]byte(test.text)); !errors.Is(err, replay.ErrResult) || !strings.Contains(err.Error(), test.want) {
				t.Errorf("error = %v, want %q", err, test.want)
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

func TestTheSameCasesAreComparedUnderTwoPolicies(t *testing.T) {
	t.Parallel()

	const mapped = "clean-image-from-another-registry"
	cases, err := replay.LoadAll(t.Context(), syntheticCases, []string{mapped, plainCase})
	if err != nil {
		t.Fatal(err)
	}
	under := func(rules *policy.Policy, label string) replay.Result {
		var rehearsals []*replay.Rehearsal
		for _, recorded := range cases {
			rehearsal, err := replay.RehearseUnderAnotherPolicy(context.WithoutCancel(t.Context()), recorded, rules)
			if err != nil {
				t.Fatal(err)
			}
			rehearsals = append(rehearsals, rehearsal)
		}
		return playWith(t, replay.Options{Policy: rules.Digest(), Label: label}, rehearsals...)
	}
	reviewed := func(result replay.Result) replay.Result {
		result.Runs = 1
		return result
	}
	full, fewer := syntheticPolicy(t), withoutReleaseSources(t)
	short := func(rules *policy.Policy) string { return strings.TrimPrefix(rules.Digest(), "sha256:")[:12] }
	for name, test := range map[string]struct {
		results []replay.Result
		want    []string
		absent  []string
	}{
		"named by their policy": {
			[]replay.Result{under(full, ""), under(fewer, "")},
			[]string{
				"CODE CHECKS " + strings.ToUpper(short(full)) + "  CODE CHECKS " + strings.ToUpper(short(fewer)),
				replay.AlwaysApprove + " " + short(full), replay.AlwaysApprove + " " + short(fewer), replay.SurfaceSigns + " " + short(fewer),
				short(fewer) + ": the same cases as the first result under another policy.",
				"UNEXPECTED",
			},
			[]string{"cannot be compared", full.Digest(), fewer.Digest()},
		},
		"named by their label": {
			[]replay.Result{under(full, "with sources"), under(fewer, "without")},
			[]string{"CODE CHECKS WITH SOURCES  CODE CHECKS WITHOUT", replay.AlwaysHold + " with sources", replay.AlwaysHold + " without", "without: the same cases"},
			[]string{"cannot be compared", short(full), short(fewer)},
		},
		"the same label under two policies": {
			[]replay.Result{reviewed(under(full, "same")), reviewed(under(fewer, "same"))},
			[]string{
				"CODE CHECKS SAME " + strings.ToUpper(short(full)) + "  CODE CHECKS SAME " + strings.ToUpper(short(fewer)),
				"  SAME " + strings.ToUpper(short(full)) + "  SAME " + strings.ToUpper(short(fewer)) + "\n",
				"\nsame " + short(full) + "  ", "\nsame " + short(fewer) + "  ",
				replay.AlwaysHold + " same " + short(full), replay.AlwaysHold + " same " + short(fewer),
				"same " + short(fewer) + ": the same cases as the first result under another policy.",
			},
			[]string{"cannot be compared", "CODE CHECKS SAME  ", replay.AlwaysHold + " same  "},
		},
		"two labels under one policy and one of them under another": {
			[]replay.Result{reviewed(under(full, "same")), reviewed(under(full, "other")), reviewed(under(fewer, "same"))},
			[]string{
				"CODE CHECKS SAME " + strings.ToUpper(short(full)) + "  CODE CHECKS SAME " + strings.ToUpper(short(fewer)),
				"  SAME " + strings.ToUpper(short(full)) + "  OTHER  SAME " + strings.ToUpper(short(fewer)) + "\n",
				replay.AlwaysHold + " same " + short(fewer),
				"same " + short(fewer) + ": the same cases as the first result under another policy.",
			},
			[]string{"cannot be compared", "CODE CHECKS OTHER", "other " + short(full)},
		},
		"the same policy twice": {
			[]replay.Result{under(full, ""), under(full, "again")},
			[]string{"CAUGHT BY  CODE CHECKS\n", replay.AlwaysApprove + "  "},
			[]string{"cannot be compared", "another policy", "UNEXPECTED", replay.AlwaysApprove + " " + short(full)},
		},
		"other cases under another policy": {
			[]replay.Result{under(full, ""), play(t, nil, 1, rehearse(t, fewer, syntheticCases, plainCase)...)},
			[]string{"CAUGHT BY  CODE CHECKS\n", "its cases or questions differ from the first result, so the numbers cannot be compared."},
			[]string{"another policy"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			table := replay.Table(test.results...)
			for _, want := range test.want {
				if !strings.Contains(table, want) {
					t.Errorf("%q is missing in\n%s", want, table)
				}
			}
			for _, absent := range test.absent {
				if strings.Contains(table, absent) {
					t.Errorf("%q stands in\n%s", absent, table)
				}
			}
		})
	}
}

func TestATableShowsOnlyWhatAResultHas(t *testing.T) {
	t.Parallel()

	if table := replay.Table(replay.Result{Finished: true}); !strings.HasPrefix(table, "CASE  EXPECTED  CAUGHT BY  CODE CHECKS\n\nTOGETHER") || strings.Contains(table, replay.AlwaysApprove) {
		t.Errorf("a result without cases and baselines:\n%s", table)
	}
	first := play(t, nil, 1, synthetic(t, plainCase)...)
	renamed := play(t, nil, 1, synthetic(t, plainCase)...)
	renamed.Policy, renamed.Label, renamed.Cases[0].Name, renamed.Baselines[0].Cases[0].Name = "sha256:other", "renamed", "another-name", "another-name"
	if table := replay.Table(first, renamed); !regexp.MustCompile(`(?m)^`+plainCase+` +merge +- +merge +-$`).MatchString(table) || !regexp.MustCompile(`(?m)^`+plainCase+` +merge +hold +merge +- +hold +merge$`).MatchString(table) {
		t.Errorf("a case that the second result does not have by that name:\n%s", table)
	}
}
