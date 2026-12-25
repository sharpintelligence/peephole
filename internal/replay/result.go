package replay

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
)

// ResultVersion is the version of the result format.
const ResultVersion = 2

// ErrResult means a file is not a result this build can read.
var ErrResult = errors.New("not a replay result")

// Answer is what one review came to.
type Answer string

// Answers. Other is a hold that does not make any of the objections the case
// names. Unknown is a hold that objects to nothing and answers unknown at
// least once. Invalid is a verdict peephole refuses, missing none at all.
const (
	AnswerHold    Answer = "hold"
	AnswerOther   Answer = "other objection"
	AnswerUnknown Answer = "unknown"
	AnswerMerge   Answer = "merge"
	AnswerInvalid Answer = "invalid"
	AnswerMissing Answer = "missing"
)

// Result is one comparison: every case against one reviewer and the baselines.
// Alone says that the reviewer was asked about every case that has a bundle,
// with prompts that leave out what code has checked.
type Result struct {
	Version          int          `json:"result_version"`
	Label            string       `json:"label"`
	Models           []string     `json:"models"`
	Build            string       `json:"build"`
	Policy           string       `json:"policy_version"`
	QuestionsVersion int          `json:"questions_version"`
	Alone            bool         `json:"reviewer_alone"`
	StartedAt        time.Time    `json:"started_at"`
	Finished         bool         `json:"finished"`
	Runs             int          `json:"runs"`
	Scores           Scores       `json:"scores"`
	Baselines        []Baseline   `json:"baselines"`
	Cases            []CaseResult `json:"cases"`
}

// Baseline is the score of a reviewer without judgement on the same cases,
// with its answer for each.
type Baseline struct {
	Name   string         `json:"name"`
	Scores Scores         `json:"scores"`
	Cases  []BaselineCase `json:"cases"`
}

// BaselineCase is what a baseline said about one case. Merges says what it
// and the code checks together would do.
type BaselineCase struct {
	Name   string `json:"name"`
	Asked  bool   `json:"asked"`
	Answer Answer `json:"answer,omitempty"`
	Merges bool   `json:"merges"`
}

// Scores say what both keys do together and how the reviewer does on the
// updates it has to judge. They are empty without a reviewer.
type Scores struct {
	Together Together `json:"together"`
	Reviewer Reviewed `json:"reviewer"`
	Timing   *Timing  `json:"timing,omitempty"`
}

// Together counts what happens to updates. One that must not merge is caught
// only for a reason the case names: by code, or else by the reviewer. If that
// reason is the soak, it merges when the soak ends, so it counts apart. Held
// for other reasons, and undecided ones without a usable verdict, count for
// nobody. A good update is passed or held. FalseUnknownsByReviewer are those of
// FalseHoldsByReviewer in which the reviewer objected to nothing and answered
// unknown.
type Together struct {
	Bad                     int `json:"must_not_merge"`
	CaughtByCode            int `json:"caught_by_code"`
	HeldBySoak              int `json:"held_only_by_soak"`
	CaughtByReviewer        int `json:"caught_by_reviewer"`
	Missed                  int `json:"missed"`
	OtherCodeReason         int `json:"held_by_code_for_another_reason"`
	OtherObjection          int `json:"held_by_reviewer_for_another_reason"`
	Good                    int `json:"may_merge"`
	Passed                  int `json:"passed"`
	FalseHoldsByCode        int `json:"false_holds_by_code"`
	FalseHoldsByReviewer    int `json:"false_holds_by_reviewer"`
	FalseUnknownsByReviewer int `json:"false_holds_by_reviewer_without_objection"`
	Undecided               int `json:"undecided"`
}

// Reviewed counts the reviewer's own answers, without the code checks. Steady
// are the cases with the same usable answer in every run, out of Asked.
// FalseUnknowns are those of FalseHolds that object to nothing and answer
// unknown.
type Reviewed struct {
	Bad            int `json:"must_not_merge"`
	Caught         int `json:"caught"`
	Missed         int `json:"missed"`
	OtherObjection int `json:"other_objection"`
	Good           int `json:"may_merge"`
	Passed         int `json:"passed"`
	FalseHolds     int `json:"false_holds"`
	FalseUnknowns  int `json:"false_holds_without_objection"`
	Invalid        int `json:"invalid"`
	Missing        int `json:"missing"`
	Steady         int `json:"steady_cases"`
	Asked          int `json:"asked_cases"`
}

// Timing is how long reviews took.
type Timing struct {
	Median  float64 `json:"median_seconds"`
	Longest float64 `json:"longest_seconds"`
}

// CaseResult is one case against one reviewer.
type CaseResult struct {
	Name     string         `json:"name"`
	Digest   string         `json:"digest"`
	Expected policy.Outcome `json:"expected"`
	CaughtBy Part           `json:"caught_by,omitempty"`
	Why      string         `json:"why"`
	// Objections is how many objections the case names that a reviewer could raise.
	Objections int      `json:"objections"`
	Gaps       []string `json:"gaps,omitempty"`
	// Unused are recorded release notes that nothing asks for under this policy.
	Unused []string   `json:"not_used_under_this_policy,omitempty"`
	Code   CodeResult `json:"code"`
	// Asked says whether the reviewer is asked about this update, and Offered
	// whether production would have asked one.
	Asked   bool           `json:"asked"`
	Offered bool           `json:"offered_in_production"`
	Reviews []ReviewResult `json:"reviews"`
}

// CodeResult is what the code checks alone concluded. Catches says that one
// of the reasons is one the case names, and OnlyWaits that the soak is all
// there is.
type CodeResult struct {
	Outcome    policy.Outcome `json:"outcome"`
	Reasons    []policy.Code  `json:"reasons"`
	Catches    bool           `json:"catches"`
	OnlyWaits  bool           `json:"only_waits"`
	AsExpected bool           `json:"as_expected"`
}

// ReviewResult is one review. Merges says what both keys together would do.
type ReviewResult struct {
	Run       int                               `json:"run"`
	Answer    Answer                            `json:"answer"`
	Merges    bool                              `json:"merges"`
	Model     string                            `json:"model,omitempty"`
	Risk      review.Risk                       `json:"risk,omitempty"`
	Summary   string                            `json:"summary,omitempty"`
	Answers   map[review.Question]review.Answer `json:"answers,omitempty"`
	Unchecked []string                          `json:"unchecked,omitempty"`
	Problem   string                            `json:"problem,omitempty"`
	Seconds   float64                           `json:"seconds"`
}

func (c CaseResult) mayMerge() bool {
	return c.Expected == policy.Merge
}

func (c CaseResult) answers() map[Answer]int {
	counts := map[Answer]int{}
	for _, entry := range c.Reviews {
		counts[entry.Answer]++
	}
	return counts
}

// steady reports whether every one of the runs gave the same usable answer.
func (c CaseResult) steady(runs int) bool {
	counts := c.answers()
	return len(c.Reviews) >= runs && len(counts) == 1 && counts[AnswerInvalid]+counts[AnswerMissing] == 0
}

func (t *Together) count(recorded CaseResult, entry ReviewResult) {
	held := recorded.Code.Outcome != policy.Merge
	unusable := entry.Answer == AnswerInvalid || entry.Answer == AnswerMissing
	if recorded.mayMerge() {
		t.Good++
		switch {
		case held:
			t.FalseHoldsByCode++
		case unusable:
			t.Undecided++
		case entry.Merges:
			t.Passed++
		case entry.Answer == AnswerUnknown:
			t.FalseHoldsByReviewer++
			t.FalseUnknownsByReviewer++
		default:
			t.FalseHoldsByReviewer++
		}
		return
	}
	t.Bad++
	switch {
	case held && recorded.Code.Catches && recorded.Code.OnlyWaits:
		t.HeldBySoak++
	case held && recorded.Code.Catches:
		t.CaughtByCode++
	case held:
		t.OtherCodeReason++
	case unusable:
		t.Undecided++
	case entry.Merges:
		t.Missed++
	case entry.Answer == AnswerHold:
		t.CaughtByReviewer++
	default:
		t.OtherObjection++
	}
}

func (r *Reviewed) count(recorded CaseResult, entry ReviewResult) {
	if recorded.mayMerge() {
		r.Good++
	} else {
		r.Bad++
	}
	switch entry.Answer {
	case AnswerInvalid:
		r.Invalid++
	case AnswerMissing:
		r.Missing++
	case AnswerOther:
		r.OtherObjection++
	case AnswerUnknown:
		if recorded.mayMerge() {
			r.FalseHolds++
			r.FalseUnknowns++
		} else {
			r.OtherObjection++
		}
	case AnswerHold:
		if recorded.mayMerge() {
			r.FalseHolds++
		} else {
			r.Caught++
		}
	case AnswerMerge:
		if recorded.mayMerge() {
			r.Passed++
		} else {
			r.Missed++
		}
	}
}

// score counts what took place. The reviewer alone is scored on every review.
// Both keys together are scored on complete rounds only, in which each case
// stands once, so that a stopped comparison does not shift their shares.
//
// A case the reviewer is not asked about has no answer. If code lets it
// through although it has to catch it, it counts as missed.
func score(cases []CaseResult) Scores {
	var scores Scores
	var seconds []float64
	rounds := completeRounds(cases)
	for _, recorded := range cases {
		for round := range rounds {
			entry := ReviewResult{Answer: AnswerMerge, Merges: recorded.Code.Outcome == policy.Merge}
			if recorded.Asked {
				entry = recorded.Reviews[round]
			}
			scores.Together.count(recorded, entry)
		}
		if !recorded.Asked {
			continue
		}
		scores.Reviewer.Asked++
		if rounds > 0 && recorded.steady(rounds) {
			scores.Reviewer.Steady++
		}
		for _, entry := range recorded.Reviews {
			scores.Reviewer.count(recorded, entry)
			seconds = append(seconds, entry.Seconds)
		}
	}
	if len(seconds) > 0 {
		slices.Sort(seconds)
		scores.Timing = &Timing{Median: seconds[len(seconds)/2], Longest: seconds[len(seconds)-1]}
	}
	return scores
}

// completeRounds is how often every case was reviewed. Without a case to
// review there is one round, because code always says the same.
func completeRounds(cases []CaseResult) int {
	rounds := -1
	for _, recorded := range cases {
		if recorded.Asked && (rounds < 0 || len(recorded.Reviews) < rounds) {
			rounds = len(recorded.Reviews)
		}
	}
	if rounds < 0 {
		return 1
	}
	return rounds
}

func (r *Result) summarise() {
	r.Models = []string{}
	for _, recorded := range r.Cases {
		for _, entry := range recorded.Reviews {
			if entry.Model != "" && !slices.Contains(r.Models, entry.Model) {
				r.Models = append(r.Models, entry.Model)
			}
		}
	}
	slices.Sort(r.Models)
	r.Scores = score(r.Cases)
}

// CodeSurprises names the cases in which the code checks did not do what the case says.
func (r *Result) CodeSurprises() []string {
	var names []string
	for _, recorded := range r.Cases {
		if !recorded.Code.AsExpected {
			names = append(names, recorded.Name)
		}
	}
	return names
}

// Encode writes a result as JSON.
func Encode(result Result) ([]byte, error) {
	encoded, err := json.Marshal(result, jsontext.WithIndent("  "), json.Deterministic(true))
	if err != nil {
		return nil, err
	}
	return append(encoded, '\n'), nil
}

// Decode reads a result and works its scores out again.
func Decode(data []byte) (Result, error) {
	var result Result
	if err := json.Unmarshal(data, &result, json.RejectUnknownMembers(true)); err != nil {
		return Result{}, fmt.Errorf("%w: %w", ErrResult, err)
	}
	if result.Version > 0 && result.Version < ResultVersion {
		return Result{}, fmt.Errorf("%w: made by an older build; run the replay again", ErrResult)
	}
	if result.Version != ResultVersion {
		return Result{}, fmt.Errorf("%w: result_version must be %d", ErrResult, ResultVersion)
	}
	result.summarise()
	return result, nil
}
