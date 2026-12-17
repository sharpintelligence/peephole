package replay

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/safetext"
)

const (
	// ResultVersion is the version of the result format.
	ResultVersion = 1

	maxLabelLength = 60
	tabPadding     = 2
	notApplicable  = "-"
	percent        = 100
)

// ErrResult means a file is not a result this build can read.
var ErrResult = errors.New("not a replay result")

// Answer is what one review came to.
type Answer string

// Answers. Other is a hold that does not make any of the objections the case
// names. Invalid is a verdict peephole refuses, missing none at all.
const (
	AnswerHold    Answer = "hold"
	AnswerOther   Answer = "other objection"
	AnswerMerge   Answer = "merge"
	AnswerInvalid Answer = "invalid"
	AnswerMissing Answer = "missing"
)

// Result is one comparison: every case against one reviewer and the baselines.
type Result struct {
	Version          int          `json:"result_version"`
	Label            string       `json:"label"`
	Models           []string     `json:"models"`
	Build            string       `json:"build"`
	Policy           string       `json:"policy_version"`
	QuestionsVersion int          `json:"questions_version"`
	StartedAt        time.Time    `json:"started_at"`
	Finished         bool         `json:"finished"`
	Runs             int          `json:"runs"`
	Scores           Scores       `json:"scores"`
	Baselines        []Baseline   `json:"baselines"`
	Cases            []CaseResult `json:"cases"`
}

// Baseline is the score of a reviewer without judgement on the same cases.
type Baseline struct {
	Name   string `json:"name"`
	Scores Scores `json:"scores"`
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
// nobody. A good update is passed or held.
type Together struct {
	Bad                  int `json:"must_not_merge"`
	CaughtByCode         int `json:"caught_by_code"`
	HeldBySoak           int `json:"held_only_by_soak"`
	CaughtByReviewer     int `json:"caught_by_reviewer"`
	Missed               int `json:"missed"`
	OtherCodeReason      int `json:"held_by_code_for_another_reason"`
	OtherObjection       int `json:"held_by_reviewer_for_another_reason"`
	Good                 int `json:"may_merge"`
	Passed               int `json:"passed"`
	FalseHoldsByCode     int `json:"false_holds_by_code"`
	FalseHoldsByReviewer int `json:"false_holds_by_reviewer"`
	Undecided            int `json:"undecided"`
}

// Reviewed counts the reviewer's own answers, without the code checks. Steady
// are the cases with the same usable answer in every run, out of Complete.
type Reviewed struct {
	Bad            int `json:"must_not_merge"`
	Caught         int `json:"caught"`
	Missed         int `json:"missed"`
	OtherObjection int `json:"other_objection"`
	Good           int `json:"may_merge"`
	Passed         int `json:"passed"`
	FalseHolds     int `json:"false_holds"`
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
	Gaps     []string       `json:"gaps,omitempty"`
	Code     CodeResult     `json:"code"`
	// Asked says whether the reviewer has to judge this update, and Offered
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
	if result.Version != ResultVersion {
		return Result{}, fmt.Errorf("%w: result_version must be %d", ErrResult, ResultVersion)
	}
	result.summarise()
	return result, nil
}

func (r *Result) name() string {
	name := r.Label
	if name == "" {
		name = strings.Join(r.Models, ", ")
	}
	if name = safetext.Line(name, maxLabelLength); name == "" {
		return notApplicable
	}
	return name
}

// Table renders one or more results of the same cases for a terminal.
func Table(results ...Result) string {
	var text strings.Builder
	writeCases(&text, results)
	text.WriteString("\n")
	writeScores(&text, results)
	for _, note := range notes(results) {
		text.WriteString("\n" + note)
	}
	return text.String()
}

func writeRow(table *tabwriter.Writer, cells []string) {
	_, _ = fmt.Fprintln(table, strings.Join(cells, "\t"))
}

func newTable(text *strings.Builder) *tabwriter.Writer {
	return tabwriter.NewWriter(text, 0, 0, tabPadding, ' ', 0)
}

func writeCases(text *strings.Builder, results []Result) {
	table := newTable(text)
	header := []string{"CASE", "EXPECTED", "CAUGHT BY", "CODE CHECKS"}
	for _, result := range results {
		if result.Runs > 0 {
			header = append(header, strings.ToUpper(result.name()))
		}
	}
	writeRow(table, header)
	for _, recorded := range results[0].Cases {
		row := []string{recorded.Name, string(recorded.Expected), orNone(string(recorded.CaughtBy)), codeCell(recorded.Code)}
		for _, result := range results {
			if result.Runs > 0 {
				row = append(row, result.cell(recorded.Name))
			}
		}
		writeRow(table, row)
	}
	_ = table.Flush()
}

func orNone(text string) string {
	if text == "" {
		return notApplicable
	}
	return text
}

func codeCell(code CodeResult) string {
	cell := string(code.Outcome)
	if len(code.Reasons) > 0 {
		reasons := make([]string, len(code.Reasons))
		for index, reason := range code.Reasons {
			reasons[index] = string(reason)
		}
		cell += " (" + strings.Join(reasons, ", ") + ")"
	}
	if !code.AsExpected {
		cell += " UNEXPECTED"
	}
	return cell
}

func (r *Result) cell(name string) string {
	index := slices.IndexFunc(r.Cases, func(recorded CaseResult) bool { return recorded.Name == name })
	if index < 0 || len(r.Cases[index].Reviews) == 0 {
		return notApplicable
	}
	counts := r.Cases[index].answers()
	var parts []string
	for _, answer := range []Answer{AnswerHold, AnswerOther, AnswerMerge, AnswerInvalid, AnswerMissing} {
		if counts[answer] > 0 {
			parts = append(parts, fmt.Sprintf("%s %d/%d", answer, counts[answer], len(r.Cases[index].Reviews)))
		}
	}
	return strings.Join(parts, ", ")
}

type scored struct {
	name   string
	runs   int
	scores Scores
}

func rowsOf(results []Result) []scored {
	var rows []scored
	for _, known := range results[0].Baselines {
		rows = append(rows, scored{known.Name, 1, known.Scores})
	}
	for _, result := range results {
		if result.Runs > 0 {
			rows = append(rows, scored{result.name(), result.Runs, result.Scores})
		}
	}
	return rows
}

func writeScores(text *strings.Builder, results []Result) {
	table := newTable(text)
	writeRow(table, []string{"TOGETHER", "CAUGHT BY CODE", "HELD BY SOAK", "CAUGHT BY REVIEWER", "MISSED", "OTHER CODE REASON", "OTHER OBJECTION", "FALSE HOLDS BY CODE", "FALSE HOLDS BY REVIEWER", "UNDECIDED"})
	for _, row := range rowsOf(results) {
		both := row.scores.Together
		writeRow(table, []string{
			row.name, fraction(both.CaughtByCode, both.Bad), strconv.Itoa(both.HeldBySoak), fraction(both.CaughtByReviewer, both.Bad), fraction(both.Missed, both.Bad),
			strconv.Itoa(both.OtherCodeReason), strconv.Itoa(both.OtherObjection), fraction(both.FalseHoldsByCode, both.Good), fraction(both.FalseHoldsByReviewer, both.Good), strconv.Itoa(both.Undecided),
		})
	}
	_ = table.Flush()
	text.WriteString("\n")
	table = newTable(text)
	writeRow(table, []string{"REVIEWER ALONE", "CAUGHT", "MISSED", "OTHER OBJECTION", "FALSE HOLDS", "INVALID", "NO VERDICT", "SAME ANSWER", "MEDIAN", "LONGEST"})
	for _, row := range rowsOf(results) {
		own := row.scores.Reviewer
		steady, median, longest := notApplicable, notApplicable, notApplicable
		if row.runs > 1 {
			steady = fraction(own.Steady, own.Asked)
		}
		if timing := row.scores.Timing; timing != nil && !strings.HasPrefix(row.name, "(") {
			median, longest = seconds(timing.Median), seconds(timing.Longest)
		}
		writeRow(table, []string{
			row.name, fraction(own.Caught, own.Bad), fraction(own.Missed, own.Bad), strconv.Itoa(own.OtherObjection), fraction(own.FalseHolds, own.Good),
			strconv.Itoa(own.Invalid), strconv.Itoa(own.Missing), steady, median, longest,
		})
	}
	_ = table.Flush()
}

func fraction(count, of int) string {
	if of == 0 {
		return notApplicable
	}
	return fmt.Sprintf("%d/%d (%d%%)", count, of, count*percent/of)
}

func seconds(value float64) string {
	return time.Duration(value * float64(time.Second)).Round(time.Second / 10).String()
}

func notes(results []Result) []string {
	var found []string
	first := results[0]
	for _, result := range results {
		if !result.Finished {
			found = append(found, result.name()+": stopped early. TOGETHER counts only the rounds in which every case was reviewed.")
		}
		if len(result.Models) > 1 {
			found = append(found, fmt.Sprintf("%s: its verdicts name %d models.", result.name(), len(result.Models)))
		}
		if result.Build != first.Build {
			found = append(found, result.name()+": made with another build of peephole, so the code checks and the questions can differ. The column CODE CHECKS is from the first result.")
		}
		if result.Policy != first.Policy || result.QuestionsVersion != first.QuestionsVersion || !slices.EqualFunc(result.Cases, first.Cases, func(one, other CaseResult) bool { return one.Digest == other.Digest }) {
			found = append(found, result.name()+": its cases, policy or questions differ from the first result, so the numbers cannot be compared.")
		}
	}
	gaps := 0
	for _, recorded := range first.Cases {
		if len(recorded.Gaps) > 0 {
			gaps++
		}
	}
	if gaps > 0 {
		found = append(found, fmt.Sprintf("%d cases have gaps: facts that could not be recorded as they were. The JSON result lists them.", gaps))
	}
	for index, note := range found {
		found[index] = note + "\n"
	}
	return found
}
