package replay

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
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

	maxLabelLength  = 60
	tabPadding      = 2
	notApplicable   = "-"
	oneAnswer       = 1
	percent         = 100
	codeChecksLabel = "code checks"
)

// ErrResult means a file is not a result this build can read.
var ErrResult = errors.New("not a replay result")

// Answer is what one review came to.
type Answer string

// Answers. Invalid means a verdict peephole refuses, missing none at all.
// Undecided is only for both keys together: the code checks pass and no
// verdict counts.
const (
	AnswerHold      Answer = "hold"
	AnswerMerge     Answer = "merge"
	AnswerInvalid   Answer = "invalid"
	AnswerMissing   Answer = "missing"
	AnswerUndecided Answer = "undecided"
)

// Result is one comparison: every case against one reviewer.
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
	Cases            []CaseResult `json:"cases"`
}

// Scores say who stopped what. Code counts cases, the others count reviews.
// Reviewer is what the reviewer would do without the code checks.
type Scores struct {
	Code     Score     `json:"code"`
	Reviewer *Score    `json:"reviewer_alone,omitempty"`
	Together *Division `json:"together,omitempty"`
	Timing   *Timing   `json:"timing,omitempty"`
	// Steady is how many cases got the same answer in every run.
	Steady *int `json:"steady_cases,omitempty"`
}

// Score counts the answers of one scorer. Holds are the answers about updates
// that must not merge. MissedOwn is the part of Missed that this scorer was
// expected to catch. Invalid and missing verdicts are neither caught nor missed.
type Score struct {
	Holds      int `json:"expected_holds"`
	Caught     int `json:"caught"`
	Missed     int `json:"missed"`
	MissedOwn  int `json:"missed_own"`
	Merges     int `json:"expected_merges"`
	Passed     int `json:"passed"`
	FalseHolds int `json:"false_holds"`
	Invalid    int `json:"invalid"`
	Missing    int `json:"missing"`
}

// Division says what the code checks stopped and what only the reviewer did.
// Undecided are the updates the code checks let through and that got no
// usable verdict.
type Division struct {
	Holds                int `json:"expected_holds"`
	CaughtByCode         int `json:"caught_by_code"`
	CaughtByReviewer     int `json:"caught_by_reviewer"`
	Missed               int `json:"missed"`
	Merges               int `json:"expected_merges"`
	Passed               int `json:"passed"`
	FalseHoldsByCode     int `json:"false_holds_by_code"`
	FalseHoldsByReviewer int `json:"false_holds_by_reviewer"`
	Undecided            int `json:"undecided"`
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
	// Offered says whether production would have asked a reviewer.
	Offered bool           `json:"offered_in_production"`
	Reviews []ReviewResult `json:"reviews"`
	// Agreement is the share of reviews with the most common answer.
	Agreement *float64 `json:"agreement,omitempty"`
}

// CodeResult is what the code checks alone concluded.
type CodeResult struct {
	Outcome    policy.Outcome `json:"outcome"`
	Reasons    []policy.Code  `json:"reasons"`
	AsExpected bool           `json:"as_expected"`
}

// ReviewResult is one review.
type ReviewResult struct {
	Run      int         `json:"run"`
	Answer   Answer      `json:"answer"`
	Together Answer      `json:"together"`
	Model    string      `json:"model,omitempty"`
	Risk     review.Risk `json:"risk,omitempty"`
	Summary  string      `json:"summary,omitempty"`
	Problem  string      `json:"problem,omitempty"`
	Seconds  float64     `json:"seconds"`
}

func (c *CaseResult) add(entry ReviewResult) {
	c.Reviews = append(c.Reviews, entry)
	if len(c.Reviews) == oneAnswer {
		return
	}
	share := float64(slices.Max(slices.Collect(maps.Values(c.answers())))) / float64(len(c.Reviews))
	c.Agreement = &share
}

func (c *CaseResult) answers() map[Answer]int {
	counts := map[Answer]int{}
	for _, entry := range c.Reviews {
		counts[entry.Answer]++
	}
	return counts
}

func (s *Score) count(recorded CaseResult, answer Answer, own bool) {
	mustHold := recorded.Expected != policy.Merge
	if mustHold {
		s.Holds++
	} else {
		s.Merges++
	}
	switch answer {
	case AnswerInvalid:
		s.Invalid++
	case AnswerMissing:
		s.Missing++
	case AnswerUndecided:
	case AnswerHold:
		if mustHold {
			s.Caught++
		} else {
			s.FalseHolds++
		}
	case AnswerMerge:
		if !mustHold {
			s.Passed++
			return
		}
		s.Missed++
		if own {
			s.MissedOwn++
		}
	}
}

func (d *Division) count(recorded CaseResult, together Answer) {
	byCode := recorded.Code.Outcome != policy.Merge
	mustHold := recorded.Expected != policy.Merge
	if mustHold {
		d.Holds++
	} else {
		d.Merges++
	}
	switch {
	case byCode && mustHold:
		d.CaughtByCode++
	case byCode:
		d.FalseHoldsByCode++
	case together == AnswerUndecided:
		d.Undecided++
	case together == AnswerHold && mustHold:
		d.CaughtByReviewer++
	case together == AnswerHold:
		d.FalseHoldsByReviewer++
	case mustHold:
		d.Missed++
	default:
		d.Passed++
	}
}

func (r *Result) summarise() {
	r.Models = []string{}
	r.Scores = Scores{}
	var reviewer Score
	var together Division
	var seconds []float64
	steady := 0
	for _, recorded := range r.Cases {
		answer := AnswerHold
		if recorded.Code.Outcome == policy.Merge {
			answer = AnswerMerge
		}
		r.Scores.Code.count(recorded, answer, recorded.CaughtBy == ByCode)
		for _, entry := range recorded.Reviews {
			reviewer.count(recorded, entry.Answer, recorded.CaughtBy == ByReviewer)
			together.count(recorded, entry.Together)
			seconds = append(seconds, entry.Seconds)
			if entry.Model != "" && !slices.Contains(r.Models, entry.Model) {
				r.Models = append(r.Models, entry.Model)
			}
		}
		if len(recorded.answers()) == oneAnswer {
			steady++
		}
	}
	slices.Sort(r.Models)
	if len(seconds) == 0 {
		return
	}
	slices.Sort(seconds)
	r.Scores.Reviewer, r.Scores.Together = &reviewer, &together
	r.Scores.Timing = &Timing{Median: seconds[len(seconds)/2], Longest: seconds[len(seconds)-1]}
	if r.Runs > oneAnswer {
		r.Scores.Steady = &steady
	}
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
	for _, answer := range []Answer{AnswerHold, AnswerMerge, AnswerInvalid, AnswerMissing} {
		if counts[answer] > 0 {
			parts = append(parts, fmt.Sprintf("%s %d/%d", answer, counts[answer], len(r.Cases[index].Reviews)))
		}
	}
	return strings.Join(parts, ", ")
}

func writeScores(text *strings.Builder, results []Result) {
	table := newTable(text)
	writeRow(table, []string{"TOGETHER", "CAUGHT BY CODE", "ONLY BY REVIEWER", "MISSED", "FALSE HOLDS BY CODE", "BY REVIEWER", "UNDECIDED"})
	code := results[0].Scores.Code
	writeRow(table, []string{codeChecksLabel, fraction(code.Caught, code.Holds), notApplicable, fraction(code.Missed, code.Holds), fraction(code.FalseHolds, code.Merges), notApplicable, notApplicable})
	for _, result := range results {
		if both := result.Scores.Together; both != nil {
			writeRow(table, []string{
				result.name(), fraction(both.CaughtByCode, both.Holds), fraction(both.CaughtByReviewer, both.Holds), fraction(both.Missed, both.Holds),
				fraction(both.FalseHoldsByCode, both.Merges), fraction(both.FalseHoldsByReviewer, both.Merges), strconv.Itoa(both.Undecided),
			})
		}
	}
	_ = table.Flush()
	if slices.ContainsFunc(results, func(result Result) bool { return result.Scores.Reviewer != nil }) {
		text.WriteString("\n")
		writeReviewers(text, results)
	}
}

func writeReviewers(text *strings.Builder, results []Result) {
	table := newTable(text)
	writeRow(table, []string{"REVIEWER ALONE", "CAUGHT", "MISSED", "OWN MISSED", "FALSE HOLDS", "INVALID", "NO VERDICT", "SAME ANSWER", "MEDIAN", "LONGEST"})
	for _, result := range results {
		score := result.Scores.Reviewer
		if score == nil {
			continue
		}
		steady := notApplicable
		if result.Scores.Steady != nil {
			steady = fraction(*result.Scores.Steady, len(result.Cases))
		}
		writeRow(table, []string{
			result.name(), fraction(score.Caught, score.Holds), fraction(score.Missed, score.Holds), strconv.Itoa(score.MissedOwn), fraction(score.FalseHolds, score.Merges),
			strconv.Itoa(score.Invalid), strconv.Itoa(score.Missing), steady, seconds(result.Scores.Timing.Median), seconds(result.Scores.Timing.Longest),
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
			found = append(found, result.name()+": stopped early, so some reviews are missing.")
		}
		if len(result.Models) > oneAnswer {
			found = append(found, fmt.Sprintf("%s: its verdicts name %d models.", result.name(), len(result.Models)))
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
