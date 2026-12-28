package replay

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/sharpintelligence/peephole/internal/safetext"
)

const (
	maxLabelLength = 60
	digestLength   = 12
	tabPadding     = 2
	notApplicable  = "-"
	percent        = 100
	listSeparator  = ", "
)

// ErrIncomparable means that two results do not belong in one report.
var ErrIncomparable = errors.New("cannot be compared")

func (r *Result) name() string {
	name := r.Label
	if name == "" {
		name = strings.Join(r.Models, listSeparator)
	}
	if name = safetext.Line(name, maxLabelLength); name == "" {
		return r.policyName()
	}
	return name
}

// policyName tells the results of the same cases under different policies
// apart: by their label, or else by the start of the digest of the policy.
func (r *Result) policyName() string {
	if name := safetext.Line(r.Label, maxLabelLength); name != "" {
		return name
	}
	return r.digestName()
}

func (r *Result) digestName() string {
	_, digest, found := strings.Cut(r.Policy, ":")
	if !found {
		digest = r.Policy
	}
	if digest = safetext.Line(digest, maxLabelLength); len(digest) > digestLength {
		digest = digest[:digestLength]
	}
	if digest == "" {
		return notApplicable
	}
	return digest
}

// distinct adds the start of the digest of its policy to each name that a
// result under another policy has too.
func distinct(names []string, results []Result) []string {
	told := make([]string, len(names))
	for index, name := range names {
		told[index] = name
		digest := results[index].digestName()
		shared := false
		for other, result := range results {
			shared = shared || names[other] == name && result.Policy != results[index].Policy
		}
		if shared && name != digest {
			told[index] = name + " " + digest
		}
	}
	return told
}

func namesOf(results []Result) []string {
	names := make([]string, len(results))
	for index := range results {
		names[index] = results[index].name()
	}
	return distinct(names, results)
}

func (r *Result) sameCasesAs(other Result) bool {
	return r.QuestionsVersion == other.QuestionsVersion && slices.EqualFunc(r.Cases, other.Cases, func(one, another CaseResult) bool { return one.Digest == another.Digest })
}

// underPolicy is the first result made with a policy. Its suffix names the
// policy where a table has more than one.
type underPolicy struct {
	result Result
	suffix string
}

// policiesOf returns the first result, and each later one that has the same
// cases under a policy not seen before.
func policiesOf(results []Result) []underPolicy {
	found := []underPolicy{{result: results[0]}}
	for _, result := range results[1:] {
		known := slices.ContainsFunc(found, func(seen underPolicy) bool { return seen.result.Policy == result.Policy })
		if !known && result.sameCasesAs(results[0]) {
			found = append(found, underPolicy{result: result})
		}
	}
	if len(found) > 1 {
		names, results := make([]string, len(found)), make([]Result, len(found))
		for index := range found {
			names[index], results[index] = found[index].result.policyName(), found[index].result
		}
		for index, name := range distinct(names, results) {
			found[index].suffix = " " + name
		}
	}
	return found
}

// Comparable refuses results under one policy of which only some asked the
// reviewer about every case. Their baselines answer other prompts about other
// cases, and Table shows only those of the first result.
func Comparable(results ...Result) error {
	names := namesOf(results)
	for later, result := range results {
		for earlier, other := range results[:later] {
			if result.Policy == other.Policy && result.Alone != other.Alone {
				return fmt.Errorf("%w: only one of %q and %q was made with --reviewer-alone, and both under the same policy; report them apart", ErrIncomparable, names[earlier], names[later])
			}
		}
	}
	return nil
}

// Table renders one or more results of the same cases for a terminal. Of
// results under different policies it shows the code checks and the baselines
// of each policy.
func Table(results ...Result) string {
	var text strings.Builder
	policies := policiesOf(results)
	writeCases(&text, results, policies)
	text.WriteString("\n")
	writeBaselineCases(&text, policies)
	writeScores(&text, rowsOf(results, policies))
	for _, note := range notes(results) {
		text.WriteString("\n" + note + "\n")
	}
	return text.String()
}

func writeRow(table *tabwriter.Writer, cells []string) {
	_, _ = fmt.Fprintln(table, strings.Join(cells, "\t"))
}

func newTable(text *strings.Builder) *tabwriter.Writer {
	return tabwriter.NewWriter(text, 0, 0, tabPadding, ' ', 0)
}

func (r *Result) find(name string) (CaseResult, bool) {
	index := slices.IndexFunc(r.Cases, func(recorded CaseResult) bool { return recorded.Name == name })
	if index < 0 {
		return CaseResult{}, false
	}
	return r.Cases[index], true
}

func writeCases(text *strings.Builder, results []Result, policies []underPolicy) {
	table := newTable(text)
	header := []string{"CASE", "EXPECTED", "CAUGHT BY"}
	for _, policy := range policies {
		header = append(header, "CODE CHECKS"+strings.ToUpper(policy.suffix))
	}
	for index, name := range namesOf(results) {
		if results[index].Runs > 0 {
			header = append(header, strings.ToUpper(name))
		}
	}
	writeRow(table, header)
	for _, recorded := range results[0].Cases {
		row := []string{recorded.Name, string(recorded.Expected), orNone(string(recorded.CaughtBy))}
		for _, policy := range policies {
			row = append(row, policy.result.codeCell(recorded.Name))
		}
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

func (r *Result) codeCell(name string) string {
	recorded, found := r.find(name)
	if !found {
		return notApplicable
	}
	code := recorded.Code
	cell := string(code.Outcome)
	if len(code.Reasons) > 0 {
		reasons := make([]string, len(code.Reasons))
		for index, reason := range code.Reasons {
			reasons[index] = string(reason)
		}
		cell += " (" + strings.Join(reasons, listSeparator) + ")"
	}
	if !code.AsExpected {
		cell += " UNEXPECTED"
	}
	return cell
}

func (r *Result) cell(name string) string {
	recorded, found := r.find(name)
	if !found || len(recorded.Reviews) == 0 {
		return notApplicable
	}
	counts := recorded.answers()
	var parts []string
	for _, answer := range []Answer{AnswerHold, AnswerOther, AnswerUnknown, AnswerMerge, AnswerInvalid, AnswerMissing} {
		if counts[answer] > 0 {
			parts = append(parts, fmt.Sprintf("%s %d/%d", answer, counts[answer], len(recorded.Reviews)))
		}
	}
	return strings.Join(parts, listSeparator)
}

func (b Baseline) cell(name string) string {
	index := slices.IndexFunc(b.Cases, func(recorded BaselineCase) bool { return recorded.Name == name })
	if index < 0 || !b.Cases[index].Asked {
		return notApplicable
	}
	return string(b.Cases[index].Answer)
}

// writeBaselineCases shows what each baseline said about each case, so that
// an answer of a reviewer can be read next to them.
func writeBaselineCases(text *strings.Builder, policies []underPolicy) {
	header := []string{"CASE"}
	for _, policy := range policies {
		for _, known := range policy.result.Baselines {
			header = append(header, known.Name+policy.suffix)
		}
	}
	if len(header) == 1 {
		return
	}
	table := newTable(text)
	writeRow(table, header)
	for _, recorded := range policies[0].result.Cases {
		row := []string{recorded.Name}
		for _, policy := range policies {
			for _, known := range policy.result.Baselines {
				row = append(row, known.cell(recorded.Name))
			}
		}
		writeRow(table, row)
	}
	_ = table.Flush()
	text.WriteString("\n")
}

type scored struct {
	name     string
	runs     int
	scores   Scores
	baseline bool
}

func rowsOf(results []Result, policies []underPolicy) []scored {
	var rows []scored
	for _, policy := range policies {
		for _, known := range policy.result.Baselines {
			rows = append(rows, scored{name: known.Name + policy.suffix, runs: 1, scores: known.Scores, baseline: true})
		}
	}
	for index, name := range namesOf(results) {
		if result := results[index]; result.Runs > 0 {
			rows = append(rows, scored{name: name, runs: result.Runs, scores: result.Scores})
		}
	}
	return rows
}

func writeScores(text *strings.Builder, rows []scored) {
	table := newTable(text)
	writeRow(table, []string{"TOGETHER", "CAUGHT BY CODE", "HELD BY SOAK", "CAUGHT BY REVIEWER", "MISSED", "OTHER CODE REASON", "OTHER OBJECTION", "FALSE HOLDS BY CODE", "WRONG OBJECTION", "UNKNOWN", "UNDECIDED"})
	for _, row := range rows {
		both := row.scores.Together
		writeRow(table, []string{
			row.name, fraction(both.CaughtByCode, both.Bad), strconv.Itoa(both.HeldBySoak), fraction(both.CaughtByReviewer, both.Bad), fraction(both.Missed, both.Bad),
			strconv.Itoa(both.OtherCodeReason), strconv.Itoa(both.OtherObjection), fraction(both.FalseHoldsByCode, both.Good),
			fraction(both.FalseHoldsByReviewer-both.FalseUnknownsByReviewer, both.Good), fraction(both.FalseUnknownsByReviewer, both.Good), strconv.Itoa(both.Undecided),
		})
	}
	_ = table.Flush()
	text.WriteString("\n")
	table = newTable(text)
	writeRow(table, []string{"REVIEWER ALONE", "CAUGHT", "MISSED", "OTHER OBJECTION", "WRONG OBJECTION", "UNKNOWN", "INVALID", "NO VERDICT", "SAME ANSWER", "MEDIAN", "LONGEST"})
	for _, row := range rows {
		own := row.scores.Reviewer
		steady, median, longest := notApplicable, notApplicable, notApplicable
		if row.runs > 1 {
			steady = fraction(own.Steady, own.Asked)
		}
		if timing := row.scores.Timing; timing != nil && !row.baseline {
			median, longest = seconds(timing.Median), seconds(timing.Longest)
		}
		writeRow(table, []string{
			row.name, fraction(own.Caught, own.Bad), fraction(own.Missed, own.Bad), strconv.Itoa(own.OtherObjection),
			fraction(own.FalseHolds-own.FalseUnknowns, own.Good), fraction(own.FalseUnknowns, own.Good),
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

// namesWhere lists the cases of a result that have a property.
func (r *Result) namesWhere(has func(CaseResult) bool) []string {
	var names []string
	for _, recorded := range r.Cases {
		if has(recorded) {
			names = append(names, recorded.Name)
		}
	}
	return names
}

func notes(results []Result) []string {
	var found []string
	first := results[0]
	names := namesOf(results)
	for index, result := range results {
		name := names[index]
		if !result.Finished {
			found = append(found, name+": stopped early. TOGETHER counts only the rounds in which every case was reviewed.")
		}
		if len(result.Models) > 1 {
			found = append(found, fmt.Sprintf("%s: its verdicts name %d models.", name, len(result.Models)))
		}
		if result.Build != first.Build {
			found = append(found, name+": made with another build of peephole, so the code checks and the questions can differ. The column CODE CHECKS of its policy is from the first result with that policy.")
		}
		switch {
		case !result.sameCasesAs(first):
			found = append(found, name+": its cases or questions differ from the first result, so the numbers cannot be compared.")
		case result.Policy != first.Policy:
			found = append(found, name+": the same cases as the first result under another policy. CODE CHECKS and the baselines stand once for each policy.")
		}
		if result.Alone != first.Alone {
			found = append(found, name+": only one of this result and the first asked the reviewer about every case, so their numbers cannot be compared.")
		}
		if result.Alone {
			found = append(found, name+": the reviewer was asked about every case that has a bundle, with prompts that leave out what code has checked. Production never sends these prompts, so the reviewer's answers, also those that TOGETHER counts, are not the ones production would get.")
		}
		if unnamed := result.namesWhere(func(recorded CaseResult) bool {
			return recorded.Asked && !recorded.mayMerge() && recorded.Objections == 0
		}); len(unnamed) > 0 {
			found = append(found, fmt.Sprintf("%s: %d of the cases it was asked about must not merge and name no objection a reviewer could raise. They can only count as MISSED or OTHER OBJECTION, which says nothing against the reviewer.", name, len(unnamed)))
		}
		if unused := result.namesWhere(func(recorded CaseResult) bool { return len(recorded.Unused) > 0 }); len(unused) > 0 {
			found = append(found, fmt.Sprintf("%s: %d cases have release notes that nothing asks for under this policy: %s. The JSON result lists the notes.", name, len(unused), strings.Join(unused, listSeparator)))
		}
	}
	if gaps := first.namesWhere(func(recorded CaseResult) bool { return len(recorded.Gaps) > 0 }); len(gaps) > 0 {
		found = append(found, fmt.Sprintf("%d cases have gaps: facts that could not be recorded as they were. The JSON result lists them.", len(gaps)))
	}
	return found
}
