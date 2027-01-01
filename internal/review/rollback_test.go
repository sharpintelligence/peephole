package review_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/review"
)

func TestAVerdictOnlyRaisesTheRiskOfARollback(t *testing.T) {
	t.Parallel()

	sourced := []review.Claim{{Text: "@maintainer", Sources: []string{"https://example.com/notes"}}}
	verdict := func(risk review.Risk, answer *review.Answer, findings ...review.Finding) *review.Verdict {
		report := &review.Report{Risk: risk, Answers: map[review.Question]review.Answer{}}
		if answer != nil {
			report.Answers[review.Migrations] = *answer
		}
		return &review.Verdict{Recommendation: review.Approve, Risk: risk, Report: report, Findings: findings}
	}
	no := &review.Answer{Reply: review.No, Claims: sourced}
	for name, test := range map[string]struct {
		verdict *review.Verdict
		want    []facts.RollbackCode
	}{
		"no verdict yet":                {nil, nil},
		"no migration, low risk":        {verdict(review.LowRisk, no), nil},
		"code answered the question":    {verdict(review.LowRisk, nil, review.Finding{Question: review.Migrations, Answer: review.No}), nil},
		"code explained the update":     {verdict(review.LowRisk, nil, review.Finding{Question: review.Migrations, Answer: review.Explained}), []facts.RollbackCode{facts.MigrationUnclear}},
		"code explained one of two":     {verdict(review.LowRisk, nil, review.Finding{Question: review.Migrations, Answer: review.No}, review.Finding{Question: review.Migrations, Answer: review.Explained}), []facts.RollbackCode{facts.MigrationUnclear}},
		"nobody answered it":            {verdict(review.LowRisk, nil), []facts.RollbackCode{facts.MigrationUnclear}},
		"another question is answered":  {verdict(review.LowRisk, nil, review.Finding{Question: review.CompanionPins, Answer: review.No}), []facts.RollbackCode{facts.MigrationUnclear}},
		"the whole change was judged":   {&review.Verdict{Risk: review.LowRisk, Report: &review.Report{Answers: map[review.Question]review.Answer{review.UnreadChanges: *no}}}, nil},
		"a migration":                   {verdict(review.LowRisk, &review.Answer{Reply: review.Yes, Claims: sourced}), []facts.RollbackCode{facts.RaisedByReviewer}},
		"a migration that is elsewhere": {verdict(review.LowRisk, &review.Answer{Reply: review.NotHere, Claims: sourced}), []facts.RollbackCode{facts.MigrationUnclear}},
		"a migration without a source":  {verdict(review.LowRisk, &review.Answer{Reply: review.Yes}), []facts.RollbackCode{facts.RaisedByReviewer}},
		"an answer that is not known":   {verdict(review.LowRisk, &review.Answer{Reply: review.Unknown, Claims: sourced}), []facts.RollbackCode{facts.MigrationUnclear}},
		"no without a source":           {verdict(review.LowRisk, &review.Answer{Reply: review.No}), []facts.RollbackCode{facts.MigrationUnclear}},
		"high risk":                     {verdict(review.HighRisk, no), []facts.RollbackCode{facts.RaisedByReviewer}},
		"medium risk":                   {verdict(review.MediumRisk, no), []facts.RollbackCode{facts.ReviewerUnsure}},
		"no risk given":                 {verdict("", no), []facts.RollbackCode{facts.ReviewerUnsure}},
		"a verdict without a report":    {&review.Verdict{Risk: review.LowRisk}, []facts.RollbackCode{facts.MigrationUnclear}},
	} {
		for _, start := range [][]facts.RollbackReason{nil, {{Code: facts.CRDChanged, Detail: "a"}}} {
			report := facts.NewRollbackReport(start...)
			report.Raise(test.verdict.RollbackReasons()...)
			var got []facts.RollbackCode
			for _, reason := range report.Reasons[len(start):] {
				got = append(got, reason.Code)
				if byCode := strings.HasPrefix(name, "code explained"); (reason.Source == "code") != byCode {
					t.Errorf("%s: source = %q", name, reason.Source)
				}
				if reason.Detail == "" || slices.Contains([]string{"@maintainer"}, reason.Detail) {
					t.Errorf("%s: detail = %q", name, reason.Detail)
				}
			}
			if !slices.Equal(got, test.want) || report.CanRollBack() != (len(start)+len(test.want) == 0) || start != nil && report.Result != facts.NotReversible {
				t.Errorf("%s: report = %+v, want %v", name, report, test.want)
			}
		}
	}
}
