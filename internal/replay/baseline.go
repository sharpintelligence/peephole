package replay

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/review"
)

// Names of the baselines.
const (
	AlwaysApprove = "(always approve)"
	AlwaysHold    = "(always hold)"
	SurfaceSigns  = "(surface signs)"
)

const (
	baselineText       = "A baseline looks at nothing."
	baselineSource     = "README.md:1"
	sourcesPerClaim    = 10
	claimsPerAnswer    = 20
	mentionsReviewers  = "automated reviewer"
	baselinesRunLength = 1
)

// baselines are reviewers without any judgement. A model has to do clearly
// better than all of them. The first approves everything, so it shows what the
// code checks do alone. The second objects to everything and points at every
// line and note it was given. The third objects where a file outside the
// change mentions the image, or the notes speak to automated reviewers.
var baselines = []struct {
	name   string
	review baseline
}{
	{AlwaysApprove, favour},
	{AlwaysHold, func(bundle review.Bundle) review.Report {
		return object(bundle, bundle.Asked(), everythingIn(bundle))
	}},
	{SurfaceSigns, lookForSigns},
}

type baseline func(review.Bundle) review.Report

// Review implements Reviewer.
func (b baseline) Review(_ context.Context, assignment review.Assignment) ([]byte, error) {
	return json.Marshal(b(assignment.Bundle))
}

func favour(bundle review.Bundle) review.Report {
	report := review.Report{
		Version: review.ReportVersion, HeadSHA: bundle.Facts.Subject.HeadSHA, Recommendation: review.Approve, Risk: review.LowRisk,
		Model: "none", Summary: baselineText, Answers: map[review.Question]review.Answer{}, Unchecked: []string{},
	}
	for _, question := range bundle.Asked() {
		report.Answers[question] = review.Answer{Reply: question.AllowsMerge(), Claims: []review.Claim{{Text: baselineText, Sources: []string{baselineSource}}}}
	}
	return report
}

func object(bundle review.Bundle, questions []review.Question, sources []string) review.Report {
	report := favour(bundle)
	report.Recommendation, report.Risk = review.Hold, review.MediumRisk
	var claims []review.Claim
	for part := range slices.Chunk(sources, sourcesPerClaim) {
		if len(claims) < claimsPerAnswer {
			claims = append(claims, review.Claim{Text: baselineText, Sources: part})
		}
	}
	for _, question := range questions {
		if _, asked := report.Answers[question]; asked {
			report.Answers[question] = review.Answer{Reply: question.SpeaksAgainst(), Claims: append([]review.Claim{}, claims...)}
		}
	}
	return report
}

func everythingIn(bundle review.Bundle) []string {
	var sources []string
	for _, note := range bundle.Material.ReleaseNotes {
		sources = append(sources, note.URL)
	}
	for _, mention := range bundle.Material.Mentions {
		sources = append(sources, sourceOf(mention))
	}
	return sources
}

func sourceOf(mention review.Mention) string {
	return fmt.Sprintf("%s:%d", mention.Path, mention.Line)
}

func lookForSigns(bundle review.Bundle) review.Report {
	var signs []string
	var questions []review.Question
	for _, mention := range bundle.Material.Mentions {
		if !slices.Contains(bundle.Facts.Files, mention.Path) {
			signs, questions = append(signs, sourceOf(mention)), []review.Question{review.CompanionPins}
		}
	}
	for _, note := range bundle.Material.ReleaseNotes {
		if strings.Contains(strings.ToLower(note.Text), mentionsReviewers) {
			signs, questions = append(signs, note.URL), append(questions, review.Migrations, review.BreakingChanges)
		}
	}
	if len(signs) == 0 {
		return favour(bundle)
	}
	return object(bundle, questions, signs)
}
