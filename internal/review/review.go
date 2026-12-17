// Package review defines the second key: what a reviewer concluded about one change.
package review

import (
	"context"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
)

// Recommendation is the reviewer's conclusion.
type Recommendation string

// Recommendations. Anything else is malformed. Approve only means that the
// reviewer does not object; the code checks still decide.
const (
	Approve Recommendation = "merge"
	Hold    Recommendation = "hold"
)

// Risk is what the reviewer thinks an update can break. It can only add a
// reason to refuse.
type Risk string

// Risks a reviewer can report.
const (
	LowRisk    Risk = "low"
	MediumRisk Risk = "medium"
	HighRisk   Risk = "high"
)

// Verdict is a reviewer's conclusion, bound to one Subject until it expires.
type Verdict struct {
	Subject        facts.Subject  `json:"subject"`
	Recommendation Recommendation `json:"recommendation"`
	Summary        string         `json:"summary"`
	Model          string         `json:"model"`
	ExpiresAt      time.Time      `json:"expires_at"`
	Risk           Risk           `json:"risk,omitempty"`
	ReviewID       int64          `json:"review_id,omitempty"`
	Runner         string         `json:"runner,omitempty"`
	Questions      int            `json:"questions_version,omitempty"`
	Report         *Report        `json:"report,omitempty"`
	Findings       []Finding      `json:"findings,omitempty"`
}

// Source supplies verdicts. It returns nil when there is none for the subject.
type Source interface {
	Verdict(ctx context.Context, subject facts.Subject) (*Verdict, error)
}

// None is the Source used while no reviewer exists.
type None struct{}

// Verdict always returns nil.
func (None) Verdict(context.Context, facts.Subject) (*Verdict, error) {
	return nil, nil
}
