package policy

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/review"
)

// approvalLifetime limits how long a merge outcome may be acted on.
const approvalLifetime = 15 * time.Minute

// Outcome is what should happen to a pull request.
type Outcome string

// Outcomes. Hold can end by itself, for example when the soak is over;
// NeedsPerson cannot.
const (
	Merge       Outcome = "merge"
	Hold        Outcome = "hold"
	NeedsPerson Outcome = "needs-person"
)

// Reason is one refusal. Detail can contain text from the pull request and
// must be escaped before it is shown.
type Reason struct {
	Code    Code    `json:"code"`
	Outcome Outcome `json:"outcome"`
	Detail  string  `json:"detail"`
}

// Decision is the result for one subject. CodeOutcome is what the code checks
// alone concluded; Outcome also needs a reviewer's verdict. Notes say what a
// reader should know although it does not refuse anything. SearchedBase is the
// commit of the base branch whose merge was searched, and set only for an approval.
type Decision struct {
	Subject       facts.Subject   `json:"subject"`
	Outcome       Outcome         `json:"outcome"`
	CodeOutcome   Outcome         `json:"code_outcome"`
	Reasons       []Reason        `json:"reasons"`
	Notes         []string        `json:"notes,omitempty"`
	Verdict       *review.Verdict `json:"verdict,omitempty"`
	PolicyVersion string          `json:"policy_version"`
	DecidedAt     time.Time       `json:"decided_at"`
	ExpiresAt     *time.Time      `json:"expires_at,omitempty"`
	SearchedBase  string          `json:"searched_base,omitempty"`
}

// Evaluate applies every compiled check and the policy's rules to a snapshot.
// A verdict can only add reasons to refuse.
func (p *Policy) Evaluate(snapshot facts.Snapshot, verdict *review.Verdict, now time.Time) Decision {
	decision := Decision{Subject: snapshot.Subject, Verdict: verdict, PolicyVersion: p.digest, DecidedAt: now, Notes: notesOn(snapshot.Updates)}
	input := examination{policy: p, snapshot: snapshot, now: now}
	decision.Notes = append(decision.Notes, p.ignoredNotes(snapshot)...)
	decision.Notes = append(decision.Notes, verdict.NotAsked()...)
	for _, check := range compiledChecks {
		details := slices.Sorted(slices.Values(check.find(input)))
		for _, detail := range slices.Compact(details) {
			decision.Reasons = append(decision.Reasons, Reason{Code: check.code, Outcome: check.outcome, Detail: detail})
		}
	}
	input.leaveToReviewer(&decision, verdict)
	decision.CodeOutcome = worst(decision.Reasons)
	if refusal, refused := refuseVerdict(verdict, snapshot.Subject, now); refused {
		decision.Reasons = append(decision.Reasons, refusal)
	} else if ended := verdict.EndedComparisons(snapshot.Advisories); len(ended) > 0 {
		decision.Reasons = append(decision.Reasons, Reason{Code: VerdictStale, Outcome: Hold, Detail: "the verdict rests on a comparison of images that has another result or other rules now: " + strings.Join(ended, ", ")})
	}
	decision.Outcome = worst(decision.Reasons)
	if decision.Outcome == Merge {
		expiry := oldestAnswer(snapshot, now).Add(approvalLifetime)
		if snapshot.Advisories != nil {
			for _, scan := range snapshot.Advisories.Updates {
				if outdated := scan.DataFrom.Add(p.MaxDatabaseAge()); outdated.Before(expiry) {
					expiry = outdated
				}
			}
		}
		if verdict.ExpiresAt.Before(expiry) {
			expiry = verdict.ExpiresAt
		}
		decision.ExpiresAt = &expiry
	}
	return decision
}

// oldestAnswer makes an approval expire with the oldest fact it rests on. An
// answer remembered for longer than approvalLifetime gives an approval that
// has already expired, so whoever acts on it has to ask again first. Image
// scans are read again for every decision and have an age limit of their own.
func oldestAnswer(snapshot facts.Snapshot, now time.Time) time.Time {
	oldest := now
	if snapshot.CollectedAt.Before(oldest) {
		oldest = snapshot.CollectedAt
	}
	for _, update := range snapshot.Updates {
		if answer := update.Release.OldestAnswer(); answer.Before(oldest) {
			oldest = answer
		}
	}
	return oldest
}

func worst(reasons []Reason) Outcome {
	outcome := Merge
	for _, reason := range reasons {
		if reason.Outcome == NeedsPerson {
			return NeedsPerson
		}
		outcome = Hold
	}
	return outcome
}

func refuseVerdict(verdict *review.Verdict, subject facts.Subject, now time.Time) (Reason, bool) {
	refuse := func(code Code, format string, values ...any) (Reason, bool) {
		return Reason{Code: code, Outcome: Hold, Detail: fmt.Sprintf(format, values...)}, true
	}
	switch {
	case verdict == nil:
		return refuse(VerdictMissing, "no reviewer has looked at this commit")
	case verdict.Subject != subject:
		return refuse(VerdictStale, "the verdict is for commit %s on %s", verdict.Subject.HeadSHA, verdict.Subject.BaseBranch)
	case verdict.Recommendation != review.Approve && verdict.Recommendation != review.Hold || verdict.Model == "":
		return refuse(VerdictMalformed, "the verdict has no usable recommendation or does not name its model")
	case verdict.Recommendation == review.Hold:
		return refuse(VerdictHolds, "%s", verdict.Summary)
	case verdict.Risk == review.HighRisk:
		return Reason{Code: VerdictHighRisk, Outcome: NeedsPerson, Detail: verdict.Summary}, true
	case !now.Before(verdict.ExpiresAt):
		return refuse(VerdictExpired, "the verdict expired at %s", verdict.ExpiresAt.UTC().Format(time.RFC3339))
	default:
		return Reason{}, false
	}
}

func (p *Policy) ignoredNotes(snapshot facts.Snapshot) []string {
	var notes []string
	for _, check := range snapshot.Checks {
		if status, ignored := p.ignoredWhilePending(check); ignored {
			notes = append(notes, fmt.Sprintf("the status %s is pending and was ignored, as the policy says, because %s set it", status.Context, status.SetBy.Login))
		}
	}
	return notes
}
