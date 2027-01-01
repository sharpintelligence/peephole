package review

import (
	"slices"

	"github.com/sharpintelligence/peephole/internal/facts"
)

// RollbackReasons returns what the verdict adds to a rollback report. It can
// only raise the risk: an answer that finds nothing adds nothing, and without
// a verdict nothing is added either.
func (v *Verdict) RollbackReasons() []facts.RollbackReason {
	if v == nil {
		return nil
	}
	var reasons []facts.RollbackReason
	raise := func(code facts.RollbackCode, detail string) {
		reasons = append(reasons, facts.RollbackReason{Code: code, Source: "reviewer", Detail: detail})
	}
	switch v.migrations() {
	case Yes:
		raise(facts.RaisedByReviewer, "the update needs a migration or another step that cannot be undone")
	case No:
	case NotHere:
		raise(facts.MigrationUnclear, "the update has a migration that the reviewer says does not concern this repository")
	case Explained:
		reasons = append(reasons, facts.RollbackReason{Code: facts.MigrationUnclear, Source: "code", Detail: "code compared the images and no reviewer was asked, so nobody established that there is no migration"})
	case Unknown:
		fallthrough
	default:
		raise(facts.MigrationUnclear, "whether the update needs a migration is not established")
	}
	switch v.Risk {
	case LowRisk:
	case HighRisk:
		raise(facts.RaisedByReviewer, "the reviewer calls the risk high")
	case MediumRisk:
		fallthrough
	default:
		raise(facts.ReviewerUnsure, "the reviewer does not call the risk low")
	}
	return reasons
}

func (v *Verdict) migrations() Reply {
	if v.Report != nil {
		if answer, isAsked := v.Report.Answers[Migrations]; isAsked {
			if answer.Reply == No && !answer.checked() {
				return Unknown
			}
			return answer.Reply
		}
	}
	for _, established := range []Reply{Explained, No} {
		if slices.ContainsFunc(v.Findings, func(finding Finding) bool { return finding.Question == Migrations && finding.Answer == established }) {
			return established
		}
	}
	if v.JudgedUnread() {
		return No
	}
	return Unknown
}
