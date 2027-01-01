package policy

import (
	"slices"

	"github.com/sharpintelligence/peephole/internal/facts"
)

var settledByPolicy = []facts.RollbackCode{facts.NotCovered, facts.MajorVersion, facts.VersionUnclear}

// SettleRollback says that a change can be rolled back if a rule with
// deploys_nothing allows each of its updates, or if its repository deploys nothing. That settles the lack of a
// rendering and what the version number alone says about a deployment. Any other
// reason stays, a change of something that was rendered is left alone, and a
// reviewer can still raise the risk afterwards.
func (p *Policy) SettleRollback(snapshot *facts.Snapshot) {
	if !p.deploysNothing(snapshot) && (len(snapshot.Updates) == 0 || slices.ContainsFunc(snapshot.Updates, func(update facts.Update) bool {
		rule, allowed := p.ruleFor(snapshot.Subject.Repository, update)
		return !allowed || !rule.DeploysNothing
	})) {
		return
	}
	settled := facts.NewRollbackReport()
	if known := snapshot.Rollback; known != nil {
		if len(known.Rendered) > 0 {
			return
		}
		settled.Raise(slices.DeleteFunc(slices.Clone(known.Reasons), func(reason facts.RollbackReason) bool { return slices.Contains(settledByPolicy, reason.Code) })...)
		settled.Tools = known.Tools
	}
	settled.DeploysNothing = true
	snapshot.Rollback = settled
}
