package policy

import "slices"

var notCarriable = []Code{
	IncompleteData, NotOpen, MergeConflict, ForeignAuthor, ForeignRepository, UnexpectedBase, ForeignPush, PushHistoryBehind, UnverifiedCommit, InternalError,
}

// Carriable reports whether another pull request may carry the change
// unchanged: it is open and merges cleanly into the default branch, every fact
// was gathered, and the pull request, each of its commits and each push to its
// branch are verifiably the update bot's own.
func (d Decision) Carriable() bool {
	return !slices.ContainsFunc(d.Reasons, func(reason Reason) bool { return slices.Contains(notCarriable, reason.Code) })
}
