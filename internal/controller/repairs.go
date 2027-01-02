package controller

import (
	"context"
	"slices"
	"strings"

	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/repair"
)

// isRepair reports whether peephole made the head of a listed pull request.
func (c *Controller) isRepair(ctx context.Context, repository string, listed github.PullRequest) (bool, error) {
	if !c.repairs(repository) || c.options.Policy.IsBot(listed.Author.ID) || !strings.EqualFold(listed.HeadRepository, repository) {
		return false, nil
	}
	_, known, err := c.options.Repairs.RepairAt(ctx, repository, listed.Number, listed.HeadSHA)
	return known, err
}

// lookAfterRepair has an agent asked for what the decision says is broken. No
// bot brings a repair up to date, so one that the base branch has overtaken is
// left, and the update is repaired anew.
func (c *Controller) lookAfterRepair(ctx context.Context, made conclusion) error {
	subject := made.decision.Subject
	if made.snapshot.Repair != nil {
		if index := slices.IndexFunc(made.decision.Reasons, overtaken(made)); index >= 0 {
			return c.options.Repairs.LeaveRepair(ctx, subject.Repository, subject.Number, subject.HeadSHA, made.decision.Reasons[index].Detail)
		}
		reasons := made.decision.Broken(made.snapshot)
		if len(reasons) == 0 {
			return nil
		}
		wanted, err := c.options.Repairs.RepairAgain(ctx, subject.Repository, subject.Number, subject.HeadSHA, reasons)
		if wanted {
			c.options.Logger.InfoContext(ctx, "another repair wanted", "repository", subject.Repository, "number", subject.Number, "head", subject.HeadSHA, "reasons", len(reasons))
		}
		return err
	}
	if !c.repairs(subject.Repository) {
		return nil
	}
	reasons := made.decision.Broken(made.snapshot)
	if len(reasons) == 0 {
		return nil
	}
	wanted, err := c.options.Repairs.WantRepair(ctx, repair.Order{
		Repository: subject.Repository, Number: subject.Number, Title: made.snapshot.Title, HeadSHA: subject.HeadSHA, BaseBranch: subject.BaseBranch, Reasons: reasons,
	})
	if wanted {
		c.options.Logger.InfoContext(ctx, "repair wanted", "repository", subject.Repository, "number", subject.Number, "head", subject.HeadSHA, "reasons", len(reasons))
	}
	return err
}

// overtaken tells a conflict from a pull request that GitHub has not looked at
// yet. A changed base branch counts only after the soak: a new repair would
// start the soak again, and the base branch may change once more before its end.
func overtaken(made conclusion) func(policy.Reason) bool {
	conflicts := made.snapshot.Mergeable != nil && !*made.snapshot.Mergeable
	soaks := slices.ContainsFunc(made.decision.Reasons, func(reason policy.Reason) bool { return reason.Code == policy.Soaking })
	return func(reason policy.Reason) bool {
		return reason.Code == policy.BaseChanged && !soaks || reason.Code == policy.MergeConflict && conflicts
	}
}

func (c *Controller) repairs(repository string) bool {
	return c.options.Repairs != nil && slices.ContainsFunc(c.options.RepairRepositories, func(name string) bool { return strings.EqualFold(name, repository) })
}
