package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/merger"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/store"
	"github.com/sharpintelligence/peephole/internal/upstream"
)

const (
	// askAgainAfter is how long a refusal that can pass by itself stands.
	askAgainAfter = time.Hour

	approvedHead  = "Doorstep-Approved-Head: "
	commentAnchor = "#issuecomment-"
)

// Merger is asked to merge. The error is for the log; the answer has a state in any case.
type Merger interface {
	Ask(ctx context.Context, request merger.Request) (merger.Answer, error)
}

// MergeLog keeps every request and every answer.
type MergeLog interface {
	AuthoriseMerge(ctx context.Context, lease store.Lease, decisionID int64, baseBranch string, request merger.Request, updates []facts.Update) (store.MergeAttempt, error)
	SaveMergeAnswer(ctx context.Context, id int64, answer merger.Answer) error
	StandingRefusal(ctx context.Context, subject facts.Subject, passing []string) (store.MergeRequest, bool, error)
	LastMergeRequest(ctx context.Context, subject facts.Subject) (store.MergeRequest, bool, error)
	OpenMergeRequests(ctx context.Context, repository string) ([]store.MergeRequest, error)
	MergedBefore(ctx context.Context, subject facts.Subject, update facts.Update) (number int, unsettled bool, err error)
}

// Commits reads a merge back.
type Commits interface {
	Commit(ctx context.Context, repository, sha string) (github.Commit, error)
}

// Merging switches merging on for the named repositories.
type Merging struct {
	Merger       Merger
	Log          MergeLog
	Commits      Commits
	Repositories []string
}

func (c *Controller) merges(repository string) bool {
	return c.options.Merging != nil && slices.ContainsFunc(c.options.Merging.Repositories, func(name string) bool { return strings.EqualFold(name, repository) })
}

// afterRequests takes an approval back if its merge was already asked for and
// refused, or if the same update was merged before or may have been. What went
// to a person stays there for its commit and base branch, whatever was asked for
// since and whatever number the pull request has.
func (c *Controller) afterRequests(ctx context.Context, decision policy.Decision, snapshot facts.Snapshot) (policy.Decision, error) {
	if decision.Outcome != policy.Merge || !c.merges(snapshot.Subject.Repository) {
		return decision, nil
	}
	ended, found, err := c.options.Merging.Log.StandingRefusal(ctx, snapshot.Subject, merger.Passing())
	if err != nil {
		return decision, err
	}
	if found {
		return decision.WithRefusedMerge(ended.State == merger.Merged, describeAnswer(ended.Answer)), nil
	}
	last, found, err := c.options.Merging.Log.LastMergeRequest(ctx, snapshot.Subject)
	if err != nil {
		return decision, err
	}
	if found && last.State == merger.Refused && last.Request.HeadSHA == snapshot.Subject.HeadSHA && last.BaseBranch == snapshot.Subject.BaseBranch {
		searchedAgain := last.Answer.Code == merger.BaseMoved && decision.SearchedBase != last.Request.BaseSHA
		if !searchedAgain && c.options.Now().Before(last.AnsweredAt.Add(askAgainAfter)) {
			return decision.WithRefusedMerge(true, describeAnswer(last.Answer)), nil
		}
	}
	for _, update := range snapshot.Updates {
		number, unsettled, err := c.options.Merging.Log.MergedBefore(ctx, snapshot.Subject, update)
		switch {
		case err != nil:
			return decision, err
		case unsettled:
			return decision.WithUnsettledMerge(fmt.Sprintf("doorstep was asked to merge %s %s with #%d, and it is not known yet whether it did", update.Package, update.NewVersion, number)), nil
		case number != 0:
			return decision.WithMergeBefore(fmt.Sprintf("%s %s was already merged with #%d, so somebody took it back", update.Package, update.NewVersion, number)), nil
		}
	}
	return decision, nil
}

func describeAnswer(answer merger.Answer) string {
	if answer.State == merger.Merged {
		return "this commit is merged already, as " + answer.MergeCommit
	}
	text := "doorstep answered " + answer.Code
	if answer.Message != "" {
		text += ": " + answer.Message
	}
	return text
}

// merge asks for the merge of an approved change. Everything that can have
// changed is read again first, and the request is made from that decision. An
// error means that nothing is known to have been merged.
func (c *Controller) merge(ctx context.Context, lease store.Lease, approved conclusion, listed github.PullRequest) (conclusion, error) {
	ctx, cancel := context.WithTimeout(ctx, pullRequestBudget)
	defer cancel()
	made, err := c.examineOnce(ctx, lease, describePull(approved.decision.Subject.Repository, listed), upstream.MergeAnswerAge)
	if err != nil || made.decision.Outcome != policy.Merge {
		return made, err
	}
	err = c.guarded(ctx, "ask for the merge of", made.decision.Subject, func() (err error) {
		made, err = c.ask(ctx, made)
		return err
	})
	return made, err
}

func (c *Controller) ask(ctx context.Context, made conclusion) (conclusion, error) {
	decision, subject := made.decision, made.decision.Subject
	request := merger.Request{
		Repository: subject.Repository, Number: subject.Number, HeadSHA: subject.HeadSHA, BaseSHA: decision.SearchedBase, PolicyVersion: decision.PolicyVersion,
		Reason:      fmt.Sprintf("every check of peephole passed, and review %d supports the merge", decision.Verdict.ReviewID),
		EvidenceURL: made.snapshot.URL + commentAnchor + strconv.FormatInt(made.previous.ID, 10), Migration: !made.snapshot.Rollback.CanRollBack(),
	}
	if made.previous.ID == 0 {
		return made, errors.New("there is no comment that shows the approval, so nothing was asked")
	}
	log := []any{"repository", subject.Repository, "number", subject.Number, "head", request.HeadSHA, "base", request.BaseSHA, "decision", made.number, "migration", request.Migration}
	attempt, err := c.options.Merging.Log.AuthoriseMerge(ctx, made.lease, made.number, subject.BaseBranch, request, made.snapshot.Updates)
	if errors.Is(err, store.ErrUnsettled) {
		c.options.Logger.InfoContext(ctx, "merge not asked for yet", append(log, "reason", err.Error())...)
		return made, nil
	}
	if err != nil {
		return made, err
	}
	log = append(log, "request", attempt.RequestID, "attempt", attempt.Number)
	c.options.Logger.InfoContext(ctx, "asking for a merge", log...)
	asking, cancel := context.WithDeadline(ctx, *decision.ExpiresAt)
	defer cancel()
	answer, unanswered := c.options.Merging.Merger.Ask(asking, request)
	answer = c.interpret(ctx, request, attempt, answer)
	saving := c.settle(ctx, attempt.RequestID, answer, unanswered, log)
	switch answer.State {
	case merger.Unanswered:
		return made, saving
	case merger.Merged:
		made.text = made.text.WithMerging(whoMerged(answer) + " merged this as " + answer.MergeCommit)
	case merger.Refused, merger.Misplaced:
		made, err = c.refused(ctx, made, answer)
		saving = errors.Join(saving, err)
	}
	return made, errors.Join(saving, c.publish(ctx, &made))
}

// interpret adds what doorstep cannot say. After a lost answer, a base that
// moved can have moved because this very request was merged, so that settles
// nothing yet. And only the merge commit shows whether somebody else merged.
func (c *Controller) interpret(ctx context.Context, request merger.Request, attempt store.MergeAttempt, answer merger.Answer) merger.Answer {
	if answer.State == merger.Refused && answer.Code == merger.BaseMoved && attempt.Number > 1 {
		answer.State = merger.Unanswered
		return answer
	}
	if answer.State != merger.Merged || !answer.AlreadyMerged {
		return answer
	}
	commit, err := c.options.Merging.Commits.Commit(ctx, request.Repository, answer.MergeCommit)
	if err != nil {
		c.options.Logger.WarnContext(ctx, "it is not known who merged", "repository", request.Repository, "number", request.Number, "error", err)
		return answer
	}
	answer.BySomebodyElse = !delegated(commit, request.HeadSHA)
	return answer
}

func whoMerged(answer merger.Answer) string {
	if answer.BySomebodyElse {
		return "somebody else"
	}
	return "doorstep"
}

// delegated reports whether doorstep made this merge for an approver.
func delegated(commit github.Commit, head string) bool {
	return slices.Contains(strings.Split(commit.Message, "\n"), approvedHead+head)
}

// refused records the decision that follows a refusal before anything is published.
func (c *Controller) refused(ctx context.Context, made conclusion, answer merger.Answer) (conclusion, error) {
	made.decision = made.decision.WithRefusedMerge(answer.State == merger.Refused && merger.Passes(answer.Code), describeAnswer(answer))
	made.text = c.render(made.decision, made.snapshot)
	var err error
	made.number, made.recorded, err = c.options.Store.Record(ctx, made.lease, made.decision, made.snapshot, c.options.Build)
	return made, err
}

// settle logs an answer in both places. It outlives the end of ctx, because
// the answer is worth more than a quick stop.
func (c *Controller) settle(ctx context.Context, id int64, answer merger.Answer, unanswered error, log []any) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), releaseTimeout)
	defer cancel()
	c.measured.merges.Increment(string(answer.State))
	log = append(log, "state", answer.State, "status", answer.Status, "code", answer.Code, "message", answer.Message, "merge_commit", answer.MergeCommit, "merged_onto", answer.MergedOnto, "already_merged", answer.AlreadyMerged, "by_somebody_else", answer.BySomebodyElse, "migration_flagged", answer.Migration)
	switch {
	case answer.State == merger.Misplaced:
		c.options.Logger.ErrorContext(ctx, "a merge did not land where it was approved; a person has to look at it now", log...)
	case unanswered != nil:
		c.options.Logger.WarnContext(ctx, "answer to a merge request", append(log, "error", unanswered)...)
	default:
		c.options.Logger.InfoContext(ctx, "answer to a merge request", log...)
	}
	return c.options.Merging.Log.SaveMergeAnswer(ctx, id, answer)
}

func (c *Controller) openRequests(ctx context.Context, repository string) ([]store.MergeRequest, error) {
	if !c.merges(repository) {
		return nil, nil
	}
	return c.options.Merging.Log.OpenMergeRequests(ctx, repository)
}

// settleClosed finds out at GitHub what became of requests whose answer was
// lost and whose pull request is not open any more. Nothing is asked again. One
// that cannot be read stays open and does not keep the others waiting.
func (c *Controller) settleClosed(ctx context.Context, requests []store.MergeRequest, open []int) error {
	var failures []error
	for _, request := range requests {
		if slices.Contains(open, request.Request.Number) {
			continue
		}
		if err := c.settleOne(ctx, request); err != nil {
			failures = append(failures, fmt.Errorf("merge request %d for pull request %d: %w", request.ID, request.Request.Number, err))
		}
	}
	return errors.Join(failures...)
}

func (c *Controller) settleOne(ctx context.Context, request store.MergeRequest) error {
	answer, known, err := c.whatBecameOf(ctx, request)
	if err != nil || !known {
		return err
	}
	log := []any{"repository", request.Request.Repository, "number", request.Request.Number, "head", request.Request.HeadSHA, "request", request.ID, "read_from", "GitHub"}
	return c.settle(ctx, request.ID, answer, nil, log)
}

func (c *Controller) whatBecameOf(ctx context.Context, request store.MergeRequest) (answer merger.Answer, known bool, err error) {
	asked := request.Request
	pull, err := c.options.GitHub.PullRequest(ctx, asked.Repository, asked.Number)
	switch {
	case err != nil || pull.Open:
		return merger.Answer{}, false, err
	case pull.MergedAt == nil || pull.HeadSHA != asked.HeadSHA:
		return merger.Answer{State: merger.Refused, Code: merger.ClosedWithoutMerge, Message: "the pull request was closed and not merged at this commit"}, true, nil
	}
	commit, err := c.options.Merging.Commits.Commit(ctx, asked.Repository, pull.MergeCommit)
	if err != nil {
		return merger.Answer{}, false, err
	}
	answer = merger.Answer{State: merger.Merged, MergeCommit: pull.MergeCommit}
	if len(commit.Parents) > 0 {
		answer.MergedOnto = commit.Parents[0]
	}
	answer.BySomebodyElse = !delegated(commit, asked.HeadSHA)
	answer.AlreadyMerged = answer.BySomebodyElse
	switch {
	case answer.BySomebodyElse:
	case pull.BaseBranch != request.BaseBranch:
		answer.State, answer.Code, answer.Message = merger.Misplaced, merger.MergedIntoWrong, "it was merged into "+pull.BaseBranch
	case answer.MergedOnto != asked.BaseSHA:
		answer.State, answer.Code, answer.Message = merger.Misplaced, merger.MergedOntoMoved, "it was merged onto "+answer.MergedOnto
	}
	return answer, true, nil
}
