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
	AuthoriseMerge(ctx context.Context, lease store.Lease, decisionID int64, baseBranch string, request merger.Request, updates []facts.Update, notMerged int64) (store.MergeAttempt, error)
	SaveMergeAnswer(ctx context.Context, id int64, answer merger.Answer) (settled bool, err error)
	StandingRefusal(ctx context.Context, subject facts.Subject, passing []string) (store.MergeRequest, bool, error)
	LastMergeRequest(ctx context.Context, subject facts.Subject) (store.MergeRequest, bool, error)
	OpenMergeRequests(ctx context.Context, repository string) ([]store.MergeRequest, error)
	MergedBefore(ctx context.Context, subject facts.Subject, update facts.Update) (number int, unsettled bool, err error)
}

// Commits reads a merge back.
type Commits interface {
	Commit(ctx context.Context, repository, sha string) (github.Commit, error)
	CommitSince(ctx context.Context, repository, base, branch string, wanted func(github.Commit) bool) (github.Commit, bool, error)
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
// since and whatever number the pull request has. If an open request with other
// values stands in the way of this approval, notMerged is its number once the
// base branch shows that it was not merged.
func (c *Controller) afterRequests(ctx context.Context, decision policy.Decision, snapshot facts.Snapshot, commentID int64) (after policy.Decision, notMerged int64, err error) {
	if decision.Outcome != policy.Merge || !c.merges(snapshot.Subject.Repository) {
		return decision, 0, nil
	}
	ended, found, err := c.options.Merging.Log.StandingRefusal(ctx, snapshot.Subject, merger.Passing())
	if err != nil {
		return decision, 0, err
	}
	if found && ended.State == merger.Merged && ended.Request.Number != snapshot.Subject.Number {
		return decision.WithMergeBefore(fmt.Sprintf("this commit was already merged with #%d, so somebody took it back", ended.Request.Number)), 0, nil
	}
	if found {
		notShownYet := ended.State == merger.Merged && c.options.Now().Before(ended.AnsweredAt.Add(askAgainAfter))
		return decision.WithRefusedMerge(notShownYet, describeAnswer(ended.Answer, ended.State != store.MergeOpen)), 0, nil
	}
	last, found, err := c.options.Merging.Log.LastMergeRequest(ctx, snapshot.Subject)
	if err != nil {
		return decision, 0, err
	}
	if found && last.Answer.State == merger.Refused && last.Request.HeadSHA == snapshot.Subject.HeadSHA && last.BaseBranch == snapshot.Subject.BaseBranch {
		searchedAgain := last.Answer.Code == merger.BaseMoved && (last.State == store.MergeOpen || decision.SearchedBase != last.Request.BaseSHA)
		if !searchedAgain && c.options.Now().Before(last.AnsweredAt.Add(askAgainAfter)) {
			return decision.WithRefusedMerge(true, describeAnswer(last.Answer, last.State != store.MergeOpen)), 0, nil
		}
	}
	isInTheWay := found && last.State == store.MergeOpen && (last.Request != requestFor(decision, snapshot, commentID) || last.BaseBranch != snapshot.Subject.BaseBranch)
	if isInTheWay && !c.options.Now().Before(last.SentAt.Add(store.SettlingTime)) {
		answer, known, err := c.onBaseBranch(ctx, last)
		switch {
		case err != nil:
			return decision, 0, err
		case !known:
			return decision.WithUnsettledMerge("doorstep was asked to merge this before, the answer was lost, and the base branch " + last.BaseBranch + " does not show whether it did. To go on, see whether it was merged and close this pull request"), 0, nil
		case answer.State != store.MergeAbandoned:
			if err := c.settleFromGitHub(ctx, last, answer); err != nil {
				return decision, 0, err
			}
			return c.afterRequests(ctx, decision, snapshot, commentID)
		}
		notMerged = last.ID
	}
	for _, update := range facts.NamedByChange(snapshot.Updates) {
		number, unsettled, err := c.options.Merging.Log.MergedBefore(ctx, snapshot.Subject, update)
		switch {
		case err != nil:
			return decision, 0, err
		case unsettled:
			return decision.WithUnsettledMerge(fmt.Sprintf("doorstep was asked to merge %s %s with #%d, and it is not known yet whether it did", update.Package, update.NewVersion, number)), 0, nil
		case number != 0:
			return decision.WithMergeBefore(fmt.Sprintf("%s %s was already merged with #%d, so somebody took it back", update.Package, update.NewVersion, number)), 0, nil
		}
	}
	return decision, notMerged, nil
}

// describeAnswer says what came of a request. If that did not settle it, an
// earlier attempt may have merged the change.
func describeAnswer(answer merger.Answer, settled bool) string {
	if answer.State == merger.Merged {
		return "this commit is merged already, as " + answer.MergeCommit
	}
	text := "doorstep answered " + answer.Code
	if answer.Message != "" {
		text += ": " + answer.Message
	}
	if !settled {
		text += " (an earlier answer was lost, so it is not known whether the change was merged)"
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

func requestFor(decision policy.Decision, snapshot facts.Snapshot, commentID int64) merger.Request {
	subject := decision.Subject
	return merger.Request{
		Repository: subject.Repository, Number: subject.Number, HeadSHA: subject.HeadSHA, BaseSHA: decision.SearchedBase, PolicyVersion: decision.PolicyVersion,
		Reason:      fmt.Sprintf("every check of peephole passed, and review %d supports the merge", decision.Verdict.ReviewID),
		EvidenceURL: snapshot.URL + commentAnchor + strconv.FormatInt(commentID, 10), Migration: !snapshot.Rollback.CanRollBack(),
	}
}

func (c *Controller) ask(ctx context.Context, made conclusion) (conclusion, error) {
	decision, subject := made.decision, made.decision.Subject
	request := requestFor(decision, made.snapshot, made.previous.ID)
	if made.previous.ID == 0 {
		return made, errors.New("there is no comment that shows the approval, so nothing was asked")
	}
	log := []any{"repository", subject.Repository, "number", subject.Number, "head", request.HeadSHA, "base", request.BaseSHA, "decision", made.number, "migration", request.Migration}
	attempt, err := c.options.Merging.Log.AuthoriseMerge(ctx, made.lease, made.number, subject.BaseBranch, request, facts.NamedByChange(made.snapshot.Updates), made.notMerged)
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
	answer = c.interpret(ctx, request, answer)
	settled, saving := c.settle(ctx, attempt.RequestID, answer, unanswered, log)
	switch {
	case answer.State == merger.Unanswered, answer.Code == merger.BaseMoved && !settled:
		return made, saving
	case answer.State == merger.Merged:
		made.text = made.text.WithMerging(whoMerged(answer) + " merged this as " + answer.MergeCommit)
	default:
		made, err = c.refused(ctx, made, answer, settled)
		saving = errors.Join(saving, err)
	}
	return made, errors.Join(saving, c.publish(ctx, &made))
}

// interpret adds what doorstep cannot say: only the merge commit shows whether
// somebody else merged.
func (c *Controller) interpret(ctx context.Context, request merger.Request, answer merger.Answer) merger.Answer {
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
func (c *Controller) refused(ctx context.Context, made conclusion, answer merger.Answer, settled bool) (conclusion, error) {
	made.decision = made.decision.WithRefusedMerge(answer.State == merger.Refused && merger.Passes(answer.Code), describeAnswer(answer, settled || answer.State != merger.Refused))
	made.text = c.render(made.decision, made.snapshot)
	var err error
	made.number, made.recorded, err = c.options.Store.Record(ctx, made.lease, made.decision, made.snapshot, c.options.Build)
	return made, err
}

// settle logs an answer in both places. It outlives the end of ctx, because
// the answer is worth more than a quick stop.
func (c *Controller) settle(ctx context.Context, id int64, answer merger.Answer, unanswered error, log []any) (settled bool, err error) {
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

// settleLeft finds out at GitHub what became of requests whose answer was lost
// and whose pull request is not open any more or has another commit now. Nothing
// is asked again. One that cannot be read stays open and does not keep the
// others waiting.
func (c *Controller) settleLeft(ctx context.Context, requests []store.MergeRequest, open []github.PullRequest) error {
	var failures []error
	for _, request := range requests {
		if slices.ContainsFunc(open, func(pull github.PullRequest) bool {
			return pull.Number == request.Request.Number && pull.HeadSHA == request.Request.HeadSHA
		}) {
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
	return c.settleFromGitHub(ctx, request, answer)
}

func (c *Controller) settleFromGitHub(ctx context.Context, request store.MergeRequest, answer merger.Answer) error {
	log := []any{"repository", request.Request.Repository, "number", request.Request.Number, "head", request.Request.HeadSHA, "request", request.ID, "read_from", "GitHub"}
	_, err := c.settle(ctx, request.ID, answer, nil, log)
	return err
}

func (c *Controller) whatBecameOf(ctx context.Context, request store.MergeRequest) (answer merger.Answer, known bool, err error) {
	asked := request.Request
	pull, err := c.options.GitHub.PullRequest(ctx, asked.Repository, asked.Number)
	switch {
	case err != nil || pull.Open && pull.HeadSHA == asked.HeadSHA:
		return merger.Answer{}, false, err
	case pull.Open:
		return c.onBaseBranch(ctx, request)
	case pull.MergedAt == nil || pull.HeadSHA != asked.HeadSHA:
		return merger.Answer{State: merger.Refused, Code: merger.ClosedWithoutMerge, Message: "the pull request was closed and not merged at this commit"}, true, nil
	}
	commit, err := c.options.Merging.Commits.Commit(ctx, asked.Repository, pull.MergeCommit)
	if err != nil {
		return merger.Answer{}, false, err
	}
	return landed(request, pull.MergeCommit, pull.BaseBranch, commit), true, nil
}

// onBaseBranch looks for the merge among the commits that the base branch got
// since the one that was approved, because GitHub can show a merged pull request
// as open for a while. It is not known if the branch does not lead on from there
// or got too many. If it was not merged, the request can be given up.
func (c *Controller) onBaseBranch(ctx context.Context, request store.MergeRequest) (answer merger.Answer, known bool, err error) {
	asked := request.Request
	commit, exists, err := c.options.Merging.Commits.CommitSince(ctx, asked.Repository, asked.BaseSHA, request.BaseBranch, func(c github.Commit) bool { return delegated(c, asked.HeadSHA) })
	if errors.Is(err, github.ErrRewritten) || errors.Is(err, github.ErrIncomplete) || errors.Is(err, github.ErrNotFound) {
		c.options.Logger.WarnContext(ctx, "the base branch does not show whether a request was merged", "repository", asked.Repository, "number", asked.Number, "request", request.ID, "error", err)
		return merger.Answer{}, false, nil
	}
	if err != nil {
		return merger.Answer{}, false, err
	}
	if exists {
		return landed(request, commit.SHA, request.BaseBranch, commit), true, nil
	}
	return merger.Answer{State: store.MergeAbandoned, Message: "the pull request has another commit now, and this one was not merged"}, true, nil
}

// landed compares a merge with what was asked for.
func landed(request store.MergeRequest, sha, branch string, commit github.Commit) merger.Answer {
	asked := request.Request
	answer := merger.Answer{State: merger.Merged, MergeCommit: sha}
	if len(commit.Parents) > 0 {
		answer.MergedOnto = commit.Parents[0]
	}
	answer.BySomebodyElse = !delegated(commit, asked.HeadSHA)
	answer.AlreadyMerged = answer.BySomebodyElse
	switch {
	case answer.BySomebodyElse:
	case branch != request.BaseBranch:
		answer.State, answer.Code, answer.Message = merger.Misplaced, merger.MergedIntoWrong, "it was merged into "+branch
	case answer.MergedOnto != asked.BaseSHA:
		answer.State, answer.Code, answer.Message = merger.Misplaced, merger.MergedOntoMoved, "it was merged onto "+answer.MergedOnto
	}
	return answer
}
