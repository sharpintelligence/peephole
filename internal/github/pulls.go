package github

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/safetext"
)

// BranchCreated is the action of the push that created a branch.
const BranchCreated = "branch_creation"

const (
	webFlowID            = 19864447
	signatureValid       = "valid"
	stateOpen            = "open"
	maxComparedFiles     = 300
	statusCompleted      = "completed"
	conclusionSuccess    = "success"
	conclusionSkipped    = "skipped"
	conclusionNeutral    = "neutral"
	statusPending        = "pending"
	workflowCheckPrefix  = "workflow: "
	maxChecksInOneAnswer = 1000
	explanationLimit     = 300
)

// PullRequest is the part of a pull request peephole uses. MergeCommit is the
// commit of the merge only if MergedAt is set.
type PullRequest struct {
	Number         int
	Title          string
	Description    string
	URL            string
	Open           bool
	Draft          bool
	Mergeable      *bool
	Author         facts.Account
	HeadSHA        string
	HeadBranch     string
	HeadRepository string
	BaseSHA        string
	BaseBranch     string
	BaseRepository string
	DefaultBranch  string
	ClosedAt       *time.Time
	MergedAt       *time.Time
	MergeCommit    string
	Commits        int
	ChangedFiles   int
	Labels         []string
}

type pullResponse struct {
	Number       int            `json:"number"`
	Title        string         `json:"title"`
	Body         string         `json:"body"`
	URL          string         `json:"html_url"`
	State        string         `json:"state"`
	Draft        bool           `json:"draft"`
	Mergeable    *bool          `json:"mergeable"`
	User         facts.Account  `json:"user"`
	ClosedAt     *time.Time     `json:"closed_at"`
	MergedAt     *time.Time     `json:"merged_at"`
	MergeCommit  string         `json:"merge_commit_sha"`
	Commits      int            `json:"commits"`
	ChangedFiles int            `json:"changed_files"`
	Head         branchResponse `json:"head"`
	Base         branchResponse `json:"base"`
	Labels       []struct {
		Name string `json:"name"`
	} `json:"labels"`
}

type branchResponse struct {
	Ref  string `json:"ref"`
	SHA  string `json:"sha"`
	Repo struct {
		FullName      string `json:"full_name"`
		DefaultBranch string `json:"default_branch"`
	} `json:"repo"`
}

func (p pullResponse) pullRequest() PullRequest {
	var labels []string
	for _, label := range p.Labels {
		labels = append(labels, label.Name)
	}
	return PullRequest{
		Number: p.Number, Title: p.Title, Description: p.Body, URL: p.URL, Open: p.State == stateOpen, Draft: p.Draft, Mergeable: p.Mergeable,
		Author: p.User, HeadSHA: p.Head.SHA, HeadBranch: p.Head.Ref, HeadRepository: p.Head.Repo.FullName,
		BaseSHA: p.Base.SHA, BaseBranch: p.Base.Ref, BaseRepository: p.Base.Repo.FullName, DefaultBranch: p.Base.Repo.DefaultBranch,
		ClosedAt: p.ClosedAt, MergedAt: p.MergedAt, MergeCommit: p.MergeCommit, Commits: p.Commits, ChangedFiles: p.ChangedFiles, Labels: labels,
	}
}

func paged(extra url.Values) url.Values {
	query := url.Values{"per_page": {strconv.Itoa(pageSize)}}
	for name, values := range extra {
		query[name] = values
	}
	return query
}

// OpenPullRequests lists every open pull request.
func (c *Client) OpenPullRequests(ctx context.Context, repository string) ([]PullRequest, error) {
	var pulls []PullRequest
	address := c.endpoint(paged(url.Values{"state": {stateOpen}, "sort": {"created"}, "direction": {"asc"}}), repositoryEndpoint(repository, "pulls")...)
	err := eachPage(ctx, c, repository, address, func(page []pullResponse) bool {
		for _, pull := range page {
			pulls = append(pulls, pull.pullRequest())
		}
		return false
	})
	if err != nil {
		return nil, fmt.Errorf("list pull requests: %w", err)
	}
	return pulls, nil
}

// PullRequest reads one pull request.
func (c *Client) PullRequest(ctx context.Context, repository string, number int) (PullRequest, error) {
	var pull pullResponse
	if _, err := c.get(ctx, repository, c.endpoint(nil, repositoryEndpoint(repository, "pulls", strconv.Itoa(number))...), &pull); err != nil {
		return PullRequest{}, fmt.Errorf("read pull request: %w", err)
	}
	if pull.Number != number || pull.Head.SHA == "" || pull.Base.SHA == "" || !strings.EqualFold(pull.Base.Repo.FullName, repository) {
		return PullRequest{}, fmt.Errorf("read pull request: %w", ErrIncomplete)
	}
	return pull.pullRequest(), nil
}

// Comparison is the difference between two exact commits. Linear means that
// no commit that head adds is a merge, so both have only one nearest common commit.
type Comparison struct {
	MergeBase string
	Linear    bool
	Commits   []facts.Commit
	Files     []change.File
}

type comparisonResponse struct {
	TotalCommits int `json:"total_commits"`
	MergeBase    struct {
		SHA string `json:"sha"`
	} `json:"merge_base_commit"`
	Commits []struct {
		SHA       string         `json:"sha"`
		Author    *facts.Account `json:"author"`
		Committer *facts.Account `json:"committer"`
		Parents   []struct {
			SHA string `json:"sha"`
		} `json:"parents"`
		Commit struct {
			Verification struct {
				Verified bool   `json:"verified"`
				Reason   string `json:"reason"`
			} `json:"verification"`
		} `json:"commit"`
	} `json:"commits"`
	Files []struct {
		Filename string `json:"filename"`
		Previous string `json:"previous_filename"`
		SHA      string `json:"sha"`
		Status   string `json:"status"`
		Patch    string `json:"patch"`
	} `json:"files"`
}

// Compare lists the commits and file changes head adds to base. Both must be
// commit hashes, so the answer cannot change while it is read.
func (c *Client) Compare(ctx context.Context, repository, base, head string) (Comparison, error) {
	comparison := Comparison{Linear: true}
	total := 0
	firstPage := true
	address := c.endpoint(paged(nil), repositoryEndpoint(repository, "compare", base+"..."+head)...)
	err := eachPage(ctx, c, repository, address, func(page comparisonResponse) bool {
		total = page.TotalCommits
		comparison.MergeBase = page.MergeBase.SHA
		for _, commit := range page.Commits {
			comparison.Linear = comparison.Linear && len(commit.Parents) == 1
			entry := facts.Commit{SHA: commit.SHA, Origin: facts.OriginNone}
			if commit.Author != nil {
				entry.Author = commit.Author.ID
			}
			entry.Verified = commit.Commit.Verification.Verified && commit.Commit.Verification.Reason == signatureValid
			if entry.Verified && commit.Committer != nil {
				entry.Origin = signatureOrigin(commit.Committer.ID, entry.Author)
			}
			comparison.Commits = append(comparison.Commits, entry)
		}
		if firstPage {
			for _, file := range page.Files {
				comparison.Files = append(comparison.Files, change.File{
					Path: file.Filename, Previous: file.Previous, SHA: file.SHA, Status: file.Status, Patch: file.Patch,
				})
			}
		}
		firstPage = false
		return false
	})
	if err != nil {
		return Comparison{}, fmt.Errorf("compare commits: %w", err)
	}
	if len(comparison.Commits) != total || total == 0 || len(comparison.Files) >= maxComparedFiles {
		return Comparison{}, fmt.Errorf("compare commits: %w: %d of %d commits, %d files", ErrIncomplete, len(comparison.Commits), total, len(comparison.Files))
	}
	if comparison.Commits[total-1].SHA != head || comparison.MergeBase == "" {
		return Comparison{}, fmt.Errorf("compare commits: %w: the head or the merge base is missing", ErrIncomplete)
	}
	return comparison, nil
}

func signatureOrigin(committer, author int64) facts.Origin {
	switch committer {
	case webFlowID:
		return facts.OriginForge
	case author:
		return facts.OriginAccount
	default:
		return facts.OriginNone
	}
}

type activityResponse struct {
	Actor     *facts.Account `json:"actor"`
	Action    string         `json:"activity_type"`
	After     string         `json:"after"`
	Timestamp time.Time      `json:"timestamp"`
}

func (a activityResponse) push() facts.Push {
	push := facts.Push{Action: a.Action, After: a.After, At: a.Timestamp}
	if a.Actor != nil {
		push.Actor = *a.Actor
	}
	return push
}

// Pushes lists every change to the branch since it was last created, newest
// first. GitHub records the account that authenticated each one.
func (c *Client) Pushes(ctx context.Context, repository, branch string) ([]facts.Push, error) {
	var pushes []facts.Push
	complete := false
	address := c.endpoint(paged(url.Values{"ref": {"refs/heads/" + branch}}), repositoryEndpoint(repository, "activity")...)
	err := eachPage(ctx, c, repository, address, func(page []activityResponse) bool {
		for _, activity := range page {
			pushes = append(pushes, activity.push())
			if activity.Action == BranchCreated {
				complete = true
				return true
			}
		}
		return false
	})
	if err != nil {
		return nil, fmt.Errorf("read branch activity: %w", err)
	}
	if !complete {
		return nil, fmt.Errorf("read branch activity: %w: the creation of the branch is not recorded", ErrIncomplete)
	}
	return pushes, nil
}

type checkRunsResponse struct {
	TotalCount int `json:"total_count"`
	CheckRuns  []struct {
		Name       string    `json:"name"`
		Status     string    `json:"status"`
		Conclusion string    `json:"conclusion"`
		URL        string    `json:"html_url"`
		StartedAt  time.Time `json:"started_at"`
		FinishedAt time.Time `json:"completed_at"`
		App        *struct {
			ID   int64  `json:"id"`
			Slug string `json:"slug"`
		} `json:"app"`
		Output struct {
			Title   string `json:"title"`
			Summary string `json:"summary"`
		} `json:"output"`
	} `json:"check_runs"`
}

type statusesResponse struct {
	TotalCount int `json:"total_count"`
	Statuses   []struct {
		ID          int64     `json:"id"`
		Context     string    `json:"context"`
		State       string    `json:"state"`
		Description string    `json:"description"`
		URL         string    `json:"target_url"`
		CreatedAt   time.Time `json:"created_at"`
	} `json:"statuses"`
}

type workflowRunsResponse struct {
	TotalCount   int `json:"total_count"`
	WorkflowRuns []struct {
		Name       string    `json:"name"`
		Status     string    `json:"status"`
		Conclusion string    `json:"conclusion"`
		URL        string    `json:"html_url"`
		StartedAt  time.Time `json:"run_started_at"`
		UpdatedAt  time.Time `json:"updated_at"`
	} `json:"workflow_runs"`
}

// TimedCheck is a check and when its latest run started and finished. GitHub
// does not tell the results of earlier runs.
type TimedCheck struct {
	facts.Check
	StartedAt  time.Time
	FinishedAt time.Time
}

// Checks lists every check run, commit status and workflow run of a commit.
// Workflow runs are included because one that is queued or waiting for
// permission has no check run yet. With ErrUnexplained the list is complete.
func (c *Client) Checks(ctx context.Context, repository, sha string) ([]facts.Check, error) {
	timed, err := c.TimedChecks(ctx, repository, sha)
	var checks []facts.Check
	for _, check := range timed {
		checks = append(checks, check.Check)
	}
	return checks, err
}

// TimedChecks lists the same as Checks, with times.
func (c *Client) TimedChecks(ctx context.Context, repository, sha string) ([]TimedCheck, error) {
	runs, err := c.checkRuns(ctx, repository, sha)
	if err != nil {
		return nil, fmt.Errorf("list check runs: %w", err)
	}
	statuses, unexplained := c.statuses(ctx, repository, sha)
	if unexplained != nil {
		unexplained = fmt.Errorf("list commit statuses: %w", unexplained)
		if !errors.Is(unexplained, ErrUnexplained) {
			return nil, unexplained
		}
	}
	workflows, err := c.workflowRuns(ctx, repository, sha)
	if err != nil {
		return nil, fmt.Errorf("list workflow runs: %w", err)
	}
	return append(append(runs, statuses...), workflows...), unexplained
}

func complete(checks []TimedCheck, total int) error {
	if len(checks) != total || total >= maxChecksInOneAnswer {
		return fmt.Errorf("%w: %d of %d", ErrIncomplete, len(checks), total)
	}
	return nil
}

func (c *Client) checkRuns(ctx context.Context, repository, sha string) ([]TimedCheck, error) {
	var checks []TimedCheck
	total := 0
	address := c.endpoint(paged(url.Values{"filter": {"latest"}}), repositoryEndpoint(repository, "commits", sha, "check-runs")...)
	err := eachPage(ctx, c, repository, address, func(page checkRunsResponse) bool {
		total = page.TotalCount
		for _, run := range page.CheckRuns {
			check := TimedCheck{
				Check:     facts.Check{Name: run.Name, State: runState(run.Status, run.Conclusion), URL: run.URL},
				StartedAt: run.StartedAt, FinishedAt: run.FinishedAt,
			}
			if run.App != nil {
				check.AppID = run.App.ID
			}
			if check.State == facts.CheckFailed {
				check.Explanation = explanation(run.Output.Title, run.Output.Summary)
				if run.App != nil {
					check.AppSlug = run.App.Slug
				}
			}
			checks = append(checks, check)
		}
		return false
	})
	if err != nil {
		return nil, err
	}
	return checks, complete(checks, total)
}

func (c *Client) statuses(ctx context.Context, repository, sha string) ([]TimedCheck, error) {
	var checks []TimedCheck
	var ids []int64
	total := 0
	address := c.endpoint(paged(nil), repositoryEndpoint(repository, "commits", sha, "status")...)
	err := eachPage(ctx, c, repository, address, func(page statusesResponse) bool {
		total = page.TotalCount
		for _, status := range page.Statuses {
			ids = append(ids, status.ID)
			check := TimedCheck{
				Check:     facts.Check{Name: status.Context, State: statusState(status.State), URL: status.URL},
				StartedAt: status.CreatedAt, FinishedAt: status.CreatedAt,
			}
			if check.State == facts.CheckFailed {
				check.Explanation = explanation(status.Description)
			}
			checks = append(checks, check)
		}
		return false
	})
	if err != nil {
		return nil, err
	}
	if err := complete(checks, total); err != nil {
		return nil, err
	}
	pending := slices.ContainsFunc(checks, func(check TimedCheck) bool { return check.State == facts.CheckPending })
	if pending || slices.ContainsFunc(checks, needsCreator) {
		err := c.creators(ctx, repository, sha, checks, ids)
		if err != nil && pending {
			return nil, err
		}
		if err != nil {
			return checks, fmt.Errorf("%w: %w", ErrUnexplained, err)
		}
	}
	return checks, nil
}

func needsCreator(check TimedCheck) bool {
	return check.State == facts.CheckPending || check.Explanation != ""
}

// explanation joins what was written about a failure into one short line.
func explanation(parts ...string) string {
	parts = slices.DeleteFunc(parts, func(part string) bool { return strings.TrimSpace(part) == "" })
	return safetext.Line(strings.Join(parts, ": "), explanationLimit)
}

type statusListEntry struct {
	ID      int64 `json:"id"`
	Creator *struct {
		ID int64 `json:"id"`
	} `json:"creator"`
}

// creators finds out who set each status that is pending, or that failed with
// an explanation. The combined status of a commit does not say; the list of
// its statuses does, as the account that created each one, where an App appears
// as its bot account. Both answers carry the id of a status, so the account is
// the one of exactly the status that was judged, even if another has been set
// since. A status that the list does not hold, or that has no creator, stays
// unknown. That holds a pull request while the status is pending. A failed one
// holds it anyway, and only its explanation is not shown, so there an error is
// no reason to forget the checks.
func (c *Client) creators(ctx context.Context, repository, sha string, checks []TimedCheck, ids []int64) error {
	creators := map[int64]int64{}
	address := c.endpoint(paged(nil), repositoryEndpoint(repository, "commits", sha, "statuses")...)
	err := eachPage(ctx, c, repository, address, func(page []statusListEntry) bool {
		for _, status := range page {
			if status.Creator != nil {
				creators[status.ID] = status.Creator.ID
			}
		}
		return false
	})
	if err != nil {
		return err
	}
	for index := range checks {
		if needsCreator(checks[index]) {
			checks[index].CreatorID = creators[ids[index]]
		}
	}
	return nil
}

func (c *Client) workflowRuns(ctx context.Context, repository, sha string) ([]TimedCheck, error) {
	var checks []TimedCheck
	total := 0
	address := c.endpoint(paged(url.Values{"head_sha": {sha}}), repositoryEndpoint(repository, "actions", "runs")...)
	err := eachPage(ctx, c, repository, address, func(page workflowRunsResponse) bool {
		total = page.TotalCount
		for _, run := range page.WorkflowRuns {
			checks = append(checks, TimedCheck{
				Check:     facts.Check{Name: workflowCheckPrefix + run.Name, State: runState(run.Status, run.Conclusion), URL: run.URL},
				StartedAt: run.StartedAt, FinishedAt: run.UpdatedAt,
			})
		}
		return false
	})
	if err != nil {
		return nil, err
	}
	return checks, complete(checks, total)
}

func runState(status, conclusion string) facts.CheckState {
	if status != statusCompleted {
		return facts.CheckPending
	}
	switch conclusion {
	case conclusionSuccess:
		return facts.CheckPassed
	case conclusionSkipped, conclusionNeutral:
		return facts.CheckSkipped
	default:
		return facts.CheckFailed
	}
}

func statusState(state string) facts.CheckState {
	switch state {
	case conclusionSuccess:
		return facts.CheckPassed
	case statusPending:
		return facts.CheckPending
	default:
		return facts.CheckFailed
	}
}

type commentBody struct {
	Body string `json:"body"`
}

// CreateComment adds a comment and returns its identifier.
func (c *Client) CreateComment(ctx context.Context, repository string, number int, text string) (int64, error) {
	var created struct {
		ID int64 `json:"id"`
	}
	address := c.endpoint(nil, repositoryEndpoint(repository, "issues", strconv.Itoa(number), "comments")...)
	if err := c.write(ctx, repository, http.MethodPost, address, commentBody{Body: text}, &created); err != nil {
		return 0, fmt.Errorf("create comment: %w", err)
	}
	if created.ID == 0 {
		return 0, fmt.Errorf("create comment: %w", ErrIncomplete)
	}
	return created.ID, nil
}

// UpdateComment replaces the text of a comment.
func (c *Client) UpdateComment(ctx context.Context, repository string, id int64, text string) error {
	var updated struct{}
	address := c.endpoint(nil, repositoryEndpoint(repository, "issues", "comments", strconv.FormatInt(id, 10))...)
	if err := c.write(ctx, repository, http.MethodPatch, address, commentBody{Body: text}, &updated); err != nil {
		return fmt.Errorf("update comment: %w", err)
	}
	return nil
}
