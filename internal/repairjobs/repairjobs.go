// Package repairjobs has updates that cannot be merged repaired by agents that
// a job service runs, and opens a pull request with what they made. Orders and
// their ends stand in the database. Which job belongs to an order follows from
// the job's key, so a restart changes nothing.
package repairjobs

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/guard"
	"github.com/sharpintelligence/peephole/internal/jobs"
	"github.com/sharpintelligence/peephole/internal/metrics"
	"github.com/sharpintelligence/peephole/internal/repair"
	"github.com/sharpintelligence/peephole/internal/safetext"
	"github.com/sharpintelligence/peephole/internal/store"
)

const (
	// MaxAttempts is how many jobs work on one commit before a person has to.
	MaxAttempts = 3

	defaultTick   = time.Minute
	leaseName     = "repair-jobs"
	leaseDuration = 10 * time.Minute
	keyPrefix     = "repair-"
	maxFiles      = 100
	maxAge        = 7 * 24 * time.Hour
	leftoverMark  = "**peephole closed this repair.**"

	proposed = "proposed"
	gaveUp   = "gave-up"
	again    = "failed"
	outdated = "outdated"
)

// errUnusable means that what an agent pushed cannot be proposed.
var errUnusable = errors.New("what the agent pushed cannot be used")

// Store keeps the orders.
type Store interface {
	Acquire(ctx context.Context, name, owner string, duration time.Duration) (store.Lease, bool, error)
	WantedRepairs(ctx context.Context) ([]store.Repair, error)
	RepairFailed(ctx context.Context, id int64, attempt int, detail string, limit int) (bool, error)
	OutdateRepair(ctx context.Context, id int64, detail string) error
	GiveUpRepair(ctx context.Context, id int64, detail string) error
	RepairPushing(ctx context.Context, id int64, commitSHA string) error
	RepairProposed(ctx context.Context, id int64, pullRequest int, commitSHA, summary string) error
	StandingRepairs(ctx context.Context) ([]store.StandingRepair, error)
	RepairClosed(ctx context.Context, id int64) error
}

// Jobs is the job service.
type Jobs interface {
	List(ctx context.Context) ([]jobs.Job, error)
	Get(ctx context.Context, id string) (jobs.Job, error)
	Start(ctx context.Context, request jobs.Request) (jobs.Job, error)
	Cancel(ctx context.Context, id string) error
}

// Reader reads pull requests and what the agents pushed.
type Reader interface {
	PullRequest(ctx context.Context, repository string, number int) (github.PullRequest, error)
	BranchHead(ctx context.Context, repository, branch string) (string, error)
	MergeBase(ctx context.Context, repository, base, head string) (string, error)
	Compare(ctx context.Context, repository, base, head string) (github.Comparison, error)
}

// Branches writes peephole's own branches.
type Branches interface {
	Head(ctx context.Context, repository, branch string) (github.BranchHead, bool, error)
	Pulls(ctx context.Context, repository, branch string) ([]github.ProposedPull, error)
	Squash(ctx context.Context, repository, parent, source, message string) (string, error)
	Point(ctx context.Context, repository, branch, commit string, replace bool) error
	Describe(ctx context.Context, repository, branch string, number int, mark, title, body string) (bool, error)
	Open(ctx context.Context, repository, branch, base, title, body string) (github.ProposedPull, error)
	Retire(ctx context.Context, repository, branch string, number int, mark, reason string, closed bool) (bool, error)
}

// Options configure a Desk. AtOnce is how many jobs run at once. Orders for
// repositories that are not in Repositories wait.
type Options struct {
	Store        Store
	Jobs         Jobs
	Reader       Reader
	Branches     Branches
	Prefix       string
	Repositories []string
	Agent        string
	TimeLimit    time.Duration
	AtOnce       int
	Owner        string
	Logger       *slog.Logger
	Metrics      *metrics.Registry
	Tick         time.Duration
	Now          func() time.Time
}

// Desk turns orders into jobs, and what the jobs made into pull requests.
type Desk struct {
	Options
	results *metrics.Metric
}

// New returns a Desk.
func New(options Options) *Desk {
	if options.Tick == 0 {
		options.Tick = defaultTick
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	return &Desk{Options: options, results: options.Metrics.NewCounter("peephole_repairs_total", "Jobs that repaired an update by result.", "result")}
}

// Run works until ctx ends.
func (d *Desk) Run(ctx context.Context) {
	for {
		if err := guard.Call(ctx, d.Logger, "repairs", func() error { return d.Once(ctx) }); err != nil && ctx.Err() == nil {
			d.Logger.WarnContext(ctx, "repairs not looked after", "error", err)
		}
		timer := time.NewTimer(d.Tick)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// Once moves the oldest orders on as far as they go now. One replica does so
// at a time.
func (d *Desk) Once(ctx context.Context) error {
	if _, held, err := d.Store.Acquire(ctx, leaseName, d.Owner, leaseDuration); err != nil || !held {
		return err
	}
	if err := d.closeLeftovers(ctx); err != nil {
		d.Logger.WarnContext(ctx, "leftover repairs not closed", "error", err)
	}
	wanted, err := d.Store.WantedRepairs(ctx)
	if err != nil {
		return err
	}
	listed, err := d.Jobs.List(ctx)
	if err != nil {
		return err
	}
	free := d.AtOnce
	for _, job := range listed {
		if !strings.HasPrefix(job.Key, keyPrefix) || job.State.Ended() {
			continue
		}
		if slices.ContainsFunc(wanted, func(order store.Repair) bool { return keyOf(order) == job.Key }) {
			free--
		} else if err := d.Jobs.Cancel(ctx, job.ID); err != nil {
			free--
			d.Logger.WarnContext(ctx, "job that nobody waits for not cancelled", "job", job.ID, "error", err)
		}
	}
	for _, order := range wanted {
		if !slices.ContainsFunc(d.Repositories, func(name string) bool { return strings.EqualFold(name, order.Order.Repository) }) {
			continue
		}
		if _, held, err := d.Store.Acquire(ctx, leaseName, d.Owner, leaseDuration); err != nil || !held {
			return err
		}
		started := false
		err := guard.Call(ctx, d.Logger, fmt.Sprintf("repair %d", order.ID), func() (err error) {
			started, err = d.advance(ctx, order, listed, free > 0)
			return err
		})
		if err != nil {
			d.Logger.WarnContext(ctx, "repair not moved on", append(described(order), "error", err)...)
		}
		if started {
			free--
		}
	}
	return nil
}

func keyOf(order store.Repair) string {
	return fmt.Sprintf("%s%d-%d", keyPrefix, order.ID, order.Attempts)
}

func described(order store.Repair) []any {
	return []any{"repair", order.ID, "repository", order.Order.Repository, "number", order.Order.Number, "head", order.Order.HeadSHA}
}

// advance moves one order on and reports whether it started a job for it, which
// it does only with mayStart. An order that gets nowhere for long, such as one
// that the service or GitHub keeps refusing, is given up.
func (d *Desk) advance(ctx context.Context, order store.Repair, listed []jobs.Job, mayStart bool) (started bool, err error) {
	key := keyOf(order)
	index := slices.IndexFunc(listed, func(job jobs.Job) bool { return job.Key == key })
	running := index >= 0 && !listed[index].State.Ended()
	if !running && d.Now().Sub(order.WantedAt) > maxAge {
		d.results.Increment(gaveUp)
		return false, d.Store.GiveUpRepair(ctx, order.ID, "it came to nothing for a week")
	}
	live, err := d.Reader.PullRequest(ctx, order.Order.Repository, cmp.Or(order.PullRequest, order.Order.Number))
	if err != nil {
		return false, err
	}
	known := live.HeadSHA == order.Order.HeadSHA || order.PullRequest != 0 && live.HeadSHA == order.Pushing
	if !live.Open || !known || live.BaseBranch != order.Order.BaseBranch {
		if running {
			if err := d.Jobs.Cancel(ctx, listed[index].ID); err != nil {
				return false, err
			}
		}
		d.results.Increment(outdated)
		return false, d.Store.OutdateRepair(ctx, order.ID, "the pull request was closed or moved on")
	}
	if running {
		return false, nil
	}
	if index < 0 {
		if !mayStart {
			return false, nil
		}
		return d.start(ctx, order, key)
	}
	job, err := d.Jobs.Get(ctx, listed[index].ID)
	if err != nil {
		return false, err
	}
	return false, d.finish(ctx, order, job)
}

// start reports whether a job was started. A service that is full is no error.
func (d *Desk) start(ctx context.Context, order store.Repair, key string) (bool, error) {
	task, err := order.Order.Task()
	if err != nil {
		return false, err
	}
	job, err := d.Jobs.Start(ctx, jobs.Request{
		Key: key, Title: fmt.Sprintf("Repair #%d", order.Order.Number), Access: jobs.Repository, Repository: order.Order.Repository, Commit: order.Order.HeadSHA, Agent: d.Agent,
		Task: task, TimeLimitSeconds: int(d.TimeLimit.Seconds()), ResultSchema: repair.Schema(),
	})
	if errors.Is(err, jobs.ErrBusy) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	d.Logger.InfoContext(ctx, "repair handed to a job", append(described(order), "job", job.ID, "attempt", order.Attempts+1)...)
	return true, nil
}

// finish settles an order whose job has ended. A failure to read or write
// GitHub settles nothing, so that the next round tries again with the same job.
func (d *Desk) finish(ctx context.Context, order store.Repair, job jobs.Job) error {
	head, summary, problem := "", "", fmt.Errorf("the job %s %s: %s", job.ID, job.State, job.Error)
	if job.State == jobs.Succeeded {
		head, summary, problem = repair.Read(job.Result)
	}
	if problem == nil {
		pull, commit, err := d.propose(ctx, order, job, head, summary)
		if err == nil {
			d.results.Increment(proposed)
			d.Logger.InfoContext(ctx, "proposed a repair", append(described(order), "job", job.ID, "pull_request", pull, "commit", commit)...)
			return d.Store.RepairProposed(ctx, order.ID, pull, commit, summary)
		}
		if !errors.Is(err, errUnusable) {
			return err
		}
		problem = err
	}
	if errors.Is(problem, repair.ErrNotRepaired) {
		d.results.Increment(gaveUp)
		d.Logger.InfoContext(ctx, "repair given up", append(described(order), "job", job.ID, "reason", problem.Error())...)
		return d.Store.GiveUpRepair(ctx, order.ID, problem.Error())
	}
	ended, err := d.Store.RepairFailed(ctx, order.ID, order.Attempts, problem.Error(), MaxAttempts)
	if err != nil {
		return err
	}
	d.results.Increment(again)
	d.Logger.WarnContext(ctx, "repair failed", append(described(order), "job", job.ID, "gave_up", ended, "reason", problem.Error())...)
	return nil
}

// propose makes one commit of all that the agent's branch changes, the bot's
// work included, and opens a pull request with it. The branch has to be at the
// commit that the agent named, so that nobody else's push to it becomes
// peephole's work. Each order has a branch of its own, so a second try finds
// what the first one left. The new commit is recorded before the branch gets
// it, so that after a restart it is not taken for a stranger's.
func (d *Desk) propose(ctx context.Context, order store.Repair, job jobs.Job, head, summary string) (pull int, commit string, err error) {
	bot := order.Order
	pushed, err := d.Reader.BranchHead(ctx, bot.Repository, job.Branch())
	if errors.Is(err, github.ErrNotFound) {
		return 0, "", fmt.Errorf("%w: it pushed nothing", errUnusable)
	}
	if err != nil {
		return 0, "", err
	}
	if pushed != head {
		return 0, "", fmt.Errorf("%w: its branch is at another commit than the one it named", errUnusable)
	}
	shared, err := d.Reader.MergeBase(ctx, bot.Repository, bot.HeadSHA, head)
	if err != nil {
		return 0, "", uncompared(err)
	}
	if shared != bot.HeadSHA || head == bot.HeadSHA {
		return 0, "", fmt.Errorf("%w: it does not add anything to the commit it started from", errUnusable)
	}
	base, err := d.Reader.BranchHead(ctx, bot.Repository, bot.BaseBranch)
	if err != nil {
		return 0, "", err
	}
	whole, err := d.Reader.Compare(ctx, bot.Repository, base, head)
	if err != nil {
		return 0, "", uncompared(err)
	}
	if err := usable(whole.Files); err != nil {
		return 0, "", err
	}
	branch := d.branch(bot.Number, order.ID)
	pulls, err := d.Branches.Pulls(ctx, bot.Repository, branch)
	if err != nil {
		return 0, "", err
	}
	if slices.ContainsFunc(pulls, func(found github.ProposedPull) bool { return !found.Open }) {
		return 0, "", fmt.Errorf("%w: a pull request from %s was closed", errUnusable, branch)
	}
	current, exists, err := d.Branches.Head(ctx, bot.Repository, branch)
	if err != nil {
		return 0, "", err
	}
	message := fmt.Sprintf("%s\n\n%s\n\nCarries and repairs #%d.", bot.Title, summary, bot.Number)
	if commit = order.Pushing; !exists || current.SHA != commit {
		if commit, err = d.Branches.Squash(ctx, bot.Repository, whole.MergeBase, head, message); err != nil {
			return 0, "", err
		}
		if err := d.Store.RepairPushing(ctx, order.ID, commit); err != nil {
			return 0, "", err
		}
		if err := d.Branches.Point(ctx, bot.Repository, branch, commit, exists); err != nil {
			return 0, "", err
		}
	}
	text := description(bot, summary)
	if len(pulls) > 0 {
		if _, err := d.Branches.Describe(ctx, bot.Repository, branch, pulls[0].Number, leftoverMark, bot.Title, text); err != nil {
			d.Logger.WarnContext(ctx, "the repair keeps its old description", append(described(order), "error", err)...)
		}
		return pulls[0].Number, commit, nil
	}
	opened, err := d.Branches.Open(ctx, bot.Repository, branch, bot.BaseBranch, bot.Title, text)
	return opened.Number, commit, err
}

func (d *Desk) branch(number int, order int64) string {
	return fmt.Sprintf("%srepair-%d-%d", d.Prefix, number, order)
}

// uncompared tells a comparison that GitHub answered, but not in full, from a
// failure that passes. One reason is a branch without any commit of its own.
func uncompared(err error) error {
	if errors.Is(err, github.ErrIncomplete) || errors.Is(err, github.ErrNotFound) {
		return fmt.Errorf("%w: %w", errUnusable, err)
	}
	return err
}

// closeLeftovers closes the repairs that nobody needs any more, above all
// those of updates that the bot closed itself.
func (d *Desk) closeLeftovers(ctx context.Context) error {
	standing, err := d.Store.StandingRepairs(ctx)
	if err != nil {
		return err
	}
	var failures []error
	for _, found := range standing {
		failures = append(failures, d.closeLeftover(ctx, found))
	}
	return errors.Join(failures...)
}

func (d *Desk) closeLeftover(ctx context.Context, found store.StandingRepair) error {
	reason := found.Leftover
	if reason == "" {
		carried, err := d.Reader.PullRequest(ctx, found.Repository, found.Carried)
		if err != nil || carried.Open {
			return err
		}
		reason = fmt.Sprintf("#%d is no longer open", found.Carried)
	}
	closed, err := d.Branches.Retire(ctx, found.Repository, d.branch(found.Carried, found.ID), found.PullRequest, leftoverMark, safetext.Code(reason, maxShownReason), true)
	if err != nil {
		return err
	}
	if closed {
		d.Logger.InfoContext(ctx, "closed a repair", "repository", found.Repository, "number", found.PullRequest, "carried", found.Carried, "reason", reason)
	}
	return d.Store.RepairClosed(ctx, found.ID)
}

// usable refuses what an agent may never change. Everything else is judged
// like any other update, by the checks and a reviewer.
func usable(files []change.File) error {
	if len(files) > maxFiles {
		return fmt.Errorf("%w: it changes %d files", errUnusable, len(files))
	}
	for _, file := range files {
		for _, name := range []string{file.Path, file.Previous} {
			if strings.HasPrefix(name, ".github/") {
				return fmt.Errorf("%w: it changes %s", errUnusable, name)
			}
		}
	}
	return nil
}
