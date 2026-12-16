package report

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/store"
)

const (
	pullPathSegment  = "/pull/"
	maxOldestWaiting = 10
	staleAfterPolls  = 3
)

// Source is what the report reads from the database.
type Source interface {
	LatestDecisions(ctx context.Context, asOf time.Time) ([]store.LoggedDecision, error)
	DecisionsBetween(ctx context.Context, from, to time.Time) ([]store.LoggedDecision, error)
	PullRequests(ctx context.Context) ([]store.PullRequestState, error)
	PollHealth(ctx context.Context, repository string, from, to time.Time) (store.PollHealth, error)
}

// Options say what a report covers.
type Options struct {
	Source       Source
	Deployments  DeploymentHistory
	Repositories []string
	PollInterval time.Duration
	Now          func() time.Time
}

// Entry is one pull request in a section. DecisionID is the number of the
// decision in the log that the line rests on.
type Entry struct {
	Repository string
	Number     int
	Title      string
	URL        string
	DecisionID int64
	Outcome    policy.Outcome
	Reasons    []policy.Reason
	Updates    []string
	Waiting    time.Duration
}

// SecurityFix is an advisory that an update fixes.
type SecurityFix struct {
	Entry    Entry
	Advisory facts.Advisory
}

// Change is something that differs from the week before.
type Change struct {
	Entry    Entry
	Kind     ChangeKind
	Previous policy.Outcome
}

// ChangeKind says how a pull request differs from the week before.
type ChangeKind string

// Kinds of change.
const (
	ChangeOpened  ChangeKind = "opened"
	ChangeClosed  ChangeKind = "closed"
	ChangeOutcome ChangeKind = "outcome"
)

// RepositoryHealth says how polling a repository went.
type RepositoryHealth struct {
	Repository    string
	URL           string
	LastSuccessAt *time.Time
	Successes     int
	Failures      int
	LastFailure   string
	Problem       string
}

// Report is everything the weekly report says.
type Report struct {
	Period        Period
	GeneratedAt   time.Time
	Repositories  []string
	DecisionCount int
	WouldMerge    []Entry
	Held          []Entry
	NeedsPerson   []Entry
	Security      []SecurityFix
	Oldest        []Entry
	Changes       []Change
	Deployments   Deployments
	Health        []RepositoryHealth
}

// Healthy is false when polling a repository stopped or never worked.
func (r Report) Healthy() bool {
	return !slices.ContainsFunc(r.Health, func(health RepositoryHealth) bool { return health.Problem != "" })
}

// Build reads the decision log and assembles the report for a period.
func Build(ctx context.Context, options Options, period Period) (Report, error) {
	now := options.Now()
	asOfEnd := earlier(period.End, now)
	asOfStart := earlier(period.Start, now)
	watched := map[string]bool{}
	for _, repository := range options.Repositories {
		watched[repository] = true
	}
	during, err := options.Source.DecisionsBetween(ctx, period.Start, asOfEnd)
	if err != nil {
		return Report{}, err
	}
	atEnd, err := options.Source.LatestDecisions(ctx, asOfEnd)
	if err != nil {
		return Report{}, err
	}
	atStart, err := options.Source.LatestDecisions(ctx, asOfStart)
	if err != nil {
		return Report{}, err
	}
	pulls, err := options.Source.PullRequests(ctx)
	if err != nil {
		return Report{}, err
	}
	health, err := readHealth(ctx, options, period, now)
	if err != nil {
		return Report{}, err
	}
	known := knownPulls(pulls, watched)
	for index := range health {
		health[index].URL = repositoryURL(health[index].Repository, known)
	}
	during = keepWatched(during, watched)
	report := Report{
		Period: period, GeneratedAt: now, Repositories: slices.Clone(options.Repositories),
		DecisionCount: len(during), Health: health, Deployments: readDeployments(ctx, options.Deployments, period),
	}
	report.WouldMerge = entries(latestPerPull(during, func(decision store.LoggedDecision) bool { return decision.Outcome == policy.Merge }), known, now)
	report.Security = securityFixes(latestPerPull(during, always), known, now)
	current := keepWatched(atEnd, watched)
	report.Held = entries(openWith(current, policy.Hold, known), known, now)
	report.NeedsPerson = entries(openWith(current, policy.NeedsPerson, known), known, now)
	report.Oldest = oldest(current, known, now)
	report.Changes = changes(period, current, keepWatched(atStart, watched), known, now)
	return report, nil
}

func earlier(first, second time.Time) time.Time {
	if second.Before(first) {
		return second
	}
	return first
}

func always(store.LoggedDecision) bool { return true }

func readHealth(ctx context.Context, options Options, period Period, now time.Time) ([]RepositoryHealth, error) {
	var healths []RepositoryHealth
	for _, repository := range options.Repositories {
		polled, err := options.Source.PollHealth(ctx, repository, period.Start, period.End)
		if err != nil {
			return nil, err
		}
		health := RepositoryHealth{
			Repository: repository, LastSuccessAt: polled.LastSuccessAt, Successes: polled.Successes,
			Failures: polled.Failures, LastFailure: polled.LastFailure,
		}
		switch {
		case polled.LastSuccessAt == nil:
			health.Problem = "no poll has ever succeeded"
		case now.Sub(*polled.LastSuccessAt) > staleAfterPolls*options.PollInterval:
			health.Problem = fmt.Sprintf("the last successful poll is more than %d poll intervals old", staleAfterPolls)
		case polled.Successes == 0 && period.Start.Before(now):
			health.Problem = "no poll succeeded during the week"
		}
		healths = append(healths, health)
	}
	return healths, nil
}

type pullKey struct {
	repository string
	number     int
}

func keyOf(decision store.LoggedDecision) pullKey {
	return pullKey{decision.Repository, decision.Number}
}

func knownPulls(pulls []store.PullRequestState, watched map[string]bool) map[pullKey]store.PullRequestState {
	known := map[pullKey]store.PullRequestState{}
	for _, pull := range pulls {
		if watched[pull.Repository] {
			known[pullKey{pull.Repository, pull.Number}] = pull
		}
	}
	return known
}

func keepWatched(decisions []store.LoggedDecision, watched map[string]bool) []store.LoggedDecision {
	return slices.DeleteFunc(slices.Clone(decisions), func(decision store.LoggedDecision) bool { return !watched[decision.Repository] })
}

func latestPerPull(decisions []store.LoggedDecision, wanted func(store.LoggedDecision) bool) []store.LoggedDecision {
	newest := map[pullKey]store.LoggedDecision{}
	for _, decision := range decisions {
		if wanted(decision) && decision.ID >= newest[keyOf(decision)].ID {
			newest[keyOf(decision)] = decision
		}
	}
	return sortedDecisions(newest)
}

func sortedDecisions(byPull map[pullKey]store.LoggedDecision) []store.LoggedDecision {
	sorted := make([]store.LoggedDecision, 0, len(byPull))
	for _, decision := range byPull {
		sorted = append(sorted, decision)
	}
	slices.SortFunc(sorted, func(a, b store.LoggedDecision) int {
		return cmp.Or(strings.Compare(a.Repository, b.Repository), cmp.Compare(a.Number, b.Number))
	})
	return sorted
}

func openWith(decisions []store.LoggedDecision, outcome policy.Outcome, known map[pullKey]store.PullRequestState) []store.LoggedDecision {
	return slices.DeleteFunc(slices.Clone(decisions), func(decision store.LoggedDecision) bool {
		return decision.Outcome != outcome || !known[keyOf(decision)].Open
	})
}

func entries(decisions []store.LoggedDecision, known map[pullKey]store.PullRequestState, now time.Time) []Entry {
	built := make([]Entry, 0, len(decisions))
	for _, decision := range decisions {
		built = append(built, entryOf(decision, known, now))
	}
	return built
}

func entryOf(decision store.LoggedDecision, known map[pullKey]store.PullRequestState, now time.Time) Entry {
	pull := known[keyOf(decision)]
	entry := Entry{
		Repository: decision.Repository, Number: decision.Number, Title: cmp.Or(pull.Title, decision.Snapshot.Title),
		URL: cmp.Or(pull.URL, decision.Snapshot.URL), DecisionID: decision.ID, Outcome: decision.Outcome, Reasons: decision.Reasons,
	}
	if !pull.FirstSeenAt.IsZero() {
		entry.Waiting = max(0, now.Sub(pull.FirstSeenAt))
	}
	for _, update := range decision.Snapshot.Updates {
		entry.Updates = append(entry.Updates, describeUpdate(update))
	}
	return entry
}

func describeUpdate(update facts.Update) string {
	before, after := update.OldVersion, update.NewVersion
	if before == after {
		before, after = update.OldDigest, update.NewDigest
	}
	return fmt.Sprintf("%s %s to %s", update.Package, cmp.Or(before, "new"), after)
}

func securityFixes(decisions []store.LoggedDecision, known map[pullKey]store.PullRequestState, now time.Time) []SecurityFix {
	var fixes []SecurityFix
	for _, decision := range decisions {
		if decision.Snapshot.Advisories == nil {
			continue
		}
		for _, advisory := range decision.Snapshot.Advisories.Fixed {
			fixes = append(fixes, SecurityFix{Entry: entryOf(decision, known, now), Advisory: advisory})
		}
	}
	return fixes
}

func oldest(current []store.LoggedDecision, known map[pullKey]store.PullRequestState, now time.Time) []Entry {
	waiting := entries(slices.DeleteFunc(slices.Clone(current), func(decision store.LoggedDecision) bool {
		return !known[keyOf(decision)].Open
	}), known, now)
	slices.SortStableFunc(waiting, func(a, b Entry) int { return cmp.Compare(b.Waiting, a.Waiting) })
	return waiting[:min(len(waiting), maxOldestWaiting)]
}

func changes(period Period, current, previous []store.LoggedDecision, known map[pullKey]store.PullRequestState, now time.Time) []Change {
	before := map[pullKey]policy.Outcome{}
	for _, decision := range previous {
		before[keyOf(decision)] = decision.Outcome
	}
	var changed []Change
	for _, decision := range current {
		pull := known[keyOf(decision)]
		entry := entryOf(decision, known, now)
		previousOutcome, seenBefore := before[keyOf(decision)]
		switch {
		case !pull.Open && within(period, pull.LastSeenAt):
			changed = append(changed, Change{Entry: entry, Kind: ChangeClosed})
		case pull.Open && within(period, pull.FirstSeenAt):
			changed = append(changed, Change{Entry: entry, Kind: ChangeOpened})
		case pull.Open && seenBefore && previousOutcome != decision.Outcome:
			changed = append(changed, Change{Entry: entry, Kind: ChangeOutcome, Previous: previousOutcome})
		}
	}
	return changed
}

func within(period Period, moment time.Time) bool {
	return !moment.Before(period.Start) && moment.Before(period.End)
}

func readDeployments(ctx context.Context, history DeploymentHistory, period Period) Deployments {
	if history == nil {
		history = NoDeployments{}
	}
	deployed, err := history.Deployments(ctx, period.Start, period.End)
	switch {
	case errors.Is(err, ErrDeploymentsUnavailable):
		return Deployments{State: DeploymentsUnavailable}
	case err != nil:
		return Deployments{State: DeploymentsFailed, Error: err.Error()}
	default:
		return Deployments{State: DeploymentsKnown, Items: deployed}
	}
}

func repositoryURL(repository string, known map[pullKey]store.PullRequestState) string {
	for key, pull := range known {
		if key.repository != repository {
			continue
		}
		if base, _, found := strings.Cut(pull.URL, pullPathSegment); found {
			return base
		}
	}
	return ""
}
