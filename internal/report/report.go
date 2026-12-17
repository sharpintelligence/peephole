package report

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/store"
)

const (
	pullPathSegment  = "/pull/"
	maxOldestWaiting = 10
)

// Source is what the report reads from the database. Every method returns
// only the rows and columns a report needs, never the facts of a decision.
type Source interface {
	OpenAt(ctx context.Context, instant time.Time) ([]store.PullState, error)
	ClosedBetween(ctx context.Context, from, to time.Time) ([]store.PullState, error)
	DecisionActivity(ctx context.Context, repositories []string, from, to time.Time) (store.Activity, error)
	Unanswered(ctx context.Context, subject facts.Subject, at time.Time) (review.Unanswered, error)
	PollHealth(ctx context.Context, repository string, from, to time.Time) (store.PollHealth, error)
}

// Delivery says which outputs of a week still lack their report.
type Delivery interface {
	Missing(ctx context.Context, period Period) ([]string, error)
}

// Options say what a report covers. Delivery may be nil, which makes the
// health "not known". ScanConfigured says whether an advisory scanner is
// expected to report on image updates. MaxAttempts is how often a review can
// be claimed within a day. Merging lists the repositories in which peephole
// asks for merges.
type Options struct {
	Source         Source
	Deployments    DeploymentHistory
	Delivery       Delivery
	Repositories   []string
	Merging        []string
	PollInterval   time.Duration
	MaxAttempts    int
	ScanConfigured bool
	Now            func() time.Time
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
	Waiting    time.Duration
}

// Silence is an update that waits for a verdict although runners claimed its
// review again and again.
type Silence struct {
	Entry  Entry
	Claims review.Unanswered
}

// SecurityFix is an advisory that the scanner reports as fixed by an update.
// It is information, not proof.
type SecurityFix struct {
	Entry    Entry
	Package  string
	Advisory facts.Advisory
}

// Security is the security section. Updates counts the open image and Go
// module updates, Unscanned those without a scan result, so that silence is
// never read as "nothing found". UnscannedImages is the part of Unscanned
// that an image scan worker is expected to cover. Lost and NotJudged count
// updates for which something disappeared from the image or the scanner could
// not establish everything.
type Security struct {
	Fixes           []SecurityFix
	Updates         int
	Unscanned       int
	UnscannedImages int
	Lost            int
	NotJudged       int
}

// ChangeKind says how a pull request differs from the week before.
type ChangeKind string

// Kinds of change.
const (
	ChangeOpened  ChangeKind = "opened"
	ChangeClosed  ChangeKind = "closed"
	ChangeOutcome ChangeKind = "outcome"
)

// Change is something that happened to a pull request during the week.
type Change struct {
	Entry    Entry
	Kind     ChangeKind
	Previous policy.Outcome
}

// Report has two parts. The state at the end of the week lists every open
// pull request once, under exactly one of WouldMerge, Held and NeedsPerson,
// from its newest decision before the end. The events of the week are
// Activity, Changes and Deployments.
type Report struct {
	Period       Period
	GeneratedAt  time.Time
	Repositories []string
	Merging      []string
	WouldMerge   []Entry
	Held         []Entry
	NeedsPerson  []Entry
	Security     Security
	Silent       []Silence
	Oldest       []Entry
	Activity     store.Activity
	Changes      []Change
	Deployments  Deployments
	Health       Health
}

// Build reads the database and assembles the report for a period.
func Build(ctx context.Context, options Options, period Period) (Report, error) {
	now := options.Now()
	endState := earlier(period.End, now)
	startState := earlier(period.Start, now)
	watched := map[string]bool{}
	for _, repository := range options.Repositories {
		watched[repository] = true
	}
	atEnd, err := options.Source.OpenAt(ctx, endState)
	if err != nil {
		return Report{}, err
	}
	atStart, err := options.Source.OpenAt(ctx, startState)
	if err != nil {
		return Report{}, err
	}
	closed, err := options.Source.ClosedBetween(ctx, period.Start, endState)
	if err != nil {
		return Report{}, err
	}
	activity, err := options.Source.DecisionActivity(ctx, options.Repositories, period.Start, endState)
	if err != nil {
		return Report{}, err
	}
	atEnd, atStart, closed = keepWatched(atEnd, watched), keepWatched(atStart, watched), keepWatched(closed, watched)

	report := Report{Period: period, GeneratedAt: now, Repositories: slices.Clone(options.Repositories), Merging: slices.Clone(options.Merging), Activity: activity}
	report.Deployments = readDeployments(ctx, options.Deployments, period)
	for _, state := range atEnd {
		entry := entryOf(state, endState)
		switch state.Outcome {
		case policy.Merge:
			report.WouldMerge = append(report.WouldMerge, entry)
		case policy.Hold:
			report.Held = append(report.Held, entry)
		case policy.NeedsPerson:
			report.NeedsPerson = append(report.NeedsPerson, entry)
		}
	}
	report.Security = securityOf(atEnd, endState)
	report.Silent, err = silences(ctx, options, atEnd, endState)
	if err != nil {
		return Report{}, err
	}
	report.Oldest = oldest(atEnd, endState)
	report.Changes = changes(period, atEnd, atStart, closed, endState)
	report.Health, err = assess(ctx, options, period, now, report.Security, report.Deployments, repositoryURLs(atEnd, atStart, closed))
	if err != nil {
		return Report{}, err
	}
	return report, nil
}

func earlier(first, second time.Time) time.Time {
	if second.Before(first) {
		return second
	}
	return first
}

func keepWatched(states []store.PullState, watched map[string]bool) []store.PullState {
	return slices.DeleteFunc(slices.Clone(states), func(state store.PullState) bool { return !watched[state.Repository] })
}

func entryOf(state store.PullState, at time.Time) Entry {
	return Entry{
		Repository: state.Repository, Number: state.Number, Title: state.Title, URL: state.URL, DecisionID: state.DecisionID,
		Outcome: state.Outcome, Reasons: state.Reasons, Waiting: max(0, at.Sub(state.FirstSeenAt)),
	}
}

func securityOf(open []store.PullState, at time.Time) Security {
	var security Security
	for _, state := range open {
		for _, scan := range state.Scans {
			security.Updates++
			if !scan.Scanned {
				security.Unscanned++
				if scan.Datasource == string(facts.Container) {
					security.UnscannedImages++
				}
			}
			if scan.Lost > 0 {
				security.Lost++
			}
			if scan.NotJudged > 0 {
				security.NotJudged++
			}
			for _, advisory := range scan.Fixed {
				security.Fixes = append(security.Fixes, SecurityFix{Entry: entryOf(state, at), Package: scan.Package, Advisory: advisory})
			}
		}
	}
	return security
}

func silences(ctx context.Context, options Options, open []store.PullState, at time.Time) ([]Silence, error) {
	var silent []Silence
	for _, state := range open {
		if !(policy.Decision{Reasons: state.Reasons}).AwaitsReview() {
			continue
		}
		subject := facts.Subject{Repository: state.Repository, Number: state.Number, HeadSHA: state.HeadSHA, BaseBranch: state.BaseBranch}
		claims, err := options.Source.Unanswered(ctx, subject, at)
		if err != nil {
			return nil, err
		}
		if claims.WorthTelling(options.MaxAttempts) {
			silent = append(silent, Silence{Entry: entryOf(state, at), Claims: claims})
		}
	}
	return silent, nil
}

func oldest(open []store.PullState, at time.Time) []Entry {
	waiting := make([]Entry, 0, len(open))
	for _, state := range open {
		waiting = append(waiting, entryOf(state, at))
	}
	slices.SortStableFunc(waiting, func(a, b Entry) int { return cmp.Compare(b.Waiting, a.Waiting) })
	return waiting[:min(len(waiting), maxOldestWaiting)]
}

type pullKey struct {
	repository string
	number     int
}

func changes(period Period, atEnd, atStart, closed []store.PullState, at time.Time) []Change {
	before := map[pullKey]policy.Outcome{}
	for _, state := range atStart {
		before[pullKey{state.Repository, state.Number}] = state.Outcome
	}
	var changed []Change
	for _, state := range atEnd {
		previous, existed := before[pullKey{state.Repository, state.Number}]
		switch {
		case within(period, state.FirstSeenAt):
			changed = append(changed, Change{Entry: entryOf(state, at), Kind: ChangeOpened})
		case existed && previous != state.Outcome:
			changed = append(changed, Change{Entry: entryOf(state, at), Kind: ChangeOutcome, Previous: previous})
		}
	}
	for _, state := range closed {
		changed = append(changed, Change{Entry: entryOf(state, *state.ClosedAt), Kind: ChangeClosed})
	}
	return changed
}

func within(period Period, moment time.Time) bool {
	return !moment.Before(period.Start) && moment.Before(period.End)
}

func repositoryURLs(groups ...[]store.PullState) map[string]string {
	urls := map[string]string{}
	for _, group := range groups {
		for _, state := range group {
			if base, _, found := strings.Cut(state.URL, pullPathSegment); found && urls[state.Repository] == "" {
				urls[state.Repository] = base
			}
		}
	}
	return urls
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
		return Deployments{State: DeploymentsFailed}
	default:
		return Deployments{State: DeploymentsKnown, Items: deployed}
	}
}
