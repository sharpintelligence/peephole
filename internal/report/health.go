package report

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sharpintelligence/peephole/internal/store"
)

const (
	minimumSuccessRate  = 0.9
	minimumHourCoverage = 0.97
	maximumGapHours     = 3
	staleAfterPolls     = 3
	pollAllowance       = 10 * time.Minute
	percent             = 100
)

// HealthStatus is what the report can prove about peephole itself. Healthy
// is only said when every check could be made and passed.
type HealthStatus string

// Statuses, from best to worst.
const (
	Healthy    HealthStatus = "healthy"
	NotKnown   HealthStatus = "not known"
	NotHealthy HealthStatus = "not healthy"
)

// RepositoryHealth says how polling one repository went. Failures counts
// failed polls by their fixed category; the text of an error never gets here.
type RepositoryHealth struct {
	Repository    string
	URL           string
	LastSuccessAt *time.Time
	Successes     int
	Failures      map[string]int

	WindowHours      int
	HoursWithSuccess int
	LongestGapHours  int
}

// Health is the verdict with every reason for it.
type Health struct {
	Status       HealthStatus
	Reasons      []string
	Repositories []RepositoryHealth
}

// Line is the first line of every output: the status and why.
func (h Health) Line() string {
	if h.Status == Healthy {
		return "Health: healthy."
	}
	return fmt.Sprintf("Health: %s: %s.", h.Status, strings.Join(h.Reasons, "; "))
}

type judgement struct {
	status  HealthStatus
	reasons []string
}

func (j *judgement) note(status HealthStatus, format string, values ...any) {
	j.reasons = append(j.reasons, fmt.Sprintf(format, values...))
	if status == NotHealthy || j.status == "" {
		j.status = status
	}
}

func assess(ctx context.Context, options Options, period Period, now time.Time, security Security, deployments Deployments, urls map[string]string) (Health, error) {
	asOf := earlier(period.End, now)
	var verdict judgement
	health := Health{}
	var firstPoll *time.Time
	for _, repository := range options.Repositories {
		polls, err := options.Source.PollHealth(ctx, repository, period.Start, asOf)
		if err != nil {
			return Health{}, err
		}
		health.Repositories = append(health.Repositories, RepositoryHealth{
			Repository: repository, URL: urls[repository], LastSuccessAt: polls.LastSuccessAt, Successes: polls.Successes, Failures: polls.Failures,
			WindowHours: polls.WindowHours, HoursWithSuccess: polls.HoursWithSuccess, LongestGapHours: polls.LongestGapHours,
		})
		judgePolls(&verdict, options, polls, asOf, now)
		if polls.FirstPollAt != nil && (firstPoll == nil || polls.FirstPollAt.Before(*firstPoll)) {
			firstPoll = polls.FirstPollAt
		}
	}
	if options.ScanConfigured && security.UnscannedImages > 0 {
		verdict.note(NotHealthy, "the image scan did not report on %d image updates", security.UnscannedImages)
	}
	if deployments.State == DeploymentsFailed {
		verdict.note(NotHealthy, "the deployment history could not be read")
	}
	judgeDelivery(ctx, &verdict, options, period, firstPoll)
	health.Status, health.Reasons = verdict.status, verdict.reasons
	if health.Status == "" {
		health.Status = Healthy
	}
	return health, nil
}

func judgePolls(verdict *judgement, options Options, polls store.PollHealth, asOf, now time.Time) {
	repository := polls.Repository
	if polls.FirstPollAt == nil || !polls.FirstPollAt.Before(asOf) {
		verdict.note(NotKnown, "no poll of %s was recorded before the end of this period", repository)
		return
	}
	if polls.LastSuccessAt == nil || now.Sub(*polls.LastSuccessAt) > staleAfterPolls*options.PollInterval {
		verdict.note(NotHealthy, "%s had no successful poll in the last %d poll intervals", repository, staleAfterPolls)
	}
	failures := 0
	for _, count := range polls.Failures {
		failures += count
	}
	if total := polls.Successes + failures; total > 0 && float64(polls.Successes) < minimumSuccessRate*float64(total) {
		verdict.note(NotHealthy, "only %.0f%% of the polls of %s succeeded, below %.0f%%", percent*float64(polls.Successes)/float64(total), repository, percent*minimumSuccessRate)
	}
	if float64(polls.HoursWithSuccess) < minimumHourCoverage*float64(expectedHours(polls.WindowHours, options.PollInterval)) {
		verdict.note(NotHealthy, "%s had a successful poll in only %d of %d hours", repository, polls.HoursWithSuccess, polls.WindowHours)
	}
	if polls.LongestGapHours > maximumGapHours {
		verdict.note(NotHealthy, "%s had no successful poll for %d hours in a row, more than %d", repository, polls.LongestGapHours, maximumGapHours)
	}
}

func expectedHours(window int, interval time.Duration) int {
	polls := time.Duration(window) * time.Hour / (interval + pollAllowance)
	return min(window, int(polls))
}

func judgeDelivery(ctx context.Context, verdict *judgement, options Options, period Period, firstPoll *time.Time) {
	previous := period.Previous()
	if firstPoll != nil && !firstPoll.Before(previous.End) {
		return
	}
	if options.Delivery == nil {
		verdict.note(NotKnown, "whether the report of %s was delivered was not checked", previous.Key())
		return
	}
	missing, err := options.Delivery.Missing(ctx, previous)
	switch {
	case err != nil:
		verdict.note(NotKnown, "whether the report of %s was delivered could not be checked", previous.Key())
	case len(missing) > 0:
		slices.Sort(missing)
		verdict.note(NotHealthy, "the report of %s was not delivered to: %s", previous.Key(), strings.Join(missing, ", "))
	}
}
