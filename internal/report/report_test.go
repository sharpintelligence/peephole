package report_test

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/report"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/store"
	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

const (
	shop        = "acme/shop"
	pollEvery   = 5 * time.Minute
	hostileText = "`@everyone` [click](http://evil.example) <script>"
)

var (
	weekFiftyOne = report.WeekContaining(at(2026, time.December, 16, 0))
	publishedAt  = at(2026, time.December, 21, 7)
)

type fakeSource struct {
	atStart  []store.PullState
	atEnd    []store.PullState
	closed   []store.PullState
	activity store.Activity
	polls    map[string]store.PollHealth
	claims   map[int]int
	err      error
}

func (f fakeSource) OpenAt(_ context.Context, instant time.Time) ([]store.PullState, error) {
	if instant.Equal(weekFiftyOne.Start) {
		return f.atStart, f.err
	}
	return f.atEnd, f.err
}

func (f fakeSource) ClosedBetween(context.Context, time.Time, time.Time) ([]store.PullState, error) {
	return f.closed, f.err
}

func (f fakeSource) DecisionActivity(context.Context, []string, time.Time, time.Time) (store.Activity, error) {
	return f.activity, f.err
}

func (f fakeSource) PollHealth(_ context.Context, repository string, _, _ time.Time) (store.PollHealth, error) {
	polls := f.polls[repository]
	polls.Repository = repository
	return polls, f.err
}

func (f fakeSource) Unanswered(_ context.Context, subject facts.Subject, at time.Time) (review.Unanswered, error) {
	if subject.HeadSHA != "head" || subject.BaseBranch != "main" || !at.Equal(weekFiftyOne.End) {
		return review.Unanswered{}, errors.New("asked about something else")
	}
	return review.Unanswered{Claims: f.claims[subject.Number], Since: weekFiftyOne.Start}, f.err
}

type deliveries struct {
	missing []string
	err     error
}

func (d deliveries) Missing(context.Context, report.Period) ([]string, error) {
	return d.missing, d.err
}

func pullURL(number int) string {
	return "https://github.example/" + shop + "/pull/" + strconv.Itoa(number)
}

func state(number int, title string, outcome policy.Outcome, firstSeen time.Time, reasons ...policy.Reason) store.PullState {
	return store.PullState{
		Repository: shop, Number: number, Title: title, URL: pullURL(number), FirstSeenAt: firstSeen,
		DecisionID: int64(100 + number), HeadSHA: "head", BaseBranch: "main", Outcome: outcome, Reasons: reasons,
	}
}

func ptr[Value any](value Value) *Value { return &value }

func healthyPolls() store.PollHealth {
	return store.PollHealth{
		FirstPollAt: ptr(at(2026, time.November, 1, 0)), LastSuccessAt: ptr(publishedAt.Add(-time.Minute)),
		Successes: 2000, WindowHours: 168, HoursWithSuccess: 168, Failures: map[string]int{},
	}
}

func provenSource() fakeSource {
	return fakeSource{polls: map[string]store.PollHealth{shop: healthyPolls()}}
}

func options(source report.Source, history report.DeploymentHistory) report.Options {
	return report.Options{
		Source: source, Deployments: history, Delivery: deliveries{}, Repositories: []string{shop},
		PollInterval: pollEvery, MaxAttempts: 3, Now: func() time.Time { return publishedAt },
	}
}

func build(t *testing.T, source report.Source, history report.DeploymentHistory) report.Report {
	t.Helper()
	built, err := report.Build(t.Context(), options(source, history), weekFiftyOne)
	if err != nil {
		t.Fatal(err)
	}
	return built
}

func numbers(entries []report.Entry) []int {
	var found []int
	for _, entry := range entries {
		found = append(found, entry.Number)
	}
	return found
}

func busyWeek() fakeSource {
	source := provenSource()
	held := state(2, hostileText, policy.Hold, at(2026, time.December, 15, 0), policy.Reason{Code: policy.Soaking, Outcome: policy.Hold, Detail: hostileText})
	source.atEnd = []store.PullState{
		state(1, "Update web", policy.Merge, at(2026, time.December, 1, 0)),
		held,
		state(3, "Update db", policy.NeedsPerson, at(2026, time.December, 2, 0), policy.Reason{Code: policy.WorkflowChange, Outcome: policy.NeedsPerson, Detail: "a workflow changed"}),
	}
	source.atStart = []store.PullState{
		state(1, "Update web", policy.Hold, at(2026, time.December, 1, 0)),
		state(3, "Update db", policy.NeedsPerson, at(2026, time.December, 2, 0)),
	}
	closed := state(4, "Update cache", policy.Hold, at(2026, time.December, 12, 0))
	closed.ClosedAt = ptr(at(2026, time.December, 17, 0))
	source.closed = []store.PullState{closed}
	source.activity = store.Activity{Changes: 4, PullRequests: 3}
	return source
}

func TestEveryOpenPullRequestIsUnderExactlyOneOutcome(t *testing.T) {
	t.Parallel()

	built := build(t, busyWeek(), nil)
	if !slices.Equal(numbers(built.WouldMerge), []int{1}) || !slices.Equal(numbers(built.Held), []int{2}) || !slices.Equal(numbers(built.NeedsPerson), []int{3}) {
		t.Errorf("would merge %v, held %v, needs a person %v", numbers(built.WouldMerge), numbers(built.Held), numbers(built.NeedsPerson))
	}
	if built.WouldMerge[0].DecisionID != 101 {
		t.Errorf("entry = %+v", built.WouldMerge[0])
	}
	if !slices.Equal(numbers(built.Oldest), []int{1, 3, 2}) {
		t.Errorf("oldest = %v", numbers(built.Oldest))
	}
	if built.Oldest[0].Waiting != 20*24*time.Hour {
		t.Errorf("waiting is measured to the end of the week: %s", built.Oldest[0].Waiting)
	}
}

func TestChangesAreOpenedClosedAndOutcomeChanged(t *testing.T) {
	t.Parallel()

	got := map[int]report.ChangeKind{}
	for _, change := range build(t, busyWeek(), nil).Changes {
		got[change.Entry.Number] = change.Kind
	}
	want := map[int]report.ChangeKind{1: report.ChangeOutcome, 2: report.ChangeOpened, 4: report.ChangeClosed}
	if len(got) != len(want) {
		t.Fatalf("changes = %v", got)
	}
	for number, kind := range want {
		if got[number] != kind {
			t.Errorf("pull request %d: %q, want %q", number, got[number], kind)
		}
	}
}

func TestReviewsThatEndWithoutAVerdictAreListed(t *testing.T) {
	t.Parallel()

	waits := policy.Reason{Code: policy.VerdictMissing, Outcome: policy.Hold}
	first := at(2026, time.December, 1, 0)
	source := provenSource()
	source.claims = map[int]int{1: 3, 2: 2, 3: 7}
	source.atEnd = []store.PullState{
		state(1, hostileText, policy.Hold, first, waits), state(2, "Update cache", policy.Hold, first, waits),
		state(3, "Update db", policy.Hold, first, waits, policy.Reason{Code: policy.NotAllowed, Outcome: policy.NeedsPerson}),
	}
	built := build(t, source, nil)
	text := built.Markdown(report.IssueRendering)
	if len(built.Silent) != 1 || built.Silent[0].Entry.Number != 1 || !strings.Contains(text, "## Reviews that end without a verdict (1)") ||
		!strings.Contains(text, ": claims without a verdict: 3, the first on 2026-12-14 00:00 UTC (decision 101)") || !strings.Contains(text, "Check the runner first.") {
		t.Errorf("silent = %+v in\n%s", built.Silent, text)
	}
	if quiet := build(t, provenSource(), nil).Markdown(report.IssueRendering); strings.Contains(quiet, "Check the runner") {
		t.Errorf("a week without such reviews has advice:\n%s", quiet)
	}
}

func TestPullRequestsOfOtherRepositoriesAreIgnored(t *testing.T) {
	t.Parallel()

	source := busyWeek()
	foreign := state(9, "Not ours", policy.NeedsPerson, at(2026, time.December, 1, 0))
	foreign.Repository = "other/place"
	source.atEnd = append(source.atEnd, foreign)
	source.closed = append(source.closed, foreign)
	if built := build(t, source, nil); len(built.NeedsPerson) != 1 {
		t.Errorf("needs a person = %v", numbers(built.NeedsPerson))
	}
}

func TestBuildReportsFailures(t *testing.T) {
	t.Parallel()

	if _, err := report.Build(t.Context(), options(fakeSource{err: errors.New("database down")}, nil), weekFiftyOne); err == nil {
		t.Error("a source that fails must fail the report")
	}
	waiting := provenSource()
	waiting.atEnd = []store.PullState{state(1, "Update web", policy.Hold, at(2026, time.December, 1, 0), policy.Reason{Code: policy.VerdictMissing, Outcome: policy.Hold})}
	for _, failAt := range []string{"start", "closed", "activity", "claims", "polls"} {
		source := &failingSource{fakeSource: waiting, failAt: failAt}
		if _, err := report.Build(t.Context(), options(source, nil), weekFiftyOne); err == nil {
			t.Errorf("a source that fails at %s must fail the report", failAt)
		}
	}
}

type failingSource struct {
	fakeSource
	failAt string
}

func (f *failingSource) OpenAt(ctx context.Context, instant time.Time) ([]store.PullState, error) {
	if f.failAt == "start" && instant.Equal(weekFiftyOne.Start) {
		return nil, errors.New("failed")
	}
	return f.fakeSource.OpenAt(ctx, instant)
}

func (f *failingSource) ClosedBetween(ctx context.Context, from, to time.Time) ([]store.PullState, error) {
	if f.failAt == "closed" {
		return nil, errors.New("failed")
	}
	return f.fakeSource.ClosedBetween(ctx, from, to)
}

func (f *failingSource) DecisionActivity(ctx context.Context, repositories []string, from, to time.Time) (store.Activity, error) {
	if f.failAt == "activity" {
		return store.Activity{}, errors.New("failed")
	}
	return f.fakeSource.DecisionActivity(ctx, repositories, from, to)
}

func (f *failingSource) Unanswered(ctx context.Context, subject facts.Subject, at time.Time) (review.Unanswered, error) {
	if f.failAt == "claims" {
		return review.Unanswered{}, errors.New("failed")
	}
	return f.fakeSource.Unanswered(ctx, subject, at)
}

func (f *failingSource) PollHealth(ctx context.Context, repository string, from, to time.Time) (store.PollHealth, error) {
	if f.failAt == "polls" {
		return store.PollHealth{}, errors.New("failed")
	}
	return f.fakeSource.PollHealth(ctx, repository, from, to)
}

func TestAQuietWeekWithWaitingWorkSaysSo(t *testing.T) {
	t.Parallel()

	source := provenSource()
	source.atEnd = []store.PullState{state(3, "Update db", policy.NeedsPerson, at(2026, time.November, 20, 0))}
	source.atStart = source.atEnd
	built := build(t, source, nil)
	for name, text := range map[string]string{"issue": built.Markdown(report.IssueRendering), "summary": built.Summary(report.IssueNote{})} {
		if !strings.Contains(text, "1 need a person") {
			t.Errorf("the %s drops the waiting work:\n%s", name, text)
		}
	}
	if !strings.Contains(built.Markdown(report.IssueRendering), "A quiet week") {
		t.Error("the issue does not say it was quiet")
	}
}

func TestACompletelyQuietWeekStillProducesAReport(t *testing.T) {
	t.Parallel()

	built := build(t, provenSource(), nil)
	text := built.Markdown(report.IssueRendering)
	for _, want := range []string{"A quiet week", "Nothing is held.", "Nothing is waiting to merge.", "## Health", "peephole-report:2026-W51", "Health: healthy."} {
		if !strings.Contains(text, want) {
			t.Errorf("a quiet report lacks %q:\n%s", want, text)
		}
	}
}

func TestHealthIsOnlySaidWhenProven(t *testing.T) {
	t.Parallel()

	mutate := func(change func(*store.PollHealth)) store.PollHealth {
		polls := healthyPolls()
		change(&polls)
		return polls
	}
	for _, test := range []struct {
		name     string
		polls    store.PollHealth
		delivery report.Delivery
		scan     bool
		status   report.HealthStatus
		reason   string
	}{
		{"proven", healthyPolls(), deliveries{}, false, report.Healthy, ""},
		{"mostly failing", mutate(func(p *store.PollHealth) { p.Successes, p.Failures = 3, map[string]int{"timeout": 2000} }), deliveries{}, false, report.NotHealthy, "only 0% of the polls"},
		{"down most of the week", mutate(func(p *store.PollHealth) { p.Successes, p.HoursWithSuccess, p.LongestGapHours = 3, 3, 150 }), deliveries{}, false, report.NotHealthy, "in only 3 of 168 hours"},
		{"sixteen hours without a poll", mutate(func(p *store.PollHealth) { p.HoursWithSuccess, p.LongestGapHours = 152, 16 }), deliveries{}, false, report.NotHealthy, "in only 152 of 168 hours"},
		{"one long gap", mutate(func(p *store.PollHealth) { p.HoursWithSuccess, p.LongestGapHours = 164, 4 }), deliveries{}, false, report.NotHealthy, "no successful poll for 4 hours in a row, more than 3"},
		{"a short gap", mutate(func(p *store.PollHealth) { p.HoursWithSuccess, p.LongestGapHours = 166, 2 }), deliveries{}, false, report.Healthy, ""},
		{"stopped", mutate(func(p *store.PollHealth) { p.LastSuccessAt = ptr(publishedAt.Add(-2 * time.Hour)) }), deliveries{}, false, report.NotHealthy, "no successful poll in the last 3 poll intervals"},
		{"never succeeded", mutate(func(p *store.PollHealth) { p.LastSuccessAt, p.Successes, p.HoursWithSuccess = nil, 0, 0 }), deliveries{}, false, report.NotHealthy, "no successful poll"},
		{"never polled", store.PollHealth{}, deliveries{}, false, report.NotKnown, "no poll of acme/shop was recorded"},
		{"previous report missing", healthyPolls(), deliveries{missing: []string{"webhook", "issue"}}, false, report.NotHealthy, "was not delivered to: issue, webhook"},
		{"delivery unchecked", healthyPolls(), nil, false, report.NotKnown, "was not checked"},
		{"delivery unreadable", healthyPolls(), deliveries{err: errors.New("down")}, false, report.NotKnown, "could not be checked"},
		{"installed this week", mutate(func(p *store.PollHealth) {
			p.FirstPollAt, p.WindowHours, p.HoursWithSuccess = ptr(at(2026, time.December, 19, 7)), 48, 48
		}), nil, false, report.Healthy, ""},
	} {
		source := provenSource()
		source.polls = map[string]store.PollHealth{shop: test.polls}
		source.atEnd = []store.PullState{imageUpdate(5, true)}
		opts := options(source, nil)
		opts.Delivery, opts.ScanConfigured = test.delivery, test.scan
		built, err := report.Build(t.Context(), opts, weekFiftyOne)
		if err != nil {
			t.Fatal(err)
		}
		if built.Health.Status != test.status || !strings.Contains(built.Health.Line(), test.reason) {
			t.Errorf("%s: %s %v", test.name, built.Health.Status, built.Health.Reasons)
		}
		firstLine := func(text, after string) string {
			_, rest, _ := strings.Cut(text, after)
			line, _, _ := strings.Cut(strings.TrimSpace(rest), "\n")
			return line
		}
		if got := firstLine(built.Markdown(report.IssueRendering), "# peephole weekly report 2026-W51"); got != built.Health.Line() {
			t.Errorf("%s: the issue starts with %q", test.name, got)
		}
		if !strings.Contains(built.Summary(report.IssueNote{}), "2026-W51: "+built.Health.Line()) {
			t.Errorf("%s: the summary does not start with the health: %s", test.name, built.Summary(report.IssueNote{}))
		}
	}
}

func TestHourCoverageFollowsThePollInterval(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		interval, polling time.Duration
		skip              func(poll int) bool
		status            report.HealthStatus
	}{
		"half an hour":             {interval: 30 * time.Minute, polling: time.Minute, status: report.Healthy},
		"fifty minutes":            {interval: 50 * time.Minute, polling: 10 * time.Minute, status: report.Healthy},
		"fifty-five minutes":       {interval: 55 * time.Minute, polling: 10 * time.Minute, status: report.Healthy},
		"an hour, quick polls":     {interval: time.Hour, polling: time.Second, status: report.Healthy},
		"an hour, polls of 3m":     {interval: time.Hour, polling: 3 * time.Minute, status: report.Healthy},
		"an hour, polls of 10m":    {interval: time.Hour, polling: 10 * time.Minute, status: report.Healthy},
		"an hour, a third lost":    {interval: time.Hour, polling: time.Minute, skip: func(poll int) bool { return poll%3 == 1 }, status: report.NotHealthy},
		"half an hour, hours lost": {interval: 30 * time.Minute, polling: time.Second, skip: func(poll int) bool { return poll%40 < 4 }, status: report.NotHealthy},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			database := storetest.Open(t)
			now := weekFiftyOne.End
			poll := 0
			for ended := weekFiftyOne.Start.Add(test.polling); ended.Before(now); ended = ended.Add(test.interval + test.polling) {
				if test.skip == nil || !test.skip(poll) {
					if err := database.RecordPoll(t.Context(), shop, ended, store.PollOK); err != nil {
						t.Fatal(err)
					}
				}
				poll++
			}
			opts := options(database, nil)
			opts.PollInterval, opts.Now = test.interval, func() time.Time { return now }
			built, err := report.Build(t.Context(), opts, weekFiftyOne)
			if err != nil {
				t.Fatal(err)
			}
			if built.Health.Status != test.status {
				t.Errorf("%s", built.Health.Line())
			}
			if test.status == report.NotHealthy && (len(built.Health.Reasons) != 1 || !strings.Contains(built.Health.Line(), "in only")) {
				t.Errorf("only the hours must be the reason: %s", built.Health.Line())
			}
		})
	}
}

func imageUpdate(number int, scanned bool, fixed ...facts.Advisory) store.PullState {
	pull := state(number, "Update image", policy.Hold, at(2026, time.October, 1, 0))
	pull.Scans = []store.UpdateScan{{Datasource: "docker", Package: "web", Scanned: scanned, Fixed: fixed}}
	return pull
}

func TestAMissingScannerIsNotAnEmptyResult(t *testing.T) {
	t.Parallel()

	source := provenSource()
	source.atEnd = []store.PullState{imageUpdate(5, false), state(6, "Update library", policy.Hold, at(2026, time.October, 1, 0))}
	text := build(t, source, nil).Markdown(report.IssueRendering)
	if !strings.Contains(text, "Not scanned: no scan has reported on the 1 open image and Go module updates") || strings.Contains(text, "reports no fixed advisory") {
		t.Errorf("unscanned image updates are not named:\n%s", text)
	}
	source.atEnd = []store.PullState{state(6, "Update library", policy.Hold, at(2026, time.October, 1, 0))}
	if text := build(t, source, nil).Markdown(report.IssueRendering); !strings.Contains(text, "nothing to scan") {
		t.Errorf("no image updates:\n%s", text)
	}
	source.atEnd = []store.PullState{imageUpdate(5, true)}
	if text := build(t, source, nil).Markdown(report.IssueRendering); !strings.Contains(text, "The scanner reports no fixed advisory for the open image and Go module updates.") {
		t.Errorf("scanned and clean:\n%s", text)
	}
}

func TestFixesThatAreStillWaitingStayInTheSecuritySection(t *testing.T) {
	t.Parallel()

	source := provenSource()
	advisory := facts.Advisory{ID: "GHSA-1", Severity: facts.Critical, Package: "web", URL: "https://advisories.example/GHSA-1"}
	source.atEnd = []store.PullState{imageUpdate(5, true, advisory), imageUpdate(6, false)}
	built := build(t, source, nil)
	if len(built.Security.Fixes) != 1 || built.Security.Unscanned != 1 || built.Security.Updates != 2 {
		t.Fatalf("security = %+v", built.Security)
	}
	text := built.Markdown(report.IssueRendering)
	for _, want := range []string{"## Security fixes the scanner reports (1)", "[`GHSA-1`](https://advisories.example/GHSA-1) (critical)", "reported as fixed by", "information, not proof", "Not scanned: 1 of 2 open image and Go module updates, which may fix more."} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in\n%s", want, text)
		}
	}
}

func TestAConfiguredScannerThatDidNotReportIsAProblem(t *testing.T) {
	t.Parallel()

	source := provenSource()
	source.atEnd = []store.PullState{imageUpdate(5, false)}
	opts := options(source, nil)
	opts.ScanConfigured = true
	built, err := report.Build(t.Context(), opts, weekFiftyOne)
	if err != nil || built.Health.Status != report.NotHealthy || !strings.Contains(built.Health.Line(), "image scan did not report on 1 image updates") {
		t.Errorf("%+v, %v", built.Health, err)
	}
}

func TestFailuresAreShownAsCategoriesAndCounts(t *testing.T) {
	t.Parallel()

	source := provenSource()
	polls := healthyPolls()
	polls.Failures = map[string]int{"timeout": 2, "rate limited": 1}
	source.polls = map[string]store.PollHealth{shop: polls}
	text := build(t, source, nil).Markdown(report.IssueRendering)
	if !strings.Contains(text, "2000 polls succeeded, a successful poll in 168 of 168 hours, longest gap 0 hours, failed: `rate limited` 1, `timeout` 2") {
		t.Errorf("failures are not shown by category:\n%s", text)
	}
}

type history struct {
	items []report.Deployment
	err   error
}

func (h history) Deployments(context.Context, time.Time, time.Time) ([]report.Deployment, error) {
	return h.items, h.err
}

func TestDeploymentSectionStates(t *testing.T) {
	t.Parallel()

	deployed := report.Deployment{
		Repository: shop, Number: 1, Title: "Update web", URL: pullURL(1), Result: report.RolledBack,
		At: at(2026, time.December, 18, 12), EvidenceURL: "https://merger.example/runs/4",
	}
	for _, test := range []struct {
		name    string
		history report.DeploymentHistory
		want    string
		status  report.HealthStatus
	}{
		{"default", nil, "Unavailable: nothing records deployments yet", report.Healthy},
		{"none yet", report.NoDeployments{}, "Unavailable: nothing records deployments yet", report.Healthy},
		{"known", history{items: []report.Deployment{deployed}}, "rolled back at 2026-12-18 12:00 UTC ([`record`](https://merger.example/runs/4))", report.Healthy},
		{"empty", history{}, "Nothing was deployed.", report.Healthy},
		{"broken", history{err: errors.New("merger " + hostileText)}, "could not be read. The log has the reason", report.NotHealthy},
	} {
		built := build(t, provenSource(), test.history)
		text := built.Markdown(report.IssueRendering)
		if !strings.Contains(text, test.want) || built.Health.Status != test.status || strings.Contains(text, "evil.example") {
			t.Errorf("%s: %s\n%s", test.name, built.Health.Status, text)
		}
	}
}

var codeSpan = regexp.MustCompile("`[^`\n]*`")

func TestEveryLineLinksToItsEvidenceAndStrangersStayInCodeSpans(t *testing.T) {
	t.Parallel()

	source := busyWeek()
	source.atEnd = append(source.atEnd, imageUpdate(7, true, facts.Advisory{ID: "GHSA-9", Severity: facts.High, Package: hostileText, URL: "https://advisories.example/9"}))
	text := build(t, source, history{items: []report.Deployment{{
		Repository: shop, Number: 1, Title: hostileText, URL: pullURL(1), Result: report.Merged, At: publishedAt, EvidenceURL: "https://merger.example/1",
	}}}).Markdown(report.IssueRendering)
	for line := range strings.SplitSeq(text, "\n") {
		if rest, isItem := strings.CutPrefix(line, "- "); isItem && !strings.HasPrefix(rest, "and ") && !strings.Contains(line, "](https://") {
			t.Errorf("a line has no link: %s", line)
		}
	}
	outside := codeSpan.ReplaceAllString(text, "")
	for _, danger := range []string{"@everyone", "evil.example", "<script>", "click"} {
		if strings.Contains(outside, danger) {
			t.Errorf("%q is outside a code span:\n%s", danger, text)
		}
	}
}

func manyNeedingAPerson(count int) fakeSource {
	source := provenSource()
	for number := range count {
		source.atEnd = append(source.atEnd, state(number+1, "Update "+strconv.Itoa(number), policy.NeedsPerson, at(2026, time.December, 1, 0)))
	}
	return source
}

func TestTheCommandPrintsEverythingTheIssueCuts(t *testing.T) {
	t.Parallel()

	built := build(t, manyNeedingAPerson(25), nil)
	cut := built.Markdown(report.IssueRendering)
	if !strings.Contains(cut, "- and 5 more: `peephole report` prints them all") || strings.Contains(cut, "pull/25)") {
		t.Errorf("the issue should cut at 20:\n%s", cut)
	}
	full := built.Markdown(report.RenderOptions{})
	if strings.Contains(full, "and 5 more") || !strings.Contains(full, "pull/25)") || strings.Contains(full, "The report was cut here") {
		t.Errorf("the command must print all 25:\n%s", full)
	}
	if lines := strings.Count(full, "acme/shop#"); lines < 25 {
		t.Errorf("only %d lines", lines)
	}
}

func TestHugeReportsStayWithinWhatGitHubAccepts(t *testing.T) {
	t.Parallel()

	source := manyNeedingAPerson(400)
	for index := range source.atEnd {
		source.atEnd[index].Title = strings.Repeat("title ", 100)
		source.atEnd[index].Reasons = []policy.Reason{{Code: policy.Soaking, Outcome: policy.Hold, Detail: strings.Repeat("detail ", 100)}}
	}
	built := build(t, source, nil)
	built.Held = built.NeedsPerson
	for range 200 {
		built.Health.Repositories = append(built.Health.Repositories, report.RepositoryHealth{Repository: strings.Repeat("r", 100)})
	}
	text := built.Markdown(report.RenderOptions{SectionLines: 1000, Size: 60000})
	if len(text) > 65000 || !strings.Contains(text, "The report was cut here") {
		t.Errorf("size = %d", len(text))
	}
}

func TestSummaryAlwaysHasTheCountsAndSaysWhatBecameOfTheIssue(t *testing.T) {
	t.Parallel()

	built := build(t, busyWeek(), nil)
	for _, test := range []struct {
		note report.IssueNote
		want string
	}{
		{report.IssueNote{URL: "https://github.example/acme/reports/issues/9"}, "Full report: https://github.example/acme/reports/issues/9"},
		{report.IssueNote{Failed: true}, "The issue with the full report could not be published."},
		{report.IssueNote{}, "need a person."},
	} {
		summary := built.Summary(test.note)
		for _, want := range []string{"2026-W51", "1 would have merged", "1 held", "1 need a person", test.want} {
			if !strings.Contains(summary, want) {
				t.Errorf("summary %q lacks %q", summary, want)
			}
		}
	}
}

func TestTheWeekSoFarIsReadAsOfNow(t *testing.T) {
	t.Parallel()

	source := provenSource()
	source.atEnd = []store.PullState{state(3, "Update db", policy.NeedsPerson, at(2026, time.December, 15, 0))}
	opts := options(source, nil)
	opts.Now = func() time.Time { return at(2026, time.December, 17, 0) }
	built, err := report.Build(t.Context(), opts, weekFiftyOne)
	if err != nil || len(built.NeedsPerson) != 1 || built.NeedsPerson[0].Waiting != 48*time.Hour {
		t.Errorf("%+v, %v", built.NeedsPerson, err)
	}
}

func TestGoModuleUpdatesAreScannedBesideImagesAndNeverAlarmTheImageScan(t *testing.T) {
	t.Parallel()

	source := provenSource()
	module := state(8, "Update a module", policy.Hold, at(2026, time.October, 1, 0))
	module.Scans = []store.UpdateScan{{Datasource: "go", Package: "example.com/lib", Scanned: false, Unscanned: "no data", Lost: 0, NotJudged: 2}, {Datasource: "docker", Package: "web", Scanned: true, Lost: 1}}
	source.atEnd = []store.PullState{module}
	opts := options(source, nil)
	opts.ScanConfigured = true
	built, err := report.Build(t.Context(), opts, weekFiftyOne)
	if err != nil || built.Security.Updates != 2 || built.Security.Unscanned != 1 || built.Security.UnscannedImages != 0 || built.Security.Lost != 1 || built.Security.NotJudged != 1 || built.Health.Status != report.Healthy {
		t.Fatalf("%+v, %+v, %v", built.Security, built.Health, err)
	}
	text := built.Markdown(report.IssueRendering)
	for _, want := range []string{"Not scanned: 1 of 2", "Something disappeared from the image in 1 updates, and the scanner could not establish everything for 1"} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in\n%s", want, text)
		}
	}
}

func TestNewReasonsAppearUnderTheHeadingOfTheirOutcome(t *testing.T) {
	t.Parallel()

	source := provenSource()
	source.atEnd = []store.PullState{
		state(1, "Pin", policy.Hold, at(2026, time.December, 1, 0), policy.Reason{Code: policy.PinLeftBehind, Outcome: policy.Hold, Detail: "x"}),
		state(2, "Review", policy.NeedsPerson, at(2026, time.December, 1, 0), policy.Reason{Code: policy.ReviewImpossible, Outcome: policy.NeedsPerson, Detail: "x"}),
		state(3, "Scan", policy.NeedsPerson, at(2026, time.December, 1, 0), policy.Reason{Code: policy.ScanImpossible, Outcome: policy.NeedsPerson, Detail: "x"}),
		state(4, "Replaced", policy.NeedsPerson, at(2026, time.December, 1, 0), policy.Reason{Code: policy.QuicklyReplaced, Outcome: policy.NeedsPerson, Detail: "x"}),
	}
	built := build(t, source, nil)
	if !slices.Equal(numbers(built.Held), []int{1}) || !slices.Equal(numbers(built.NeedsPerson), []int{2, 3, 4}) {
		t.Errorf("held %v, needs a person %v", numbers(built.Held), numbers(built.NeedsPerson))
	}
	for _, code := range []string{"pin-left-behind", "review-impossible", "scan-impossible", "quickly-replaced"} {
		if !strings.Contains(built.Markdown(report.IssueRendering), "Why: "+code+":") {
			t.Errorf("the reason %s is not shown", code)
		}
	}
}

func TestTheReportSaysWhetherPeepholeMerges(t *testing.T) {
	t.Parallel()

	shadow, merging := report.Report{}.Markdown(report.IssueRendering), report.Report{Merging: []string{shop}}.Markdown(report.IssueRendering)
	if !strings.Contains(shadow, "shadow mode") || strings.Contains(merging, "shadow mode") || !strings.Contains(merging, "merge what it approves in "+shop) {
		t.Errorf("%.400s\n%.400s", shadow, merging)
	}
}
