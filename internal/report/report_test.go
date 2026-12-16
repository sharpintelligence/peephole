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
	"github.com/sharpintelligence/peephole/internal/store"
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
	decisions []store.LoggedDecision
	pulls     []store.PullRequestState
	health    map[string]store.PollHealth
	err       error
}

func (f fakeSource) LatestDecisions(_ context.Context, asOf time.Time) ([]store.LoggedDecision, error) {
	newest := map[string]store.LoggedDecision{}
	for _, decision := range f.decisions {
		key := decision.Repository + "#" + strconv.Itoa(decision.Number)
		if !decision.RecordedAt.After(asOf) && decision.ID > newest[key].ID {
			newest[key] = decision
		}
	}
	var latest []store.LoggedDecision
	for _, decision := range newest {
		latest = append(latest, decision)
	}
	return latest, f.err
}

func (f fakeSource) DecisionsBetween(_ context.Context, from, to time.Time) ([]store.LoggedDecision, error) {
	return slices.DeleteFunc(slices.Clone(f.decisions), func(decision store.LoggedDecision) bool {
		return decision.RecordedAt.Before(from) || !decision.RecordedAt.Before(to)
	}), f.err
}

func (f fakeSource) PullRequests(context.Context) ([]store.PullRequestState, error) {
	return f.pulls, f.err
}

func (f fakeSource) PollHealth(_ context.Context, repository string, _, _ time.Time) (store.PollHealth, error) {
	health := f.health[repository]
	health.Repository = repository
	return health, f.err
}

func pullURL(repository string, number int) string {
	return "https://github.example/" + repository + "/pull/" + strconv.Itoa(number)
}

func decision(id int64, number int, recorded time.Time, outcome policy.Outcome, reasons ...policy.Reason) store.LoggedDecision {
	return store.LoggedDecision{
		ID: id, RecordedAt: recorded, Repository: shop, Number: number, Outcome: outcome, Reasons: reasons,
		Snapshot: facts.Snapshot{Updates: []facts.Update{{Package: "web", OldVersion: "1.0.0", NewVersion: "1.0.1"}}},
	}
}

func pull(number int, title string, open bool, first, last time.Time) store.PullRequestState {
	return store.PullRequestState{Repository: shop, Number: number, Title: title, URL: pullURL(shop, number), Open: open, FirstSeenAt: first, LastSeenAt: last}
}

func busyWeek() fakeSource {
	fixed := decision(6, 2, at(2026, time.December, 15, 9), policy.Hold,
		policy.Reason{Code: policy.Soaking, Outcome: policy.Hold, Detail: hostileText})
	fixed.Snapshot.Advisories = &facts.AdvisoryReport{Fixed: []facts.Advisory{{ID: "GHSA-1", Severity: facts.High, Package: "web", URL: "https://advisories.example/GHSA-1"}}}
	other := decision(10, 1, at(2026, time.December, 16, 9), policy.Merge)
	other.Repository = "other/place"
	return fakeSource{
		decisions: []store.LoggedDecision{
			decision(1, 1, at(2026, time.December, 10, 9), policy.Hold),
			decision(3, 3, at(2026, time.December, 5, 9), policy.NeedsPerson, policy.Reason{Code: policy.WorkflowChange, Outcome: policy.NeedsPerson, Detail: "a workflow changed"}),
			decision(5, 1, at(2026, time.December, 15, 9), policy.Merge),
			fixed,
			decision(7, 4, at(2026, time.December, 16, 9), policy.Hold),
			decision(9, 1, at(2026, time.December, 17, 9), policy.Merge),
			other,
		},
		pulls: []store.PullRequestState{
			pull(1, "Update web", true, at(2026, time.December, 1, 0), at(2026, time.December, 21, 6)),
			pull(2, hostileText, true, at(2026, time.December, 15, 0), at(2026, time.December, 21, 6)),
			pull(3, "Update db", true, at(2026, time.December, 2, 0), at(2026, time.December, 21, 6)),
			pull(4, "Update cache", false, at(2026, time.December, 12, 0), at(2026, time.December, 17, 0)),
		},
		health: map[string]store.PollHealth{shop: {
			LastSuccessAt: ptr(publishedAt.Add(-time.Minute)), Successes: 2000, Failures: 3, LastFailure: "boom", LastFailureAt: ptr(at(2026, time.December, 18, 6)),
		}},
	}
}

func ptr[Value any](value Value) *Value { return &value }

func options(source report.Source, history report.DeploymentHistory) report.Options {
	return report.Options{Source: source, Deployments: history, Repositories: []string{shop}, PollInterval: pollEvery, Now: func() time.Time { return publishedAt }}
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

func TestBuildSortsEveryDecisionIntoItsSection(t *testing.T) {
	t.Parallel()

	built := build(t, busyWeek(), nil)
	if !slices.Equal(numbers(built.WouldMerge), []int{1}) || built.WouldMerge[0].DecisionID != 9 {
		t.Errorf("would merge = %+v", built.WouldMerge)
	}
	if !slices.Equal(numbers(built.Held), []int{2}) || !slices.Equal(numbers(built.NeedsPerson), []int{3}) {
		t.Errorf("held = %v, needs a person = %v", numbers(built.Held), numbers(built.NeedsPerson))
	}
	if len(built.Security) != 1 || built.Security[0].Advisory.ID != "GHSA-1" || built.Security[0].Entry.Number != 2 {
		t.Errorf("security = %+v", built.Security)
	}
	if !slices.Equal(numbers(built.Oldest), []int{1, 3, 2}) {
		t.Errorf("oldest = %v", numbers(built.Oldest))
	}
	if built.DecisionCount != 4 || !built.Healthy() {
		t.Errorf("decisions = %d, healthy = %v", built.DecisionCount, built.Healthy())
	}
	if built.WouldMerge[0].Updates[0] != "web 1.0.0 to 1.0.1" {
		t.Errorf("updates = %v", built.WouldMerge[0].Updates)
	}
}

func TestBuildSaysWhatChangedSinceLastWeek(t *testing.T) {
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

func TestBuildIgnoresRepositoriesThatAreNotWatched(t *testing.T) {
	t.Parallel()

	for _, entry := range slices.Concat(build(t, busyWeek(), nil).WouldMerge) {
		if entry.Repository != shop {
			t.Errorf("entry from %s", entry.Repository)
		}
	}
}

func TestBuildReportsFailures(t *testing.T) {
	t.Parallel()

	failing := fakeSource{err: errors.New("database down")}
	if _, err := report.Build(t.Context(), options(failing, nil), weekFiftyOne); err == nil {
		t.Error("a source that fails must fail the report")
	}
}

func TestQuietWeekStillProducesAReport(t *testing.T) {
	t.Parallel()

	source := fakeSource{health: map[string]store.PollHealth{shop: {LastSuccessAt: ptr(publishedAt.Add(-time.Minute)), Successes: 2016}}}
	built := build(t, source, nil)
	text := built.Markdown()
	for _, want := range []string{"A quiet week", "Nothing is held.", "Nothing was safe to merge.", "## Health", "peephole-report:2026-W51"} {
		if !strings.Contains(text, want) {
			t.Errorf("a quiet report lacks %q:\n%s", want, text)
		}
	}
	if summary := built.Summary(""); !strings.Contains(summary, "quiet week") || !strings.Contains(summary, "healthy") {
		t.Errorf("summary = %q", summary)
	}
}

func TestHealthNamesEveryProblem(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name   string
		health store.PollHealth
		want   string
	}{
		{"never polled", store.PollHealth{}, "no poll has ever succeeded"},
		{"stopped", store.PollHealth{LastSuccessAt: ptr(at(2026, time.December, 20, 0)), Successes: 5}, "poll intervals old"},
		{"nothing this week", store.PollHealth{LastSuccessAt: ptr(publishedAt.Add(-time.Minute))}, "no poll succeeded during the week"},
	} {
		built := build(t, fakeSource{health: map[string]store.PollHealth{shop: test.health}}, nil)
		if built.Healthy() || built.Health[0].Problem == "" || !strings.Contains(built.Health[0].Problem, test.want) {
			t.Errorf("%s: %+v", test.name, built.Health)
		}
		if text := built.Markdown(); !strings.Contains(text, "Not healthy") || !strings.Contains(built.Summary(""), "NOT healthy") {
			t.Errorf("%s: the report does not say so:\n%s", test.name, text)
		}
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
		Repository: shop, Number: 1, Title: "Update web", URL: pullURL(shop, 1), Result: report.RolledBack,
		At: at(2026, time.December, 18, 12), EvidenceURL: "https://merger.example/runs/4",
	}
	for _, test := range []struct {
		name    string
		history report.DeploymentHistory
		want    string
	}{
		{"default", nil, "Unavailable: nothing records deployments yet"},
		{"none yet", report.NoDeployments{}, "Unavailable: nothing records deployments yet"},
		{"known", history{items: []report.Deployment{deployed}}, "rolled back at 2026-12-18 12:00 UTC ([`record`](https://merger.example/runs/4))"},
		{"empty", history{}, "Nothing was deployed."},
		{"broken", history{err: errors.New("merger " + hostileText)}, "could not be read"},
	} {
		text := build(t, fakeSource{health: map[string]store.PollHealth{shop: {LastSuccessAt: ptr(publishedAt), Successes: 1}}}, test.history).Markdown()
		if !strings.Contains(text, test.want) {
			t.Errorf("%s: missing %q in\n%s", test.name, test.want, text)
		}
	}
}

var codeSpan = regexp.MustCompile("`[^`\n]*`")

func TestEveryLineLinksToItsEvidenceAndStrangersStayInCodeSpans(t *testing.T) {
	t.Parallel()

	text := build(t, busyWeek(), history{items: []report.Deployment{{
		Repository: shop, Number: 1, Title: hostileText, URL: pullURL(shop, 1), Result: report.Merged, At: publishedAt, EvidenceURL: "https://merger.example/1",
	}}}).Markdown()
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

func TestLongSectionsAreCutAndCounted(t *testing.T) {
	t.Parallel()

	source := busyWeek()
	for number := 10; number < 60; number++ {
		extra := decision(int64(100+number), 5, at(2026, time.December, 18, 9), policy.Merge)
		extra.Number = number
		source.decisions = append(source.decisions, extra)
	}
	text := build(t, source, nil).Markdown()
	if !strings.Contains(text, "- and 31 more: `peephole report` prints them all") {
		t.Errorf("overflow is not counted:\n%s", text)
	}
}

func TestHugeReportsStayWithinWhatGitHubAccepts(t *testing.T) {
	t.Parallel()

	source := busyWeek()
	source.health[shop] = store.PollHealth{LastSuccessAt: ptr(publishedAt), Successes: 1, LastFailure: strings.Repeat("x ", 100000)}
	built := build(t, source, nil)
	for index := range 500 {
		built.Health = append(built.Health, report.RepositoryHealth{Repository: strings.Repeat("r", 100), LastFailure: strings.Repeat("y", 1000), Successes: index})
	}
	text := built.Markdown()
	if len(text) > 65000 || !strings.Contains(text, "The report was cut here") {
		t.Errorf("size = %d", len(text))
	}
}

func TestSummaryLinksToTheIssue(t *testing.T) {
	t.Parallel()

	summary := build(t, busyWeek(), nil).Summary("https://github.example/acme/shop/issues/9")
	for _, want := range []string{"2026-W51", "1 would have merged", "1 held", "1 need a person", "1 security fixes", "https://github.example/acme/shop/issues/9"} {
		if !strings.Contains(summary, want) {
			t.Errorf("summary %q lacks %q", summary, want)
		}
	}
}
