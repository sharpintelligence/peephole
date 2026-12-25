package action_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/action"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
)

type fakeRepositories struct {
	entries map[string][]github.RepositoryAdvisory
	failure error
	calls   int
}

func (f *fakeRepositories) RepositoryAdvisories(_ context.Context, repository string) ([]github.RepositoryAdvisory, error) {
	f.calls++
	entries, found := f.entries[repository]
	if !found && f.failure == nil {
		return nil, github.ErrNotFound
	}
	return entries, f.failure
}

func recordedAdvisories(t *testing.T) []github.RepositoryAdvisory {
	t.Helper()
	content, err := os.ReadFile("testdata/repository_advisories.json")
	if err != nil {
		t.Fatal(err)
	}
	var entries []github.RepositoryAdvisory
	if err := json.Unmarshal(content, &entries); err != nil {
		t.Fatal(err)
	}
	return entries
}

func toolUpdate(old, next string) facts.Update {
	return facts.Update{
		Datasource: facts.GitHubReleases, Package: "acme/tool", OldVersion: old, NewVersion: next,
		Tool: &facts.ToolInput{Action: "acme/setup-tool", Input: "tool-version", ReleaseTag: facts.DefaultToolTag},
	}
}

func idsOf(advisories []facts.Advisory) string {
	var ids []string
	for _, advisory := range advisories {
		ids = append(ids, advisory.ID[len("GHSA-"):len("GHSA-a")])
	}
	return fmt.Sprint(ids)
}

// TestAdvisoriesOfAToolsRepository reads an answer in the form GitHub gives.
// Its entries are, in their order: fixed in 1.2.4, there from 1.2.4 to before
// 1.3.0, there below 2, a range nobody can read, a withdrawn one, and one
// about versions below 1.
func TestAdvisoriesOfAToolsRepository(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		old, next                    string
		introduced, unchanged, fixed string
	}{
		"over the fix and into the next one": {"v1.2.3", "v1.2.4", "[b d]", "[c]", "[a]"},
		"written without a v":                {"1.2.3", "1.2.4", "[b d]", "[c]", "[a]"},
		"before both":                        {"v1.2.2", "v1.2.3", "[d]", "[a c]", "[]"},
		"out of the second one":              {"v1.2.4", "v1.3.0", "[d]", "[c]", "[b]"},
		"past everything that can be read":   {"v1.3.0", "v2.0.0", "[d]", "[]", "[c]"},
		"a version that has no order":        {"v1.2.3", "nightly", "[a b d f]", "[c]", "[]"},
		"from a version that has no order":   {"nightly", "v2.0.0", "[d]", "[]", "[]"},
		"the range of another major version": {"v0.9.5", "v0.9.6", "[d]", "[a c f]", "[]"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			changed := toolUpdate(test.old, test.next)
			snapshot := facts.Snapshot{Updates: []facts.Update{{Datasource: facts.GitHubActions, Package: "acme/setup-tool"}, changed}}
			enricher := &action.ToolAdvisories{GitHub: &fakeRepositories{entries: map[string][]github.RepositoryAdvisory{"acme/tool": recordedAdvisories(t)}}, Now: func() time.Time { return now }}
			if err := enricher.Enrich(t.Context(), &snapshot); err != nil {
				t.Fatal(err)
			}
			found, known := snapshot.Advisories.For(changed)
			if !known || len(snapshot.Advisories.Updates) != 1 || found.Unscanned != "" || !found.DataFrom.Equal(now) || !found.ScannedAt.Equal(now) || found.Scanner != enricher.Name() {
				t.Fatalf("report = %+v", snapshot.Advisories)
			}
			if idsOf(found.Introduced) != test.introduced || idsOf(found.Unchanged) != test.unchanged || idsOf(found.Fixed) != test.fixed {
				t.Errorf("introduced %s, unchanged %s, fixed %s", idsOf(found.Introduced), idsOf(found.Unchanged), idsOf(found.Fixed))
			}
		})
	}
}

func TestAnAdvisoryOfAToolAsItIsReported(t *testing.T) {
	t.Parallel()

	changed := toolUpdate("v1.2.3", "v1.2.4")
	snapshot := facts.Snapshot{Updates: []facts.Update{changed}}
	enricher := &action.ToolAdvisories{GitHub: &fakeRepositories{entries: map[string][]github.RepositoryAdvisory{"acme/tool": recordedAdvisories(t)}}, Now: func() time.Time { return now }}
	if err := enricher.Enrich(t.Context(), &snapshot); err != nil {
		t.Fatal(err)
	}
	found, _ := snapshot.Advisories.For(changed)
	want := []facts.Advisory{
		{ID: "GHSA-bbbb-bbbb-bbbb", Severity: facts.High, Fix: facts.FixUnknown, Package: "acme/tool", URL: "https://github.com/acme/tool/security/advisories/GHSA-bbbb-bbbb-bbbb"},
		{ID: "GHSA-dddd-dddd-dddd", Severity: facts.Critical, Fix: facts.FixUnknown, Package: "acme/tool", URL: "https://github.com/acme/tool/security/advisories/GHSA-dddd-dddd-dddd"},
	}
	if fmt.Sprintf("%+v", found.Introduced) != fmt.Sprintf("%+v", want) {
		t.Errorf("introduced = %+v", found.Introduced)
	}
	if fixed := found.Fixed; len(fixed) != 1 || fixed[0].Severity != facts.Moderate || !slices.Equal(fixed[0].Aliases, []string{"CVE-2026-0001"}) {
		t.Errorf("fixed = %+v", fixed)
	}
}

func TestAdvisoriesThatSayLittle(t *testing.T) {
	t.Parallel()

	var unranged, unrated []github.RepositoryAdvisory
	if err := json.Unmarshal([]byte(`[{"ghsa_id":"GHSA-gggg-gggg-gggg","severity":"high"}]`), &unranged); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(`[{"ghsa_id":"GHSA-hhhh-hhhh-hhhh","severity":"unheard of","vulnerabilities":[{"vulnerable_version_range":""}]}]`), &unrated); err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct {
		entries    []github.RepositoryAdvisory
		introduced string
		severity   facts.Severity
	}{
		"a repository that publishes none": {[]github.RepositoryAdvisory{}, "[]", ""},
		"an advisory without a range":      {unranged, "[g]", facts.High},
		"an empty range, and no severity":  {unrated, "[h]", facts.Unrated},
	} {
		changed := toolUpdate("v1.2.3", "v1.2.4")
		snapshot := facts.Snapshot{Updates: []facts.Update{changed}}
		enricher := &action.ToolAdvisories{GitHub: &fakeRepositories{entries: map[string][]github.RepositoryAdvisory{"acme/tool": test.entries}}, Now: func() time.Time { return now }}
		if err := enricher.Enrich(t.Context(), &snapshot); err != nil {
			t.Fatal(err)
		}
		found, known := snapshot.Advisories.For(changed)
		if !known || found.Unscanned != "" || found.Scanner == "" || idsOf(found.Introduced) != test.introduced || len(found.Introduced) == 1 && found.Introduced[0].Severity != test.severity {
			t.Errorf("%s: found %+v", name, found)
		}
	}
}

// TestAListThatIsNotReadIsNoEmptyList fails the lookup in the ways GitHub
// can: nothing of it may look like a tool without advisories.
func TestAListThatIsNotReadIsNoEmptyList(t *testing.T) {
	t.Parallel()

	for name, failure := range map[string]error{"refused": github.ErrNotFound, "no answer": errDown, "cut short": github.ErrIncomplete} {
		changed, other := toolUpdate("v1.2.3", "v1.2.4"), toolUpdate("v1.2.3", "v1.2.4")
		other.Package = "acme/other"
		snapshot := facts.Snapshot{Updates: []facts.Update{changed, other}}
		source := &fakeRepositories{entries: map[string][]github.RepositoryAdvisory{"acme/other": {}}, failure: failure}
		enricher := &action.ToolAdvisories{GitHub: source, Now: func() time.Time { return now }}
		err := enricher.Enrich(t.Context(), &snapshot)
		found, known := snapshot.Advisories.For(changed)
		if !errors.Is(err, failure) || !known || found.Unscanned == "" || found.Final || !found.DataFrom.IsZero() || len(snapshot.Advisories.Updates) != 2 {
			t.Errorf("%s: found %+v, %v", name, found, err)
		}
	}
}

func TestOneListServesTheToolsOfManyPullRequests(t *testing.T) {
	t.Parallel()

	moment := now
	source := &fakeRepositories{entries: map[string][]github.RepositoryAdvisory{"Acme/Tool": {}, "acme/tool": {}}}
	enricher := &action.ToolAdvisories{GitHub: source, Now: func() time.Time { return moment }}
	look := func(name string) facts.UpdateAdvisories {
		changed := toolUpdate("v1.2.3", "v1.2.4")
		changed.Package = name
		snapshot := facts.Snapshot{Updates: []facts.Update{changed}}
		if err := enricher.Enrich(t.Context(), &snapshot); err != nil {
			t.Fatal(err)
		}
		return snapshot.Advisories.Updates[0]
	}
	look("acme/tool")
	if again := look("Acme/Tool"); source.calls != 1 || !again.DataFrom.Equal(now) {
		t.Errorf("%d calls, data from %s", source.calls, again.DataFrom)
	}
	moment = now.Add(31 * time.Minute)
	if later := look("acme/tool"); source.calls != 2 || !later.DataFrom.Equal(moment) {
		t.Errorf("%d calls, data from %s", source.calls, later.DataFrom)
	}
	none := facts.Snapshot{Updates: []facts.Update{{Datasource: facts.GitHubActions, Package: "acme/tool"}}}
	if err := enricher.Enrich(t.Context(), &none); err != nil || none.Advisories != nil || source.calls != 2 {
		t.Errorf("an action was looked up as a tool: %+v, %v", none.Advisories, err)
	}
	for number := range 60 {
		name := fmt.Sprintf("acme/tool-%d", number)
		source.entries[name] = nil
		look(name)
	}
	if look("acme/tool"); source.calls != 63 {
		t.Errorf("%d calls after more tools than are remembered", source.calls)
	}
}
