package action_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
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
	global  map[string][]github.GlobalAdvisory
	silent  map[string]error
	asked   []string
}

func (f *fakeRepositories) AdvisoriesAbout(_ context.Context, ecosystem, kind, name string) ([]github.GlobalAdvisory, error) {
	question := ecosystem + " " + kind + " " + name
	f.asked = append(f.asked, question)
	return f.global[question], f.silent[question]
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
	return recorded[github.RepositoryAdvisory](t, "repository_advisories.json")
}

func recorded[Entry any](t *testing.T, name string) []Entry {
	t.Helper()
	content, err := os.ReadFile(filepath.Join("testdata", name)) //nolint:gosec // the names are those of this directory
	if err != nil {
		t.Fatal(err)
	}
	var entries []Entry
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
			if !known || len(snapshot.Advisories.Updates) != 1 || found.Unscanned != "" || !found.DataFrom.Equal(now) || !found.ScannedAt.Equal(now) || found.Scanner != "advisories of the tool's own repository" {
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

func named(update facts.Update, packages ...facts.AdvisoryPackage) facts.Update {
	update.Tool.AdvisoryPackages = packages
	return update
}

func lookUpTool(t *testing.T, source *fakeRepositories, changed facts.Update) (facts.UpdateAdvisories, error) {
	t.Helper()
	snapshot := facts.Snapshot{Updates: []facts.Update{changed}}
	err := (&action.ToolAdvisories{GitHub: source, Now: func() time.Time { return now }}).Enrich(t.Context(), &snapshot)
	found, known := snapshot.Advisories.For(changed)
	if !known || len(snapshot.Advisories.Updates) != 1 {
		t.Fatalf("report = %+v", snapshot.Advisories)
	}
	return found, err
}

// TestAnEntryThatTheRepositoryOfTheToolDoesNotPublish uses what GitHub answered
// about Terraform on 2026-12-27, without descriptions and credits. The project
// published one advisory about itself. The global database has CVE-2023-4782
// as well, which came with 1.0.8.
func TestAnEntryThatTheRepositoryOfTheToolDoesNotPublish(t *testing.T) {
	t.Parallel()

	terraform := facts.AdvisoryPackage{Ecosystem: "go", Name: "github.com/hashicorp/terraform"}
	for name, test := range map[string]struct {
		old, next                    string
		packages                     []facts.AdvisoryPackage
		introduced, unchanged, fixed []string
	}{
		"into the range":              {"1.0.7", "1.0.8", []facts.AdvisoryPackage{terraform}, []string{"GHSA-h626-pv66-hhm7"}, nil, nil},
		"without a package":           {"1.0.7", "1.0.8", nil, nil, nil, nil},
		"inside the range":            {"1.5.5", "1.5.6", []facts.AdvisoryPackage{terraform}, nil, []string{"GHSA-h626-pv66-hhm7"}, nil},
		"out of the range":            {"1.5.6", "1.5.7", []facts.AdvisoryPackage{terraform}, nil, nil, []string{"GHSA-h626-pv66-hhm7"}},
		"over the fix that both have": {"0.12.16", "0.12.17", []facts.AdvisoryPackage{terraform}, nil, nil, []string{"GHSA-4rvg-555h-r626", "GHSA-h3p9-wrgx-82cm"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			changed := named(toolUpdate(test.old, test.next), test.packages...)
			changed.Package = "hashicorp/terraform"
			source := &fakeRepositories{
				entries: map[string][]github.RepositoryAdvisory{changed.Package: recorded[github.RepositoryAdvisory](t, "terraform_repository_advisories.json")},
				global:  map[string][]github.GlobalAdvisory{"go reviewed " + terraform.Name: recorded[github.GlobalAdvisory](t, "terraform_global_advisories.json")},
			}
			found, err := lookUpTool(t, source, changed)
			if err != nil || found.Unscanned != "" || !found.DataFrom.Equal(now) {
				t.Fatalf("found %+v, %v", found, err)
			}
			for list, pair := range map[string][2][]string{"introduced": {fullIDs(found.Introduced), test.introduced}, "unchanged": {fullIDs(found.Unchanged), test.unchanged}, "fixed": {fullIDs(found.Fixed), test.fixed}} {
				if !slices.Equal(pair[0], pair[1]) {
					t.Errorf("%s = %q, want %q", list, pair[0], pair[1])
				}
			}
			if want := 2 * len(test.packages); len(source.asked) != want {
				t.Errorf("asked %q", source.asked)
			}
		})
	}
}

// TestALimitForEachReleaseLine uses what GitHub answered about cosign on
// 2026-12-28, without descriptions and credits. Its maintainers wrote
// "<= v3.0.5, <= v2.6.2" in the first advisory and "<= 2.6.1, <= 3.0.3" in the
// second.
func TestALimitForEachReleaseLine(t *testing.T) {
	t.Parallel()

	const first, second = "GHSA-w6c6-c85g-mmv6", "GHSA-whqx-f9j3-ch6m"
	for name, test := range map[string]struct {
		old, next                    string
		introduced, unchanged, fixed []string
	}{
		"from a fixed line into an affected one": {"v2.6.3", "v3.0.3", []string{first, second}, nil, nil},
		"both lines are affected":                {"v2.6.1", "v3.0.3", nil, []string{first, second}, nil},
		"fixed in one of them":                   {"v3.0.3", "v3.0.4", []string{first}, nil, nil},
		"over the last fix":                      {"v3.0.5", "v3.0.6", nil, nil, nil},
		"from the first line over the last fix":  {"v2.6.1", "v3.0.6", nil, nil, []string{first, second}},
		"later versions":                         {"v3.1.6", "v3.1.7", nil, nil, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			source := &fakeRepositories{entries: map[string][]github.RepositoryAdvisory{"acme/tool": recorded[github.RepositoryAdvisory](t, "cosign_repository_advisories.json")}}
			found, err := lookUpTool(t, source, toolUpdate(test.old, test.next))
			if err != nil || found.Unscanned != "" {
				t.Fatalf("found %+v, %v", found, err)
			}
			for list, pair := range map[string][2][]string{"introduced": {fullIDs(found.Introduced), test.introduced}, "unchanged": {fullIDs(found.Unchanged), test.unchanged}, "fixed": {fullIDs(found.Fixed), test.fixed}} {
				if !slices.Equal(pair[0], pair[1]) {
					t.Errorf("%s = %q, want %q", list, pair[0], pair[1])
				}
			}
		})
	}
}

func fullIDs(advisories []facts.Advisory) []string {
	var ids []string
	for _, advisory := range advisories {
		ids = append(ids, advisory.ID)
	}
	return ids
}

func globalEntry(t *testing.T, kind string, vulnerabilities string) github.GlobalAdvisory {
	t.Helper()
	var entry github.GlobalAdvisory
	if err := json.Unmarshal(fmt.Appendf(nil, `{"ghsa_id":"GHSA-gggg-gggg-gggg","type":%q,"severity":"low","vulnerabilities":[%s]}`, kind, vulnerabilities), &entry); err != nil {
		t.Fatal(err)
	}
	return entry
}

// TestWhatAnEntryOfTheGlobalDatabaseMeansForATool names two module paths, as a
// tool has them that changed its major version. The repository itself says
// that the entry with this identifier is about both versions.
func TestWhatAnEntryOfTheGlobalDatabaseMeansForATool(t *testing.T) {
	t.Parallel()

	const (
		second = `{"package":{"ecosystem":"go","name":"example.org/tool/v2"},"vulnerable_version_range":%q}`
		third  = `{"package":{"ecosystem":"go","name":"Example.org/Tool/v3"},"vulnerable_version_range":%q}`
	)
	withdrawn := now.Add(-24 * time.Hour)
	own := []github.RepositoryAdvisory{{ID: "GHSA-gggg-gggg-gggg"}}
	if err := json.Unmarshal([]byte(`[{"vulnerable_version_range":"< 9"}]`), &own[0].Vulnerabilities); err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct {
		kind, vulnerabilities string
		own                   []github.RepositoryAdvisory
		withdrawnAt           *time.Time
		introduced, unchanged string
		fixed                 string
		exploited             bool
	}{
		"new under one path":               {"reviewed", fmt.Sprintf(second+","+third, "< 2.6.3", ">= 3.0.4"), nil, nil, "[g]", "[]", "[]", false},
		"fixed under one path":             {"reviewed", fmt.Sprintf(second+","+third, "< 2.6.3", "<= 3.0.3"), nil, nil, "[]", "[]", "[g]", false},
		"about neither version":            {"reviewed", fmt.Sprintf(second+","+third, "< 2.6.3", ">= 3.0.0, < 3.0.3"), nil, nil, "[]", "[]", "[]", false},
		"a range that nobody can read":     {"reviewed", fmt.Sprintf(third, "some"), nil, nil, "[g]", "[]", "[]", false},
		"about another package only":       {"reviewed", `{"package":{"ecosystem":"go","name":"example.org/other"},"vulnerable_version_range":"< 1"}`, nil, nil, "[g]", "[]", "[]", false},
		"withdrawn":                        {"reviewed", fmt.Sprintf(third, ">= 3.0.4"), nil, &withdrawn, "[]", "[]", "[]", false},
		"worse than the repository says":   {"reviewed", fmt.Sprintf(third, ">= 3.0.4"), own, nil, "[g]", "[]", "[]", false},
		"better than the repository says":  {"reviewed", fmt.Sprintf(third, "<= 3.0.3"), own, nil, "[]", "[g]", "[]", false},
		"malware in both versions is new":  {"malware", fmt.Sprintf(third, ">= 3.0.0"), nil, nil, "[g]", "[]", "[]", true},
		"malware that the new one has not": {"malware", fmt.Sprintf(third, "<= 3.0.3"), nil, nil, "[]", "[]", "[g]", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			entry := globalEntry(t, test.kind, test.vulnerabilities)
			entry.WithdrawnAt = test.withdrawnAt
			entries := []github.GlobalAdvisory{entry}
			source := &fakeRepositories{
				entries: map[string][]github.RepositoryAdvisory{"acme/tool": test.own},
				global:  map[string][]github.GlobalAdvisory{"go " + test.kind + " example.org/tool/v2": entries, "go " + test.kind + " example.org/tool/v3": entries},
			}
			if !strings.Contains(test.vulnerabilities, "/v2") {
				delete(source.global, "go "+test.kind+" example.org/tool/v2")
			}
			found, err := lookUpTool(t, source, named(toolUpdate("3.0.3", "3.0.4"), facts.AdvisoryPackage{Ecosystem: "go", Name: "example.org/tool/v2"}, facts.AdvisoryPackage{Ecosystem: "go", Name: "example.org/tool/v3"}))
			if err != nil || found.Scanner != "advisories of the tool's own repository and GitHub advisory database" {
				t.Fatalf("found %+v, %v", found, err)
			}
			if idsOf(found.Introduced) != test.introduced || idsOf(found.Unchanged) != test.unchanged || idsOf(found.Fixed) != test.fixed {
				t.Errorf("introduced %s, unchanged %s, fixed %s", idsOf(found.Introduced), idsOf(found.Unchanged), idsOf(found.Fixed))
			}
			if len(found.Introduced) == 1 && (found.Introduced[0].Exploited != test.exploited || found.Introduced[0].Severity != facts.Low) {
				t.Errorf("introduced = %+v", found.Introduced)
			}
		})
	}
}

// TestARangeOfOneModulePathSaysNothingAboutAnotherMajorVersion asks both
// sources, because maintainers write the same paths as the global database.
func TestARangeOfOneModulePathSaysNothingAboutAnotherMajorVersion(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		ecosystem, path, versions    string
		old, next                    string
		introduced, unchanged, fixed string
	}{
		"below a fix":                          {"go", "example.org/tool/v3", "< 3.0.3", "2.6.3", "3.0.2", "[g]", "[]", "[]"},
		"up to the new version":                {"go", "example.org/tool/v3", "<= 3.0.3", "v2.6.2", "v3.0.3", "[g]", "[]", "[]"},
		"with a lower bound":                   {"go", "example.org/tool/v3", ">= 3.0.0, < 3.0.3", "2.6.3", "3.0.2", "[g]", "[]", "[]"},
		"past the fix":                         {"go", "example.org/tool/v3", "< 3.0.3", "2.6.3", "3.0.3", "[]", "[]", "[]"},
		"two digits":                           {"go", "example.org/tool/v10", "< 10.1.0", "9.4.0", "10.0.0", "[g]", "[]", "[]"},
		"a major version that begins the same": {"go", "example.org/tool/v3", "< 31", "3.0.1", "30.0.0", "[]", "[g]", "[]"},
		"back to an earlier major version":     {"go", "example.org/tool/v2", "<= 2.6.1", "3.0.3", "2.6.1", "[g]", "[]", "[]"},
		"within the major version":             {"go", "example.org/tool/v3", "<= 3.0.3", "3.0.2", "3.0.3", "[]", "[g]", "[]"},
		"within another major version":         {"go", "example.org/tool/v3", "<= 3.0.3", "2.6.1", "2.6.2", "[]", "[g]", "[]"},
		"the path of the old version":          {"go", "example.org/tool/v2", "<= 2.6.1", "2.6.1", "3.0.3", "[]", "[]", "[g]"},
		"a path without a major version":       {"go", "example.org/tool", "<= 3.0.4", "2.6.2", "3.0.3", "[]", "[g]", "[]"},
		"a name of another ecosystem":          {"npm", "@example/tool/v3", "<= 3.0.3", "2.6.2", "3.0.3", "[]", "[g]", "[]"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			vulnerability := fmt.Sprintf(`{"package":{"ecosystem":%q,"name":%q},"vulnerable_version_range":%q}`, test.ecosystem, test.path, test.versions)
			var own github.RepositoryAdvisory
			if err := json.Unmarshal(fmt.Appendf(nil, `{"ghsa_id":"GHSA-gggg-gggg-gggg","vulnerabilities":[%s]}`, vulnerability), &own); err != nil {
				t.Fatal(err)
			}
			for source, asked := range map[string]*fakeRepositories{
				"the repository":      {entries: map[string][]github.RepositoryAdvisory{"acme/tool": {own}}},
				"the global database": {entries: map[string][]github.RepositoryAdvisory{"acme/tool": {}}, global: map[string][]github.GlobalAdvisory{test.ecosystem + " reviewed " + test.path: {globalEntry(t, "reviewed", vulnerability)}}},
			} {
				found, err := lookUpTool(t, asked, named(toolUpdate(test.old, test.next), facts.AdvisoryPackage{Ecosystem: test.ecosystem, Name: test.path}))
				if err != nil || idsOf(found.Introduced) != test.introduced || idsOf(found.Unchanged) != test.unchanged || idsOf(found.Fixed) != test.fixed {
					t.Errorf("%s: introduced %s, unchanged %s, fixed %s, %v", source, idsOf(found.Introduced), idsOf(found.Unchanged), idsOf(found.Fixed), err)
				}
			}
		})
	}
}

func TestADatabaseThatDoesNotAnswerLeavesAToolUnscanned(t *testing.T) {
	t.Parallel()

	for _, kind := range []string{"reviewed", "malware"} {
		source := &fakeRepositories{entries: map[string][]github.RepositoryAdvisory{"acme/tool": {}}, silent: map[string]error{"go " + kind + " example.org/tool": errDown}}
		found, err := lookUpTool(t, source, named(toolUpdate("1.2.3", "1.2.4"), facts.AdvisoryPackage{Ecosystem: "go", Name: "example.org/tool"}))
		if !errors.Is(err, errDown) || found.Unscanned != "the GitHub advisory database did not answer" || found.Final || !found.DataFrom.IsZero() {
			t.Errorf("%s: found %+v, %v", kind, found, err)
		}
	}
}

// TestTheDataOfAToolIsAsOldAsItsOldestList asks for a second tool of the same
// package later. The list of the package is remembered, that of the repository is new.
func TestTheDataOfAToolIsAsOldAsItsOldestList(t *testing.T) {
	t.Parallel()

	moment := now
	source := &fakeRepositories{entries: map[string][]github.RepositoryAdvisory{"acme/tool": {}, "acme/other": {}}}
	enricher := &action.ToolAdvisories{GitHub: source, Now: func() time.Time { return moment }}
	for index, name := range []string{"acme/tool", "acme/other"} {
		changed := named(toolUpdate("1.2.3", "1.2.4"), facts.AdvisoryPackage{Ecosystem: "go", Name: "example.org/tool"})
		changed.Package = name
		moment = now.Add(time.Duration(index) * 10 * time.Minute)
		snapshot := facts.Snapshot{Updates: []facts.Update{changed}}
		if err := enricher.Enrich(t.Context(), &snapshot); err != nil {
			t.Fatal(err)
		}
		if found := snapshot.Advisories.Updates[0]; !found.DataFrom.Equal(now) || len(source.asked) != 2 {
			t.Errorf("%s: data from %s after %q", name, found.DataFrom, source.asked)
		}
	}
}
