package action_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/action"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
)

var now = time.Date(2026, 5, 20, 12, 0, 0, 0, time.UTC)

type fakeDatabase struct {
	entries  map[string]string
	failures map[string]error
	names    map[string]int64
	calls    int
}

func (f *fakeDatabase) Repository(_ context.Context, name string) (github.Repository, error) {
	if err := f.failures["repository"]; err != nil {
		return github.Repository{}, err
	}
	if id, found := f.names[name]; found {
		return github.Repository{ID: id}, nil
	}
	return github.Repository{}, github.ErrNotFound
}

func (f *fakeDatabase) Advisories(_ context.Context, ecosystem, kind string) ([]github.GlobalAdvisory, error) {
	f.calls++
	var found []github.GlobalAdvisory
	if ecosystem != "actions" {
		return nil, errDown
	}
	if err := json.Unmarshal([]byte("["+f.entries[kind]+"]"), &found); err != nil {
		return nil, err
	}
	return found, f.failures[kind]
}

func entry(name, versions string) string {
	return fmt.Sprintf(`{"ghsa_id":"GHSA-1","cve_id":"CVE-1","type":"reviewed","severity":"medium","html_url":"https://x","vulnerabilities":[{"package":{"ecosystem":"actions","name":%q},"vulnerable_version_range":%q}]}`, name, versions)
}

func lookUp(t *testing.T, database *fakeDatabase, changed facts.Update) facts.UpdateAdvisories {
	t.Helper()
	snapshot := facts.Snapshot{Updates: []facts.Update{{Datasource: facts.Container, Package: "web"}, changed}}
	if err := (&action.Advisories{Database: database, Now: func() time.Time { return now }}).Enrich(t.Context(), &snapshot); err != nil {
		t.Fatal(err)
	}
	found, known := snapshot.Advisories.For(changed)
	if !known || len(snapshot.Advisories.Updates) != 1 || found.DataFrom != now || found.Unscanned != "" {
		t.Fatalf("report = %+v", snapshot.Advisories)
	}
	return found
}

func TestAdvisories(t *testing.T) {
	t.Parallel()

	const introduced, unchanged, fixed, none = "introduced", "unchanged", "fixed", ""
	for name, test := range map[string]struct {
		entry string
		want  string
	}{
		"new version is affected":     {entry("acme/tools", "= 1.2.4"), introduced},
		"from this version on":        {entry("acme/tools", ">= 1.2.4"), introduced},
		"after the old version":       {entry("acme/tools", "> 1.2.3, < 2.0.0"), introduced},
		"both are affected":           {entry("acme/tools", "< 2"), unchanged},
		"old one is affected":         {entry("acme/tools", "<= 1.2.3"), fixed},
		"old one, below":              {entry("acme/tools", "< 1.2.4"), fixed},
		"neither":                     {entry("acme/tools", "< 1.2"), none},
		"another major version":       {entry("acme/tools", "= 1"), none},
		"range nobody can read":       {entry("acme/tools", "all of them"), introduced},
		"no range":                    {entry("acme/tools", ""), introduced},
		"version without an operator": {entry("acme/tools", "1.2.4"), introduced},
		"two equals signs":            {entry("acme/tools", "== 1.2.4"), introduced},
		"no comma":                    {entry("acme/tools", ">= 1.2.4 < 2"), introduced},
		"old limit with a suffix":     {entry("acme/tools", "> 1.2.3-rc.1"), introduced},
		"new limit with a suffix":     {entry("acme/tools", "< 1.2.4-rc.1"), unchanged},
		"limit with a suffix":         {entry("acme/tools", ">= 1.2.4-rc.1"), introduced},
		"another spelling":            {entry("Acme/Tools", "= 1.2.4"), introduced},
		"as an address":               {entry("https://github.com/acme/tools/", "= 1.2.4"), introduced},
		"as a host and name":          {entry("github.com/acme/tools", "= 1.2.4"), introduced},
		"only the owner":              {entry("Acme", "= 1.2.4"), introduced},
		"owner as an address":         {entry("https://github.com/acme/", "= 1.2.4"), introduced},
		"another owner":               {entry("acm", "= 1.2.4"), none},
		"another action":              {entry("acme/tools-extra", "= 1.2.4"), none},
		"an action inside it":         {entry("acme/tools/other", "= 1.2.4"), none},
		"no name":                     {entry("", "= 1.2.4"), none},
		"another ecosystem":           {strings.Replace(entry("acme/tools", "= 1.2.4"), `"actions"`, `"npm"`, 1), none},
		"withdrawn":                   {strings.Replace(entry("acme/tools", "= 1.2.4"), `{`, `{"withdrawn_at":"2026-01-01T00:00:00Z",`, 1), none},
		"one of several ranges":       {`{"ghsa_id":"GHSA-1","severity":"medium","cve_id":"CVE-1","vulnerabilities":[{"package":{"ecosystem":"actions","name":"acme/tools"},"vulnerable_version_range":"< 1"},{"package":{"ecosystem":"actions","name":"acme/tools"},"vulnerable_version_range":"= 1.2.4"}]}`, introduced},
		"an entry about nothing":      {`{"ghsa_id":"GHSA-1"}`, none},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			found := lookUp(t, &fakeDatabase{entries: map[string]string{"reviewed": test.entry}}, update("acme/tools"))
			got := map[string][]facts.Advisory{introduced: found.Introduced, unchanged: found.Unchanged, fixed: found.Fixed}
			for list, entries := range got {
				if (len(entries) == 1) != (list == test.want) {
					t.Errorf("%s = %+v", list, entries)
				}
				if len(entries) == 1 && (entries[0].ID != "GHSA-1" || entries[0].Severity != facts.Moderate || entries[0].Aliases[0] != "CVE-1" || entries[0].Package != "acme/tools" || entries[0].Exploited) {
					t.Errorf("entry = %+v", entries[0])
				}
			}
		})
	}
}

func TestAdvisoriesOfTheRepositoryCountForItsActions(t *testing.T) {
	t.Parallel()

	database := &fakeDatabase{entries: map[string]string{"reviewed": entry("acme/tools", "= 1.2.4") + "," + entry("acme/tools/setup", "= 1.2.4") + "," + entry("acme/tools/set", "= 1.2.4")}}
	if found := lookUp(t, database, update("acme/tools/setup")); len(found.Introduced) != 2 {
		t.Errorf("introduced = %+v", found.Introduced)
	}
}

func TestAdvisesReadsNamesLikeTheLookup(t *testing.T) {
	t.Parallel()

	for listed, want := range map[string]bool{
		"acme": true, "acme/": true, "https://github.com/Acme": true, "acme/tools": true, "Acme/Tools/setup": true,
		"": false, "acm": false, "acme/tool": false, "acme/tools/set": false, "acme/tools/setup/more": false,
	} {
		text := entry(listed, "= 1.2.4")
		var read github.GlobalAdvisory
		if err := json.Unmarshal([]byte(text), &read); err != nil {
			t.Fatal(err)
		}
		if got := action.Advises(read, "Acme/tools/setup"); got != want {
			t.Errorf("%q: advises = %t, want %t", listed, got, want)
		}
		found := lookUp(t, &fakeDatabase{entries: map[string]string{"reviewed": text}}, update("Acme/tools/setup"))
		if got := len(found.Introduced) == 1; got != want {
			t.Errorf("%q: introduced = %+v, want %t", listed, found.Introduced, want)
		}
	}
	var other github.GlobalAdvisory
	if err := json.Unmarshal([]byte(strings.Replace(entry("acme/tools", "= 1.2.4"), `"actions"`, `"npm"`, 1)), &other); err != nil {
		t.Fatal(err)
	}
	if action.Advises(other, "acme/tools") {
		t.Error("an entry of another ecosystem advises")
	}
}

func TestMalwareIsNeverUnchanged(t *testing.T) {
	t.Parallel()

	malware := `{"ghsa_id":"GHSA-2","type":"malware","vulnerabilities":[{"package":{"ecosystem":"actions","name":"acme/tools"},"vulnerable_version_range":">= 0"}]}`
	found := lookUp(t, &fakeDatabase{entries: map[string]string{"reviewed": entry("a/b", "< 1"), "malware": malware}}, update("acme/tools"))
	if len(found.Introduced) != 1 || !found.Introduced[0].Exploited || found.Introduced[0].Severity != facts.Unrated || found.Introduced[0].Aliases != nil {
		t.Errorf("found %+v", found)
	}
}

func TestVersionsWithoutAnOrderAreAffected(t *testing.T) {
	t.Parallel()

	for versions, newVersion := range map[string]string{"= 2": "v2.0.0", ">= 5": "main", "< 1": "main", "< 1.3.0": "v1.3.0-rc.1"} {
		changed := update("acme/tools")
		changed.NewVersion = newVersion
		found := lookUp(t, &fakeDatabase{entries: map[string]string{"reviewed": entry("acme/tools", versions)}}, changed)
		if len(found.Introduced)+len(found.Unchanged) != 1 {
			t.Errorf("%s in %q: %+v", newVersion, versions, found)
		}
	}
}

func TestNoAnswerLeavesActionsUnscanned(t *testing.T) {
	t.Parallel()

	for name, database := range map[string]*fakeDatabase{
		"reviewed entries": {failures: map[string]error{"reviewed": errDown}},
		"malware entries":  {entries: map[string]string{"reviewed": entry("a/b", "< 1")}, failures: map[string]error{"malware": errDown}},
		"an empty list":    {},
		"earlier names":    {entries: map[string]string{"reviewed": entry("a/b", "< 1")}, failures: map[string]error{"repository": errDown}},
	} {
		lookup := &action.Advisories{Database: database, Now: func() time.Time { return now }}
		snapshot := facts.Snapshot{Updates: []facts.Update{update("acme/tools")}, Advisories: &facts.AdvisoryReport{Updates: []facts.UpdateAdvisories{{}}}}
		err := lookup.Enrich(t.Context(), &snapshot)
		found, known := snapshot.Advisories.For(snapshot.Updates[0])
		if err == nil || !known || found.Unscanned != "the GitHub advisory database did not answer" || len(snapshot.Advisories.Updates) != 2 {
			t.Errorf("%s: %v, %+v", name, err, snapshot.Advisories)
		}
	}
}

func TestTheDatabaseIsReadOnceInAWhile(t *testing.T) {
	t.Parallel()

	database := &fakeDatabase{entries: map[string]string{"reviewed": entry("a/b", "< 1")}}
	clock := now
	lookup := &action.Advisories{Database: database, Now: func() time.Time { return clock }}
	for _, step := range []struct {
		after time.Duration
		calls int
	}{{0, 2}, {30*time.Minute - time.Second, 2}, {time.Second, 4}} {
		clock = clock.Add(step.after)
		if err := lookup.Enrich(t.Context(), &facts.Snapshot{Updates: []facts.Update{update("acme/tools")}}); err != nil || database.calls != step.calls {
			t.Errorf("after %s: %d calls, %v", step.after, database.calls, err)
		}
	}
	snapshot := facts.Snapshot{Updates: []facts.Update{{Datasource: facts.Container}}}
	clock = clock.Add(time.Hour)
	if err := lookup.Enrich(t.Context(), &snapshot); err != nil || database.calls != 4 || snapshot.Advisories != nil || lookup.Name() == "" {
		t.Errorf("a change without actions: %d calls, %v", database.calls, err)
	}
}

func TestAdvisoriesUnderAnEarlierName(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		listed string
		action string
		names  map[string]int64
		want   int
	}{
		"earlier name":                {"old/name", "acme/tools", map[string]int64{"old/name": 7}, 1},
		"earlier name, as an address": {"https://github.com/Old/Name", "acme/tools", map[string]int64{"old/name": 7}, 1},
		"an action inside":            {"old/name/setup", "acme/tools/setup", map[string]int64{"old/name": 7}, 1},
		"another action inside":       {"old/name/other", "acme/tools/setup", map[string]int64{"old/name": 7}, 0},
		"another repository":          {"old/name", "acme/tools", map[string]int64{"old/name": 8}, 0},
		"a name that leads nowhere":   {"old/name", "acme/tools", nil, 0},
		"not a name":                  {"compose-lint", "acme/tools", map[string]int64{"compose-lint": 7}, 0},
	} {
		changed := update(test.action)
		changed.Release.RepositoryID = 7
		found := lookUp(t, &fakeDatabase{entries: map[string]string{"reviewed": entry(test.listed, "= 1.2.4")}, names: test.names}, changed)
		if len(found.Introduced) != test.want {
			t.Errorf("%s: %+v", name, found)
		}
	}
	if found := lookUp(t, &fakeDatabase{entries: map[string]string{"reviewed": entry("gone/name", "= 1.2.4")}}, update("acme/tools")); len(found.Introduced) != 0 {
		t.Errorf("two repositories without a number are the same: %+v", found)
	}
}
