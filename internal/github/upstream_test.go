package github_test

import (
	"errors"
	"io/fs"
	"net/http"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/github"
)

const (
	actionHead = "409a78585f16b1cb5a75497118d8054c35839b01"
	ownCommit  = "138657d3802327733c2c415677eb495ff96a46ca"
	forkCommit = "f60f3913dadcd73bd6bc07982ece93d705bf74bc"
)

func recorded(t *testing.T, name string) string {
	t.Helper()
	content, err := fs.ReadFile(os.DirFS("testdata/fork"), name+".json")
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

// TestACommitOfAForkLooksLikeOneOfTheOriginal uses what GitHub answered about a
// commit that only a fork of the repository has. Everything but the comparison
// serves it under the name of the original.
func TestACommitOfAForkLooksLikeOneOfTheOriginal(t *testing.T) {
	t.Parallel()

	const name = "jdx/mise-action"
	upstream := newClient(t, routes{
		"/repos/jdx/mise-action/git/trees/" + forkCommit:                           recorded(t, "tree-fork-commit"),
		"/repos/jdx/mise-action/compare/" + actionHead + "..." + forkCommit + "#2": recorded(t, "compare-fork-commit"),
		"/repos/jdx/mise-action/compare/" + actionHead + "..." + ownCommit + "#2":  recorded(t, "compare-own-commit"),
		"/repos/jdx/mise-action/compare/" + actionHead + "..." + actionHead + "#2": recorded(t, "compare-head"),
	}).Upstream(repository)
	if entries, err := upstream.Tree(t.Context(), name, forkCommit); err != nil || len(entries) != 1 || entries[0].Path != "action.yml" {
		t.Errorf("the recorded tree is not read: %+v, %v", entries, err)
	}
	for commit, want := range map[string]bool{forkCommit: false, ownCommit: true, actionHead: true} {
		if got, err := upstream.Contains(t.Context(), name, actionHead, commit); err != nil || got != want {
			t.Errorf("%s: contained = %t, %v", commit, got, err)
		}
	}
}

func TestContains(t *testing.T) {
	t.Parallel()

	const path = "/repos/up/tool/compare/" + base + "..." + head + "#2"
	for name, test := range map[string]struct {
		body string
		want bool
		err  error
	}{
		"a fork that starts at the newest commit": {`{"status":"ahead","ahead_by":1,"behind_by":0,"merge_base_commit":{"sha":"` + base + `"}}`, false, nil},
		"another merge base":                      {`{"status":"behind","ahead_by":0,"behind_by":1,"merge_base_commit":{"sha":"` + base + `"}}`, false, nil},
		"behind and ahead":                        {`{"status":"behind","ahead_by":1,"merge_base_commit":{"sha":"` + head + `"}}`, false, nil},
		"unknown status":                          {`{"status":"new","ahead_by":0,"merge_base_commit":{"sha":"` + head + `"}}`, false, nil},
		"nothing said":                            {`{}`, false, github.ErrIncomplete},
		"contained":                               {`{"status":"behind","ahead_by":0,"behind_by":4,"merge_base_commit":{"sha":"` + head + `"}}`, true, nil},
	} {
		if got, err := newClient(t, routes{path: test.body}).Upstream(repository).Contains(t.Context(), "up/tool", base, head); got != test.want || !errors.Is(err, test.err) {
			t.Errorf("%s: contained = %t, %v", name, got, err)
		}
	}
	if _, err := newClient(t, routes{}).Upstream(repository).Contains(t.Context(), "up/tool", base, head); !errors.Is(err, github.ErrNotFound) {
		t.Errorf("unknown commit: %v", err)
	}
}

func TestTagCommit(t *testing.T) {
	t.Parallel()

	const reference, annotated = "/repos/up/tool/git/ref/tags/v1.2.3", "/repos/up/tool/git/tags/"
	pointsTo := func(kind, sha string) string {
		return `{"ref":"refs/tags/v1.2.3","object":{"type":"` + kind + `","sha":"` + sha + `"}}`
	}
	for name, test := range map[string]struct {
		answers routes
		want    string
		err     error
	}{
		"plain tag":                 {routes{reference: pointsTo("commit", head)}, head, nil},
		"annotated tag":             {routes{reference: pointsTo("tag", "a"), annotated + "a": `{"object":{"type":"commit","sha":"` + head + `"}}`}, head, nil},
		"tag of a tag":              {routes{reference: pointsTo("tag", "a"), annotated + "a": `{"object":{"type":"tag","sha":"b"}}`, annotated + "b": `{"object":{"type":"commit","sha":"` + head + `"}}`}, head, nil},
		"tag that points to itself": {routes{reference: pointsTo("tag", "a"), annotated + "a": `{"object":{"type":"tag","sha":"a"}}`}, "", github.ErrIncomplete},
		"tag of a file":             {routes{reference: pointsTo("blob", head)}, "", github.ErrIncomplete},
		"no object":                 {routes{reference: `{"ref":"refs/tags/v1.2.3"}`}, "", github.ErrIncomplete},
		"commit without a hash":     {routes{reference: pointsTo("commit", "")}, "", github.ErrIncomplete},
		"another tag":               {routes{reference: `{"ref":"refs/tags/v1.2.30","object":{"type":"commit","sha":"` + head + `"}}`}, "", github.ErrIncomplete},
		"annotation is gone":        {routes{reference: pointsTo("tag", "a")}, "", github.ErrNotFound},
		"no such tag":               {routes{}, "", github.ErrNotFound},
	} {
		if got, err := newClient(t, test.answers).Upstream(repository).TagCommit(t.Context(), "up/tool", "v1.2.3"); got != test.want || !errors.Is(err, test.err) {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
}

func TestDatedTags(t *testing.T) {
	t.Parallel()

	const references, annotated = "/repos/up/tool/git/matching-refs/tags/", "/repos/up/tool/git/tags/"
	reference := func(name, kind, sha string) string {
		return `{"ref":"refs/tags/` + name + `","object":{"type":"` + kind + `","sha":"` + sha + `"}}`
	}
	may, june := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	answers := routes{
		references:        "2|[" + reference("v1", "commit", head) + "," + reference("v2", "tag", "a") + "]",
		references + "#2": "[" + reference("v3", "tag", "b") + "," + reference("v4", "tag", "c") + "," + reference("key", "blob", "d") + "]",
		annotated + "a":   `{"object":{"type":"commit","sha":"` + head + `"},"tagger":{"date":"2026-05-01T00:00:00Z"}}`,
		annotated + "b":   `{"object":{"type":"tag","sha":"a"},"tagger":{"date":"2026-06-01T00:00:00Z"}}`,
		annotated + "c":   `{"object":{"type":"commit","sha":"` + base + `"},"tagger":{"date":"some day"}}`,
	}
	want := []github.DatedTag{{Name: "v1", Commit: head}, {Name: "v2", Commit: head, TaggedAt: may}, {Name: "v3", Commit: head, TaggedAt: june}, {Name: "v4", Commit: base}, {Name: "key"}}
	if found, err := newClient(t, answers).Upstream(repository).DatedTags(t.Context(), "up/tool"); err != nil || !slices.Equal(found, want) {
		t.Errorf("tags = %+v, %v, want %+v", found, err, want)
	}
	delete(answers, annotated+"b")
	for name, broken := range map[string]routes{"annotation is gone": answers, "no list": {}} {
		if found, err := newClient(t, broken).Upstream(repository).DatedTags(t.Context(), "up/tool"); !errors.Is(err, github.ErrNotFound) || found != nil {
			t.Errorf("%s: %+v, %v", name, found, err)
		}
	}
}

func TestEveryReleaseReadsAllPagesAndNoDraft(t *testing.T) {
	t.Parallel()

	upstream := newClient(t, routes{
		"/repos/up/tool/releases": `2|[{"tag_name":"v3","draft":true},{"tag_name":"v2"}]`, "/repos/up/tool/releases#2": `[{"tag_name":"v1"}]`,
	}).Upstream(repository)
	if found, err := upstream.EveryRelease(t.Context(), "up/tool"); err != nil || len(found) != 2 || found[0].Tag != "v2" || found[1].Tag != "v1" {
		t.Errorf("releases = %+v, %v", found, err)
	}
	if _, err := upstream.EveryRelease(t.Context(), "up/other"); !errors.Is(err, github.ErrNotFound) {
		t.Errorf("error = %v", err)
	}
}

func TestUpstreamLists(t *testing.T) {
	t.Parallel()

	upstream := newClient(t, routes{
		"/repos/up/tool": `{"id":7,"full_name":"new/tool","default_branch":"main","private":false,"visibility":"public"}`,
		"/repos/up/tool/git/matching-refs/heads/": `2|[{"ref":"refs/heads/main","object":{"type":"commit","sha":"a"}}]`, "/repos/up/tool/git/matching-refs/heads/#2": `[{"ref":"refs/heads/releases/v1","object":{"type":"commit","sha":"b"}}]`,
		"/repos/up/tool/git/matching-refs/tags/v1.2.": `[{"ref":"refs/tags/v1.2.3","object":{"type":"commit","sha":"c"}}]`,
		"/repos/up/tool/releases":                     `[{"tag_name":"v1.0.0"},{"tag_name":"v1.0.1"}]`, "/repos/up/tool/releases/tags/v1.0.0": `{"tag_name":"v1.0.0"}`,
		"/advisories": `2|[{"ghsa_id":"GHSA-1","vulnerabilities":[{"package":{"ecosystem":"actions","name":"up/tool"},"vulnerable_version_range":"< 2"}]}]`, "/advisories#2": `[{"ghsa_id":"GHSA-2","withdrawn_at":"2026-01-01T00:00:00Z"}]`,
	}).Upstream(repository)
	if found, err := upstream.Repository(t.Context(), "up/tool"); err != nil || found != (github.Repository{ID: 7, FullName: "new/tool", DefaultBranch: "main", Public: true}) {
		t.Errorf("repository = %+v, %v", found, err)
	}
	if found, err := upstream.Branches(t.Context(), "up/tool", ""); err != nil || len(found) != 2 || found[1] != (github.Branch{Name: "releases/v1", Head: "b"}) {
		t.Errorf("branches = %+v, %v", found, err)
	}
	if found, err := upstream.Tags(t.Context(), "up/tool", "v1.2."); err != nil || len(found) != 1 || found[0] != (github.Tag{Name: "v1.2.3", Object: "c"}) {
		t.Errorf("tags = %+v, %v", found, err)
	}
	if found, err := upstream.Releases(t.Context(), "up/tool"); err != nil || len(found) != 2 {
		t.Errorf("releases = %+v, %v", found, err)
	}
	if found, err := upstream.Release(t.Context(), "up/tool", "v1.0.0"); err != nil || found.Tag != "v1.0.0" {
		t.Errorf("release = %+v, %v", found, err)
	}
	found, err := upstream.Advisories(t.Context(), "actions", "reviewed")
	if err != nil || len(found) != 2 || found[0].Vulnerabilities[0].Range != "< 2" || found[1].WithdrawnAt == nil {
		t.Errorf("advisories = %+v, %v", found, err)
	}
}

func TestUpstreamListsThatFail(t *testing.T) {
	t.Parallel()

	upstream := newClient(t, routes{}).Upstream(repository)
	_, repositoryErr := upstream.Repository(t.Context(), "up/tool")
	_, branchesErr := upstream.Branches(t.Context(), "up/tool", "")
	_, releasesErr := upstream.Releases(t.Context(), "up/tool")
	_, advisoriesErr := upstream.Advisories(t.Context(), "actions", "reviewed")
	for name, err := range map[string]error{"repository": repositoryErr, "branches": branchesErr, "releases": releasesErr, "advisories": advisoriesErr} {
		if !errors.Is(err, github.ErrNotFound) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestAdvisoriesAreAskedForByEcosystem keeps the lookup on the global database.
func TestAdvisoriesAreAskedForByEcosystem(t *testing.T) {
	t.Parallel()

	client := newClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		query := request.URL.Query()
		if request.URL.Path != "/advisories" || query.Get("type") != "malware" || query.Has("affects") != (query.Get("ecosystem") == "go") || query.Has("affects") && query.Get("affects") != "example.org/tool/v3" {
			t.Errorf("asked for %s", request.URL)
		}
		_, _ = writer.Write([]byte("[]"))
	}))
	if _, err := client.Upstream(repository).Advisories(t.Context(), "actions", "malware"); err != nil {
		t.Error(err)
	}
	if _, err := client.Upstream(repository).AdvisoriesAbout(t.Context(), "go", "malware", "example.org/tool/v3"); err != nil {
		t.Error(err)
	}
}

// TestRepositoryAdvisories asks for what a repository published about itself,
// over more than one page. A refused request is an error and never an empty list.
func TestRepositoryAdvisories(t *testing.T) {
	t.Parallel()

	client := newClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		query := request.URL.Query()
		if request.URL.Path != "/repos/up/tool/security-advisories" || query.Get("state") != "published" && !query.Has("page") {
			t.Errorf("asked for %s", request.URL)
		}
		routes{
			"/repos/up/tool/security-advisories":   `2|[{"ghsa_id":"GHSA-1","cve_id":"CVE-1","html_url":"https://github.com/up/tool/security/advisories/GHSA-1","severity":"high","state":"published","vulnerabilities":[{"package":{"ecosystem":"go","name":"up/tool"},"vulnerable_version_range":"<= 1.2.3","patched_versions":"1.2.4"}]}]`,
			"/repos/up/tool/security-advisories#2": `[{"ghsa_id":"GHSA-2","withdrawn_at":"2026-01-01T00:00:00Z"}]`,
		}.ServeHTTP(writer, request)
	}))
	found, err := client.Upstream(repository).RepositoryAdvisories(t.Context(), "up/tool")
	if err != nil || len(found) != 2 || found[0].ID != "GHSA-1" || found[0].CVE != "CVE-1" || found[0].Severity != "high" || found[0].Vulnerabilities[0].Range != "<= 1.2.3" || found[1].WithdrawnAt == nil {
		t.Errorf("advisories = %+v, %v", found, err)
	}
	none, err := newClient(t, routes{"/repos/up/tool/security-advisories": `[]`}).Upstream(repository).RepositoryAdvisories(t.Context(), "up/tool")
	if err != nil || none == nil || len(none) != 0 {
		t.Errorf("a repository without advisories: %+v, %v", none, err)
	}
	if refused, err := newClient(t, routes{}).Upstream(repository).RepositoryAdvisories(t.Context(), "up/tool"); !errors.Is(err, github.ErrNotFound) || refused != nil {
		t.Errorf("a refused request: %+v, %v", refused, err)
	}
}
