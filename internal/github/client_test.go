package github_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
)

const (
	repository = "acme/shop"
	head       = "1111111111111111111111111111111111111111"
	base       = "2222222222222222222222222222222222222222"
	botID      = 4242
	webFlow    = 19864447
)

var now = time.Date(2026, 5, 20, 12, 0, 0, 0, time.UTC)

type staticToken string

func (s staticToken) Token(context.Context, string) (string, error) { return string(s), nil }

func newClient(t *testing.T, handler http.Handler) *github.Client {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	client, err := github.New(github.Options{APIURL: server.URL + "/", Credentials: staticToken("secret"), Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

type routes map[string]string

func (r routes) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if request.Header.Get("Authorization") != "Bearer secret" {
		writer.WriteHeader(http.StatusUnauthorized)
		return
	}
	key := request.URL.EscapedPath()
	if page := request.URL.Query().Get("page"); page != "" {
		key += "#" + page
	}
	body, found := r[key]
	if !found {
		writer.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(writer, `{"message":"Not Found"}`)
		return
	}
	if next, rest, paged := strings.Cut(body, "|"); paged {
		writer.Header().Set("Link", fmt.Sprintf(`<http://%s%s?page=%s>; rel="next", <http://%s/last>; rel="last"`, request.Host, request.URL.EscapedPath(), next, request.Host))
		body = rest
	}
	_, _ = io.WriteString(writer, body)
}

func TestNewRefusesBadURLs(t *testing.T) {
	t.Parallel()

	for _, address := range []string{"", "https:///path", "api.example", "ftp://api.example", "https://api.example/?a=b", "://"} {
		if _, err := github.New(github.Options{APIURL: address}); err == nil {
			t.Errorf("%q was accepted", address)
		}
	}
}

func TestOnlyThePublicAPIIsGitHubItself(t *testing.T) {
	t.Parallel()

	for address, want := range map[string]bool{
		"https://api.github.com": true, "https://api.github.com/": true, "https://API.GitHub.com": true,
		"http://api.github.com": false, "https://api.github.com/api/v3": false, "https://api.github.com:8443": false, "https://github.com": false,
		"https://github.example/api/v3": false, "https://api.github.com.example": false, "https://proxy.example/api.github.com": false,
	} {
		client, err := github.New(github.Options{APIURL: address})
		if err != nil {
			t.Fatal(err)
		}
		if got := client.IsGitHubCom(); got != want {
			t.Errorf("%s: is github.com = %t, want %t", address, got, want)
		}
	}
}

func TestValidRepository(t *testing.T) {
	t.Parallel()

	for name, want := range map[string]bool{"acme/shop": true, "acme/shop.js": true, "acme": false, "acme/a/b": false, "../shop": false, "acme/..": false, "acme/.": false, "acme/a b": false} {
		if got := github.ValidRepository(name); got != want {
			t.Errorf("%q: got %t", name, got)
		}
	}
}

func TestOpenPullRequestsReadsEveryPage(t *testing.T) {
	t.Parallel()

	client := newClient(t, routes{
		"/repos/acme/shop/pulls":   `2|[{"number":1,"state":"open","user":{"id":4242,"login":"bot"}}]`,
		"/repos/acme/shop/pulls#2": `[{"number":2,"state":"open","user":{"id":7,"login":"person"}}]`,
	})
	pulls, err := client.OpenPullRequests(t.Context(), repository)
	if err != nil || len(pulls) != 2 || pulls[0].Author.ID != botID || pulls[1].Number != 2 {
		t.Errorf("pulls = %+v, %v", pulls, err)
	}
}

func TestPagination(t *testing.T) {
	t.Parallel()

	t.Run("a page on another host is refused", func(t *testing.T) {
		t.Parallel()

		client := newClient(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
			writer.Header().Set("Link", `<https://elsewhere.example/pulls>; rel="next"`)
			_, _ = io.WriteString(writer, "[]")
		}))
		if _, err := client.OpenPullRequests(t.Context(), repository); !errors.Is(err, github.ErrIncomplete) {
			t.Errorf("error = %v, want ErrIncomplete", err)
		}
	})
	t.Run("an endless list is refused", func(t *testing.T) {
		t.Parallel()

		client := newClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			writer.Header().Set("Link", fmt.Sprintf(`<http://%s/more>; rel="next"`, request.Host))
			_, _ = io.WriteString(writer, "[]")
		}))
		if _, err := client.OpenPullRequests(t.Context(), repository); !errors.Is(err, github.ErrIncomplete) {
			t.Errorf("error = %v, want ErrIncomplete", err)
		}
	})
	t.Run("malformed JSON is refused", func(t *testing.T) {
		t.Parallel()

		client := newClient(t, routes{"/repos/acme/shop/pulls": "<html>"})
		if _, err := client.OpenPullRequests(t.Context(), repository); !errors.Is(err, github.ErrIncomplete) {
			t.Errorf("error = %v, want ErrIncomplete", err)
		}
	})
}

func pullJSON(baseRepository string) string {
	return `{"number":7,"title":"Update web","body":"why","html_url":"https://github.example/7","state":"open","mergeable":true,"commits":1,"changed_files":2,
		"user":{"id":4242,"login":"bot"},"head":{"ref":"bot/web","sha":"` + head + `","repo":{"full_name":"acme/shop"}},
		"base":{"ref":"main","sha":"` + base + `","repo":{"full_name":"` + baseRepository + `","default_branch":"main"}}}`
}

func TestPullRequest(t *testing.T) {
	t.Parallel()

	client := newClient(t, routes{
		"/repos/acme/shop/pulls/7": pullJSON("Acme/Shop"), "/repos/acme/shop/pulls/8": pullJSON("acme/shop"), "/repos/acme/moved/pulls/7": pullJSON("acme/shop"),
		"/repos/acme/headless/pulls/7": strings.Replace(pullJSON("acme/headless"), head, "", 1), "/repos/acme/baseless/pulls/7": strings.Replace(pullJSON("acme/baseless"), base, "", 1),
	})
	for _, name := range []string{"acme/headless", "acme/baseless"} {
		if _, err := client.PullRequest(t.Context(), name, 7); !errors.Is(err, github.ErrIncomplete) {
			t.Errorf("%s: %v", name, err)
		}
	}
	pull, err := client.PullRequest(t.Context(), repository, 7)
	if err != nil {
		t.Fatal(err)
	}
	if !pull.Open || pull.Mergeable == nil || !*pull.Mergeable || pull.HeadSHA != head || pull.BaseSHA != base || pull.DefaultBranch != "main" || pull.ChangedFiles != 2 || pull.Description != "why" {
		t.Errorf("pull = %+v", pull)
	}
	if _, err := client.PullRequest(t.Context(), repository, 8); !errors.Is(err, github.ErrIncomplete) {
		t.Errorf("an answer about another number: %v", err)
	}
	if _, err := client.PullRequest(t.Context(), "acme/moved", 7); !errors.Is(err, github.ErrIncomplete) {
		t.Errorf("an answer about another repository: %v", err)
	}
	if _, err := client.PullRequest(t.Context(), repository, 9); !errors.Is(err, github.ErrNotFound) {
		t.Errorf("a missing pull request: %v", err)
	}
}

func commitJSON(sha string, author, committer int64, verified bool, reason string) string {
	account := func(id int64) string {
		if id == 0 {
			return "null"
		}
		return fmt.Sprintf(`{"id":%d}`, id)
	}
	return fmt.Sprintf(`{"sha":"%s","author":%s,"committer":%s,"commit":{"author":{"email":"4242+bot@users.noreply.github.com"},"verification":{"verified":%t,"reason":"%s"}}}`,
		sha, account(author), account(committer), verified, reason)
}

func compareWith(t *testing.T, bodies ...string) (github.Comparison, error) {
	t.Helper()
	path := "/repos/acme/shop/compare/" + base + "..." + head
	answers := routes{path: bodies[0]}
	for index, body := range bodies[1:] {
		answers[path+"#"+strconv.Itoa(index+2)] = body
	}
	return newClient(t, answers).Compare(t.Context(), repository, base, head)
}

func TestCompareEstablishesWhoMadeEachCommit(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name              string
		author, committer int64
		verified          bool
		reason            string
		want              facts.Commit
	}{
		{"signed by GitHub for the bot", botID, webFlow, true, "valid", facts.Commit{Verified: true, Origin: facts.OriginForge, Author: botID}},
		{"signed with the bot's own key", botID, botID, true, "valid", facts.Commit{Verified: true, Origin: facts.OriginAccount, Author: botID}},
		{"forged author on an unsigned commit", botID, botID, false, "unsigned", facts.Commit{Origin: facts.OriginNone, Author: botID}},
		{"forged author on a stranger's signed commit", botID, 777, true, "valid", facts.Commit{Verified: true, Origin: facts.OriginNone, Author: botID}},
		{"verified without a valid reason", botID, webFlow, true, "unknown_key", facts.Commit{Origin: facts.OriginNone, Author: botID}},
		{"valid reason without being verified", botID, webFlow, false, "valid", facts.Commit{Origin: facts.OriginNone, Author: botID}},
		{"signed by GitHub for a person", 777, webFlow, true, "valid", facts.Commit{Verified: true, Origin: facts.OriginForge, Author: 777}},
		{"no accounts", 0, 0, true, "valid", facts.Commit{Verified: true, Origin: facts.OriginNone}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			comparison, err := compareWith(t, `{"merge_base_commit":{"sha":"fork"},"total_commits":1,"commits":[`+commitJSON(head, test.author, test.committer, test.verified, test.reason)+`],"files":[{"filename":"a","sha":"blob","status":"modified","additions":1,"patch":"@@"}]}`)
			if err != nil {
				t.Fatal(err)
			}
			test.want.SHA = head
			if comparison.Commits[0] != test.want {
				t.Errorf("commit = %+v, want %+v", comparison.Commits[0], test.want)
			}
			if len(comparison.Files) != 1 || comparison.Files[0].Patch != "@@" || comparison.Files[0].SHA != "blob" {
				t.Errorf("files = %+v", comparison.Files)
			}
		})
	}
}

func TestCompareRefusesPartialAnswers(t *testing.T) {
	t.Parallel()

	first, last := commitJSON("older", botID, webFlow, true, "valid"), commitJSON(head, botID, webFlow, true, "valid")
	file := `{"filename":"a","status":"modified"}`
	if comparison, err := compareWith(t, `2|{"merge_base_commit":{"sha":"fork"},"total_commits":2,"commits":[`+first+`],"files":[`+file+`]}`, `{"merge_base_commit":{"sha":"fork"},"total_commits":2,"commits":[`+last+`],"files":[`+file+`]}`); err != nil || len(comparison.Commits) != 2 || len(comparison.Files) != 1 {
		t.Errorf("two pages: %+v, %v", comparison, err)
	}
	for name, body := range map[string]string{
		"commits missing":                       `{"merge_base_commit":{"sha":"fork"},"total_commits":2,"commits":[` + last + `]}`,
		"no commits":                            `{"merge_base_commit":{"sha":"fork"},"total_commits":0,"commits":[]}`,
		"no merge base":                         strings.Replace(`{"merge_base_commit":{"sha":"fork"},"total_commits":1,"commits":[`+last+`]}`, "fork", "", 1),
		"head is not the last one":              `{"merge_base_commit":{"sha":"fork"},"total_commits":1,"commits":[` + first + `]}`,
		"as many files as GitHub lists at most": `{"merge_base_commit":{"sha":"fork"},"total_commits":1,"commits":[` + last + `],"files":[` + strings.TrimSuffix(strings.Repeat(file+",", 300), ",") + `]}`,
	} {
		if _, err := compareWith(t, body); !errors.Is(err, github.ErrIncomplete) {
			t.Errorf("%s: error = %v, want ErrIncomplete", name, err)
		}
	}
	if _, err := newClient(t, routes{}).Compare(t.Context(), repository, base, head); !errors.Is(err, github.ErrNotFound) {
		t.Errorf("missing: %v", err)
	}
}

func TestPushes(t *testing.T) {
	t.Parallel()

	const path = "/repos/acme/shop/activity"
	push := `{"activity_type":"push","after":"` + head + `","timestamp":"2026-05-01T00:00:00Z","actor":{"id":777,"login":"person"}}`
	created := `{"activity_type":"branch_creation","after":"` + base + `","timestamp":"2026-04-01T00:00:00Z","actor":null}`
	earlier := `{"activity_type":"push","after":"old","actor":{"id":1,"login":"earlier"}}`

	pushes, err := newClient(t, routes{path: "2|[" + push + "]", path + "#2": "3|[" + created + "," + earlier + "]"}).Pushes(t.Context(), repository, "bot/web")
	if err != nil || len(pushes) != 2 || pushes[0].Actor.ID != 777 || pushes[0].After != head || pushes[1].Actor.ID != 0 {
		t.Errorf("pushes = %+v, %v; want the two since the branch was last created", pushes, err)
	}
	if _, err := newClient(t, routes{path: "[" + push + "]"}).Pushes(t.Context(), repository, "bot/web"); !errors.Is(err, github.ErrIncomplete) {
		t.Errorf("history without the branch's creation: %v", err)
	}
	if _, err := newClient(t, routes{}).Pushes(t.Context(), repository, "bot/web"); !errors.Is(err, github.ErrNotFound) {
		t.Errorf("missing: %v", err)
	}
}

func checkRoutes() routes {
	prefix := "/repos/acme/shop/commits/" + head
	return routes{
		prefix + "/check-runs":          `2|{"total_count":6,"check_runs":[{"name":"test","status":"completed","conclusion":"success","app":{"id":15368}},{"name":"old","status":"completed","conclusion":"cancelled"},{"name":"run","status":"in_progress"}]}`,
		prefix + "/check-runs#2":        `{"total_count":6,"check_runs":[{"name":"skip","status":"completed","conclusion":"skipped"},{"name":"info","status":"completed","conclusion":"neutral"},{"name":"odd","status":"completed","conclusion":"stale"}]}`,
		prefix + "/status":              `{"total_count":4,"statuses":[{"id":8,"context":"s1","state":"success"},{"id":9,"context":"s2","state":"pending"},{"context":"s3","state":"error"},{"context":"s4","state":"failure"}]}`,
		prefix + "/statuses":            `[{"id":9,"context":"s2","state":"pending","creator":{"id":29139614,"login":"renovate[bot]","type":"Bot"}}]`,
		"/repos/acme/shop/actions/runs": `{"total_count":2,"workflow_runs":[{"name":"images","status":"completed","conclusion":"action_required"},{"name":"late","status":"queued"}]}`,
	}
}

func TestChecks(t *testing.T) {
	t.Parallel()

	checks, err := newClient(t, checkRoutes()).Checks(t.Context(), repository, head)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]facts.CheckState{
		"test": facts.CheckPassed, "old": facts.CheckFailed, "run": facts.CheckPending, "skip": facts.CheckSkipped, "info": facts.CheckSkipped, "odd": facts.CheckFailed,
		"s1": facts.CheckPassed, "s2": facts.CheckPending, "s3": facts.CheckFailed, "s4": facts.CheckFailed,
		"workflow: images": facts.CheckFailed, "workflow: late": facts.CheckPending,
	}
	if len(checks) != len(want) || checks[0].AppID != 15368 {
		t.Errorf("checks = %+v", checks)
	}
	for _, check := range checks {
		if check.State != want[check.Name] {
			t.Errorf("%s = %s, want %s", check.Name, check.State, want[check.Name])
		}
	}
}

func TestOnlyAFailedCheckIsExplained(t *testing.T) {
	t.Parallel()

	const (
		prefix   = "/repos/acme/shop/commits/" + head
		app      = `"app":{"id":2740,"slug":"renovate"}`
		statuses = prefix + "/statuses"
	)
	long := strings.Repeat("x", 400)
	answers := func() routes {
		return routes{
			prefix + "/check-runs": `{"total_count":5,"check_runs":[
				{"name":"both","status":"completed","conclusion":"failure",` + app + `,"output":{"title":"Lock file","summary":"go.sum\n\nwas not updated"}},
				{"name":"nothing","status":"completed","conclusion":"failure",` + app + `,"output":{"title":null,"summary":null}},
				{"name":"long","status":"completed","conclusion":"failure","output":{"title":" ","summary":"` + long + `"}},
				{"name":"passed","status":"completed","conclusion":"success",` + app + `,"output":{"title":"Fine","summary":"All good"}},
				{"name":"running","status":"in_progress",` + app + `,"output":{"title":"Soon","summary":null}}]}`,
			prefix + "/status": `{"total_count":3,"statuses":[
				{"id":7,"context":"artifacts","state":"failure","description":"Artifact file update failure"},
				{"id":8,"context":"quiet","state":"error","description":null},
				{"id":9,"context":"good","state":"success","description":"Up to date"}]}`,
			statuses:                        `[{"id":7,"creator":{"id":29139614}},{"id":8,"creator":{"id":29139614}},{"id":9,"creator":{"id":29139614}}]`,
			"/repos/acme/shop/actions/runs": `{"total_count":0,"workflow_runs":[]}`,
		}
	}
	want := []facts.Check{
		{Name: "both", AppID: 2740, AppSlug: "renovate", State: facts.CheckFailed, Explanation: "Lock file: go.sum was not updated"},
		{Name: "nothing", AppID: 2740, AppSlug: "renovate", State: facts.CheckFailed},
		{Name: "long", State: facts.CheckFailed, Explanation: long[:300] + "…"},
		{Name: "passed", AppID: 2740, State: facts.CheckPassed},
		{Name: "running", AppID: 2740, State: facts.CheckPending},
		{Name: "artifacts", CreatorID: 29139614, State: facts.CheckFailed, Explanation: "Artifact file update failure"},
		{Name: "quiet", State: facts.CheckFailed},
		{Name: "good", State: facts.CheckPassed},
	}
	if checks, err := newClient(t, answers()).Checks(t.Context(), repository, head); err != nil || !slices.Equal(checks, want) {
		t.Errorf("checks = %+v, %v\nwant %+v", checks, err, want)
	}

	unknown := answers()
	delete(unknown, statuses)
	want[5].CreatorID = 0
	if checks, err := newClient(t, unknown).Checks(t.Context(), repository, head); !errors.Is(err, github.ErrUnexplained) || !errors.Is(err, github.ErrNotFound) || !slices.Equal(checks, want) {
		t.Errorf("without the creators: checks = %+v, %v\nwant %+v", checks, err, want)
	}
	unknown[prefix+"/status"] = strings.Replace(unknown[prefix+"/status"], `"state":"success"`, `"state":"pending"`, 1)
	if _, err := newClient(t, unknown).Checks(t.Context(), repository, head); !errors.Is(err, github.ErrNotFound) || errors.Is(err, github.ErrUnexplained) {
		t.Errorf("a pending status without the creators: %v, want only ErrNotFound", err)
	}
}

func TestChecksRefusePartialLists(t *testing.T) {
	t.Parallel()

	for path, body := range checkRoutes() {
		if strings.Contains(path, "#") || strings.HasSuffix(path, "/statuses") {
			continue
		}
		t.Run(path, func(t *testing.T) {
			t.Parallel()

			short := checkRoutes()
			short[path] = strings.Replace(strings.TrimPrefix(body, "2|"), `"total_count":`, `"total_count":9`, 1)
			if _, err := newClient(t, short).Checks(t.Context(), repository, head); !errors.Is(err, github.ErrIncomplete) {
				t.Errorf("error = %v, want ErrIncomplete", err)
			}
			delete(short, path)
			if _, err := newClient(t, short).Checks(t.Context(), repository, head); !errors.Is(err, github.ErrNotFound) {
				t.Errorf("error = %v, want ErrNotFound", err)
			}
		})
	}
}

func TestConditionalRequests(t *testing.T) {
	t.Parallel()

	var full, unchanged atomic.Int32
	client := newClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("If-None-Match") == `"v1"` {
			unchanged.Add(1)
			writer.WriteHeader(http.StatusNotModified)
			return
		}
		full.Add(1)
		writer.Header().Set("ETag", `"v1"`)
		_, _ = io.WriteString(writer, `[{"number":1,"state":"open"}]`)
	}))
	for range 3 {
		if pulls, err := client.OpenPullRequests(t.Context(), repository); err != nil || len(pulls) != 1 {
			t.Fatalf("pulls = %v, %v", pulls, err)
		}
	}
	if full.Load() != 1 || unchanged.Load() != 2 {
		t.Errorf("%d full and %d conditional answers, want 1 and 2", full.Load(), unchanged.Load())
	}
}

func TestRequestsWithoutAnythingToCompare(t *testing.T) {
	t.Parallel()

	requests := 0
	client := newClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests++
		if _, conditional := request.Header["If-None-Match"]; conditional || strings.HasSuffix(request.RequestURI, "?") {
			writer.WriteHeader(http.StatusTeapot)
			return
		}
		if requests == 3 {
			writer.WriteHeader(http.StatusNotModified)
			return
		}
		_, _ = io.WriteString(writer, pullJSON("acme/shop"))
	}))
	for range 2 {
		if _, err := client.PullRequest(t.Context(), repository, 7); err != nil {
			t.Error(err)
		}
	}
	if _, err := client.PullRequest(t.Context(), repository, 7); !errors.Is(err, github.ErrIncomplete) {
		t.Errorf("not modified without an earlier answer: %v", err)
	}
}

func TestBrokenAnswers(t *testing.T) {
	t.Parallel()

	const tooLarge = 32<<20 + 1
	for name, test := range map[string]struct {
		answer http.HandlerFunc
		want   string
	}{
		"too large": {func(writer http.ResponseWriter, _ *http.Request) { _, _ = writer.Write(make([]byte, tooLarge)) }, "too large"},
		"cut short": {func(writer http.ResponseWriter, _ *http.Request) {
			writer.Header().Set("Content-Length", "100")
			_, _ = io.WriteString(writer, "[]")
		}, "unexpected EOF"},
		"error without a message": {func(writer http.ResponseWriter, _ *http.Request) {
			writer.Header().Set("Retry-After", "5")
			writer.WriteHeader(http.StatusInternalServerError)
		}, "500: no message"},
	} {
		_, err := newClient(t, test.answer).OpenPullRequests(t.Context(), repository)
		var limited *github.RateLimitError
		if err == nil || !strings.Contains(err.Error(), test.want) || errors.As(err, &limited) {
			t.Errorf("%s: error = %v", name, err)
		}
	}
}

func TestRemainingIsKept(t *testing.T) {
	t.Parallel()

	remaining := []string{"10", "", "9"}
	client := newClient(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("X-RateLimit-Remaining", remaining[0])
		remaining = remaining[1:]
		_, _ = io.WriteString(writer, "[]")
	}))
	for _, want := range []int{10, 10, 9} {
		if _, err := client.OpenPullRequests(t.Context(), repository); err != nil || client.Remaining() != want {
			t.Errorf("remaining = %d, %v, want %d", client.Remaining(), err, want)
		}
	}
}

type recordingTransport struct{ used bool }

func (r *recordingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	r.used = true
	return nil, errors.New("offline")
}

func TestOwnHTTPClientIsUsed(t *testing.T) {
	t.Parallel()

	transport := &recordingTransport{}
	client, err := github.New(github.Options{APIURL: "https://api.example", Credentials: staticToken("secret"), HTTPClient: &http.Client{Transport: transport}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.OpenPullRequests(t.Context(), repository); err == nil || !transport.used {
		t.Errorf("error = %v, used = %t", err, transport.used)
	}
}

func TestAsManyChecksAsGitHubListsAtMost(t *testing.T) {
	t.Parallel()

	answers := checkRoutes()
	answers["/repos/acme/shop/commits/"+head+"/status"] = `{"total_count":1000,"statuses":[` + strings.TrimSuffix(strings.Repeat(`{"context":"a","state":"success"},`, 1000), ",") + `]}`
	if _, err := newClient(t, answers).Checks(t.Context(), repository, head); !errors.Is(err, github.ErrIncomplete) {
		t.Errorf("error = %v, want ErrIncomplete", err)
	}
}

func TestRateLimits(t *testing.T) {
	t.Parallel()

	reset := now.Add(20 * time.Minute)
	tests := []struct {
		name   string
		status int
		header map[string]string
		body   string
		until  time.Time
	}{
		{"primary limit", http.StatusForbidden, map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": strconv.FormatInt(reset.Unix(), 10)}, "{}", reset},
		{"secondary limit with a wait", http.StatusForbidden, map[string]string{"Retry-After": "90"}, "{}", now.Add(90 * time.Second)},
		{"secondary limit by message", http.StatusForbidden, nil, `{"message":"You have exceeded a secondary rate limit"}`, now.Add(time.Minute)},
		{"too many requests", http.StatusTooManyRequests, nil, "busy", now.Add(time.Minute)},
		{"unusable wait", http.StatusForbidden, map[string]string{"Retry-After": "soon"}, "{}", now.Add(time.Minute)},
		{"wait until a date", http.StatusTooManyRequests, map[string]string{"Retry-After": now.Add(10 * time.Minute).Format(http.TimeFormat)}, "{}", now.Add(10 * time.Minute)},
		{"wait until a date in the past", http.StatusTooManyRequests, map[string]string{"Retry-After": now.Add(-time.Minute).Format(http.TimeFormat)}, "{}", now.Add(time.Minute)},
		{"wait of a day", http.StatusTooManyRequests, map[string]string{"Retry-After": "86400"}, "{}", now.Add(time.Hour)},
		{"wait until a far date", http.StatusTooManyRequests, map[string]string{"Retry-After": now.AddDate(500, 0, 0).Format(http.TimeFormat)}, "{}", now.Add(time.Hour)},
		{"wait that is no number of seconds", http.StatusTooManyRequests, map[string]string{"Retry-After": strings.Repeat("9", 30)}, "{}", now.Add(time.Hour)},
		{"no wait", http.StatusForbidden, map[string]string{"Retry-After": "-5"}, "{}", now.Add(time.Minute)},
		{"reset of a limit that is not used up", http.StatusTooManyRequests, map[string]string{"X-RateLimit-Remaining": "5", "X-RateLimit-Reset": strconv.FormatInt(reset.Unix(), 10)}, "{}", now.Add(time.Minute)},
		{"reset in the past", http.StatusForbidden, map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1"}, "{}", now.Add(time.Minute)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			var requests atomic.Int32
			client := newClient(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
				requests.Add(1)
				for name, value := range test.header {
					writer.Header().Set(name, value)
				}
				writer.WriteHeader(test.status)
				_, _ = io.WriteString(writer, test.body)
			}))
			for range 2 {
				_, err := client.OpenPullRequests(t.Context(), repository)
				var limited *github.RateLimitError
				if !errors.As(err, &limited) || !limited.Until.Equal(test.until) {
					t.Fatalf("error = %v, want a wait until %v", err, test.until)
				}
				if !strings.Contains(limited.Error(), "rate limit") {
					t.Errorf("message = %q", limited.Error())
				}
			}
			if requests.Load() != 1 {
				t.Errorf("%d requests were sent, want none after the limit", requests.Load())
			}
		})
	}
}

func TestLastAllowedRequestStillCounts(t *testing.T) {
	t.Parallel()

	client := newClient(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("X-RateLimit-Remaining", "0")
		_, _ = io.WriteString(writer, "[]")
	}))
	if client.Remaining() != -1 {
		t.Errorf("remaining = %d before any request", client.Remaining())
	}
	if _, err := client.OpenPullRequests(t.Context(), repository); err != nil {
		t.Fatal(err)
	}
	var limited *github.RateLimitError
	if _, err := client.OpenPullRequests(t.Context(), repository); !errors.As(err, &limited) || client.Remaining() != 0 {
		t.Errorf("error = %v, remaining = %d", err, client.Remaining())
	}
}

func TestOtherFailures(t *testing.T) {
	t.Parallel()

	client := newClient(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(writer, `{"message":"Resource not accessible by integration"}`)
	}))
	_, err := client.OpenPullRequests(t.Context(), repository)
	var failure *github.StatusError
	if !errors.As(err, &failure) || failure.Status != http.StatusForbidden || !strings.Contains(failure.Error(), "not accessible") {
		t.Errorf("error = %v", err)
	}
	unreachable, err := github.New(github.Options{APIURL: "http://127.0.0.1:1", Credentials: staticToken("secret")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unreachable.OpenPullRequests(t.Context(), repository); err == nil {
		t.Error("no error from an unreachable server")
	}
}

func TestComments(t *testing.T) {
	t.Parallel()

	client := newClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		var sent struct {
			Body string `json:"body"`
		}
		if err := json.NewDecoder(request.Body).Decode(&sent); err != nil || sent.Body != "hello" {
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		switch request.Method + " " + request.URL.Path {
		case "POST /repos/acme/shop/issues/7/comments":
			writer.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(writer, `{"id":99}`)
		case "POST /repos/acme/shop/issues/8/comments":
			_, _ = io.WriteString(writer, `{}`)
		case "PATCH /repos/acme/shop/issues/comments/99":
			_, _ = io.WriteString(writer, `{"id":99}`)
		default:
			writer.WriteHeader(http.StatusGone)
		}
	}))
	if id, err := client.CreateComment(t.Context(), repository, 7, "hello"); err != nil || id != 99 {
		t.Errorf("create: %d, %v", id, err)
	}
	if _, err := client.CreateComment(t.Context(), repository, 8, "hello"); !errors.Is(err, github.ErrIncomplete) {
		t.Errorf("create without an identifier: %v", err)
	}
	if _, err := client.CreateComment(t.Context(), repository, 9, "hello"); !errors.Is(err, github.ErrNotFound) {
		t.Errorf("create on nothing: %v", err)
	}
	if err := client.UpdateComment(t.Context(), repository, 99, "hello"); err != nil {
		t.Errorf("update: %v", err)
	}
	if err := client.UpdateComment(t.Context(), repository, 100, "hello"); !errors.Is(err, github.ErrNotFound) {
		t.Errorf("update a deleted comment: %v", err)
	}
}

func TestRelease(t *testing.T) {
	t.Parallel()

	client := newClient(t, routes{"/repos/up/tool/releases/tags/a%2Fv1.0.0": `{"tag_name":"a/v1.0.0","published_at":"2026-04-01T00:00:00Z","prerelease":true,"assets":[{"name":"tool","size":7,"digest":"sha256:aa","url":"https://api.github.com/assets/1","browser_download_url":"https://github.com/tool"}]}`})
	release, err := client.Release(t.Context(), repository, "up/tool", "a/v1.0.0")
	if err != nil || !release.Prerelease || release.PublishedAt == nil {
		t.Errorf("release = %+v, %v", release, err)
	}
	if want := []github.Asset{{Name: "tool", Size: 7, Digest: "sha256:aa", APIURL: "https://api.github.com/assets/1", URL: "https://github.com/tool"}}; !slices.Equal(release.Assets, want) {
		t.Errorf("assets = %+v", release.Assets)
	}
	if _, err := client.Release(t.Context(), repository, "up/tool", "none"); !errors.Is(err, github.ErrNotFound) {
		t.Errorf("a missing release: %v", err)
	}
}

func TestTree(t *testing.T) {
	t.Parallel()

	const path = "/repos/acme/shop/git/trees/" + head
	entries, err := newClient(t, routes{path: `{"tree":[{"path":"deploy","mode":"040000","type":"tree","sha":"t"},{"path":"deploy/web.yaml","mode":"100644","type":"blob","sha":"b","size":3},{"path":"link","mode":"120000","type":"blob","sha":"l"},{"path":"run","mode":"100755","type":"blob","sha":"r"},{"path":"module","mode":"160000","type":"commit","sha":"m"}]}`}).Tree(t.Context(), repository, head)
	if err != nil || len(entries) != 4 {
		t.Fatalf("entries = %+v, %v", entries, err)
	}
	for index, want := range []bool{true, false, true, false} {
		if entries[index].Regular() != want {
			t.Errorf("%+v: regular = %t", entries[index], !want)
		}
	}
	for name, body := range map[string]string{"cut short": `{"truncated":true,"tree":[{"path":"a","mode":"100644","type":"blob","sha":"b"}]}`, "empty": `{"tree":[]}`} {
		if _, err := newClient(t, routes{path: body}).Tree(t.Context(), repository, head); !errors.Is(err, github.ErrIncomplete) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := newClient(t, routes{}).Tree(t.Context(), repository, head); !errors.Is(err, github.ErrNotFound) {
		t.Errorf("missing: %v", err)
	}
}

func TestBlob(t *testing.T) {
	t.Parallel()

	client := newClient(t, routes{
		"/repos/acme/shop/git/blobs/good": `{"encoding":"base64","content":"Y29u\ndGVudA==\n"}`, "/repos/acme/shop/git/blobs/other": `{"encoding":"utf-8","content":"Y29udGVudA=="}`,
		"/repos/acme/shop/git/blobs/broken": `{"encoding":"base64","content":"%"}`,
	})
	if got, err := client.Blob(t.Context(), repository, "good"); err != nil || string(got) != "content" {
		t.Errorf("content = %q, %v", got, err)
	}
	for _, sha := range []string{"other", "broken"} {
		if _, err := client.Blob(t.Context(), repository, sha); !errors.Is(err, github.ErrIncomplete) {
			t.Errorf("%s: %v", sha, err)
		}
	}
	if _, err := client.Blob(t.Context(), repository, "none"); !errors.Is(err, github.ErrNotFound) {
		t.Errorf("missing: %v", err)
	}
}

func TestCompareSeesMergesOnTheBranch(t *testing.T) {
	t.Parallel()

	for parents, want := range map[string]bool{`[{"sha":"a"}]`: true, `[{"sha":"a"},{"sha":"b"}]`: false, `[]`: false} {
		body := fmt.Sprintf(`{"total_commits":2,"merge_base_commit":{"sha":"m"},"commits":[{"sha":"x","parents":%s},{"sha":%q,"parents":[{"sha":"x"}]}],"files":[]}`, parents, head)
		comparison, err := compareWith(t, body)
		if err != nil || comparison.Linear != want {
			t.Errorf("%s: linear = %t, %v", parents, comparison.Linear, err)
		}
	}
}

func TestPendingStatusesCarryTheAccountThatSetThem(t *testing.T) {
	t.Parallel()

	prefix := "/repos/acme/shop/commits/" + head
	var requested atomic.Int32
	answers := routes{
		prefix + "/check-runs":          `{"total_count":0,"check_runs":[]}`,
		"/repos/acme/shop/actions/runs": `{"total_count":0,"workflow_runs":[]}`,
		prefix + "/status": `{"total_count":6,"statuses":[{"id":30,"context":"a","state":"pending"},{"id":21,"context":"b","state":"pending"},{"id":22,"context":"c","state":"pending"},` +
			`{"id":5,"context":"d","state":"pending"},{"id":23,"context":"e","state":"success"},{"id":40,"context":"f","state":"pending"}]}`,
		prefix + "/statuses": `[` +
			`{"id":41,"context":"f","state":"pending","creator":{"id":888,"login":"newer","type":"User"}},` +
			`{"id":40,"context":"f","state":"pending","creator":{"id":29139614,"login":"renovate[bot]","type":"Bot"}},` +
			`{"id":30,"context":"a","state":"pending","creator":{"id":29139614,"login":"renovate[bot]","type":"Bot"}},` +
			`{"id":10,"context":"a","state":"success","creator":{"id":777,"login":"someone","type":"User"}},` +
			`{"id":21,"context":"b","state":"pending","creator":null},` +
			`{"id":24,"context":"c","state":"success","creator":{"id":29139614,"login":"renovate[bot]","type":"Bot"}},` +
			`{"id":23,"context":"e","state":"success","creator":{"id":5,"login":"x","type":"User"}}]`,
	}
	client := newClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if strings.HasSuffix(request.URL.Path, "/statuses") {
			requested.Add(1)
		}
		answers.ServeHTTP(writer, request)
	}))
	checks, err := client.Checks(t.Context(), repository, head)
	if err != nil {
		t.Fatal(err)
	}
	creators := map[string]int64{}
	for _, check := range checks {
		creators[check.Name] = check.CreatorID
	}
	want := map[string]int64{"a": 29139614, "b": 0, "c": 0, "d": 0, "e": 0, "f": 29139614}
	for name, creator := range want {
		if creators[name] != creator {
			t.Errorf("status %s was set by %d, want %d", name, creators[name], creator)
		}
	}
	if requested.Load() != 1 {
		t.Errorf("the list of statuses was read %d times", requested.Load())
	}
}

func TestTheListOfStatusesIsOnlyReadForPendingOnes(t *testing.T) {
	t.Parallel()

	prefix := "/repos/acme/shop/commits/" + head
	var requested atomic.Int32
	answers := routes{
		prefix + "/check-runs":          `{"total_count":0,"check_runs":[]}`,
		"/repos/acme/shop/actions/runs": `{"total_count":0,"workflow_runs":[]}`,
		prefix + "/status":              `{"total_count":1,"statuses":[{"context":"a","state":"success"}]}`,
	}
	client := newClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if strings.HasSuffix(request.URL.Path, "/statuses") {
			requested.Add(1)
		}
		answers.ServeHTTP(writer, request)
	}))
	if _, err := client.Checks(t.Context(), repository, head); err != nil || requested.Load() != 0 {
		t.Errorf("%v, read %d times", err, requested.Load())
	}
	answers[prefix+"/status"] = `{"total_count":1,"statuses":[{"context":"a","state":"pending"}]}`
	if _, err := client.Checks(t.Context(), repository, head); !errors.Is(err, github.ErrNotFound) {
		t.Errorf("a pending status whose setter cannot be read must not pass silently: %v", err)
	}
}
