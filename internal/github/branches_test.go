package github_test

import (
	"cmp"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/sharpintelligence/peephole/internal/github"
)

const fixBranch = "agent/peephole/pins-47"

type recordedWrite struct {
	Method, Path string
	Payload      map[string]any
}

type fakeGit struct {
	mutex  sync.Mutex
	writes []recordedWrite
	branch bool

	description string
	retired     string
}

func (g *fakeGit) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	g.mutex.Lock()
	defer g.mutex.Unlock()
	if request.Method != http.MethodGet {
		var payload map[string]any
		body, _ := io.ReadAll(request.Body)
		_ = json.Unmarshal(body, &payload)
		g.writes = append(g.writes, recordedWrite{request.Method, request.URL.Path, payload})
	}
	route := request.Method + " " + request.URL.Path
	switch route {
	case "GET /repos/acme/shop/git/ref/heads/agent/peephole/pins-47":
		if !g.branch {
			writer.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = io.WriteString(writer, `{"ref":"refs/heads/agent/peephole/pins-47","object":{"sha":"fix"}}`)
	case "GET /repos/acme/shop/git/ref/heads/agent/peephole/pins-48":
		_, _ = io.WriteString(writer, `{"ref":"refs/heads/agent/peephole/pins-480","object":{"sha":"other"}}`)
	case "GET /repos/acme/shop/git/commits/fix":
		_, _ = io.WriteString(writer, `{"sha":"fix","tree":{"sha":"fixtree"},"parents":[{"sha":"bothead"}]}`)
	case "GET /repos/acme/shop/git/commits/bothead":
		_, _ = io.WriteString(writer, `{"sha":"bothead","tree":{"sha":"bottree"},"parents":[{"sha":"base"}]}`)
	case "GET /repos/acme/shop/git/commits/treeless":
		_, _ = io.WriteString(writer, `{"sha":"treeless"}`)
	case "POST /repos/acme/shop/git/blobs":
		writer.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(writer, `{"sha":"blob1"}`)
	case "POST /repos/acme/shop/git/trees":
		writer.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(writer, `{"sha":"tree1"}`)
	case "POST /repos/acme/shop/git/commits":
		writer.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(writer, `{"sha":"commit1"}`)
	case "POST /repos/acme/shop/git/refs", "PATCH /repos/acme/shop/git/refs/heads/agent/peephole/pins-47":
		_, _ = io.WriteString(writer, `{"ref":"refs/heads/agent/peephole/pins-47"}`)
	case "GET /repos/acme/shop/pulls":
		if request.URL.Query().Get("head") != "acme:"+fixBranch || request.URL.Query().Get("state") != "all" {
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		described, _ := json.Marshal(g.description)
		_, _ = io.WriteString(writer, `[
			{"number":48,"html_url":"https://x.example/48","state":"open","title":"Fix","body":`+string(described)+`,"head":{"ref":"agent/peephole/pins-47","repo":{"full_name":"acme/shop"}}},
			{"number":46,"html_url":"https://x.example/46","state":"closed","merged_at":"2026-12-19T00:00:00Z","head":{"ref":"agent/peephole/pins-47","repo":{"full_name":"Acme/Shop"}}},
			{"number":45,"state":"open","head":{"ref":"agent/peephole/pins-47","repo":{"full_name":"stranger/shop"}}},
			{"number":44,"state":"open","head":{"ref":"agent/peephole/pins-470","repo":{"full_name":"acme/shop"}}}]`)
	case "POST /repos/acme/shop/pulls":
		writer.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(writer, `{"number":49,"html_url":"https://x.example/49","state":"open"}`)
	case "PATCH /repos/acme/shop/pulls/48":
		_, _ = io.WriteString(writer, cmp.Or(g.retired, `{"number":48,"state":"closed"}`))
	case "POST /repos/acme/numberless/pulls":
		writer.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(writer, `{}`)
	default:
		writer.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(writer, `{"message":"refused"}`)
	}
}

func fixBranches(t *testing.T, git *fakeGit) github.Branches {
	t.Helper()
	branches, err := newClient(t, git).Branches("agent/peephole/")
	if err != nil {
		t.Fatal(err)
	}
	return branches
}

func TestBranchesPushOneCommitOnTopOfTheBots(t *testing.T) {
	t.Parallel()
	for _, replace := range []bool{false, true} {
		git := &fakeGit{}
		files := []github.NewFile{{Path: "Dockerfile", Mode: github.ModeFile, Content: []byte("ARG V=2\n")}}
		commit, err := fixBranches(t, git).Push(t.Context(), "acme/shop", fixBranch, "bothead", files, "Pin the checksums", replace)
		if err != nil || commit != "commit1" {
			t.Fatalf("commit = %s, %v", commit, err)
		}
		if len(git.writes) != 4 {
			t.Fatalf("writes = %+v", git.writes)
		}
		blob, tree, made, ref := git.writes[0], git.writes[1], git.writes[2], git.writes[3]
		if blob.Payload["content"] != base64.StdEncoding.EncodeToString(files[0].Content) || blob.Payload["encoding"] != "base64" {
			t.Errorf("blob = %+v", blob)
		}
		entries, _ := tree.Payload["tree"].([]any)
		entry, _ := entries[0].(map[string]any)
		if tree.Payload["base_tree"] != "bottree" || len(entries) != 1 || entry["path"] != "Dockerfile" || entry["mode"] != github.ModeFile || entry["sha"] != "blob1" || entry["type"] != "blob" {
			t.Errorf("tree = %+v", tree)
		}
		parents, _ := made.Payload["parents"].([]any)
		if made.Payload["tree"] != "tree1" || made.Payload["message"] != "Pin the checksums" || len(parents) != 1 || parents[0] != "bothead" {
			t.Errorf("commit = %+v", made)
		}
		if replace && (ref.Method != http.MethodPatch || ref.Payload["sha"] != "commit1" || ref.Payload["force"] != true) {
			t.Errorf("moved = %+v", ref)
		}
		if !replace && (ref.Path != "/repos/acme/shop/git/refs" || ref.Payload["ref"] != "refs/heads/"+fixBranch || ref.Payload["sha"] != "commit1") {
			t.Errorf("created = %+v", ref)
		}
	}
}

func TestBranchesReadTheirOwnBranchAndPullRequests(t *testing.T) {
	t.Parallel()
	git := &fakeGit{}
	branches := fixBranches(t, git)
	if _, exists, err := branches.Head(t.Context(), "acme/shop", fixBranch); exists || err != nil {
		t.Fatalf("a missing branch: %v, %v", exists, err)
	}
	git.branch = true
	head, exists, err := branches.Head(t.Context(), "acme/shop", fixBranch)
	if err != nil || !exists || head.SHA != "fix" || !slices.Equal(head.Parents, []string{"bothead"}) {
		t.Fatalf("head = %+v, %v, %v", head, exists, err)
	}
	if _, _, err := branches.Head(t.Context(), "acme/shop", "agent/peephole/pins-48"); !errors.Is(err, github.ErrIncomplete) {
		t.Fatalf("a branch of another name: %v", err)
	}
	pulls, err := branches.Pulls(t.Context(), "acme/shop", fixBranch)
	want := []github.ProposedPull{{Number: 48, URL: "https://x.example/48", Title: "Fix", Open: true}, {Number: 46, URL: "https://x.example/46", Merged: true}}
	if err != nil || !slices.Equal(pulls, want) {
		t.Fatalf("pulls = %+v, %v", pulls, err)
	}
	opened, err := branches.Open(t.Context(), "acme/shop", fixBranch, "main", "title", "body")
	if err != nil || opened != (github.ProposedPull{Number: 49, URL: "https://x.example/49", Open: true}) {
		t.Fatalf("opened = %+v, %v", opened, err)
	}
	sent := git.writes[len(git.writes)-1].Payload
	if sent["head"] != fixBranch || sent["base"] != "main" || sent["title"] != "title" || sent["body"] != "body" || sent["maintainer_can_modify"] != false {
		t.Fatalf("sent %+v", sent)
	}
	if _, err := branches.Open(t.Context(), "acme/numberless", fixBranch, "main", "t", "b"); !errors.Is(err, github.ErrIncomplete) {
		t.Fatalf("a pull request without a number: %v", err)
	}
}

func TestBranchesRefuseEveryOtherBranch(t *testing.T) {
	t.Parallel()
	git := &fakeGit{}
	branches := fixBranches(t, git)
	for _, branch := range []string{"renovate/anchore-grype-0.x", "agent/peephole/", "agent/peephole/../main", "agent/peephole//x", "main", "agent/peephole-x/pins-1", "agent/peephole/a..b"} {
		calls := map[string]error{}
		_, _, calls["head"] = branches.Head(t.Context(), "acme/shop", branch)
		_, calls["pulls"] = branches.Pulls(t.Context(), "acme/shop", branch)
		_, calls["push"] = branches.Push(t.Context(), "acme/shop", branch, "bothead", nil, "m", true)
		_, calls["open"] = branches.Open(t.Context(), "acme/shop", branch, "main", "t", "b")
		_, calls["describe"] = branches.Describe(t.Context(), "acme/shop", branch, 48, "m", "t", "b")
		_, calls["retire"] = branches.Retire(t.Context(), "acme/shop", branch, 48, "m", "r", true)
		for call, err := range calls {
			if !errors.Is(err, github.ErrNotOwnBranch) {
				t.Errorf("%s %q: %v", call, branch, err)
			}
		}
	}
	if len(git.writes) != 0 {
		t.Fatalf("wrote %+v", git.writes)
	}
}

func TestBranchesReportFailures(t *testing.T) {
	t.Parallel()
	branches := fixBranches(t, &fakeGit{})
	if _, err := branches.Push(t.Context(), "acme/shop", fixBranch, "unknown", nil, "m", false); err == nil {
		t.Error("pushed onto an unknown commit")
	}
	if _, err := branches.Push(t.Context(), "acme/shop", fixBranch, "treeless", nil, "m", false); !errors.Is(err, github.ErrIncomplete) {
		t.Errorf("pushed onto a commit without a tree: %v", err)
	}
	if _, _, err := branches.Head(t.Context(), "acme/other", fixBranch); err == nil {
		t.Error("read a refused branch")
	}
	if _, err := branches.Pulls(t.Context(), "acme/other", fixBranch); err == nil {
		t.Error("listed refused pull requests")
	}
	if _, err := branches.Open(t.Context(), "acme/other", fixBranch, "main", "t", "b"); err == nil {
		t.Error("opened a refused pull request")
	}
	if _, err := branches.Retire(t.Context(), "acme/other", fixBranch, 48, "mark", "reason", true); err == nil {
		t.Error("retired a refused pull request")
	}
	for _, step := range []string{"blobs", "trees", "commits", "refs"} {
		failing := &failingGit{fakeGit: &fakeGit{}, step: step}
		branches, err := newClient(t, failing).Branches("agent/peephole/")
		if err != nil {
			t.Fatal(err)
		}
		files := []github.NewFile{{Path: "Dockerfile", Mode: github.ModeFile, Content: []byte("x")}}
		if _, err := branches.Push(t.Context(), "acme/shop", fixBranch, "bothead", files, "m", false); err == nil {
			t.Errorf("%s failed and the push went on", step)
		}
	}
}

func TestBranchesRetireAnOpenPullRequestOfTheirOwn(t *testing.T) {
	t.Parallel()
	const mark, reason = "**Retired.**", "The reason."
	long := strings.Repeat("é", github.MaxDescription/2)
	for name, test := range map[string]struct {
		description string
		answer      string
		number      int
		closed      bool
		retired     bool
		failing     error
		unreadable  bool
		body        string
	}{
		"closed with the notice on top": {description: "The fix.", number: 48, closed: true, retired: true, body: mark + "\n\n" + reason + "\n\nThe fix."},
		"marked and left open":          {description: "The fix.", answer: `{"number":48,"state":"open"}`, number: 48, retired: true, body: mark + "\n\n" + reason + "\n\nThe fix."},
		"without a description":         {number: 48, closed: true, retired: true, body: mark + "\n\n" + reason + "\n\n"},
		"a long description loses its end, never half a character": {
			description: long, number: 48, closed: true, retired: true,
			body: mark + "\n\n" + reason + "\n\n" + strings.Repeat("é", (github.MaxDescription-len(mark+reason)-4)/2),
		},
		"already marked":                       {description: mark + "\n\nAnother reason.", number: 48, closed: true},
		"already closed":                       {number: 46, closed: true},
		"from another branch":                  {number: 44, closed: true, failing: github.ErrNotOwnPull},
		"from another repository":              {number: 45, closed: true, failing: github.ErrNotOwnPull},
		"not a pull request":                   {number: 7, failing: github.ErrNotOwnPull},
		"GitHub answers with another number":   {answer: `{"number":49,"state":"closed"}`, number: 48, closed: true, failing: github.ErrIncomplete},
		"GitHub answers that it is still open": {answer: `{"number":48,"state":"open"}`, number: 48, closed: true, failing: github.ErrIncomplete},
		"GitHub answers with something else":   {answer: `[]`, number: 48, closed: true, unreadable: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			git := &fakeGit{description: test.description, retired: test.answer}
			retired, err := fixBranches(t, git).Retire(t.Context(), "acme/shop", fixBranch, test.number, mark, reason, test.closed)
			if failed := test.failing != nil || test.unreadable; retired != test.retired || failed != (err != nil) || test.failing != nil && !errors.Is(err, test.failing) {
				t.Fatalf("retired %v, %v", retired, err)
			}
			if !test.retired {
				if answered := test.answer != ""; len(git.writes) != 0 && !answered {
					t.Fatalf("wrote %+v", git.writes)
				}
				return
			}
			want := map[string]any{"body": test.body}
			if test.closed {
				want["state"] = "closed"
			}
			if len(git.writes) != 1 || git.writes[0].Method != http.MethodPatch || git.writes[0].Path != "/repos/acme/shop/pulls/48" || !maps.Equal(git.writes[0].Payload, want) {
				t.Fatalf("wrote %.300v", git.writes)
			}
			if sent, _ := git.writes[0].Payload["body"].(string); len(sent) > github.MaxDescription || !utf8.ValidString(sent) {
				t.Fatalf("sent %d bytes, valid %v", len(sent), utf8.ValidString(sent))
			}
		})
	}
}

func TestBranchesDescribeAnOpenPullRequestOfTheirOwn(t *testing.T) {
	t.Parallel()
	const mark, open = "**Retired.**", `{"number":48,"state":"open"}`
	for name, test := range map[string]struct {
		description string
		answer      string
		number      int
		body        string
		sent        string
		failing     error
		unreadable  bool
	}{
		"described":            {description: "The old fix.", answer: open, number: 48, body: "The fix.", sent: "The fix."},
		"a long description":   {answer: open, number: 48, body: strings.Repeat("é", github.MaxDescription), sent: strings.Repeat("é", github.MaxDescription/2)},
		"marked":               {description: mark + "\n\nA reason.", number: 48},
		"closed":               {number: 46},
		"from another branch":  {number: 44, failing: github.ErrNotOwnPull},
		"another number":       {answer: `{"number":49,"state":"open"}`, number: 48, failing: github.ErrIncomplete},
		"an answer of nothing": {answer: `[]`, number: 48, unreadable: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			git := &fakeGit{description: test.description, retired: test.answer}
			described, err := fixBranches(t, git).Describe(t.Context(), "acme/shop", fixBranch, test.number, mark, "title", test.body)
			if failed := test.failing != nil || test.unreadable; described != (test.sent != "") || failed != (err != nil) || test.failing != nil && !errors.Is(err, test.failing) {
				t.Fatalf("described %v, %v", described, err)
			}
			if test.answer == "" && len(git.writes) != 0 {
				t.Fatalf("wrote %+v", git.writes)
			}
			if !described {
				return
			}
			want := map[string]any{"title": "title", "body": test.sent}
			if len(git.writes) != 1 || git.writes[0].Method != http.MethodPatch || git.writes[0].Path != "/repos/acme/shop/pulls/48" || !maps.Equal(git.writes[0].Payload, want) {
				t.Fatalf("wrote %.300v", git.writes)
			}
		})
	}
}

type failingGit struct {
	*fakeGit
	step string
}

func (g *failingGit) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/git/"+g.step) {
		writer.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = io.WriteString(writer, `{"message":"refused"}`)
		return
	}
	g.fakeGit.ServeHTTP(writer, request)
}

func TestValidBranchPrefix(t *testing.T) {
	t.Parallel()
	for prefix, want := range map[string]bool{
		"agent/peephole/": true, "peephole/": true, "a.b_c-d/e/": true,
		"agent": false, "/agent/": false, "agent//": false, "agent/../": false, "-agent/": false, "agent.lock/": false, "agent /": false, "": false,
	} {
		if got := github.ValidBranchPrefix(prefix); got != want {
			t.Errorf("ValidBranchPrefix(%q) = %v", prefix, got)
		}
	}
	if _, err := newClient(t, &fakeGit{}).Branches("renovate"); err == nil {
		t.Error("a prefix without a slash was accepted")
	}
}

func TestDefaultBranch(t *testing.T) {
	t.Parallel()
	client := newClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/repos/anchore/grype":
			_, _ = io.WriteString(writer, `{"id":1,"full_name":"anchore/grype","default_branch":"main","private":false,"visibility":"public"}`)
		case "/repos/anchore/empty":
			_, _ = io.WriteString(writer, `{"id":2,"full_name":"anchore/empty","private":false,"visibility":"public"}`)
		default:
			writer.WriteHeader(http.StatusNotFound)
		}
	}))
	if branch, err := client.DefaultBranch(t.Context(), "acme/shop", "anchore/grype"); err != nil || branch != "main" {
		t.Fatalf("branch = %q, %v", branch, err)
	}
	if _, err := client.DefaultBranch(t.Context(), "acme/shop", "anchore/empty"); !errors.Is(err, github.ErrIncomplete) {
		t.Fatalf("no default branch: %v", err)
	}
	if _, err := client.DefaultBranch(t.Context(), "acme/shop", "anchore/gone"); !errors.Is(err, github.ErrNotFound) {
		t.Fatalf("a missing repository: %v", err)
	}
}

func TestSquashKeepsNothingBetweenTheParentAndTheFiles(t *testing.T) {
	t.Parallel()

	git := &fakeGit{}
	branches, err := newClient(t, git).Branches("agent/peephole/")
	if err != nil {
		t.Fatal(err)
	}
	made, err := branches.Squash(t.Context(), "acme/shop", "base", "bothead", "Update web")
	if err != nil || made != "commit1" || len(git.writes) != 1 {
		t.Fatalf("made %q, %v, %+v", made, err, git.writes)
	}
	if err := branches.Point(t.Context(), "acme/shop", fixBranch, made, false); err != nil {
		t.Fatal(err)
	}
	if len(git.writes) != 2 {
		t.Fatalf("writes = %+v", git.writes)
	}
	commit := git.writes[0].Payload
	if parents, _ := commit["parents"].([]any); commit["tree"] != "bottree" || len(parents) != 1 || parents[0] != "base" || commit["author"] != nil {
		t.Errorf("commit = %v", commit)
	}
	if git.writes[1].Payload["sha"] != "commit1" {
		t.Errorf("branch = %v", git.writes[1])
	}
	if _, err := branches.Squash(t.Context(), "acme/shop", "base", "treeless", "Update web"); err == nil {
		t.Error("made a commit without files")
	}
	if err := branches.Point(t.Context(), "acme/shop", "bot/branch", made, true); err == nil {
		t.Error("moved a branch of the bot")
	}
	if len(git.writes) != 2 {
		t.Errorf("a refused call wrote: %+v", git.writes[2:])
	}
}
