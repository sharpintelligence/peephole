package replay

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
)

func TestFilesThatChangedOnTheDiskAreRefused(t *testing.T) {
	t.Parallel()

	const commit = "1111111111111111111111111111111111111111"
	recorded := newActionRepository("acme-example/setup-kiln")
	recorded.commits[commit] = map[string]string{"README.md": "one\n", "readme.md": "two\n"}
	recorder := &actionRecorder{records: actionRecords{repositories: map[string]*actionRepository{recorded.name: recorded}, advisories: map[string][]github.GlobalAdvisory{malwareAdvisory: nil}}}
	written, err := recorder.files()
	if err != nil || written["advisories/malware.json"] != "[]\n" {
		t.Fatalf("files = %q, %v", written, err)
	}
	if err := recorder.keptIn(&Case{actionFiles: written}); err != nil {
		t.Errorf("the files as they were written: %v", err)
	}
	delete(written, "acme-example/setup-kiln/commits/"+commit+"/readme.md")
	if err := recorder.keptIn(&Case{actionFiles: written}); err == nil || !strings.Contains(err.Error(), "not on the disk as they were written") {
		t.Errorf("a lost file: %v", err)
	}
}

func TestNothingIsWrittenOutsideACase(t *testing.T) {
	t.Parallel()

	parent := t.TempDir()
	directory := filepath.Join(parent, "case")
	if err := os.Mkdir(directory, caseDirectoryMode); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"../outside", "inside/../../outside"} {
		if err := writeBelow(directory, map[string][]byte{path: []byte("x")}); err == nil {
			t.Errorf("%s was written", path)
		}
	}
	if _, err := os.Stat(filepath.Join(parent, "outside")); !os.IsNotExist(err) {
		t.Errorf("a file is outside the case: %v", err)
	}
}

type noToken struct{}

func (noToken) Token(context.Context, string) (string, error) { return "", nil }

func TestABranchFoundLaterHasTheCommitsOfItsHead(t *testing.T) {
	t.Parallel()

	const (
		name   = "acme-example/setup-kiln"
		head   = "1111111111111111111111111111111111111111"
		first  = "2222222222222222222222222222222222222222"
		second = "3333333333333333333333333333333333333333"
	)
	type object = map[string]any
	branch := func(name string) object {
		return object{"ref": "refs/heads/" + name, "object": object{"type": "commit", "sha": head}}
	}
	answers := map[string]any{
		"/repos/" + name: object{"id": 1, "full_name": name, "default_branch": "main", "private": false, "visibility": "public"},
		"/repos/" + name + "/git/matching-refs/heads/main":     []object{branch("main")},
		"/repos/" + name + "/git/matching-refs/heads/":         []object{branch("main"), branch("v1")},
		"/repos/" + name + "/compare/" + head + "..." + first:  object{"status": "behind", "ahead_by": 0, "merge_base_commit": object{"sha": first}},
		"/repos/" + name + "/compare/" + head + "..." + second: object{"status": "diverged", "ahead_by": 1, "merge_base_commit": object{"sha": first}},
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer, known := answers[r.URL.Path]
		if !known {
			http.NotFound(w, r)
			return
		}
		if err := json.NewEncoder(w).Encode(answer); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(server.Close)
	client, err := github.New(github.Options{APIURL: server.URL, Credentials: noToken{}, HTTPClient: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	recorder := newActionRecorder(client, "acme/shop", time.Now, func(string, ...any) {}, func(err error) { t.Error(err) })
	recorder.startOver()
	for _, step := range []struct {
		prefix, commit string
		contained      bool
	}{{"main", first, true}, {"main", second, false}, {"", second, false}} {
		if _, err := recorder.Branches(t.Context(), name, step.prefix); err != nil {
			t.Fatal(err)
		}
		if contained, err := recorder.Contains(t.Context(), name, head, step.commit); err != nil || contained != step.contained {
			t.Fatalf("contains %s = %t, %v", step.commit, contained, err)
		}
	}
	if err := recorder.settle(t.Context(), facts.Snapshot{}, &Document{}); err != nil {
		t.Fatal(err)
	}
	recorded := recorder.records.repositories[name]
	if len(recorded.Branches) != 2 {
		t.Fatalf("branches = %+v", recorded.Branches)
	}
	for _, kept := range recorded.Branches {
		if len(kept.Contains) != 1 || kept.Contains[0] != first {
			t.Errorf("%s contains %v", kept.Name, kept.Contains)
		}
	}
	if problems := recorded.problems(time.Now()); len(problems) != 0 {
		t.Errorf("problems = %q", problems)
	}
}
