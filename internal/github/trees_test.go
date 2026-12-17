package github_test

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/github"
)

func TestFilesOfACommit(t *testing.T) {
	t.Parallel()

	client := newClient(t, routes{
		"/repos/acme/shop/compare/" + base + "..." + head: `{"merge_base_commit":{"sha":"start"}}`,
		"/repos/acme/shop/git/trees/start":                `{"tree":[{"path":"a","type":"tree","mode":"040000"},{"path":"a/b","type":"blob","mode":"100644","sha":"1","size":3},{"path":"c","type":"blob","mode":"120000"},{"path":"d","type":"commit","mode":"160000"}]}`,
		"/repos/acme/shop/git/blobs/1":                    `{"content":"YWJj\nZA==\n","encoding":"base64"}`,
	})
	start, err := client.MergeBase(t.Context(), repository, base, head)
	if err != nil || start != "start" {
		t.Fatalf("merge base %q, %v", start, err)
	}
	entries, err := client.Tree(t.Context(), repository, start)
	if err != nil || len(entries) != 3 || !entries[0].Regular() || entries[0].Size != 3 || entries[1].Regular() || entries[2].Regular() {
		t.Errorf("entries = %+v, %v", entries, err)
	}
	if content, err := client.Blob(t.Context(), repository, "1"); err != nil || string(content) != "abcd" {
		t.Errorf("content %q, %v", content, err)
	}
}

func TestCommit(t *testing.T) {
	t.Parallel()

	client := newClient(t, routes{
		"/repos/acme/shop/git/commits/" + head: `{"sha":"` + head + `","message":"one\n\ntwo","parents":[{"sha":"first"},{"sha":"second"}]}`,
		"/repos/acme/shop/git/commits/" + base: `{"sha":"another"}`,
	})
	if commit, err := client.Commit(t.Context(), repository, head); err != nil || commit.Message != "one\n\ntwo" || strings.Join(commit.Parents, " ") != "first second" {
		t.Errorf("commit = %+v, %v", commit, err)
	}
	if _, err := client.Commit(t.Context(), repository, base); !errors.Is(err, github.ErrIncomplete) {
		t.Errorf("another commit: %v", err)
	}
	if _, err := client.Commit(t.Context(), repository, "gone"); !errors.Is(err, github.ErrNotFound) {
		t.Errorf("no commit: %v", err)
	}
}

func TestIncompleteFilesAreRefused(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		body string
		want error
	}{
		"empty answer": {"{}", github.ErrIncomplete},
		"cut tree":     {`{"tree":[{"path":"a"}],"truncated":true}`, github.ErrIncomplete},
		"not base64":   {`{"content":"%","encoding":"base64"}`, github.ErrIncomplete},
		"not found":    {"", github.ErrNotFound},
	} {
		client := newClient(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
			if test.body == "" {
				writer.WriteHeader(http.StatusNotFound)
			}
			_, _ = writer.Write([]byte(test.body))
		}))
		_, baseErr := client.MergeBase(t.Context(), repository, base, head)
		_, treeErr := client.Tree(t.Context(), repository, head)
		_, blobErr := client.Blob(t.Context(), repository, "1")
		for _, err := range []error{baseErr, treeErr, blobErr} {
			if !errors.Is(err, test.want) {
				t.Errorf("%s: error = %v, want %v", name, err, test.want)
			}
		}
	}
}

func TestLabelsOfAPullRequest(t *testing.T) {
	t.Parallel()

	client := newClient(t, routes{"/repos/acme/shop/pulls": `[{"number":1,"labels":[{"name":"a"},{"name":"b"}]}]`})
	pulls, err := client.OpenPullRequests(t.Context(), repository)
	if err != nil || len(pulls) != 1 || strings.Join(pulls[0].Labels, " ") != "a b" {
		t.Errorf("pulls = %+v, %v", pulls, err)
	}
}
