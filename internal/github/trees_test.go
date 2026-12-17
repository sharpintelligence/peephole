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

// TestCommitSince has the shapes that GitHub gives, with two commits on a page.
func TestCommitSince(t *testing.T) {
	t.Parallel()

	const (
		branch     = "/repos/acme/shop/branches/release%2F1"
		comparison = "/repos/acme/shop/compare/base...tip"
		first      = `{"status":"ahead","ahead_by":3,"total_commits":3,"commits":[{"sha":"a","commit":{"message":"one"},"parents":[{"sha":"base"}]},{"sha":"b","commit":{"message":"two"},"parents":[{"sha":"a"}]}]}`
		second     = `{"status":"ahead","ahead_by":3,"total_commits":3,"commits":[{"sha":"tip","commit":{"message":"three"},"parents":[{"sha":"b"},{"sha":"x"}]}]}`
	)
	for name, test := range map[string]struct {
		wanted, page1, page2 string
		want                 string
		err                  error
	}{
		"on the first page":                {"two", "2|" + first, "", "b", nil},
		"on the second page":               {"three", "2|" + first, second, "tip", nil},
		"not there":                        {"four", "2|" + first, second, "", nil},
		"rewritten":                        {"four", "2|" + strings.Replace(first, "ahead", "diverged", 1), "", "", github.ErrRewritten},
		"rewritten, and it looks to be in": {"one", strings.Replace(first, "ahead", "diverged", 1), "", "", github.ErrRewritten},
		"set back":                         {"one", `{"status":"behind","ahead_by":0,"behind_by":1,"total_commits":0,"commits":[]}`, "", "", github.ErrRewritten},
		"a page is missing":                {"four", first, "", "", github.ErrIncomplete},
		"one is missing":                   {"four", "2|" + first, strings.Replace(second, `"ahead_by":3`, `"ahead_by":4`, 1), "", github.ErrIncomplete},
		"another tip":                      {"four", "2|" + first, strings.Replace(second, `"tip"`, `"other"`, 1), "", github.ErrIncomplete},
		"too many":                         {"three", "2|" + strings.Replace(first, `"ahead_by":3`, `"ahead_by":342727`, 1), second, "", github.ErrIncomplete},
		"early among too many":             {"two", "2|" + strings.Replace(first, `"ahead_by":3`, `"ahead_by":342727`, 1), second, "b", nil},
		"no status":                        {"one", `{}`, "", "", github.ErrIncomplete},
		"base unknown":                     {"one", "", "", "", github.ErrNotFound},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			answers := routes{branch: `{"commit":{"sha":"tip"}}`}
			if test.page1 != "" {
				answers[comparison] = test.page1
			}
			if test.page2 != "" {
				answers[comparison+"#2"] = test.page2
			}
			found, exists, err := newClient(t, answers).CommitSince(t.Context(), repository, "base", "release/1", func(c github.Commit) bool { return c.Message == test.wanted })
			if found.SHA != test.want || exists != (test.want != "") || !errors.Is(err, test.err) || test.want == "tip" && strings.Join(found.Parents, " ") != "b x" {
				t.Errorf("found %+v, %t, %v", found, exists, err)
			}
		})
	}
	same := newClient(t, routes{branch: `{"commit":{"sha":"base"}}`, "/repos/acme/shop/compare/base...base": `{"status":"identical","ahead_by":0,"behind_by":0,"total_commits":0,"commits":[]}`})
	if _, exists, err := same.CommitSince(t.Context(), repository, "base", "release/1", func(github.Commit) bool { return true }); exists || err != nil {
		t.Errorf("nothing new: %t, %v", exists, err)
	}
	if _, _, err := newClient(t, routes{}).CommitSince(t.Context(), repository, "base", "gone", func(github.Commit) bool { return true }); !errors.Is(err, github.ErrNotFound) {
		t.Errorf("no branch: %v", err)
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
