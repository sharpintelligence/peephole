package github_test

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/github"
)

func TestArchiveKeepsTheRedirectAddressOutOfErrors(t *testing.T) {
	t.Parallel()

	client := newClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/repos/acme/shop/tarball/good":
			_, _ = writer.Write([]byte("archive"))
		case "/repos/acme/shop/tarball/gone":
			writer.WriteHeader(http.StatusNotFound)
		default:
			http.Redirect(writer, request, "http://127.0.0.1:1/x?token=hunter2", http.StatusFound)
		}
	}))
	if content, err := client.Archive(t.Context(), "acme/shop", "good"); err != nil || string(content) != "archive" {
		t.Errorf("archive = %q, %v", content, err)
	}
	if _, err := client.Archive(t.Context(), "acme/shop", "gone"); !errors.Is(err, github.ErrNotFound) {
		t.Errorf("error = %v", err)
	}
	if _, err := client.Archive(t.Context(), "acme/shop", "redirected"); err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("error = %v", err)
	}
}

func TestPublic(t *testing.T) {
	t.Parallel()

	client := newClient(t, routes{
		"/repos/acme/open": `{"private": false, "visibility": "public"}`, "/repos/acme/closed": `{"private": true, "visibility": "private"}`,
		"/repos/acme/internal": `{"private": false, "visibility": "internal"}`, "/repos/acme/odd": `{}`,
	})
	for name, want := range map[string]bool{"acme/open": true, "acme/closed": false, "acme/internal": false, "acme/odd": false} {
		if public, err := client.Public(t.Context(), "acme/shop", name); err != nil || public != want {
			t.Errorf("%s: public = %t, %v", name, public, err)
		}
	}
	if _, err := client.Public(t.Context(), "acme/shop", "acme/absent"); !errors.Is(err, github.ErrNotFound) {
		t.Errorf("error = %v", err)
	}
}

func TestTags(t *testing.T) {
	t.Parallel()

	client := newClient(t, routes{
		"/repos/acme/web/git/matching-refs/tags/v1.2":       `[{"ref": "refs/tags/v1.2.0", "object": {"sha": "c1", "type": "commit"}}, {"ref": "refs/tags/v1.20", "object": {"sha": "t2", "type": "tag"}}]`,
		"/repos/acme/web/git/matching-refs/tags/chart%2Fv1": `[{"ref": "refs/tags/chart/v1.0", "object": {"sha": "c3"}}]`,
		"/repos/acme/web/git/matching-refs/tags/odd":        `[{"ref": "refs/tags/odd"}]`,
	})
	for prefix, want := range map[string][]github.Tag{"v1.2": {{Name: "v1.2.0", Object: "c1"}, {Name: "v1.20", Object: "t2"}}, "chart/v1": {{Name: "chart/v1.0", Object: "c3"}}} {
		if tags, err := client.Tags(t.Context(), "acme/shop", "acme/web", prefix); err != nil || !slices.Equal(tags, want) {
			t.Errorf("%s: tags = %v, %v", prefix, tags, err)
		}
	}
	if _, err := client.Tags(t.Context(), "acme/shop", "acme/absent", "v"); !errors.Is(err, github.ErrNotFound) {
		t.Errorf("error = %v", err)
	}
	if _, err := client.Tags(t.Context(), "acme/shop", "acme/web", "odd"); !errors.Is(err, github.ErrIncomplete) {
		t.Errorf("a tag that points to nothing: error = %v", err)
	}
}

func TestMergeCommit(t *testing.T) {
	t.Parallel()

	client := newClient(t, routes{
		"/repos/acme/shop/pulls/1": `{"merge_commit_sha": "m"}`, "/repos/acme/shop/git/commits/m": `{"parents": [{"sha": "b"}, {"sha": "h"}]}`,
		"/repos/acme/shop/pulls/2": `{"merge_commit_sha": null}`,
		"/repos/acme/shop/pulls/3": `{"merge_commit_sha": "s"}`, "/repos/acme/shop/git/commits/s": `{"parents": [{"sha": "b"}]}`,
		"/repos/acme/shop/pulls/4":       `{"merge_commit_sha": "gone"}`,
		"/repos/acme/shop/branches/main": `{"commit": {"sha": "b"}}`, "/repos/acme/shop/branches/odd": `{}`,
	})
	if merged, err := client.MergeCommit(t.Context(), "acme/shop", 1); err != nil || merged != (github.MergeCommit{SHA: "m", Base: "b", Head: "h"}) {
		t.Errorf("merged = %+v, %v", merged, err)
	}
	for _, number := range []int{2, 3, 4, 5} {
		if _, err := client.MergeCommit(t.Context(), "acme/shop", number); err == nil {
			t.Errorf("%d: no error", number)
		}
	}
	if head, err := client.BranchHead(t.Context(), "acme/shop", "main"); err != nil || head != "b" {
		t.Errorf("head = %q, %v", head, err)
	}
	for _, branch := range []string{"odd", "absent"} {
		if _, err := client.BranchHead(t.Context(), "acme/shop", branch); err == nil {
			t.Errorf("%s: no error", branch)
		}
	}
}
