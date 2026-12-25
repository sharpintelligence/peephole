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

func TestRepositorySaysWhetherEveryoneCanReadIt(t *testing.T) {
	t.Parallel()

	client := newClient(t, routes{
		"/repos/acme/open": `{"private": false, "visibility": "public", "full_name": "acme/open"}`, "/repos/acme/closed": `{"private": true, "visibility": "private"}`,
		"/repos/acme/internal": `{"private": false, "visibility": "internal"}`, "/repos/acme/odd": `{}`,
	})
	for name, want := range map[string]bool{"acme/open": true, "acme/closed": false, "acme/internal": false, "acme/odd": false} {
		if found, err := client.Repository(t.Context(), "acme/shop", name); err != nil || found.Public != want || want && found.FullName != name {
			t.Errorf("%s: repository = %+v, %v", name, found, err)
		}
	}
	if _, err := client.Repository(t.Context(), "acme/shop", "acme/absent"); !errors.Is(err, github.ErrNotFound) {
		t.Errorf("error = %v", err)
	}
}

// TestARenamedRepositoryNeverHasTheNameThatWasAskedFor answers like GitHub
// does for a name that was given up: with a redirect to the repository that
// had it. Whether the client follows it or not, the answer names another
// repository, so nobody takes it for the one that was asked for.
func TestARenamedRepositoryNeverHasTheNameThatWasAskedFor(t *testing.T) {
	t.Parallel()

	for name, destination := range map[string]string{"followed": "/repositories/7", "to nowhere": ""} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			client := newClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				switch {
				case request.URL.Path == "/repositories/7":
					_, _ = writer.Write([]byte(`{"id": 7, "full_name": "later/lib", "private": false, "visibility": "public"}`))
				case destination != "":
					http.Redirect(writer, request, destination, http.StatusMovedPermanently)
				default:
					writer.WriteHeader(http.StatusMovedPermanently)
					_, _ = writer.Write([]byte(`{"message": "Moved Permanently", "url": "https://api.example/repositories/7"}`))
				}
			}))
			found, err := client.Repository(t.Context(), "acme/shop", "acme/lib")
			if err != nil || strings.EqualFold(found.FullName, "acme/lib") {
				t.Errorf("repository = %+v, %v", found, err)
			}
			if followed := destination != ""; found.Public != followed {
				t.Errorf("public = %t", found.Public)
			}
		})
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
