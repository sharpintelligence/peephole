package github_test

import (
	"errors"
	"net/http"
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
		"/repos/acme/web/git/matching-refs/tags/v1.2":       `[{"ref": "refs/tags/v1.2.0"}, {"ref": "refs/tags/v1.20"}]`,
		"/repos/acme/web/git/matching-refs/tags/chart%2Fv1": `[{"ref": "refs/tags/chart/v1.0"}]`,
	})
	for prefix, want := range map[string]string{"v1.2": "v1.2.0 v1.20", "chart/v1": "chart/v1.0"} {
		if tags, err := client.Tags(t.Context(), "acme/shop", "acme/web", prefix); err != nil || strings.Join(tags, " ") != want {
			t.Errorf("%s: tags = %v, %v", prefix, tags, err)
		}
	}
	if _, err := client.Tags(t.Context(), "acme/shop", "acme/absent", "v"); !errors.Is(err, github.ErrNotFound) {
		t.Errorf("error = %v", err)
	}
}
