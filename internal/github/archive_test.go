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
