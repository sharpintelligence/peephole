package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/forgejo"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

// forgeOf answers for the repositories of one Forgejo host by their name.
type forgeOf map[string]error

func (f forgeOf) Repository(_ context.Context, host, name string) (github.Repository, error) {
	failure, known := f[host+"/"+name]
	if !known {
		return github.Repository{}, github.ErrNotFound
	}
	return github.Repository{FullName: name, Public: !strings.HasSuffix(name, "/closed")}, failure
}

func (forgeOf) Tags(context.Context, string, string, string) ([]github.Tag, error) {
	return nil, errors.New("no tags are needed to start")
}

func (forgeOf) Release(context.Context, string, string, string) (github.Release, error) {
	return github.Release{}, errors.New("no release is needed to start")
}

func TestReviewsAreMarkedWithTheirSourcesAndTheGitHubTheseAreOn(t *testing.T) {
	t.Parallel()

	const lists = "version: 1\nupdate_bot: {id: 4242, login: bot}\n"
	marks := map[string]bool{}
	for _, text := range []string{lists, lists + "module_sources: [{module: go.example.org/lib, repository: acme/lib}]\n", lists + "package_sources: [{package: acme-lib, repository: acme/lib}]\n"} {
		rules, err := policy.Parse([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		digest, err := rules.ReleaseSourcesDigest()
		if err != nil {
			t.Fatal(err)
		}
		for address, want := range map[string]string{"https://api.github.com": digest, "https://github.example/api/v3": otherGitHub + digest} {
			client, err := github.New(github.Options{APIURL: address})
			if err != nil {
				t.Fatal(err)
			}
			desk, err := newDesk(t.Context(), storetest.Open(t), client, forgeOf{}, rules, "acme/shop", slog.New(slog.DiscardHandler))
			if err != nil || desk.Sources != want {
				t.Fatalf("%s: desk = %+v, %v, want sources %q", address, desk, err, want)
			}
			marks[desk.Sources] = true
		}
	}
	if len(marks) != 6 {
		t.Errorf("a list of sources does not change the mark: %v", marks)
	}
}

func TestARenamedReleaseSourceIsAWarningAtTheStart(t *testing.T) {
	t.Parallel()

	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	rules, err := policy.Parse([]byte("version: 1\nupdate_bot: {id: 4242, login: bot}\nrelease_sources: [{image: quay.io/acme/web, repository: acme/web}]\n"))
	if err != nil {
		t.Fatal(err)
	}
	for today, warned := range map[string]bool{"Acme/Web": false, "acme/site": true} {
		gitHub := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprintf(writer, `{"id": 7, "full_name": %q, "default_branch": "main", "private": false, "visibility": "public"}`, today)
		}))
		t.Cleanup(gitHub.Close)
		client, err := github.New(github.Options{APIURL: gitHub.URL, Credentials: github.TokenFile(token)})
		if err != nil {
			t.Fatal(err)
		}
		var logs bytes.Buffer
		if _, err := newDesk(t.Context(), storetest.Open(t), client, forgeOf{}, rules, "acme/shop", slog.New(slog.NewTextHandler(&logs, nil))); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(logs.String(), "name="+today) != warned || (logs.Len() > 0) != warned {
			t.Errorf("%s: logs = %q", today, logs.String())
		}
	}
}

func TestReleaseSourcesOnAForgejoHostAreCheckedAtTheStart(t *testing.T) {
	t.Parallel()

	gitHub := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		t.Errorf("GitHub was asked for %s", request.URL.Path)
		writer.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(gitHub.Close)
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	client, err := github.New(github.Options{APIURL: gitHub.URL, Credentials: github.TokenFile(token)})
	if err != nil {
		t.Fatal(err)
	}
	forge := forgeOf{
		"codeberg.org/acme/open": nil, "codeberg.org/acme/closed": nil, "codeberg.org/acme/down": errors.New("status 502"),
		"codeberg.org/acme/renamed": fmt.Errorf("%w: %w", github.ErrNotFound, forgejo.ErrRedirected),
	}
	for name, test := range map[string]struct{ refused, logged string }{
		"open":    {"", ""},
		"down":    {"", "release source not checked"},
		"closed":  {"codeberg.org/acme/closed is not a public repository", ""},
		"absent":  {"codeberg.org/acme/absent is not a public repository", ""},
		"renamed": {"codeberg.org/acme/renamed answers with a redirect, which is not followed", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rules, err := policy.Parse([]byte("version: 1\nupdate_bot: {id: 4242, login: bot}\nrelease_sources: [{image: quay.io/acme/web, repository: acme/" + name + ", forgejo: codeberg.org}]\n"))
			if err != nil {
				t.Fatal(err)
			}
			var logs bytes.Buffer
			desk, err := newDesk(t.Context(), storetest.Open(t), client, forge, rules, "acme/shop", slog.New(slog.NewTextHandler(&logs, nil)))
			if test.refused != "" {
				if !errors.Is(err, policy.ErrInvalid) || !strings.Contains(err.Error(), test.refused) || desk != nil {
					t.Errorf("error = %v, want %q", err, test.refused)
				}
				return
			}
			if err != nil || desk.Forge == nil || desk.Sources == "" || !strings.Contains(logs.String(), test.logged) || (test.logged == "") != (logs.Len() == 0) {
				t.Errorf("desk = %+v, %v, logs %q", desk, err, logs.String())
			}
			if test.logged != "" && !strings.Contains(logs.String(), "source=codeberg.org/acme/"+name) {
				t.Errorf("logs = %q", logs.String())
			}
		})
	}
}
