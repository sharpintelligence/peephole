package material_test

import (
	"context"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/material"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/store"
)

type anyToken struct{}

func (anyToken) Token(context.Context, string) (string, error) { return "secret", nil }

// recordedPublishers reads release notes with the real client from what GitHub
// answered. Everything about the watched repository is made up.
type recordedPublishers struct {
	*fakeGitHub
	client *github.Client
}

func (r recordedPublishers) Repository(ctx context.Context, credential, name string) (github.Repository, error) {
	return r.client.Repository(ctx, credential, name)
}

func (r recordedPublishers) Tags(ctx context.Context, credential, upstream, prefix string) ([]github.Tag, error) {
	return r.client.Tags(ctx, credential, upstream, prefix)
}

func (r recordedPublishers) Release(ctx context.Context, credential, upstream, tag string) (github.Release, error) {
	return r.client.Release(ctx, credential, upstream, tag)
}

func newRecordedPublishers(t *testing.T) recordedPublishers {
	t.Helper()
	const otel, mod = "/repos/open-telemetry/opentelemetry-go", "/repos/golang/mod"
	answers := map[string]string{
		otel:                                "otel-repository.json",
		otel + "/git/matching-refs/tags/v1": "otel-tags-v1.json",
		otel + "/releases/tags/v1.42.0":     "otel-release-v1.42.0.json",
		mod:                                 "mod-repository.json",
		mod + "/git/matching-refs/tags/v0":  "mod-tags-v0.json",
		otel + "/git/matching-refs/tags/trace/v1": "otel-tags-trace-v1.json",
	}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		name, known := answers[request.URL.Path]
		if !known {
			name = "not-found.json"
			writer.WriteHeader(http.StatusNotFound)
		}
		content, err := fs.ReadFile(os.DirFS("testdata/modules"), name)
		if err != nil {
			t.Error(err)
		}
		_, _ = writer.Write(content)
	}))
	t.Cleanup(server.Close)
	client, err := github.New(github.Options{APIURL: server.URL, Credentials: anyToken{}})
	if err != nil {
		t.Fatal(err)
	}
	return recordedPublishers{&fakeGitHub{archive: pack(t, nil)}, client}
}

// TestNotesOfRealModulesOnOtherHosts uses what GitHub answered about a project
// that publishes one release for all its modules, and about one behind
// golang.org/x, which has tags and publishes no releases. The list of
// contributors is left out of the notes.
func TestNotesOfRealModulesOnOtherHosts(t *testing.T) {
	t.Parallel()

	const (
		root     = "{module: go.opentelemetry.io/otel, repository: open-telemetry/opentelemetry-go}"
		together = "{module: go.opentelemetry.io/otel/trace, repository: open-telemetry/opentelemetry-go, release_tag: \"v{version}\"}"
		tools    = "{module: golang.org/x/mod, repository: golang/mod}"
	)
	for name, test := range map[string]struct {
		sources string
		update  facts.Update
		notes   string
		want    string
	}{
		"the module at the root":          {root, lib("go.opentelemetry.io/otel", "v1.41.0", "v1.42.0"), "v1.42.0", ""},
		"a module released with the root": {root + ", " + together, lib("go.opentelemetry.io/otel/trace", "v1.41.0", "v1.42.0"), "v1.42.0", ""},
		"its own tag has no release":      {root, lib("go.opentelemetry.io/otel/trace", "v1.41.0", "v1.42.0"), "", "no release for the new version"},
		"a repository without releases":   {tools, lib("golang.org/x/mod", "v0.38.0", "v0.39.0"), "", "no release for the new version"},
		"no entry for the host":           {tools, lib("go.opentelemetry.io/otel", "v1.41.0", "v1.42.0"), "", "the module is not on github.com"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rules, err := policy.Parse([]byte("version: 1\nupdate_bot: {id: 1, login: bot}\nmodule_sources: [" + test.sources + "]\n"))
			if err != nil {
				t.Fatal(err)
			}
			reviews := &fakeStore{state: missing}
			desk := &material.Desk{GitHub: newRecordedPublishers(t), Store: reviews, Policy: rules, Sources: "digest", GitHubCom: true}
			updates := []facts.Update{test.update}
			decision, err := desk.Offer(t.Context(), store.Lease{}, waiting, facts.Snapshot{Updates: updates, Advisories: plainScan(updates)})
			if err != nil {
				t.Fatal(err)
			}
			if test.want != "" {
				if len(reviews.added) != 0 || len(reviews.obstacles) != 1 || !strings.Contains(reviews.obstacles[0].Detail, test.want) || decision.Outcome != policy.NeedsPerson {
					t.Errorf("added %d, obstacles %+v, outcome %q", len(reviews.added), reviews.obstacles, decision.Outcome)
				}
				return
			}
			if len(reviews.added) != 1 || versionsOf(reviews.added[0].ReleaseNotes) != test.notes || !strings.Contains(reviews.added[0].ReleaseNotes[0].Text, "TracerProvider.ForceFlush") {
				t.Errorf("reviews %+v, obstacles %+v", reviews.added, reviews.obstacles)
			}
		})
	}
}
