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

// newRecordedPublishers answers each path of the API with a file of testdata,
// and every other path as GitHub answers for what it does not have.
func newRecordedPublishers(t *testing.T, answers map[string]string) recordedPublishers {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		name, known := answers[request.URL.Path]
		if !known {
			name = "modules/not-found.json"
			writer.WriteHeader(http.StatusNotFound)
		}
		content, err := fs.ReadFile(os.DirFS("testdata"), name)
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

// offerRecorded offers one update under a policy that has one list of sources.
func offerRecorded(t *testing.T, answers map[string]string, sources string, update facts.Update) (*fakeStore, policy.Decision) {
	t.Helper()
	rules, err := policy.Parse([]byte("version: 1\nupdate_bot: {id: 1, login: bot}\n" + sources + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	reviews := &fakeStore{state: missing}
	publishers := newRecordedPublishers(t, answers)
	if name, known := rules.ReleaseRepository(update); known {
		repository, err := publishers.Repository(t.Context(), "", name)
		if err != nil {
			t.Fatal(err)
		}
		update.Release.RepositoryID = repository.ID
	}
	desk := &material.Desk{GitHub: publishers, Store: reviews, Policy: rules, Sources: "digest", GitHubCom: true}
	updates := []facts.Update{update}
	decision, err := desk.Offer(t.Context(), store.Lease{}, waiting, facts.Snapshot{Updates: updates, Advisories: plainScan(updates)})
	if err != nil {
		t.Fatal(err)
	}
	return reviews, decision
}

// checkRecorded expects either one gap or one review with the notes of these
// versions, the newest of which have a certain text.
func checkRecorded(t *testing.T, reviews *fakeStore, decision policy.Decision, gap, versions, text string) {
	t.Helper()
	if gap != "" {
		if len(reviews.added) != 0 || len(reviews.obstacles) == 0 || !strings.Contains(reviews.obstacles[len(reviews.obstacles)-1].Detail, gap) || decision.Outcome != policy.NeedsPerson {
			t.Errorf("added %d, obstacles %+v, outcome %q", len(reviews.added), reviews.obstacles, decision.Outcome)
		}
		return
	}
	if len(reviews.added) != 1 || versionsOf(reviews.added[0].ReleaseNotes) != versions || !strings.Contains(reviews.added[0].ReleaseNotes[0].Text, text) {
		t.Errorf("reviews %+v, obstacles %+v", reviews.added, reviews.obstacles)
	}
}

// TestNotesOfRealModulesOnOtherHosts uses what GitHub answered about a project
// that publishes one release for all its modules, and about one behind
// golang.org/x, which has tags and publishes no releases. The list of
// contributors is left out of the notes.
func TestNotesOfRealModulesOnOtherHosts(t *testing.T) {
	t.Parallel()

	const (
		otel = "/repos/open-telemetry/opentelemetry-go"
		mod  = "/repos/golang/mod"

		root     = "{module: go.opentelemetry.io/otel, repository: open-telemetry/opentelemetry-go}"
		together = "{module: go.opentelemetry.io/otel/trace, repository: open-telemetry/opentelemetry-go, release_tag: \"v{version}\"}"
		tools    = "{module: golang.org/x/mod, repository: golang/mod}"
	)
	answers := map[string]string{
		otel:                                "modules/otel-repository.json",
		otel + "/git/matching-refs/tags/v1": "modules/otel-tags-v1.json",
		otel + "/git/matching-refs/tags/trace/v1": "modules/otel-tags-trace-v1.json",
		otel + "/releases/tags/v1.42.0":           "modules/otel-release-v1.42.0.json",
		mod:                                       "modules/mod-repository.json",
		mod + "/git/matching-refs/tags/v0":        "modules/mod-tags-v0.json",
	}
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

			reviews, decision := offerRecorded(t, answers, "module_sources: ["+test.sources+"]", test.update)
			checkRecorded(t, reviews, decision, test.want, test.notes, "TracerProvider.ForceFlush")
		})
	}
}

// TestNotesOfRealPackages uses what GitHub answered about two projects that
// publish a release for every version, with and without a v in the tag, and
// about one that has tags with zeros that pypi.org leaves out, and no releases.
func TestNotesOfRealPackages(t *testing.T) {
	t.Parallel()

	const (
		requests = "/repos/psf/requests"
		urllib3  = "/repos/urllib3/urllib3"
		certifi  = "/repos/certifi/python-certifi"
		sources  = `package_sources:
  - {package: requests, repository: psf/requests}
  - {package: urllib3, repository: urllib3/urllib3, release_tag: "{version}"}
  - {package: certifi, repository: certifi/python-certifi, release_tag: "{version}"}`
	)
	answers := map[string]string{
		requests: "packages/requests-repository.json",
		requests + "/git/matching-refs/tags/v2.32": "packages/requests-tags-v2.32.json",
		requests + "/releases/tags/v2.32.4":        "packages/requests-release-v2.32.4.json",
		requests + "/releases/tags/v2.32.5":        "packages/requests-release-v2.32.5.json",
		urllib3:                                    "packages/urllib3-repository.json",
		urllib3 + "/git/matching-refs/tags/2.6":    "packages/urllib3-tags-2.6.json",
		urllib3 + "/releases/tags/2.6.3":           "packages/urllib3-release-2.6.3.json",
		certifi:                                    "packages/certifi-repository.json",
		certifi + "/git/matching-refs/tags/2025":   "packages/certifi-tags-2025.json",
	}
	for name, test := range map[string]struct {
		update facts.Update
		notes  string
		text   string
		want   string
	}{
		"tags with a v":         {locked("requests", "2.32.3", "2.32.5"), "v2.32.5 v2.32.4", "SSLContext caching", ""},
		"tags without a v":      {locked("urllib3", "2.6.2", "2.6.3"), "2.6.3", "decompression-bomb", ""},
		"zeros and no releases": {locked("certifi", "2025.8.3", "2025.10.5"), "", "", "no release for the new version (certifi 2025.10.5)"},
		"no entry":              {locked("idna", "3.10", "3.11"), "", "", "package_sources names no repository for the package"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			reviews, decision := offerRecorded(t, answers, sources, test.update)
			checkRecorded(t, reviews, decision, test.want, test.notes, test.text)
		})
	}
}
