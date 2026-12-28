package upstream_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb"
	"golang.org/x/mod/sumdb/dirhash"
	"golang.org/x/mod/sumdb/note"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/gomodule"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/upstream"
)

const modulePath = "example.com/web"

func sumOf(letter string) string {
	return "h1:" + strings.Repeat(letter, 43) + "="
}

// moduleResolver has a proxy that serves answers and a checksum database that
// has the go.mod files of them.
func moduleResolver(t *testing.T, answers map[string]string) *upstream.Resolver {
	t.Helper()
	return lyingModuleResolver(t, answers, answers)
}

// lyingModuleResolver has a checksum database with the go.mod files in
// recorded, whatever the proxy serves. A version without one has the hash
// sumOf("B").
func lyingModuleResolver(t *testing.T, answers, recorded map[string]string) *upstream.Resolver {
	t.Helper()
	return servingModule(t, modulePath, answers, recorded)
}

// servingModule is lyingModuleResolver for a module of another path.
func servingModule(t *testing.T, path string, answers, recorded map[string]string) *upstream.Resolver {
	t.Helper()
	escaped, err := module.EscapePath(path)
	if err != nil {
		t.Fatal(err)
	}
	signer, verifier, err := note.GenerateKey(nil, "sums.example.com")
	if err != nil {
		t.Fatal(err)
	}
	database := sumdb.NewServer(sumdb.NewTestServer(signer, func(path, version string) ([]byte, error) {
		hash := sumOf("B")
		content, found := recorded[version+".mod"]
		if content == "missing" {
			return nil, os.ErrNotExist
		}
		if found && content != "down" {
			if hash, err = dirhash.Hash1([]string{"go.mod"}, func(string) (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(content)), nil }); err != nil {
				return nil, err
			}
		}
		return fmt.Appendf(nil, "%s %s %s\n%s %s/go.mod %s\n", path, version, sumOf("A"), path, version, hash), nil
	}))
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		answer, found := answers[strings.TrimPrefix(request.URL.Path, "/"+escaped+"/@v/")]
		switch {
		case answer == "down":
			writer.WriteHeader(http.StatusBadGateway)
		case found:
			_, _ = fmt.Fprint(writer, answer)
		case strings.HasPrefix(request.URL.Path, "/lookup/"), strings.HasPrefix(request.URL.Path, "/tile/"):
			database.ServeHTTP(writer, request)
		default:
			writer.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	modules := gomodule.NewClient(gomodule.Options{
		HTTP: server.Client(), Proxy: server.URL, ChecksumDatabase: server.URL, Keys: []string{verifier}, Private: []string{"example.com/private"},
	})
	return upstream.New(server.Client(), server.URL, func() time.Time { return now }).WithModules(modules)
}

func TestGoModules(t *testing.T) {
	t.Parallel()

	about := func(version, date string) string { return fmt.Sprintf(`{"Version": %q, "Time": %q}`, version, date) }
	standard := map[string]string{
		"list":        "v1.2.4\nv1.2.5\nv1.3.0\n",
		"v1.2.4.info": about("v1.2.4", "2026-05-01T00:00:00Z"),
		"v1.2.5.info": about("v1.2.5", "2026-05-12T00:00:00Z"),
		"v1.2.5.mod":  "module example.com/web\n",
		"v1.3.0.mod":  "module example.com/web\n",
	}
	with := func(changes map[string]string) map[string]string {
		answers := map[string]string{}
		for _, source := range []map[string]string{standard, changes} {
			for name, answer := range source {
				answers[name] = answer
			}
		}
		return answers
	}
	good := outcome{availability: facts.Available, content: facts.ContentMatches, claimed: true}
	superseded, retracted, undated, differs := good, good, good, good
	superseded.superseded, retracted.withdrawn, undated.claimed, differs.content = "v1.2.5", "retracted by its author: broken", false, facts.ContentDiffers
	down := outcome{availability: facts.Unreachable, content: facts.ContentUnverified, failed: true}
	missing := outcome{availability: facts.Missing, content: facts.ContentUnverified}

	for _, test := range []struct {
		name    string
		digest  string
		answers map[string]string
		want    outcome
	}{
		{"content hash", sumOf("A"), standard, good},
		{"hash of the go.mod file", sumOf("B"), standard, good},
		{"other content", sumOf("C"), standard, differs},
		{"replaced quickly", sumOf("A"), with(map[string]string{"v1.2.5.info": about("v1.2.5", "2026-05-02T00:00:00Z")}), superseded},
		{"replaced quickly by another module", sumOf("A"), with(map[string]string{"v1.2.5.info": about("v1.2.5", "2026-05-02T00:00:00Z"), "v1.2.5.mod": "module example.com/elsewhere\n"}), good},
		{"no go.mod file of the next version", sumOf("A"), with(map[string]string{"v1.2.5.mod": "down"}), down},
		{"retracted", sumOf("A"), with(map[string]string{"v1.3.0.mod": "module example.com/web\n\nretract v1.2.4 // broken\n"}), retracted},
		{"no date", sumOf("A"), with(map[string]string{"v1.2.4.info": `{"Version": "v1.2.4"}`, "list": "v1.3.0\n"}), undated},
		{"version unknown to the proxy", sumOf("A"), map[string]string{}, missing},
		{"no date to be had", sumOf("A"), with(map[string]string{"v1.2.4.info": "down"}), down},
		{"no list", sumOf("A"), with(map[string]string{"list": "down"}), down},
		{"no newest go.mod file", sumOf("A"), with(map[string]string{"v1.3.0.mod": "down"}), down},
		{"no date of the next version", sumOf("A"), with(map[string]string{"v1.2.5.info": "down"}), down},
		{"database is down", sumOf("A"), with(map[string]string{"/lookup/example.com/web@v1.2.4": "down"}), down},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			update := facts.Update{Datasource: facts.Go, Package: modulePath, NewVersion: "v1.2.4", NewDigest: test.digest}
			release, err := moduleResolver(t, test.answers).Resolve(t.Context(), update, upstream.MergeAnswerAge)
			if got := describe(release, err); got != test.want {
				t.Errorf("outcome = %+v, error %v, want %+v", got, err, test.want)
			}
			if want := time.Date(2026, 5, 2, 0, 0, 0, 0, time.UTC); (release.SupersededAt != nil) != (test.want.superseded != "") || release.SupersededAt != nil && !release.SupersededAt.Equal(want) {
				t.Errorf("followed at %v, want %v", release.SupersededAt, want)
			}
			if confirmed := release.ServedDigest == test.digest; confirmed != (release.Content == facts.ContentMatches) && release.Availability == facts.Available {
				t.Errorf("the database served %q for the pinned %q: %s", release.ServedDigest, test.digest, release.Content)
			}
		})
	}
}

// TestProxyThatServesAnotherModuleFile has go.mod files on the proxy that are
// not the ones in the checksum database.
func TestProxyThatServesAnotherModuleFile(t *testing.T) {
	t.Parallel()

	about := func(version string) string {
		return fmt.Sprintf(`{"Version": %q, "Time": "2026-05-01T00:00:00Z"}`, version)
	}
	const plain, retracting, renamed = "module example.com/web\n", "module example.com/web\n\nretract v1.2.4\n", "module example.com/elsewhere\n"
	for name, test := range map[string]struct {
		file     string
		served   string
		recorded string
	}{
		"the retraction is left out":         {"v1.3.0.mod", plain, retracting},
		"a retraction is made up":            {"v1.3.0.mod", retracting, plain},
		"a renamed patch has its old name":   {"v1.2.5.mod", plain, renamed},
		"a patch is said to be renamed":      {"v1.2.5.mod", renamed, plain},
		"the database lacks what is checked": {"v1.3.0.mod", plain, "missing"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			answers := map[string]string{
				"list": "v1.2.4\nv1.2.5\nv1.3.0\n", "v1.2.4.info": about("v1.2.4"), "v1.2.5.info": about("v1.2.5"), "v1.2.5.mod": plain, "v1.3.0.mod": plain,
			}
			recorded := maps.Clone(answers)
			answers[test.file], recorded[test.file] = test.served, test.recorded
			update := facts.Update{Datasource: facts.Go, Package: modulePath, NewVersion: "v1.2.4", NewDigest: sumOf("A")}
			release, err := lyingModuleResolver(t, answers, recorded).Resolve(t.Context(), update, upstream.MergeAnswerAge)
			want := outcome{availability: facts.Unreachable, content: facts.ContentUnverified, failed: true}
			if got := describe(release, err); got != want || !strings.Contains(err.Error(), strings.TrimSuffix(test.file, ".mod")) {
				t.Errorf("outcome = %+v, error %v, want %+v", got, err, want)
			}
		})
	}
}

func TestNewerVersionsOfModules(t *testing.T) {
	t.Parallel()

	const pseudo = "v0.0.0-20260501000000-0123456789ab"
	for name, test := range map[string]struct {
		version, list, newest, want string
		listed                      bool
		renamed                     string
	}{
		"none":                        {"v1.2.4", "v1.2.3\nv1.2.4\nv1.3.0\n", "", "", true, ""},
		"two":                         {"v1.2.4", "v1.2.4\nv1.2.5\nv1.2.6\nv1.2.7-rc.1\n", "", " v1.2.6 v1.2.5", true, ""},
		"one is retracted":            {"v1.2.4", "v1.2.4\nv1.2.5\nv1.2.6\n", "\nretract v1.2.6\n", " v1.2.5", true, ""},
		"without go.mod":              {"v2.0.0+incompatible", "v2.0.0+incompatible\nv2.0.1+incompatible\n", "", " v2.0.1+incompatible", true, ""},
		"version not listed":          {"v1.2.4", "v1.2.5\n", "", "the list lacks the tag that the registry has just served", false, ""},
		"renamed later":               {"v1.2.4", "v1.2.4\nv1.2.5\nv1.2.6\nv1.2.7\n", "", " v1.2.5", true, "v1.2.6 v1.2.7"},
		"renamed at once":             {"v1.2.4", "v1.2.4\nv1.2.5\n", "", "", true, "v1.2.5"},
		"other numbers in the suffix": {"v1.2.4-r1", "v1.2.4-r1\nv1.2.5-r2\nv1.2.3-r1\n", "", "", true, ""},
		"without a tag":               {pseudo, "", "", "", false, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			answers := map[string]string{"list": test.list}
			for _, version := range append(strings.Fields(test.list), test.version) {
				answers[version+".info"] = fmt.Sprintf(`{"Version": %q, "Time": "2026-05-01T00:00:00Z"}`, version)
				name := modulePath
				if slices.Contains(strings.Fields(test.renamed), version) {
					name = "example.com/elsewhere"
				}
				answers[version+".mod"] = "module " + name + "\n" + test.newest
			}
			resolver := moduleResolver(t, answers)
			release, err := resolver.Resolve(t.Context(), facts.Update{Datasource: facts.Go, Package: modulePath, NewVersion: test.version, NewDigest: sumOf("A")}, upstream.MergeAnswerAge)
			for _, newer := range release.Newer {
				if newer.PublishedAt == nil || !newer.PublishedAt.Equal(time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)) {
					t.Errorf("%s has the date %v", newer.Version, newer.PublishedAt)
				}
			}
			if following(release) != test.want || release.TagsListed != test.listed || name != "without a tag" && (err != nil || !release.TagsListedAt.Equal(now)) {
				t.Errorf("newer = %q, %+v, %v", following(release), release, err)
			}
		})
	}
}

// TestModulesThatCannotBeLookedUp has the only modules whose lookup is refused
// and not answered. No publisher decides about either: nobody is asked.
func TestModulesThatCannotBeLookedUp(t *testing.T) {
	t.Parallel()

	unsupported := outcome{availability: facts.Unsupported, content: facts.ContentUnverified}
	private := facts.Update{Datasource: facts.Go, Package: "example.com/private/lib", NewVersion: "v1.0.0"}
	var asked atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		asked.Add(1)
		writer.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(server.Close)
	_, verifier, err := note.GenerateKey(nil, "sums.example.com")
	if err != nil {
		t.Fatal(err)
	}
	modules := gomodule.NewClient(gomodule.Options{HTTP: server.Client(), Proxy: server.URL, ChecksumDatabase: server.URL, Keys: []string{verifier}, Private: []string{"example.com/private"}})
	resolver := upstream.New(server.Client(), server.URL, func() time.Time { return now }).WithModules(modules)
	release, err := resolver.Resolve(t.Context(), private, upstream.MergeAnswerAge)
	if got := describe(release, err); got != unsupported || release.NotServed || asked.Load() != 0 {
		t.Errorf("private module: %+v, not served: %t, after %d requests", got, release.NotServed, asked.Load())
	}
	public := private
	public.Package = "example.com/public/lib"
	if got := describe(resolver.Resolve(t.Context(), public, upstream.MergeAnswerAge)); got.availability != facts.Missing || asked.Load() == 0 {
		t.Errorf("public module: %+v after %d requests", got, asked.Load())
	}
	without := upstream.New(http.DefaultClient, "", func() time.Time { return now })
	if got := describe(without.Resolve(t.Context(), private, upstream.MergeAnswerAge)); got != unsupported {
		t.Errorf("no module client: %+v", got)
	}
}

// repositories is GitHub as it answers about the repository of a module.
type repositories struct {
	found   github.Repository
	failure error
	asked   []string
}

func (r *repositories) Repository(_ context.Context, name string) (github.Repository, error) {
	r.asked = append(r.asked, name)
	return r.found, r.failure
}

func TestTheRepositoryOfAModuleIsIdentified(t *testing.T) {
	t.Parallel()

	const onGitHub, listed = "github.com/Acme/lib/sub", "go.example.org/lib"
	rules := &policy.Policy{ModuleSources: []policy.ModuleSource{{Module: listed, Repository: "Acme/listed"}}}
	for name, test := range map[string]struct {
		path   string
		gitHub repositories
		number int64
		asked  []string
		failed bool
	}{
		"public":               {onGitHub, repositories{found: github.Repository{ID: 7, FullName: "Acme/lib", Public: true}}, 7, []string{"Acme/lib"}, false},
		"renamed":              {onGitHub, repositories{found: github.Repository{ID: 7, FullName: "acme/other", Public: true}}, 7, []string{"Acme/lib"}, false},
		"private or gone":      {onGitHub, repositories{failure: github.ErrNotFound}, 0, []string{"Acme/lib"}, false},
		"GitHub is down":       {onGitHub, repositories{failure: errors.New("down")}, 0, []string{"Acme/lib"}, true},
		"answer has no number": {onGitHub, repositories{found: github.Repository{FullName: "Acme/lib", Public: true}}, 0, []string{"Acme/lib"}, true},
		"in the policy":        {listed, repositories{found: github.Repository{ID: 7, FullName: "Acme/listed", Public: true}}, 7, []string{"Acme/listed"}, false},
		"below its entry":      {listed + "/sub", repositories{found: github.Repository{ID: 7, FullName: "Acme/listed", Public: true}}, 7, []string{"Acme/listed"}, false},
		"policy, GitHub down":  {listed, repositories{failure: errors.New("down")}, 0, []string{"Acme/listed"}, true},
		"another host":         {modulePath, repositories{found: github.Repository{ID: 7}}, 0, nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			answers := map[string]string{"list": "v1.2.4\n", "v1.2.4.info": `{"Version": "v1.2.4", "Time": "2026-05-01T00:00:00Z"}`, "v1.2.4.mod": "module " + test.path + "\n"}
			resolver := servingModule(t, test.path, answers, answers).WithReleaseRepositories(&test.gitHub, rules.ReleaseRepository)
			release, err := resolver.Resolve(t.Context(), facts.Update{Datasource: facts.Go, Package: test.path, NewVersion: "v1.2.4", NewDigest: sumOf("A")}, upstream.MergeAnswerAge)
			if (err != nil) != test.failed || (release.Availability == facts.Unreachable) != test.failed || release.RepositoryID != test.number || !slices.Equal(test.gitHub.asked, test.asked) {
				t.Errorf("release = %+v, asked %q, %v", release, test.gitHub.asked, err)
			}
			if release.ServedDigest != sumOf("A") {
				t.Errorf("the content the checksum database served is lost: %+v", release)
			}
		})
	}
}
