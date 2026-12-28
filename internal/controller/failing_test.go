package controller_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/mod/sumdb"
	"golang.org/x/mod/sumdb/dirhash"
	"golang.org/x/mod/sumdb/note"

	"github.com/sharpintelligence/peephole/internal/controller"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/forgejo"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/gomodule"
	"github.com/sharpintelligence/peephole/internal/material"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/pypi/pypitest"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/store"
	"github.com/sharpintelligence/peephole/internal/upstream"
)

const (
	lasting     = "keeps-failing"
	forgeHost   = "codeberg.org"
	forgePolicy = policyText + `
  - {name: rebuilds, datasources: [docker], packages: ["**"], paths: ["**"], kinds: [digest], soak: 7d}
release_sources:
  - {image: registry.example/web, repository: acme/web, forgejo: codeberg.org}
`
)

// later lets time pass between the polls of a fixture.
type later struct {
	*fixture
	t      *testing.T
	passed time.Duration
}

func (f *fixture) later(t *testing.T) *later {
	t.Helper()
	story := &later{fixture: f, t: t}
	f.options.Now = func() time.Time { return time.Now().Add(story.passed) }
	return story
}

// pollAfter polls once more, some time after the one before.
func (l *later) pollAfter(duration time.Duration) (logged, error) {
	l.t.Helper()
	l.passed += duration
	err := controller.New(l.options).Poll(l.t.Context())
	return l.latest(l.t), err
}

// refusingModules has a proxy that lists a later version of a module, of which
// the checksum database has no record until it is accepted.
func refusingModules(t *testing.T, accepted *bool) *upstream.Resolver {
	t.Helper()
	const file = "module example.com/web\n"
	signer, verifier, err := note.GenerateKey(nil, "sums.example.com")
	if err != nil {
		t.Fatal(err)
	}
	database := sumdb.NewServer(sumdb.NewTestServer(signer, func(path, version string) ([]byte, error) {
		if version == "v1.2.5" && !*accepted {
			return nil, os.ErrNotExist
		}
		hash, err := dirhash.Hash1([]string{"go.mod"}, func(string) (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(file)), nil })
		return fmt.Appendf(nil, "%s %s h1:%s=\n%s %s/go.mod %s\n", path, version, strings.Repeat("A", 43), path, version, hash), err
	}))
	answers := map[string]string{
		"list": "v1.2.4\nv1.2.5\n", "v1.2.4.mod": file, "v1.2.5.mod": file,
		"v1.2.4.info": `{"Version": "v1.2.4", "Time": "2026-01-01T00:00:00Z"}`, "v1.2.5.info": `{"Version": "v1.2.5", "Time": "2026-02-01T00:00:00Z"}`,
	}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if answer, found := answers[strings.TrimPrefix(request.URL.Path, "/example.com/web/@v/")]; found {
			_, _ = io.WriteString(writer, answer)
			return
		}
		database.ServeHTTP(writer, request)
	}))
	t.Cleanup(server.Close)
	modules := gomodule.NewClient(gomodule.Options{HTTP: server.Client(), Proxy: server.URL, ChecksumDatabase: server.URL, Keys: []string{verifier}})
	return upstream.New(server.Client(), server.URL, time.Now).WithModules(modules)
}

// forgeThatAnswers is the real client of a Forgejo server that gives one
// answer to every request.
func forgeThatAnswers(t *testing.T, status int) *forgejo.Client {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		if status == http.StatusTemporaryRedirect {
			writer.Header().Set("Location", "https://"+forgeHost+"/api/v1/repositories/7")
		}
		writer.WriteHeader(status)
	}))
	t.Cleanup(server.Close)
	transport := server.Client().Transport.(*http.Transport).Clone()
	transport.TLSClientConfig.ServerName = "example.com"
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	return &forgejo.Client{HTTP: &http.Client{Transport: transport}}
}

// onForge gives a fixture the desk that reads release notes from a Forgejo
// server, and an update that has soaked.
func onForge(t *testing.T, status int) *fixture {
	t.Helper()
	f := newFixture(t)
	rules, err := policy.Parse([]byte(forgePolicy))
	if err != nil {
		t.Fatal(err)
	}
	f.options.Policy = rules
	f.soaked(t)
	f.options.Reviews = &material.Desk{GitHub: &publishers{}, Forge: forgeThatAnswers(t, status), Store: f.database, Policy: rules, Sources: "digest", GitHubCom: true}
	return f
}

func TestAFailureThatLastsReachesAPerson(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		prepare func(t *testing.T) (f *fixture, repair func())
		cause   string
		isError bool
	}{
		"a Go version the checksum database refuses to record": {func(t *testing.T) (*fixture, func()) {
			t.Helper()
			f, modules := withModules(t, modulePolicy)
			modules.result.Updates[0].NewDigest = "h1:" + strings.Repeat("A", 43) + "="
			accepted := false
			f.options.Releases = refusingModules(t, &accepted)
			return f, func() { accepted = true }
		}, "v1.2.5", false},
		"a proven rebuild whose repository on a Forgejo server was renamed": {func(t *testing.T) (*fixture, func()) {
			t.Helper()
			f := onForge(t, http.StatusTemporaryRedirect)
			f.gitHub.contents = map[string]string{"fork deploy/values.yaml": webImage("1.2.4", "a"), head + " deploy/values.yaml": webImage("1.2.4", "b")}
			if err := f.database.RememberTag(t.Context(), store.TagProof{Repository: forgeHost + "/acme/web", Tag: "v1.2.4", Object: "first"}); err != nil {
				t.Fatal(err)
			}
			return f, func() { f.options.Reviews = nil }
		}, "redirect", true},
		"a Forgejo server that answers 401": {func(t *testing.T) (*fixture, func()) {
			t.Helper()
			f := onForge(t, http.StatusUnauthorized)
			return f, func() { f.options.Reviews = nil }
		}, "401", true},
		"a Forgejo server that answers 403": {func(t *testing.T) (*fixture, func()) {
			t.Helper()
			f := onForge(t, http.StatusForbidden)
			return f, func() { f.options.Reviews = nil }
		}, "403", true},
		"a later version of a package without files": {func(t *testing.T) (*fixture, func()) {
			t.Helper()
			f, index := withLock(t, lockPolicy)
			index.Publish(lockedGlob, "3.4.2", pypitest.Release{})
			return f, func() {
				index.Publish(lockedGlob, "3.4.2", pypitest.Release{Files: globAt("3.4.2", "2026-06-01T00:00:00.000000Z").Files})
			}
		}, "the later version 3.4.2: pypi.org states no file with an upload time", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f, repair := test.prepare(t)
			story := f.later(t)
			for _, duration := range []time.Duration{0, 23 * time.Hour} {
				if got, err := story.pollAfter(duration); got.outcome != policy.Hold || strings.Contains(got.codes, lasting) || (err != nil) != test.isError {
					t.Fatalf("after %s: %+v, %v", story.passed, got, err)
				}
			}
			if got, err := story.pollAfter(2 * time.Hour); got.outcome != policy.NeedsPerson || !strings.Contains(got.codes, lasting) || (err != nil) != test.isError {
				t.Errorf("after %s: %+v, %v", story.passed, got, err)
			}
			text := f.gitHub.comments[firstComment]
			start := strings.Index(text, "- keeps-failing (needs a person): `not once since ")
			if start < 0 {
				t.Fatalf("the comment does not name the failure: %s", text)
			}
			line, _, _ := strings.Cut(text[start:], "\n")
			if !strings.Contains(line, test.cause) || !strings.HasSuffix(line, "`") {
				t.Errorf("the comment does not name the cause %q: %s", test.cause, line)
			}
			repair()
			if got, err := story.pollAfter(time.Minute); err != nil || got.outcome != policy.Hold || strings.Contains(got.codes, lasting) {
				t.Errorf("after the first success: %+v, %v", got, err)
			}
		})
	}
}

func TestAnUnreachableRegistryNeedsAPersonAndRestartsNoSoak(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.options.Verdicts = verdicts{recommendation: review.Approve}
	story := f.later(t)
	if got, err := story.pollAfter(0); err != nil || got.codes != "soaking" {
		t.Fatalf("%+v, %v", got, err)
	}
	f.aged(t, 8*day)
	served := f.releases.release
	f.releases.release, f.releases.err = facts.Release{Availability: facts.Unreachable, Content: facts.ContentUnverified}, errDown
	for _, step := range []struct {
		after   time.Duration
		outcome policy.Outcome
	}{{time.Minute, policy.Hold}, {23 * time.Hour, policy.Hold}, {2 * time.Hour, policy.NeedsPerson}} {
		if got, err := story.pollAfter(step.after); err != nil || got.outcome != step.outcome || !strings.Contains(got.codes, "registry-unreachable") {
			t.Errorf("after %s: %+v, %v", story.passed, got, err)
		}
	}
	served.CheckedAt = f.options.Now()
	f.releases.release, f.releases.err = served, nil
	if got, err := story.pollAfter(0); err != nil || got.codeOutcome != policy.Merge {
		t.Errorf("after the registry answered: %+v, %v", got, err)
	}
}

// numbered fails with another text every time.
type numbered struct{ lookups int }

func (n *numbered) Resolve(context.Context, facts.Update, time.Duration) (facts.Release, error) {
	n.lookups++
	return facts.Release{Availability: facts.Unreachable, Content: facts.ContentUnverified}, fmt.Errorf("connection %d was reset", n.lookups)
}

func TestAnErrorWithAnotherTextEachTimeIsToldOnceADay(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.options.Releases = &numbered{}
	story := f.later(t)
	for _, step := range []struct {
		after     time.Duration
		decisions int
		told      string
	}{{0, 1, ""}, {25 * time.Hour, 2, "connection 2 was reset"}, {time.Hour, 2, "connection 2 was reset"}, {time.Hour, 2, "connection 2 was reset"}, {24 * time.Hour, 3, "connection 5 was reset"}} {
		if _, err := story.pollAfter(step.after); err != nil {
			t.Fatal(err)
		}
		if got := len(f.decisions(t)); got != step.decisions || !strings.Contains(f.gitHub.comments[firstComment], step.told) {
			t.Errorf("after %s: %d decisions, want %d, and %q in %s", story.passed, got, step.decisions, step.told, f.gitHub.comments[firstComment])
		}
	}
}

func TestAnExaminationThatNeverEndsInADecisionReachesAPerson(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.gitHub.failures["reread"] = errors.New("read https://downloads.example/a?signature=secret: down")
	story := f.later(t)
	for _, duration := range []time.Duration{0, 23 * time.Hour} {
		story.passed += duration
		if err := controller.New(f.options).Poll(t.Context()); err == nil || len(f.decisions(t)) != 0 {
			t.Fatalf("after %s: %v, %+v", story.passed, err, f.decisions(t))
		}
	}
	for _, duration := range []time.Duration{2 * time.Hour, time.Minute} {
		if got, err := story.pollAfter(duration); err == nil || got.outcome != policy.NeedsPerson || got.codes != lasting || len(f.decisions(t)) != 1 {
			t.Errorf("after %s: %+v, %v", story.passed, got, err)
		}
	}
	if text := f.gitHub.comments[firstComment]; !strings.Contains(text, "the examination: read https://downloads.example/a?…") || strings.Contains(text, "secret") {
		t.Errorf("comment = %s", text)
	}
	delete(f.gitHub.failures, "reread")
	if got, err := story.pollAfter(time.Minute); err != nil || got.codes != "soaking verdict-missing" {
		t.Errorf("after the first success: %+v, %v", got, err)
	}
}

func TestAFailureThatCannotBeNotedLeavesNoDecision(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.gitHub.failures["pushes"] = errors.New("no answer")
	f.options.Store = &faultyStore{Store: f.options.Store, failing: "failures", calls: map[string]int{}}
	if err := controller.New(f.options).Poll(t.Context()); !errors.Is(err, errDown) || len(f.decisions(t)) != 0 {
		t.Errorf("error = %v, decisions = %+v", err, f.decisions(t))
	}
}

// picky refuses to record a decision together with the facts about its updates.
type picky struct{ controller.Store }

func (p picky) Record(ctx context.Context, lease store.Lease, decision policy.Decision, snapshot facts.Snapshot, build string) (int64, bool, error) {
	if len(snapshot.Updates) > 0 {
		return 0, false, errDown
	}
	return p.Store.Record(ctx, lease, decision, snapshot, build)
}

// TestAFailureAfterTheFactsWereGatheredReachesAPerson has examinations that
// gather every fact and then end without a decision.
func TestAFailureAfterTheFactsWereGatheredReachesAPerson(t *testing.T) {
	t.Parallel()

	for name, prepare := range map[string]func(t *testing.T) (f *fixture, repair func()){
		"the decision cannot be recorded": func(t *testing.T) (*fixture, func()) {
			t.Helper()
			f := newFixture(t)
			f.soaked(t)
			f.options.Store = picky{f.database}
			return f, func() { f.options.Store = f.database }
		},
		"earlier merges are unknown": func(t *testing.T) (*fixture, func()) {
			t.Helper()
			m := newMerging(t)
			m.options.Merging.Log = brokenLog{m.database, "before"}
			return m.fixture, func() { m.options.Merging.Log = m.database }
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f, repair := prepare(t)
			for _, step := range []struct {
				passed  time.Duration
				lasting bool
			}{{0, false}, {23 * time.Hour, false}, {2 * time.Hour, true}} {
				if _, err := f.pool.Exec(t.Context(), `UPDATE failing_examinations SET failing_since = failing_since - $1::interval, described_at = described_at - $1::interval`, step.passed); err != nil {
					t.Fatal(err)
				}
				err := controller.New(f.options).Poll(t.Context())
				if got := f.latest(t); !errors.Is(err, errDown) || (got.codes == lasting) != step.lasting || (got.outcome == policy.NeedsPerson) != step.lasting {
					t.Errorf("another %s later: %+v, %v", step.passed, got, err)
				}
			}
			repair()
			err := controller.New(f.options).Poll(t.Context())
			if got := f.latest(t); err != nil || strings.Contains(got.codes, lasting) {
				t.Errorf("after the first success: %+v, %v", got, err)
			}
			if noted := f.noted(t); noted != 0 {
				t.Errorf("%d failures are still noted", noted)
			}
		})
	}
}

func (f *fixture) noted(t *testing.T) int {
	t.Helper()
	var noted int
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM failing_examinations`).Scan(&noted); err != nil {
		t.Fatal(err)
	}
	return noted
}

func TestWhatIsNoFailureOfAnUpdate(t *testing.T) {
	t.Parallel()

	for name, prepare := range map[string]func(*fixture){
		"nothing failed": func(*fixture) {},
		"rate limit":     func(f *fixture) { f.gitHub.failures["read"] = &github.RateLimitError{Until: time.Now()} },
		"no credentials": func(f *fixture) { f.gitHub.failures["read"] = github.ErrCredentials },
		"the lease moved": func(f *fixture) {
			f.options.Store = &faultyStore{Store: f.options.Store, failing: "moved", acquire: 2, calls: map[string]int{}}
		},
		"a panic": func(f *fixture) { f.options.GitHub = unreadable{f.gitHub} },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newFixture(t)
			prepare(f)
			_ = controller.New(f.options).Poll(t.Context())
			if noted := f.noted(t); noted != 0 {
				t.Errorf("%d failures are noted", noted)
			}
		})
	}
}

// oldScan has a result from a database that nobody has renewed for a month.
type oldScan struct{ scan }

func (o oldScan) Enrich(ctx context.Context, snapshot *facts.Snapshot) error {
	err := o.scan.Enrich(ctx, snapshot)
	for index := range snapshot.Advisories.Updates {
		snapshot.Advisories.Updates[index].DataFrom = time.Now().Add(-30 * day)
	}
	return err
}

func TestEveryGapInTheFactsIsAFailedStep(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		prepare func(*fixture)
		want    string
	}{
		"step":       {func(f *fixture) { f.gitHub.failures["pushes"] = errDown }, "push history: down"},
		"enricher":   {func(f *fixture) { f.options.Enrichers = []controller.Enricher{scan{err: errDown}} }, "advisory scan: down"},
		"verdict":    {func(f *fixture) { f.options.Verdicts = verdicts{err: errDown} }, "reviewer verdict: down"},
		"empty file": {func(f *fixture) { f.gitHub.contents[head+" deploy/values.yaml"] = "" }, "content of deploy/values.yaml: there is none before or after the change"},
		"list of tags": {func(f *fixture) {
			release := &f.releases.release
			release.TagsListed, release.TagsUnlisted, release.ListFailure = false, "it took too long", `Get "https://registry.example/list?last=secret": down`
		}, `list of tags for registry.example/web 1.2.4: Get "https://registry.example/list?…": down`},
		"old scan":         {func(f *fixture) { f.options.Enrichers = []controller.Enricher{oldScan{}} }, "vulnerability data for registry.example/web 1.2.4: the advisory data is older than the policy allows"},
		"too many updates": {func(f *fixture) { manyUpdates(f.gitHub) }, "registry lookups: the change has 201 updates, more than the 200 that are looked up"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newFixture(t)
			test.prepare(f)
			if err := controller.New(f.options).Poll(t.Context()); err != nil {
				t.Fatal(err)
			}
			var steps, causes []string
			if err := f.pool.QueryRow(t.Context(), `SELECT steps, causes FROM failing_examinations`).Scan(&steps, &causes); err != nil {
				t.Fatal(err)
			}
			if got := steps[0] + ": " + causes[0]; len(steps) != 1 || got != test.want {
				t.Errorf("steps %q failed with %q, want %q", steps, causes, test.want)
			}
		})
	}
}
