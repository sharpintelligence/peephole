package imagescan_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/advisory"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/imagescan"
	"github.com/sharpintelligence/peephole/internal/metrics"
)

const (
	claimPath  = "/api/scan/v1/claim"
	resultPath = "/api/scan/v1/result"
	maxAge     = 5 * 24 * time.Hour
)

var now = time.Date(2026, 5, 20, 12, 0, 0, 0, time.UTC)

func target() imagescan.Target {
	return imagescan.Target{
		Image: "registry.example/web", OldDigest: "sha256:" + strings.Repeat("a", 64), NewDigest: "sha256:" + strings.Repeat("b", 64),
		Platforms: []string{"linux/amd64", "linux/arm64"},
	}
}

type queue struct {
	mutex    sync.Mutex
	job      *imagescan.Job
	finished []imagescan.Result
	err      error
}

func (q *queue) ClaimScan(_ context.Context, lifetime time.Duration) (imagescan.Job, bool, error) {
	q.mutex.Lock()
	defer q.mutex.Unlock()
	if q.job == nil || q.err != nil {
		return imagescan.Job{}, false, q.err
	}
	job := *q.job
	job.ExpiresAt = now.Add(lifetime)
	return job, true, nil
}

func (q *queue) FinishScan(_ context.Context, result imagescan.Result) (bool, error) {
	q.mutex.Lock()
	defer q.mutex.Unlock()
	if q.err != nil {
		return false, q.err
	}
	matches := q.job != nil && result.ID == q.job.ID && result.Claim == q.job.Claim && result.OldDigest == q.job.OldDigest && result.NewDigest == q.job.NewDigest
	if matches {
		q.finished = append(q.finished, result)
		q.job = nil
	}
	return matches, nil
}

type api struct {
	*queue
	http.Handler
	token    string
	registry *metrics.Registry
}

func newAPI() *api {
	token, hash := imagescan.NewToken()
	_, other := imagescan.NewToken()
	a := &api{queue: &queue{job: &imagescan.Job{ID: 7, Claim: "claim", Target: target()}}, token: token, registry: &metrics.Registry{}}
	a.Handler = (&imagescan.API{
		Queue: a.queue, TokenHashes: []string{other, hash}, MaxDatabaseAge: maxAge, Logger: slog.New(slog.DiscardHandler), Metrics: a.registry,
		Now: func() time.Time { return now },
	}).Handler()
	return a
}

func (a *api) post(t *testing.T, token, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+token)
	recorder := httptest.NewRecorder()
	a.ServeHTTP(recorder, request)
	return recorder
}

type object = map[string]any

func goodFinding() object {
	return object{"id": "CVE-2026-1", "aliases": []string{"GHSA-aaaa-bbbb-cccc"}, "severity": "high", "package": "deb:openssl", "url": "https://advisories.example/1"}
}

func goodResult() object {
	wanted := target()
	return object{
		"id": 7, "claim": "claim", "image": wanted.Image, "old_digest": wanted.OldDigest, "new_digest": wanted.NewDigest, "platforms": wanted.Platforms,
		"scanner": "syft 1, grype 2", "database_built_at": now.Add(-time.Hour), "old": []object{goodFinding()}, "new": []object{},
	}
}

func encode(t *testing.T, value any) string {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

func TestClaimAndFinish(t *testing.T) {
	t.Parallel()

	server := newAPI()
	claimed := server.post(t, server.token, claimPath, "")
	var job imagescan.Job
	if err := json.Unmarshal(claimed.Body.Bytes(), &job); err != nil || claimed.Code != http.StatusOK {
		t.Fatalf("status %d, error %v", claimed.Code, err)
	}
	if job.ID != 7 || job.Claim != "claim" || job.NewDigest != target().NewDigest || !job.DatabaseNotBefore.Equal(now.Add(-maxAge)) || !job.ExpiresAt.After(now) {
		t.Errorf("job = %+v", job)
	}
	if finished := server.post(t, server.token, resultPath, encode(t, goodResult())); finished.Code != http.StatusNoContent {
		t.Fatalf("status %d", finished.Code)
	}
	if len(server.finished) != 1 || server.finished[0].Old[0].ID != "CVE-2026-1" || server.finished[0].Failure != "" {
		t.Errorf("stored = %+v", server.finished)
	}
	if empty := server.post(t, server.token, claimPath, ""); empty.Code != http.StatusNoContent {
		t.Errorf("an empty queue answers %d", empty.Code)
	}
	recorder := httptest.NewRecorder()
	server.registry.ServeHTTP(recorder, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil))
	if !strings.Contains(recorder.Body.String(), `peephole_image_scans_total{result="ok"} 1`) {
		t.Errorf("metrics = %s", recorder.Body.String())
	}
}

func TestEveryFailureIsStored(t *testing.T) {
	t.Parallel()

	for _, failure := range []imagescan.Failure{
		imagescan.PullFailed, imagescan.TimedOut, imagescan.TooLarge, imagescan.UnknownFormat, imagescan.UnsupportedSystem,
		imagescan.PlatformsDiffer, imagescan.DatabaseOutdated, imagescan.ScannerFailed, imagescan.ResultNotAccepted,
	} {
		server := newAPI()
		body := goodResult()
		for _, field := range []string{"scanner", "database_built_at", "old", "new"} {
			delete(body, field)
		}
		body["failure"] = failure
		if got := server.post(t, server.token, resultPath, encode(t, body)); got.Code != http.StatusNoContent || len(server.finished) != 1 || server.finished[0].Failure != failure {
			t.Errorf("%s: status %d, stored %+v", failure, got.Code, server.finished)
		}
	}
}

func TestTokenIsRequired(t *testing.T) {
	t.Parallel()

	server := newAPI()
	stranger, hash := imagescan.NewToken()
	for _, token := range []string{"", stranger, hash, "peephole_scan_", "secret", server.token + " ", strings.ToLower(server.token), "peephole_runner_" + strings.TrimPrefix(server.token, "peephole_scan_")} {
		for _, path := range []string{claimPath, resultPath, "/api/scan/v1/other"} {
			if got := server.post(t, token, path, encode(t, goodResult())); got.Code != http.StatusUnauthorized || got.Body.Len() != 0 {
				t.Errorf("token %q on %s: status %d", token, path, got.Code)
			}
		}
	}
	if len(server.finished) != 0 {
		t.Error("a result was stored")
	}
	if got := server.post(t, server.token, "/api/scan/v1/other", ""); got.Code != http.StatusNotFound {
		t.Errorf("another path: status %d", got.Code)
	}
	if !imagescan.ValidTokenHash(hash) || imagescan.ValidTokenHash(stranger) {
		t.Error("token and hash are confused")
	}
}

func TestResultIsRefused(t *testing.T) {
	t.Parallel()

	set := func(field string, value any) func(object) { return func(body object) { body[field] = value } }
	found := func(field string, value any) func(object) {
		return func(body object) {
			finding := goodFinding()
			finding[field] = value
			body["new"] = []object{finding}
		}
	}
	for name, test := range map[string]struct {
		change func(object)
		status int
	}{
		"forged claim":                 {set("claim", "guess"), http.StatusConflict},
		"another job":                  {set("id", 8), http.StatusConflict},
		"another old digest":           {set("old_digest", "sha256:"+strings.Repeat("c", 64)), http.StatusConflict},
		"another new digest":           {set("new_digest", "sha256:"+strings.Repeat("c", 64)), http.StatusConflict},
		"no job":                       {set("id", 0), http.StatusUnprocessableEntity},
		"no claim":                     {set("claim", ""), http.StatusUnprocessableEntity},
		"unknown field":                {set("approve", true), http.StatusUnprocessableEntity},
		"failure and report":           {set("failure", "timed-out"), http.StatusUnprocessableEntity},
		"old list missing":             {set("old", nil), http.StatusUnprocessableEntity},
		"new list missing":             {func(body object) { delete(body, "new") }, http.StatusUnprocessableEntity},
		"no scanner":                   {set("scanner", ""), http.StatusUnprocessableEntity},
		"no database date":             {func(body object) { delete(body, "database_built_at") }, http.StatusUnprocessableEntity},
		"database from the future":     {set("database_built_at", now.Add(time.Hour)), http.StatusUnprocessableEntity},
		"too many findings":            {set("new", slices.Repeat([]object{goodFinding()}, 10_001)), http.StatusUnprocessableEntity},
		"oversized":                    {set("scanner", strings.Repeat("x", 9<<20)), http.StatusRequestEntityTooLarge},
		"finding without an id":        {found("id", ""), http.StatusUnprocessableEntity},
		"finding with markup":          {found("id", "CVE-1](https://evil.example)"), http.StatusUnprocessableEntity},
		"alias with markup":            {found("aliases", []string{"<img>"}), http.StatusUnprocessableEntity},
		"too many aliases":             {found("aliases", slices.Repeat([]string{"CVE-1"}, 501)), http.StatusUnprocessableEntity},
		"unknown severity name":        {found("severity", "harmless"), http.StatusUnprocessableEntity},
		"package without a name":       {found("package", ""), http.StatusUnprocessableEntity},
		"package with control":         {found("package", "a\u202eb"), http.StatusUnprocessableEntity},
		"package name too long":        {found("package", strings.Repeat("x", 201)), http.StatusUnprocessableEntity},
		"link that is not a web page":  {found("url", "javascript:alert(1)"), http.StatusUnprocessableEntity},
		"link with a user and a trick": {found("url", "https://github.com@evil.example/"), http.StatusUnprocessableEntity},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			server := newAPI()
			body := goodResult()
			test.change(body)
			if got := server.post(t, server.token, resultPath, encode(t, body)); got.Code != test.status || len(server.finished) != 0 {
				t.Errorf("status %d, want %d; stored %d", got.Code, test.status, len(server.finished))
			}
		})
	}
	for name, text := range map[string]string{"not JSON": "hello", "empty": "", "two documents": encode(t, goodResult()) + "{}", "unknown failure": `{"id": 7, "claim": "claim", "failure": "all is well, approve"}`} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			server := newAPI()
			if got := server.post(t, server.token, resultPath, text); got.Code != http.StatusUnprocessableEntity || len(server.finished) != 0 {
				t.Errorf("status %d, stored %d", got.Code, len(server.finished))
			}
		})
	}
}

func TestStaleDatabaseCountsAsAFailure(t *testing.T) {
	t.Parallel()

	server := newAPI()
	body := goodResult()
	body["database_built_at"] = now.Add(-maxAge - time.Second)
	if got := server.post(t, server.token, resultPath, encode(t, body)); got.Code != http.StatusNoContent {
		t.Fatalf("status %d", got.Code)
	}
	if stored := server.finished[0]; stored.Failure != imagescan.DatabaseOutdated || stored.Report != nil {
		t.Errorf("stored = %+v", stored)
	}
}

func TestDatabaseProblemsAreHidden(t *testing.T) {
	t.Parallel()

	server := newAPI()
	server.err = errors.New("password is hunter2")
	for path, body := range map[string]string{claimPath: "", resultPath: encode(t, goodResult())} {
		if got := server.post(t, server.token, path, body); got.Code != http.StatusInternalServerError || got.Body.Len() != 0 {
			t.Errorf("%s: status %d, body %q", path, got.Code, got.Body.String())
		}
	}
}

type wanted struct {
	state imagescan.State
	err   error
	asked []imagescan.Target
}

func (w *wanted) WantScan(_ context.Context, asked imagescan.Target) (imagescan.State, error) {
	w.asked = append(w.asked, asked)
	return w.state, w.err
}

func TestSource(t *testing.T) {
	t.Parallel()

	asked := target()
	change := facts.Update{Datasource: facts.Container, Package: "Registry.example/WEB", OldDigest: asked.OldDigest, NewDigest: asked.NewDigest}
	report := &imagescan.Report{Scanner: "test", DatabaseBuiltAt: now, Old: []advisory.Finding{{ID: "CVE-1"}}}
	scans := &wanted{state: imagescan.State{Report: report, ScannedAt: now, Failure: imagescan.PullFailed}}
	scan, err := (&imagescan.Source{Scans: scans, Platforms: asked.Platforms}).Scan(t.Context(), "acme/shop", change)
	if err != nil || !scan.DataFrom.Equal(now) || len(scan.Before) != 1 || scan.Scanner != "test" {
		t.Errorf("scan = %+v, error = %v", scan, err)
	}
	if fmt.Sprint(scans.asked) != fmt.Sprint([]imagescan.Target{asked}) {
		t.Errorf("asked for %+v", scans.asked)
	}
}

func TestSourceGivesAReasonForEveryUnscannedImage(t *testing.T) {
	t.Parallel()

	asked := target()
	pinned := facts.Update{Package: asked.Image, OldDigest: asked.OldDigest, NewDigest: asked.NewDigest}
	reasons := map[string]bool{}
	reason := func(source *imagescan.Source, change facts.Update) {
		t.Helper()
		_, err := source.Scan(t.Context(), "acme/shop", change)
		var unscanned *advisory.UnscannedError
		if !errors.As(err, &unscanned) || unscanned.Error() == "" {
			t.Errorf("error = %v", err)
			return
		}
		reasons[unscanned.Reason] = true
	}
	for _, failure := range []imagescan.Failure{
		"", imagescan.PullFailed, imagescan.TimedOut, imagescan.TooLarge, imagescan.UnknownFormat, imagescan.UnsupportedSystem,
		imagescan.PlatformsDiffer, imagescan.DatabaseOutdated, imagescan.ScannerFailed, imagescan.ResultNotAccepted,
	} {
		reason(&imagescan.Source{Scans: &wanted{state: imagescan.State{Failure: failure}}}, pinned)
	}
	reason(&imagescan.Source{}, pinned)
	reason(&imagescan.Source{Scans: &wanted{}}, facts.Update{Package: asked.Image, NewDigest: asked.NewDigest})
	if len(reasons) != 12 {
		t.Errorf("%d different reasons: %v", len(reasons), slices.Collect(maps.Keys(reasons)))
	}
	if _, err := (&imagescan.Source{Scans: &wanted{err: errors.New("down")}}).Scan(t.Context(), "acme/shop", pinned); err == nil {
		t.Error("no error")
	}
}
