package advisory_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/advisory"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
)

var now = time.Date(2026, 5, 20, 12, 0, 0, 0, time.UTC)

type query struct {
	Package struct{ Name, Ecosystem string }
	Version string
	Token   string `json:"page_token"`
}

func osv(t *testing.T, answer func(query) (int, string)) (source *advisory.OSV, calls *atomic.Int32) {
	t.Helper()
	calls = &atomic.Int32{}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		calls.Add(1)
		var asked query
		if err := json.NewDecoder(request.Body).Decode(&asked); err != nil || request.URL.Path != "/v1/query" {
			t.Errorf("request to %s: %v", request.URL, err)
		}
		status, text := answer(asked)
		writer.WriteHeader(status)
		_, _ = io.WriteString(writer, text)
	}))
	t.Cleanup(server.Close)
	return advisory.NewOSV(server.Client(), server.URL, func() time.Time { return now }), calls
}

func update(datasource facts.Datasource, name, before, after string) facts.Update {
	return facts.Update{Datasource: datasource, Package: name, OldVersion: before, NewVersion: after}
}

func TestOSV(t *testing.T) {
	t.Parallel()

	source, calls := osv(t, func(asked query) (int, string) {
		if asked.Package.Name != "example.org/lib" || asked.Package.Ecosystem != "Go" {
			return http.StatusBadRequest, ""
		}
		switch asked.Version + asked.Token {
		case "1.0.0":
			return http.StatusOK, `{"vulns": [{"id": "GHSA-aaaa-bbbb-cccc", "aliases": ["CVE-1"], "database_specific": {"severity": "CRITICAL"}}, {"id": "GO-9", "withdrawn": "2026-01-01T00:00:00Z"}], "next_page_token": "more"}`
		case "1.0.0more":
			return http.StatusOK, `{"vulns": [{"id": "GO-1", "aliases": ["CVE-1"]}, {"id": "GO-2", "database_specific": {"severity": 7}}]}`
		default:
			return http.StatusOK, `{"vulns": [{"id": "GO-2"}]}`
		}
	})
	enricher := &advisory.Enricher{Sources: source.Sources(), Logger: slog.New(slog.DiscardHandler)}
	snapshot := facts.Snapshot{Updates: []facts.Update{update(facts.Go, "example.org/lib", "v1.0.0", "v1.0.1"), update(facts.Go, "example.org/lib", "", "v1.0.1")}}
	for range 2 {
		if err := enricher.Enrich(t.Context(), &snapshot); err != nil {
			t.Fatal(err)
		}
	}
	first, second := snapshot.Advisories.Updates[0], snapshot.Advisories.Updates[1]
	if summary(first.Fixed) != "CVE-1/example.org/lib/critical" || summary(first.Introduced) != "" || summary(first.Unchanged) != "GO-2/example.org/lib/unknown" {
		t.Errorf("result = %+v", first)
	}
	if !first.DataFrom.Equal(now) || first.Scanner != "osv.dev" || first.Fixed[0].URL != "https://osv.dev/vulnerability/GHSA-aaaa-bbbb-cccc" {
		t.Errorf("source = %+v", first)
	}
	if summary(second.Introduced) != "GO-2/example.org/lib/unknown" || second.Fixed != nil {
		t.Errorf("a package that is new: %+v", second)
	}
	if got := calls.Load(); got != 3 {
		t.Errorf("%d requests, want 3", got)
	}
}

func unscannedReason(t *testing.T, source advisory.Source, wanted facts.Update) string {
	t.Helper()
	enricher := &advisory.Enricher{Sources: map[facts.Datasource]advisory.Source{wanted.Datasource: source}, Logger: slog.New(slog.DiscardHandler)}
	snapshot := facts.Snapshot{Updates: []facts.Update{wanted}}
	if err := enricher.Enrich(t.Context(), &snapshot); err != nil {
		t.Fatal(err)
	}
	entry, found := snapshot.Advisories.For(wanted)
	if !found || entry.Fixed != nil || entry.Introduced != nil {
		t.Errorf("entry = %+v, found %t", entry, found)
	}
	return entry.Unscanned
}

func TestOSVWithoutAUsableAnswerIsUnscanned(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		before, after string
		status        int
		body          string
		want          string
	}{
		"range instead of a version": {"^1.0.0", "^1.1.0", http.StatusOK, "{}", "not exact"},
		"version it cannot read":     {"1.0.0", "latest", http.StatusOK, "{}", "not exact"},
		"old version unreadable":     {"latest", "1.0.0", http.StatusOK, "{}", "not exact"},
		"server error":               {"1.0.0", "1.0.1", http.StatusInternalServerError, "", "did not answer"},
		"not JSON":                   {"1.0.0", "1.0.1", http.StatusOK, "<html>", "did not answer"},
		"no identifier":              {"1.0.0", "1.0.1", http.StatusOK, `{"vulns": [{}]}`, "did not answer"},
		"endless pages":              {"1.0.0", "1.0.1", http.StatusOK, `{"next_page_token": "x"}`, "did not answer"},
		"oversized":                  {"1.0.0", "1.0.1", http.StatusOK, strings.Repeat(" ", 32<<20+1), "did not answer"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			source, _ := osv(t, func(query) (int, string) { return test.status, test.body })
			if got := unscannedReason(t, source, update(facts.NPM, "ui", test.before, test.after)); !strings.Contains(got, test.want) {
				t.Errorf("reason = %q, want %q", got, test.want)
			}
		})
	}
	t.Run("down", func(t *testing.T) {
		t.Parallel()

		for _, address := range []string{"http://127.0.0.1:1", "://"} {
			source := advisory.NewOSV(http.DefaultClient, address, time.Now)
			if got := unscannedReason(t, source, update(facts.NPM, "ui", "1.0.0", "1.0.1")); !strings.Contains(got, "did not answer") {
				t.Errorf("reason = %q", got)
			}
		}
	})
}

type published struct {
	advisories []github.SecurityAdvisory
	err        error
}

func (p published) SecurityAdvisories(context.Context, string, string) ([]github.SecurityAdvisory, error) {
	return p.advisories, p.err
}

func repositories(advisories []github.SecurityAdvisory, err error) *advisory.Repositories {
	return &advisory.Repositories{GitHub: published{advisories, err}, Now: func() time.Time { return now }}
}

func TestRepositoryAdvisories(t *testing.T) {
	t.Parallel()

	source := repositories([]github.SecurityAdvisory{
		{ID: "GHSA-1", CVE: "CVE-1", Severity: "critical", URL: "https://github.com/acme/tool/security/advisories/GHSA-1", Ranges: []string{"< 1.2.4"}},
		{ID: "GHSA-2", Severity: "medium", Ranges: []string{"= 0.1", ">= 1.2.4"}},
		{ID: "GHSA-3", Severity: "low", Ranges: []string{"< 1.0"}},
	}, nil)
	scan, err := source.Scan(t.Context(), "acme/shop", update(facts.GitHub, "acme/tool", "v1.2.3", "v1.2.4"))
	if err != nil {
		t.Fatal(err)
	}
	result := advisory.Compare(scan.Before, scan.After)
	if summary(result.Fixed) != "CVE-1/acme/tool/critical" || summary(result.Introduced) != "GHSA-2/acme/tool/moderate" || result.Unchanged != nil {
		t.Errorf("result = %+v", result)
	}
	if clean := unscannedReason(t, repositories(nil, nil), update(facts.GitHub, "acme/tool", "a", "b")); clean != "" {
		t.Errorf("a repository without advisories: %q", clean)
	}
}

func TestRepositoryAdvisoriesThatCannotBeComparedAreUnscanned(t *testing.T) {
	t.Parallel()

	one := func(ranges ...string) []github.SecurityAdvisory {
		return []github.SecurityAdvisory{{ID: "GHSA-1", Ranges: ranges}}
	}
	for name, test := range map[string]struct {
		source  *advisory.Repositories
		changed facts.Update
		want    string
	}{
		"not a repository":    {repositories(nil, nil), update(facts.GitHub, "tool", "1.0", "1.1"), "no advisory database"},
		"not visible":         {repositories(nil, github.ErrNotFound), update(facts.GitHub, "acme/tool", "1.0", "1.1"), "cannot be read"},
		"GitHub fails":        {repositories(nil, errors.New("500")), update(facts.GitHub, "acme/tool", "1.0", "1.1"), "did not answer"},
		"free text":           {repositories(one("everything"), nil), update(facts.GitHub, "acme/tool", "1.0", "1.1"), "GHSA-1"},
		"no range":            {repositories(one(), nil), update(facts.GitHub, "acme/tool", "1.0", "1.1"), "GHSA-1"},
		"new tag unreadable":  {repositories(one("< 1"), nil), update(facts.GitHub, "acme/tool", "1.0", "stable"), "not exact"},
		"old tag unreadable":  {repositories(one("< 1"), nil), update(facts.GitHub, "acme/tool", "stable", "1.1"), "not exact"},
		"unknown build order": {repositories(one("< 1.1+b2"), nil), update(facts.GitHub, "acme/tool", "1.0", "1.1+b1"), "GHSA-1"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if got := unscannedReason(t, test.source, test.changed); !strings.Contains(got, test.want) {
				t.Errorf("reason = %q, want %q", got, test.want)
			}
		})
	}
}

func TestEnricherStopsWhenGitHubMustNotBeAsked(t *testing.T) {
	t.Parallel()

	for _, cause := range []error{&github.RateLimitError{Until: now}, github.ErrCredentials} {
		enricher := &advisory.Enricher{Sources: map[facts.Datasource]advisory.Source{facts.GitHub: repositories(nil, cause)}}
		snapshot := facts.Snapshot{Updates: []facts.Update{update(facts.GitHub, "acme/tool", "1.0", "1.1")}}
		if err := enricher.Enrich(t.Context(), &snapshot); !errors.Is(err, cause) || snapshot.Advisories != nil {
			t.Errorf("error = %v, report = %v", err, snapshot.Advisories)
		}
	}
}

func TestEnricherCoversEveryUpdate(t *testing.T) {
	t.Parallel()

	enricher := &advisory.Enricher{Sources: map[facts.Datasource]advisory.Source{facts.GitHub: repositories(nil, nil)}}
	if enricher.Name() == "" {
		t.Error("no name")
	}
	const tooMany = 201
	for _, test := range []struct {
		count      int
		datasource facts.Datasource
		want       string
	}{{1, facts.Helm, "no advisory database"}, {1, facts.Unrecognised, "no advisory database"}, {tooMany, facts.GitHub, "too many"}} {
		snapshot := facts.Snapshot{}
		for range test.count {
			snapshot.Updates = append(snapshot.Updates, update(test.datasource, "acme/tool", "1.0", "1.1"))
		}
		if err := enricher.Enrich(t.Context(), &snapshot); err != nil {
			t.Fatal(err)
		}
		if len(snapshot.Advisories.Updates) != test.count || !strings.Contains(snapshot.Advisories.Updates[0].Unscanned, test.want) {
			t.Errorf("%s: %d entries, first %+v", test.want, len(snapshot.Advisories.Updates), snapshot.Advisories.Updates[0])
		}
	}
}
