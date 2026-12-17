package cli_test

import (
	"context"
	"log/slog"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/cli"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/metrics"
	"github.com/sharpintelligence/peephole/internal/programtest"
	"github.com/sharpintelligence/peephole/internal/review"
	"github.com/sharpintelligence/peephole/internal/runnerapi"
	"github.com/sharpintelligence/peephole/internal/store"
	"github.com/sharpintelligence/peephole/internal/store/storetest"
)

const modelStandIn = `#!/bin/sh
source=deploy/web.yaml:1
case "$(cat)" in
*"should this update be made"*) reply=yes ;;
*"need a migration"*) reply=MIGRATION source=SOURCE ;;
*) reply=no ;;
esac
echo "{\"answer\": \"$reply\", \"claims\": [{\"text\": \"As shown.\", \"sources\": [\"$source\"]}]}"
`

type unmovedPull struct{}

func (unmovedPull) PullRequest(context.Context, string, int) (github.PullRequest, error) {
	return github.PullRequest{HeadSHA: storetest.Head, BaseBranch: "main", Open: true}, nil
}

func codeBlock(t *testing.T, documentation, heading string) string {
	t.Helper()
	_, rest, found := strings.Cut(documentation, heading)
	_, rest, opened := strings.Cut(rest, "```sh\n")
	block, _, closed := strings.Cut(rest, "```")
	if !found || !opened || !closed {
		t.Fatalf("no shell example under %q", heading)
	}
	return block
}

func writeProgram(t *testing.T, name, text string) {
	t.Helper()
	programtest.Write(t, name, text)
}

// Runs the two documented commands and the documented script as they are
// written, apart from the address and a flag that ends the runner.
func TestTheDocumentedQuickStartWorks(t *testing.T) {
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skip("the documented script needs jq")
	}
	for name, test := range map[string]struct {
		migration, source string
		want              review.Recommendation
	}{
		"no migration":                      {"no", "deploy/web.yaml:1", review.Approve},
		"a migration of something else":     {"not-here", "deploy/web.yaml:2", review.Approve},
		"nothing shows that it is not here": {"not-here", "https://github.com/acme/web/releases/tag/1.2.4", review.Hold},
		"a migration":                       {"yes", "https://github.com/acme/web/releases/tag/1.2.4", review.Hold},
	} {
		t.Run(name, func(t *testing.T) {
			verdict := followQuickStart(t, strings.NewReplacer("MIGRATION", test.migration, "SOURCE", test.source).Replace(modelStandIn))
			if verdict == nil || verdict.Recommendation != test.want {
				t.Errorf("verdict = %+v, want %s", verdict, test.want)
			}
		})
	}
}

// The documented script knows nothing about parts of the release notes, like
// every reviewer that was written before there were any.
func TestTheDocumentedScriptReviewsLongReleaseNotesInParts(t *testing.T) {
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skip("the documented script needs jq")
	}
	for name, test := range map[string]struct {
		standIn string
		want    review.Recommendation
	}{
		"nothing against it":      {strings.NewReplacer("MIGRATION", "no", "SOURCE", "deploy/web.yaml:1").Replace(modelStandIn), review.Approve},
		"a migration in part two": {strings.NewReplacer("$(cat)", "$(cat | tr -d '\\n')", `*"need a migration"*)`, `*"need a migration"*"This is part 2 of 2"*)`, "MIGRATION", "yes", "SOURCE", "deploy/web.yaml:1").Replace(modelStandIn), review.Hold},
	} {
		t.Run(name, func(t *testing.T) {
			verdict := followQuickStart(t, test.standIn, "1.2.5", "1.2.4")
			if verdict == nil || verdict.Recommendation != test.want {
				t.Errorf("verdict = %+v, want %s", verdict, test.want)
			}
		})
	}
}

// followQuickStart runs the reviewer once for each version with long release
// notes, and once without any.
func followQuickStart(t *testing.T, standIn string, long ...string) *review.Verdict {
	t.Helper()
	page, err := os.ReadFile("../../docs/runners.md")
	if err != nil {
		t.Fatal(err)
	}
	database, databaseURL := storetest.OpenWithURL(t)
	storetest.Offer(t, database, storetest.Snapshot(7))
	if len(long) > 0 {
		storetest.LongNotes(t, storetest.Pool(t, databaseURL), long...)
	}
	api := httptest.NewServer(runnerapi.New(runnerapi.Options{
		Store: database, GitHub: unmovedPull{}, Limits: store.ClaimLimits{Lifetime: time.Hour, MaxAttempts: 1, PerRunner: 1}, VerdictLifetime: time.Hour,
		Logger: slog.New(slog.DiscardHandler), Metrics: &metrics.Registry{}, Now: time.Now,
	}))
	t.Cleanup(api.Close)
	programs := t.TempDir()
	writeProgram(t, filepath.Join(programs, "ask-model"), standIn)
	t.Setenv("PATH", programs+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Chdir(filepath.Dir(tokenConfig(t, databaseURL)))
	writeProgram(t, "review.sh", codeBlock(t, string(page), "### A small review script"))

	lines := strings.Split(strings.TrimSpace(codeBlock(t, string(page), "## Quick start")), "\n")
	if len(lines) != 2 {
		t.Fatalf("the quick start has %d commands", len(lines))
	}
	create, tokenFile, _ := strings.Cut(lines[0], " > ")
	created := run(t, strings.Fields(create)[1:]...)
	if err := os.WriteFile(tokenFile, []byte(created.stdout), 0o600); err != nil || created.code != cli.ExitSuccess { //nolint:gosec // the name comes from our own page
		t.Fatalf("%s: %+v, %v", lines[0], created, err)
	}
	start := strings.Replace(lines[1], "http://peephole:8081", api.URL, 1)
	start = strings.Replace(start, " -- ", " --once -- ", 1)
	for range max(1, len(long)) {
		if reviewed := run(t, strings.Fields(start)[1:]...); reviewed.code != cli.ExitSuccess {
			t.Fatalf("%s: %+v", lines[1], reviewed)
		}
	}
	verdict, err := database.Verdict(t.Context(), storetest.Snapshot(7).Subject)
	if err != nil {
		t.Fatal(err)
	}
	return verdict
}
