package cli_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/buildinfo"
	"github.com/sharpintelligence/peephole/internal/cli"
)

const (
	syntheticCases = "../../cases/synthetic"
	fakeReviewer   = "../../cases/fake-reviewer.sh"
	oneCase        = "clean-image-patch"
)

func replay(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, problems bytes.Buffer
	code = cli.Run(t.Context(), append([]string{"replay"}, args...), &out, &problems, buildinfo.Info{Version: "test"})
	return code, out.String(), problems.String()
}

func TestReplayPrintsAndComparesResults(t *testing.T) {
	t.Setenv("FAKE_REVIEWER", "hold")

	first, second := filepath.Join(t.TempDir(), "first.json"), filepath.Join(t.TempDir(), "second.json")
	code, stdout, stderr := replay(t, "run", "--cases", syntheticCases, "--only", oneCase+",companion-pin-left-behind", "--runs", "2", "--json", first, "--", fakeReviewer)
	if code != cli.ExitSuccess || !strings.Contains(stdout, "FAKE-REVIEWER") || !strings.Contains(stdout, "merge 2/2") {
		t.Errorf("code %d\n%s\n%s", code, stdout, stderr)
	}
	code, stdout, stderr = replay(t, "run", "--cases", syntheticCases, "--only", oneCase+",companion-pin-left-behind", "--label", "cautious", "--pass-env", "FAKE_REVIEWER", "--json", second, "--", fakeReviewer)
	if code != cli.ExitSuccess || !strings.Contains(stdout, "hold 1/1") {
		t.Errorf("code %d\n%s\n%s", code, stdout, stderr)
	}
	code, stdout, stderr = replay(t, "report", first, second)
	if code != cli.ExitSuccess || !strings.Contains(stdout, "merge 2/2") || !strings.Contains(stdout, "hold 1/1") || !strings.Contains(stdout, "cautious") {
		t.Errorf("code %d\n%s\n%s", code, stdout, stderr)
	}
}

func TestReplayWithoutAReviewerChecksTheCode(t *testing.T) {
	t.Parallel()

	if code, stdout, stderr := replay(t, "run", "--cases", syntheticCases, "--only", oneCase); code != cli.ExitSuccess || !strings.Contains(stdout, "(always hold)") {
		t.Errorf("code %d\n%s\n%s", code, stdout, stderr)
	}
	strict := filepath.Join(t.TempDir(), "policy.yaml")
	policy, err := os.ReadFile(filepath.Join(syntheticCases, "policy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(strict, bytes.Replace(policy, []byte("soak: 7d"), []byte("soak: 60d"), 1), 0o600); err != nil { //nolint:gosec // a temporary file
		t.Fatal(err)
	}
	for _, reviewer := range [][]string{nil, {"--", fakeReviewer}} {
		arguments := append([]string{"run", "--cases", syntheticCases, "--only", oneCase, "--policy", strict}, reviewer...)
		if code, _, stderr := replay(t, arguments...); code != cli.ExitFailure || !strings.Contains(stderr, "did not do what these cases say: "+oneCase) {
			t.Errorf("code %d\n%s", code, stderr)
		}
	}
}

func TestReplayRefusesBadArguments(t *testing.T) {
	t.Parallel()

	broken := filepath.Join(t.TempDir(), "broken.yaml")
	if err := os.WriteFile(broken, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	capture := []string{"capture", "--repository", "acme/shop", "--number", "7", "--expect", "merge", "--why", "routine", "--policy", filepath.Join(syntheticCases, "policy.yaml"), "--output", filepath.Join(t.TempDir(), "case")}
	for name, test := range map[string]struct {
		args []string
		code int
		want string
	}{
		"nothing":             {nil, cli.ExitUsage, "replay needs"},
		"unknown action":      {[]string{"rewind"}, cli.ExitUsage, "replay needs"},
		"run without cases":   {[]string{"run"}, cli.ExitUsage, "--cases"},
		"run with a typo":     {[]string{"run", "--case", "x"}, cli.ExitUsage, "-case"},
		"no runs":             {[]string{"run", "--cases", syntheticCases, "--runs", "0"}, cli.ExitUsage, "--cases"},
		"no policy":           {[]string{"run", "--cases", t.TempDir()}, cli.ExitFailure, "policy.yaml"},
		"broken policy":       {[]string{"run", "--cases", syntheticCases, "--policy", broken}, cli.ExitFailure, "broken.yaml"},
		"unknown case":        {[]string{"run", "--cases", syntheticCases, "--only", "gone"}, cli.ExitFailure, "no such case"},
		"no such reviewer":    {[]string{"run", "--cases", syntheticCases, "--only", oneCase, "--", "./no-such-reviewer"}, cli.ExitFailure, "no-such-reviewer"},
		"result elsewhere":    {[]string{"run", "--cases", syntheticCases, "--only", oneCase, "--json", filepath.Join(t.TempDir(), "gone", "x.json")}, cli.ExitFailure, "gone"},
		"result is a folder":  {[]string{"run", "--cases", syntheticCases, "--only", oneCase, "--json", t.TempDir()}, cli.ExitFailure, "rename"},
		"report of nothing":   {[]string{"report"}, cli.ExitUsage, "result files"},
		"report of no file":   {[]string{"report", "gone.json"}, cli.ExitFailure, "gone.json"},
		"report of another":   {[]string{"report", broken}, cli.ExitFailure, "not a replay result"},
		"capture of nothing":  {[]string{"capture"}, cli.ExitUsage, "--repository"},
		"capture with a typo": {append(capture, "--numbr", "1"), cli.ExitUsage, "numbr"},
		"capture of what code catches without a reason": {append(capture[:len(capture):len(capture)], "--expect", "hold", "--caught-by", "code", "--objection", "companion_pins=yes@a.yaml:1"), cli.ExitUsage, "--reason"},
		"capture with half an objection":                {append(capture, "--objection", "migrations"), cli.ExitUsage, "question=answer@source"},
		"capture with a bad private module":             {append(capture, "--private-module", "git.example//lib"), cli.ExitUsage, "bad module pattern"},
		"capture at no time":                            {append(capture, "--at", "yesterday"), cli.ExitUsage, "--at"},
		"capture without a policy":                      {[]string{"capture", "--repository", "acme/shop", "--number", "7", "--expect", "merge", "--why", "routine", "--output", filepath.Join(t.TempDir(), "case")}, cli.ExitFailure, "policy.yaml"},
		"capture at a bad API":                          {append(capture, "--token-file", broken, "--api-url", "nowhere"), cli.ExitFailure, "API URL"},
		"capture of no pull":                            {append(capture, "--token-file", broken, "--api-url", "http://127.0.0.1:1"), cli.ExitFailure, "cannot record"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if code, _, stderr := replay(t, test.args...); code != test.code || !strings.Contains(stderr, test.want) {
				t.Errorf("code %d\n%s", code, stderr)
			}
		})
	}
}

func shopArchive(t *testing.T, name, content string) string {
	t.Helper()
	var packed bytes.Buffer
	compressed := gzip.NewWriter(&packed)
	files := tar.NewWriter(compressed)
	err := files.WriteHeader(&tar.Header{Name: "shop/" + name, Mode: 0o600, Size: int64(len(content)), Typeflag: tar.TypeReg})
	_, writeErr := io.WriteString(files, content)
	if err := errors.Join(err, writeErr, files.Close(), compressed.Close()); err != nil {
		t.Fatal(err)
	}
	return packed.String()
}

func TestReplayCaptureWritesACase(t *testing.T) {
	t.Setenv("GH_TOKEN", "")
	t.Setenv("GITHUB_TOKEN", "from-the-environment")

	head, base := strings.Repeat("1", 40), strings.Repeat("2", 40)
	answers := map[string]string{
		"/repos/acme/shop/pulls/7":                         `{"number":7,"title":"Change a word","body":"One word.","state":"open","user":{"id":5,"login":"bot"},"commits":1,"changed_files":1,"head":{"ref":"x","sha":"` + head + `","repo":{"full_name":"acme/shop"}},"base":{"ref":"main","sha":"` + base + `","repo":{"full_name":"acme/shop","default_branch":"main"}}}`,
		"/repos/acme/shop/activity":                        `[{"actor":{"id":5,"login":"bot"},"activity_type":"branch_creation","after":"` + head + `","timestamp":"2026-05-02T12:00:00Z"}]`,
		"/repos/acme/shop/issues/7/events":                 `[]`,
		"/repos/acme/shop/compare/" + base + "..." + head:  `{"total_commits":1,"merge_base_commit":{"sha":"` + base + `"},"commits":[{"sha":"` + head + `","parents":[{"sha":"` + base + `"}]}],"files":[{"filename":"a.txt","status":"modified","additions":1,"deletions":1,"patch":"@@ -1 +1 @@\n-a\n+b"}]}`,
		"/repos/acme/shop/git/trees/" + head:               `{"tree":[{"path":"a.txt","mode":"100644","type":"blob","sha":"61780798228d17af2d34fce4cfbdf35556832472","size":2}]}`,
		"/repos/acme/shop/tarball/" + head:                 shopArchive(t, "a.txt", "b\n"),
		"/repos/acme/shop/commits/" + head + "/check-runs": `{"total_count":0}`,
		"/repos/acme/shop/commits/" + head + "/status":     `{"total_count":0}`,
		"/repos/acme/shop/actions/runs":                    `{"total_count":0}`,
	}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		answer, found := answers[request.URL.Path]
		if !found || request.Header.Get("Authorization") != "Bearer from-the-environment" {
			writer.WriteHeader(http.StatusNotFound)
		}
		_, _ = io.WriteString(writer, answer)
	}))
	t.Cleanup(server.Close)
	output := filepath.Join(t.TempDir(), "word")
	arguments := []string{"capture", "--repository", "acme/shop", "--number", "7", "--at", "2026-05-03T00:00:00Z", "--expect", "needs-person", "--caught-by", "code", "--reason", "no-update", "--why", "No update.", "--private-module", "git.example/**", "--policy", filepath.Join(syntheticCases, "policy.yaml"), "--api-url", server.URL, "--output", output}
	code, stdout, stderr := replay(t, arguments...)
	if code != cli.ExitSuccess || !strings.Contains(stdout, "as it was at 2026-05-03T00:00:00Z") || !strings.Contains(stdout, "gap: the description is left out") || strings.Contains(stdout, "no image scan") {
		t.Fatalf("code %d\n%s\n%s", code, stdout, stderr)
	}
	content, err := os.ReadFile(filepath.Join(output, "case.yaml")) //nolint:gosec // a temporary file
	if err != nil || bytes.Contains(content, []byte("from-the-environment")) {
		t.Errorf("error = %v\n%s", err, content)
	}

	t.Setenv("GITHUB_TOKEN", "")
	if code, _, stderr := replay(t, arguments...); code != cli.ExitFailure || !strings.Contains(stderr, "--token-file") {
		t.Errorf("code %d\n%s", code, stderr)
	}
}

func TestReplayAsksAReviewerAloneAboutWhatCodeStops(t *testing.T) {
	t.Setenv("FAKE_REVIEWER", "unsure")

	const stopped = "old-version-of-the-image-elsewhere"
	output := filepath.Join(t.TempDir(), "alone.json")
	arguments := []string{"run", "--cases", syntheticCases, "--only", oneCase + "," + stopped, "--pass-env", "FAKE_REVIEWER", "--json", output}
	code, stdout, stderr := replay(t, append(arguments, "--", fakeReviewer)...)
	if code != cli.ExitSuccess || !strings.Contains(stdout, "unknown 1/1") || strings.Contains(stdout, "Production never sends") || strings.Count(stdout, "unknown 1/1") != 1 {
		t.Errorf("as in production: code %d\n%s\n%s", code, stdout, stderr)
	}
	code, stdout, stderr = replay(t, append(arguments, "--reviewer-alone", "--", fakeReviewer)...)
	if code != cli.ExitSuccess || strings.Count(stdout, "unknown 1/1") != 2 || !strings.Contains(stdout, "Production never sends these prompts") {
		t.Errorf("alone: code %d\n%s\n%s", code, stdout, stderr)
	}
	usual := filepath.Join(t.TempDir(), "usual.json")
	if code, _, stderr := replay(t, "run", "--cases", syntheticCases, "--only", oneCase+","+stopped, "--json", usual, "--", fakeReviewer); code != cli.ExitSuccess {
		t.Fatalf("code %d\n%s", code, stderr)
	}
	if code, stdout, stderr := replay(t, "report", usual, output); code != cli.ExitFailure || stdout != "" || !strings.Contains(stderr, "was made with --reviewer-alone") {
		t.Errorf("a report of both: code %d\n%s\n%s", code, stdout, stderr)
	}
	result, err := os.ReadFile(output) //nolint:gosec // a temporary file
	if err != nil || !bytes.Contains(result, []byte(`"reviewer_alone": true`)) || !bytes.Contains(result, []byte(`"answer": "unknown"`)) {
		t.Errorf("error = %v\n%s", err, result)
	}
}

func TestReplayComparesTwoPolicies(t *testing.T) {
	t.Parallel()

	const mapped = "clean-image-from-another-registry"
	directory := t.TempDir()
	policy, err := os.ReadFile(filepath.Join(syntheticCases, "policy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	before, rest, _ := bytes.Cut(policy, []byte("release_sources:\n"))
	_, after, found := bytes.Cut(rest, []byte("rules:\n"))
	fewer := filepath.Join(directory, "fewer.yaml")
	if err := os.WriteFile(fewer, slices.Concat(before, []byte("rules:\n"), after), 0o600); err != nil || !found { //nolint:gosec // a temporary file
		t.Fatalf("error = %v, found %t", err, found)
	}
	first, second := filepath.Join(directory, "first.json"), filepath.Join(directory, "second.json")
	only := []string{"run", "--cases", syntheticCases, "--only", oneCase + "," + mapped}
	if code, _, stderr := replay(t, append(only, "--label", "all sources", "--json", first)...); code != cli.ExitSuccess {
		t.Fatalf("code %d\n%s", code, stderr)
	}
	if code, _, stderr := replay(t, append(only, "--policy", fewer)...); code != cli.ExitFailure || !strings.Contains(stderr, "nothing asks for the release notes of acme-example/anvil v2.0.2") {
		t.Errorf("without --allow-unused-notes: code %d\n%s", code, stderr)
	}
	code, stdout, stderr := replay(t, append(only, "--policy", fewer, "--allow-unused-notes", "--label", "fewer sources", "--json", second)...)
	if code != cli.ExitFailure || !strings.Contains(stderr, "did not do what these cases say: "+mapped) || !strings.Contains(stdout, "release notes that nothing asks for under this policy: "+mapped) {
		t.Errorf("code %d\n%s\n%s", code, stdout, stderr)
	}
	code, stdout, stderr = replay(t, "report", first, second)
	for _, want := range []string{"CODE CHECKS ALL SOURCES", "CODE CHECKS FEWER SOURCES", "(always approve) all sources", "(always approve) fewer sources", "the same cases as the first result under another policy", "UNEXPECTED"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("%q is missing in\n%s", want, stdout)
		}
	}
	if code != cli.ExitSuccess || strings.Contains(stdout, "cannot be compared") || strings.Contains(stdout, directory) {
		t.Errorf("code %d\n%s\n%s", code, stdout, stderr)
	}
}
