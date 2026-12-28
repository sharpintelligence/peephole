package controller_test

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/miselock/miselocktest"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/upstream"
)

const (
	quillDockerfile = "web/Dockerfile"
	quillArgument   = "dockerfile_args:\n  - {arg: QUILL_VERSION, repository: acme/tool}\n"
	quillBuilt      = "acme/tool 1.2.4, which is the argument QUILL_VERSION of web/Dockerfile"
)

// quillImage downloads two files of the version, with the checksums of another
// version if one is given.
func quillImage(version string, checksumsOf ...string) string {
	sums := quill.At(append(checksumsOf, version)[0])
	line := func(platform, destination string) string {
		return "ADD --checksum=" + sums.Asset(platform).Digest + " https://github.com/acme/tool/releases/download/v${QUILL_VERSION}/quill-${QUILL_VERSION}-" + platform + ".tar.gz /" + destination + "\n"
	}
	return "ARG QUILL_VERSION=" + version + "\n\nFROM scratch\nARG QUILL_VERSION\n" + line("linux-x64", "amd64") + line("linux-arm64", "arm64")
}

// newDockerfileFixture has a pull request that moves quill in a Dockerfile,
// and in the other places that are asked for.
func newDockerfileFixture(t *testing.T, workflow, mise bool) (*fixture, *toolHost) {
	t.Helper()
	f, host := newMiseFixture(t)
	var paths []string
	if workflow {
		paths = append(paths, workflowPath)
		f.has("fork", workflowPath, installing(oldCommit, "v1.2.3", "v1.2.3"))
		f.has(head, workflowPath, installing(oldCommit, "v1.2.3", "v1.2.4"))
	}
	if mise {
		paths = append(paths, "mise.toml", "mise.lock")
	}
	f.changes(append(paths, quillDockerfile)...)
	f.has("fork", quillDockerfile, quillImage("1.2.3"))
	f.has(head, quillDockerfile, quillImage("1.2.4"))
	f.rules(t, toolRules(miseTools+toolInputs+quillArgument))
	return f, host
}

// TestAToolInADockerfileSoaksFromItsFirstSighting has the version in an
// argument alone and together with each other place. It is one update, and one
// row of the ledger, whatever the places are.
func TestAToolInADockerfileSoaksFromItsFirstSighting(t *testing.T) {
	t.Parallel()

	platforms := len(miselocktest.Platforms())
	for name, test := range map[string]struct {
		workflow, mise bool
		files          []string
		artifacts      int
		tool           facts.ToolInput
	}{
		"alone":                 {files: []string{quillDockerfile}, artifacts: 2, tool: facts.ToolInput{}},
		"and in an input":       {workflow: true, files: []string{workflowPath, quillDockerfile}, artifacts: 2, tool: facts.ToolInput{Action: "acme/tools", Input: "tool-version"}},
		"and in mise.toml":      {mise: true, files: []string{quillDockerfile, "mise.toml", "mise.lock"}, artifacts: 2 + platforms, tool: facts.ToolInput{Manager: facts.Mise, Name: "quill"}},
		"and in both of others": {workflow: true, mise: true, files: []string{workflowPath, quillDockerfile, "mise.toml", "mise.lock"}, artifacts: 2 + platforms, tool: facts.ToolInput{Action: "acme/tools", Input: "tool-version", Manager: facts.Mise, Name: "quill"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f, host := newDockerfileFixture(t, test.workflow, test.mise)
			if got := f.poll(t); got.codeOutcome != policy.Hold || got.codes != "soaking verdict-missing" {
				t.Fatalf("first look: %+v", got)
			}
			updates := f.stored(t)
			if len(updates) != 1 {
				t.Fatalf("updates = %+v", updates)
			}
			update, tool := updates[0], test.tool
			tool.Argument, tool.ReleaseTag = "QUILL_VERSION", facts.DefaultToolTag
			if update.OldVersion != "1.2.3" || update.NewVersion != "1.2.4" || !reflect.DeepEqual(*update.Tool, tool) || !slices.Equal(update.Files, test.files) ||
				len(update.LockedArtifacts) != test.artifacts || !slices.Equal(update.LockedLines(), []string{quillDockerfile + ":5", quillDockerfile + ":6"}) || update.Release.Lock != facts.ContentMatches {
				t.Errorf("update = %+v", update)
			}
			rows, err := f.pool.Query(t.Context(), `SELECT DISTINCT version FROM soak_ledger WHERE datasource = 'github-releases' AND version <> '(repository)'`)
			if err != nil {
				t.Fatal(err)
			}
			if versions, err := pgx.CollectRows(rows, pgx.RowTo[string]); err != nil || !slices.Equal(versions, []string{"1.2.4"}) {
				t.Errorf("the ledger has %q, %v", versions, err)
			}
			f.soaked(t)
			f.ask(host)
			if got := f.poll(t); got.codeOutcome != policy.Merge || got.codes != "verdict-missing" {
				t.Errorf("after the soak: %+v", got)
			}
		})
	}
}

// TestChangesOfDockerfilesThatTheCodeRefuses changes one thing at a time of an
// update that has soaked and would be approved.
func TestChangesOfDockerfilesThatTheCodeRefuses(t *testing.T) {
	t.Parallel()

	const (
		unread   = "no-update unexpected-change verdict-missing"
		covered  = ": no check covers this change yet: "
		moved    = " here, and this change moves it in another way elsewhere"
		leftOver = quillDockerfile + ": QUILL_VERSION went from 1.2.3 to 1.2.4, and the SHA-256 paired with it on lines 5 and 6 did not change"
	)
	alone := []string{quillDockerfile + covered + "ARG QUILL_VERSION=1.2.4", leftOver}
	for name, test := range map[string]struct {
		workflow, mise bool
		change         func(*testing.T, *fixture, *toolHost)
		codes          string
		detail         map[policy.Code][]string
	}{
		"the version alone": {change: func(_ *testing.T, f *fixture, _ *toolHost) {
			f.has(head, quillDockerfile, quillImage("1.2.4", "1.2.3"))
		}, codes: unread, detail: map[policy.Code][]string{policy.UnexpectedChange: alone}},
		"the version alone, and the policy does not list it": {change: func(t *testing.T, f *fixture, _ *toolHost) {
			t.Helper()
			f.rules(t, toolRules(miseTools))
			f.has(head, quillDockerfile, quillImage("1.2.4", "1.2.3"))
		}, codes: unread, detail: map[policy.Code][]string{policy.UnexpectedChange: alone}},
		"the version alone, beside mise.toml": {mise: true, change: func(_ *testing.T, f *fixture, _ *toolHost) {
			f.has(head, quillDockerfile, quillImage("1.2.4", "1.2.3"))
		}, codes: "unexpected-change verdict-missing", detail: map[policy.Code][]string{policy.UnexpectedChange: alone}},
		"a checksum that the release does not have": {change: func(_ *testing.T, f *fixture, _ *toolHost) {
			f.has(head, quillDockerfile, strings.Replace(quillImage("1.2.4"), quill.At("1.2.4").Asset("linux-arm64").Digest, "sha256:"+strings.Repeat("e", 64), 1))
		}, codes: "content-mismatch verdict-missing", detail: map[policy.Code][]string{policy.ContentMismatch: {
			quillBuilt + ": web/Dockerfile names an address or a checksum that the release does not have: the checksum for line 6 of web/Dockerfile is not the one that GitHub states for the file",
		}}},
		"a file of the release was replaced": {change: func(_ *testing.T, _ *fixture, h *toolHost) {
			h.releases[0].Assets[len(h.releases[0].Assets)-1].Digest = "sha256:bb"
		}, codes: "soaking tag-moved verdict-missing"},
		"no entry in the policy": {change: func(t *testing.T, f *fixture, _ *toolHost) {
			t.Helper()
			f.rules(t, toolRules(miseTools+toolInputs))
		}, codes: unread},
		"no rule in the policy": {change: func(t *testing.T, f *fixture, _ *toolHost) {
			t.Helper()
			f.rules(t, policyText+quillArgument)
		}, codes: unread},
		"mise.toml goes to another version": {mise: true, change: func(_ *testing.T, f *fixture, _ *toolHost) {
			f.has(head, quillDockerfile, quillImage("1.2.5"))
		}, codes: unread, detail: map[policy.Code][]string{policy.UnexpectedChange: {
			"mise.lock" + covered + "acme/tool goes from 1.2.3 to 1.2.4" + moved, "mise.toml" + covered + "acme/tool goes from 1.2.3 to 1.2.4" + moved,
			quillDockerfile + covered + "acme/tool goes from 1.2.3 to 1.2.5" + moved,
		}}},
		"mise.toml goes to another version than the workflow and the Dockerfile": {workflow: true, mise: true, change: func(_ *testing.T, f *fixture, _ *toolHost) {
			f.has(head, "mise.toml", miselocktest.Config(anvil, quill.At("1.2.5")))
			f.has(head, "mise.lock", miselocktest.Lock(anvil, quill.At("1.2.5")))
		}, codes: unread, detail: map[policy.Code][]string{policy.UnexpectedChange: {
			workflowPath + covered + "(line 8) acme/tool goes from 1.2.3 to 1.2.4" + moved,
			"mise.lock" + covered + "acme/tool goes from 1.2.3 to 1.2.5" + moved, "mise.toml" + covered + "acme/tool goes from 1.2.3 to 1.2.5" + moved,
			quillDockerfile + covered + "acme/tool goes from 1.2.3 to 1.2.4" + moved,
		}}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f, host := newDockerfileFixture(t, test.workflow, test.mise)
			f.soaked(t)
			test.change(t, f, host)
			f.ask(host)
			got := f.poll(t)
			if got.codes != test.codes || got.codeOutcome == policy.Merge {
				t.Errorf("got %+v, want %s", got, test.codes)
			}
			for code, want := range test.detail {
				details := f.details(t, code)
				slices.Sort(details)
				slices.Sort(want)
				if !slices.Equal(details, want) {
					t.Errorf("%s = %q\nwant %q", code, details, want)
				}
			}
		})
	}
}

// hostedJudge answers about every download from another host than github.com.
type hostedJudge struct {
	problem string
	err     error
}

func (h hostedJudge) JudgeDownloads(context.Context, facts.Update, []facts.LockedArtifact) (string, error) {
	return h.problem, h.err
}

// TestADownloadFromAnotherHostNeedsTheListAndTheJudge has a tool that soaked,
// of which one platform comes from a host of its own.
func TestADownloadFromAnotherHostNeedsTheListAndTheJudge(t *testing.T) {
	t.Parallel()

	const problem = "line 6 of web/Dockerfile: the sources disagree about the checksum"
	listed := strings.Replace(quillArgument, "acme/tool}", "acme/tool, hosts: [get.example.org]}", 1)
	elsewhere := func(version string) string {
		return strings.Replace(quillImage(version), "https://github.com/acme/tool/releases/download/v${QUILL_VERSION}/quill-${QUILL_VERSION}-linux-arm64", "https://get.example.org/quill-${QUILL_VERSION}-linux-arm64", 1)
	}
	for name, test := range map[string]struct {
		rules   string
		judge   upstream.HostedDownloads
		codes   string
		outcome policy.Outcome
		detail  string
	}{
		"listed and confirmed": {listed, hostedJudge{}, "verdict-missing", policy.Merge, ""},
		"listed, and something differs": {
			listed, hostedJudge{problem: problem}, "content-mismatch verdict-missing", policy.NeedsPerson, quillBuilt + ": web/Dockerfile names an address or a checksum that was not confirmed: " + problem,
		},
		"listed, and nobody can judge": {
			listed, nil, "content-mismatch verdict-missing", policy.NeedsPerson,
			quillBuilt + ": web/Dockerfile names an address or a checksum that was not confirmed: line 6 of web/Dockerfile: no configuration says how a download from another host than github.com is compared",
		},
		"listed, and the host does not answer": {listed, hostedJudge{err: errors.New("answered 503")}, "", policy.Hold, ""},
		"not listed":                           {quillArgument, hostedJudge{}, "no-update unexpected-change verdict-missing", policy.NeedsPerson, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f, host := newDockerfileFixture(t, false, false)
			f.rules(t, toolRules(test.rules))
			f.has("fork", quillDockerfile, elsewhere("1.2.3"))
			f.has(head, quillDockerfile, elsewhere("1.2.4"))
			f.soaked(t)
			f.ask(host)
			releases := upstream.New(nil, "", time.Now).WithActions(host)
			if test.judge != nil {
				releases = releases.WithHostedDownloads(test.judge)
			}
			f.options.Releases = releases
			got := f.poll(t)
			if got.codeOutcome != test.outcome || test.codes != "" && got.codes != test.codes {
				t.Errorf("got %+v, want %s for %s", got, test.outcome, test.codes)
			}
			if test.detail != "" && !slices.Equal(f.details(t, policy.ContentMismatch), []string{test.detail}) {
				t.Errorf("%q", f.details(t, policy.ContentMismatch))
			}
		})
	}
}
