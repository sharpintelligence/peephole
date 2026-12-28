package controller_test

import (
	"context"
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/controller"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/pinfix"
	"github.com/sharpintelligence/peephole/internal/policy"
)

const (
	toolsDockerfile = "build/Dockerfile"
	roleDefaults    = "roles/lantern/defaults/main.yml"
	releaseWorkflow = ".github/workflows/release.yml"
	pairedText      = "paired with it"
	lanternRelease  = "https://github.com/acme/lantern/releases/download/v"
)

type tools struct {
	base, lantern, compass, lanternSum string
}

func released() tools {
	return tools{base: "3.20.1", lantern: "2.4.0", compass: "0.9.1", lanternSum: "c"}
}

func sum(letter string) string {
	return strings.Repeat(letter, 64)
}

// dockerfile has the checksums of two tools side by side, fifty lines below their versions.
func (t tools) dockerfile() string {
	lines := []string{
		"FROM registry.example/base:" + t.base + "@sha256:" + sum(t.base[len(t.base)-1:]),
		"ARG LANTERN_VERSION=" + t.lantern,
		"ARG COMPASS_VERSION=" + t.compass,
		"ARG BUILD_VERSION=7",
	}
	for step := range 50 {
		lines = append(lines, fmt.Sprintf("RUN echo step %d", step))
	}
	lines = append(lines,
		"ADD --checksum=sha256:"+sum("a")+" https://github.com/acme/compass/releases/download/v${COMPASS_VERSION}/compass_linux_amd64.tar.gz /compass-amd64.tar.gz",
		"ADD --checksum=sha256:"+sum(t.lanternSum)+" "+lanternRelease+"${LANTERN_VERSION}/lantern_${LANTERN_VERSION}_linux_amd64.tar.gz /lantern-amd64.tar.gz",
		"ADD --checksum=sha256:"+sum("b")+" https://github.com/acme/compass/releases/download/v${COMPASS_VERSION}/compass_linux_arm64.tar.gz /compass-arm64.tar.gz",
		"ADD --checksum=sha256:"+sum("d")+" "+lanternRelease+"$LANTERN_VERSION/lantern_${LANTERN_VERSION}_linux_arm64.tar.gz /lantern-arm64.tar.gz",
		"",
	)
	return strings.Join(lines, "\n")
}

func downloads(version string, stages, count, size int) string {
	var text strings.Builder
	text.WriteString("FROM registry.example/base:3.20.1@sha256:" + sum("1") + "\n" + strings.Repeat("ARG LANTERN_VERSION="+version+"\n", stages))
	for index := range count {
		fmt.Fprintf(&text, "ADD --checksum=sha256:%s %s${LANTERN_VERSION}/lantern-%d.tar.gz /lantern-%d.tar.gz\n", sum("c"), lanternRelease, index, index)
	}
	if size > text.Len() {
		text.WriteString("# " + strings.Repeat("-", size-text.Len()-3) + "\n")
	}
	return text.String()
}

func manyVersions(version string, count int) string {
	var text strings.Builder
	text.WriteString("FROM registry.example/base:3.20.1@sha256:" + sum("1") + "\n")
	for index := range count {
		fmt.Fprintf(&text, "ARG TOOL%d_VERSION=%s\n", index, version)
	}
	for index := range count {
		fmt.Fprintf(&text, "ADD --checksum=sha256:%s https://github.com/acme/tool/releases/download/v${TOOL%d_VERSION}/tool.tar.gz /tool-%d.tar.gz\n", sum("c"), index, index)
	}
	return text.String()
}

func roleText(version string) string {
	return "lantern_version: \"" + version + "\"\nlantern_url: \"" + lanternRelease + "{{ lantern_version }}/lantern_linux_amd64.tar.gz\"\nlantern_sha256: \"" + sum("c") + "\"\nlantern_port: 8080\n"
}

func workflowText(version string) string {
	return "on: push\nenv:\n  LANTERN_VERSION: " + version + "\n  LANTERN_SHA256: " + sum("c") + "\njobs:\n  release:\n    runs-on: ubuntu-latest\n    steps:\n      - run: ./install-lantern.sh\n"
}

func inputText(version string) string {
	return "on: push\njobs:\n  release:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: ./.github/actions/scan\n        with:\n          lantern-version: " + version + "\n"
}

func lanternRule(repository string) map[string][]pinfix.Rule {
	return map[string][]pinfix.Rule{repository: {{
		File: releaseWorkflow, Version: "env.LANTERN_VERSION",
		Checksums: map[string]string{"env.LANTERN_SHA256": lanternRelease + "{version}/lantern_linux_amd64.tar.gz"},
	}}}
}

type edit struct {
	path, before, after, beforeMode string
}

func (e edit) file() change.File {
	return change.File{Path: e.path, SHA: head + " " + e.path, Status: "modified", Patch: "@@ -1 +1 @@\n-version: old\n+version: new"}
}

type quietLedger struct{}

func (quietLedger) Observe(context.Context, facts.Update, facts.Observation) error { return nil }

func (quietLedger) Sightings(context.Context, facts.Update) (facts.Sightings, error) {
	return facts.Sightings{}, nil
}

func (quietLedger) StillGone(context.Context, facts.Update) (bool, error) { return false, nil }

func (quietLedger) FilesReturnedAt(context.Context, facts.Update) (time.Time, error) {
	return time.Time{}, nil
}

func (quietLedger) DateTags(context.Context, facts.Update, []string, time.Duration) (map[string]facts.TagDates, error) {
	return nil, nil
}

func gitHubWith(edits ...edit) *fakeGitHub {
	gitHub := newGitHub()
	gitHub.comparison.Files, gitHub.contents, gitHub.modes = nil, map[string]string{}, map[string]string{}
	for _, edited := range edits {
		file := edited.file()
		gitHub.comparison.Files = append(gitHub.comparison.Files, file)
		gitHub.contents[file.SHA] = edited.after
		if edited.before != "" {
			gitHub.contents["fork "+edited.path], gitHub.modes["fork "+edited.path] = edited.before, edited.beforeMode
		}
	}
	gitHub.pulls[0].ChangedFiles = len(edits)
	return gitHub
}

func details(decision policy.Decision) (notes, others []string) {
	for _, reason := range decision.Reasons {
		text := string(reason.Code) + " " + string(reason.Outcome) + " " + reason.Detail
		if strings.Contains(reason.Detail, pairedText) {
			notes = append(notes, strings.TrimPrefix(text, "unexpected-change needs-person "))
		} else {
			others = append(others, text)
		}
	}
	return notes, others
}

func TestAVersionWhoseChecksumsStayedIsNamedAndDecidesNothing(t *testing.T) {
	t.Parallel()

	before := released()
	moved := func(change func(*tools)) edit {
		after := released()
		change(&after)
		return edit{path: toolsDockerfile, before: before.dockerfile(), after: after.dockerfile()}
	}
	lantern := toolsDockerfile + ": LANTERN_VERSION went from 2.4.0 to 2.5.0, and the SHA-256 paired with it on lines 56 and 58 did not change"
	compass := toolsDockerfile + ": COMPASS_VERSION went from 0.9.1 to 0.10.0, and the SHA-256 paired with it on lines 55 and 57 did not change"
	twice := strings.Replace(before.dockerfile(), "ARG BUILD_VERSION=7", "ARG LANTERN_VERSION=2.4.1", 1)
	for name, test := range map[string]struct {
		edits []edit
		rules map[string][]pinfix.Rule
		want  []string
	}{
		"a version far from its checksums, among those of another tool": {edits: []edit{moved(func(t *tools) { t.lantern = "2.5.0" })}, want: []string{lantern}},
		"a Containerfile with a name behind it": {
			edits: []edit{{path: "build/Containerfile.release", before: before.dockerfile(), after: moved(func(t *tools) { t.lantern = "2.5.0" }).after}},
			want:  []string{strings.Replace(lantern, toolsDockerfile, "build/Containerfile.release", 1)},
		},
		"two versions": {
			edits: []edit{moved(func(t *tools) { t.lantern, t.compass = "2.5.0", "0.10.0" })}, want: []string{compass, lantern},
		},
		"a version and one of its checksums": {edits: []edit{moved(func(t *tools) { t.lantern, t.lanternSum = "2.5.0", "e" })}},
		"only a checksum":                    {edits: []edit{moved(func(t *tools) { t.lanternSum = "e" })}},
		"a version that no download names":   {edits: []edit{{path: toolsDockerfile, before: before.dockerfile(), after: strings.Replace(before.dockerfile(), "BUILD_VERSION=7", "BUILD_VERSION=8", 1)}}},
		"a version declared in three stages": {
			edits: []edit{{path: toolsDockerfile, before: downloads("2.4.0", 3, 1, 0), after: downloads("2.5.0", 3, 1, 0)}},
			want:  []string{toolsDockerfile + ": LANTERN_VERSION went from 2.4.0 to 2.5.0, and the SHA-256 paired with it on line 5 did not change"},
		},
		"a version with as many checksums as are kept": {
			edits: []edit{{path: toolsDockerfile, before: downloads("2.4.0", 1, 100, 0), after: downloads("2.5.0", 1, 100, 0)}},
			want:  []string{toolsDockerfile + ": LANTERN_VERSION went from 2.4.0 to 2.5.0, and the SHA-256 paired with it on lines 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 and 90 more did not change"},
		},
		"a version with more checksums than are kept": {edits: []edit{{path: toolsDockerfile, before: downloads("2.4.0", 1, 101, 0), after: downloads("2.5.0", 1, 101, 0)}}},
		"a file as large as is read for this": {
			edits: []edit{{path: toolsDockerfile, before: downloads("2.4.0", 1, 1, 256<<10), after: downloads("2.5.0", 1, 1, 256<<10)}},
			want:  []string{toolsDockerfile + ": LANTERN_VERSION went from 2.4.0 to 2.5.0, and the SHA-256 paired with it on line 3 did not change"},
		},
		"a file larger than is read for this":          {edits: []edit{{path: toolsDockerfile, before: downloads("2.4.0", 1, 1, 256<<10+1), after: downloads("2.5.0", 1, 1, 256<<10+1)}}},
		"thousands of repeated versions and checksums": {edits: []edit{{path: toolsDockerfile, before: downloads("2.4.0", 1000, 1000, 0), after: downloads("2.5.0", 1000, 1000, 0)}}},
		"more versions than are read":                  {edits: []edit{{path: toolsDockerfile, before: manyVersions("1", 26), after: manyVersions("2", 26)}}},
		"a version with two values":                    {edits: []edit{{path: toolsDockerfile, before: twice, after: strings.Replace(twice, "=2.4.0", "=2.5.0", 1)}}},
		"a version and the image of the same file":     {edits: []edit{moved(func(t *tools) { t.lantern, t.base = "2.5.0", "3.20.2" })}},
		"a version and a line that was added":          {edits: []edit{{path: toolsDockerfile, before: before.dockerfile(), after: moved(func(t *tools) { t.lantern = "2.5.0" }).after + "USER 1000\n"}}},
		"a file whose mode changed with the version":   {edits: []edit{{path: toolsDockerfile, before: before.dockerfile(), after: moved(func(t *tools) { t.lantern = "2.5.0" }).after, beforeMode: "100755"}}},
		"a file that is new":                           {edits: []edit{{path: toolsDockerfile, after: before.dockerfile()}}},
		"the defaults of a role":                       {edits: []edit{{path: roleDefaults, before: roleText("2.4.0"), after: roleText("2.5.0")}}, want: []string{roleDefaults + ": lantern_version went from 2.4.0 to 2.5.0, and the SHA-256 paired with it on line 3 did not change"}},
		"another key of a role":                        {edits: []edit{{path: roleDefaults, before: roleText("2.4.0"), after: strings.Replace(roleText("2.4.0"), "8080", "8081", 1)}}},
		"the env of a workflow without a rule":         {edits: []edit{{path: releaseWorkflow, before: workflowText("2.4.0"), after: workflowText("2.5.0")}}},
		"the env of a workflow with a rule":            {edits: []edit{{path: releaseWorkflow, before: workflowText("2.4.0"), after: workflowText("2.5.0")}}, rules: lanternRule("Acme/Shop"), want: []string{releaseWorkflow + ": LANTERN_VERSION went from 2.4.0 to 2.5.0, and the SHA-256 paired with it on line 4 did not change"}},
		"a rule of another repository":                 {edits: []edit{{path: releaseWorkflow, before: workflowText("2.4.0"), after: workflowText("2.5.0")}}, rules: lanternRule("acme/other")},
		"a rule whose checksum is not in the file":     {edits: []edit{{path: releaseWorkflow, before: strings.Replace(workflowText("2.4.0"), "LANTERN_SHA256", "LANTERN_SUM", 1), after: strings.Replace(workflowText("2.5.0"), "LANTERN_SHA256", "LANTERN_SUM", 1)}}, rules: lanternRule(repository)},
		"a version with its checksum in another file":  {edits: []edit{{path: releaseWorkflow, before: inputText("2.4.0"), after: inputText("2.5.0")}}},
		"two files, one of them with checksums": {
			edits: []edit{moved(func(t *tools) { t.lantern = "2.5.0" }), {path: releaseWorkflow, before: inputText("2.4.0"), after: inputText("2.5.0")}}, want: []string{lantern},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			gitHub := gitHubWith(test.edits...)
			snapshot, err := controller.Gather(t.Context(), controller.Sources{
				PullRequests: gitHub, Releases: &fakeReleases{}, Ledger: quietLedger{}, PinRules: test.rules, Logger: slog.New(slog.DiscardHandler), Now: time.Now,
			}, repository, 7)
			if err != nil {
				t.Fatal(err)
			}
			var files []change.File
			for _, edited := range test.edits {
				file := edited.file()
				file.Before, file.After, file.Regular = []byte(edited.before), []byte(edited.after), edited.before != "" && edited.beforeMode == ""
				files = append(files, file)
			}
			alone := change.Analyze(files)
			if !reflect.DeepEqual(snapshot.Unexpected, alone.Unexpected) || !reflect.DeepEqual(snapshot.Incomplete, alone.Incomplete) || len(snapshot.Updates) != len(alone.Updates) {
				t.Errorf("gathered %+v, %v and %d updates\nthe change alone says %+v, %v and %d updates", snapshot.Unexpected, snapshot.Incomplete, len(snapshot.Updates), alone.Unexpected, alone.Incomplete, len(alone.Updates))
			}
			if len(snapshot.LeftBehind) != len(test.want) {
				t.Errorf("%d versions with checksums left behind, want %d", len(snapshot.LeftBehind), len(test.want))
			}
			if reads := 2 * len(slices.DeleteFunc(files, func(file change.File) bool { return !file.Regular })); gitHub.contentReads != reads {
				t.Errorf("%d reads of content, want %d", gitHub.contentReads, reads)
			}

			rules, err := policy.Parse([]byte(policyText))
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			with := rules.Evaluate(snapshot, nil, now)
			snapshot.LeftBehind = nil
			without := rules.Evaluate(snapshot, nil, now)
			notes, others := details(with)
			unexpected, known := details(without)
			if !reflect.DeepEqual(notes, test.want) {
				t.Errorf("notes = %q\nwant    %q", notes, test.want)
			}
			if with.Outcome != without.Outcome || with.CodeOutcome != without.CodeOutcome || with.Outcome != policy.NeedsPerson || unexpected != nil || !reflect.DeepEqual(others, known) {
				t.Errorf("with the note: %s %q\nwithout:       %s %q", with.Outcome, others, without.Outcome, append(known, unexpected...))
			}
		})
	}
}

func TestTheCommentNamesAVersionWhoseChecksumsStayed(t *testing.T) {
	t.Parallel()

	markup := "`](https://evil.example)**@everyone**<img/src=x>"
	hostile := released()
	hostile.lantern = markup + strings.Repeat("9", 500)
	for name, test := range map[string]struct {
		edited edit
		want   string
	}{
		"a workflow whose actions are read, by its rule": {
			edit{path: releaseWorkflow, before: workflowText("2.4.0"), after: workflowText("2.5.0")},
			"- unexpected-change (needs a person): `" + releaseWorkflow + ": LANTERN_VERSION went from 2.4.0 to 2.5.0, and the SHA-256 paired with it on line 4 did not change`",
		},
		"a version that is markup and very long": {
			edit{path: toolsDockerfile, before: released().dockerfile(), after: hostile.dockerfile()},
			"- unexpected-change (needs a person): `" + toolsDockerfile + ": LANTERN_VERSION went from 2.4.0 to '" + markup[1:] + strings.Repeat("9", 80-len(markup)) +
				"…, and the SHA-256 paired with it on lines 56 and 58 did not change`",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			f := newFixture(t)
			gitHub := gitHubWith(test.edited)
			rules, err := policy.Parse([]byte(strings.Replace(policyText, "[docker]", "[docker, github-actions]", 1)))
			if err != nil {
				t.Fatal(err)
			}
			f.gitHub, f.options.GitHub, f.options.Policy, f.options.PinRules = gitHub, gitHub, rules, lanternRule(repository)
			watcher := controller.New(f.options)
			for _, state := range []facts.CheckState{facts.CheckPassed, facts.CheckFailed} {
				gitHub.checks[0].State = state
				if err := watcher.Poll(t.Context()); err != nil {
					t.Fatal(err)
				}
				notes := slices.DeleteFunc(strings.Split(gitHub.comments[101], "\n"), func(line string) bool { return !strings.Contains(line, pairedText) })
				if got := f.latest(t); got.codeOutcome != policy.NeedsPerson || !strings.Contains(got.codes, "unexpected-change") || !reflect.DeepEqual(notes, []string{test.want}) {
					t.Fatalf("decision = %+v\n%s", got, gitHub.comments[101])
				}
			}
			if len(f.decisions(t)) != 2 || gitHub.contentReads != 2 {
				t.Errorf("%d decisions after %d reads of content", len(f.decisions(t)), gitHub.contentReads)
			}
			var stored string
			if err := f.pool.QueryRow(t.Context(), `SELECT facts->'checksums_left_behind'->0->>'variable' FROM decisions ORDER BY id DESC LIMIT 1`).Scan(&stored); err != nil || stored != "LANTERN_VERSION" {
				t.Errorf("stored %q, %v", stored, err)
			}
		})
	}
}
