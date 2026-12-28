package upstream_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sharpintelligence/peephole/internal/change"
	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/miselock"
	"github.com/sharpintelligence/peephole/internal/upstream"
)

const (
	recordedPulls = "testdata/dockerfile-args"
	grypePull     = "../pinfix/testdata/grype-0.124.0"
)

// oneRelease is GitHub as it answered about one release of any repository.
type oneRelease struct{ fakeActions }

func (o oneRelease) TagCommit(context.Context, string, string) (string, error) {
	return "commit", nil
}

func recorded(t *testing.T, directory, name string) []byte {
	t.Helper()
	content, err := os.ReadFile(filepath.Join(directory, name)) //nolint:gosec // the names are written in this file
	if err != nil {
		t.Fatal(err)
	}
	return content
}

// asked resolves an update with the recorded answer about its release.
func asked(t *testing.T, update facts.Update, answer []byte) facts.Release {
	t.Helper()
	var release github.Release
	if err := json.Unmarshal(answer, &release); err != nil {
		t.Fatal(err)
	}
	published := now.AddDate(0, 0, -10)
	release.PublishedAt = &published
	actions := oneRelease{fakeActions{repository: github.Repository{ID: 7, FullName: update.Package, Public: true}, releases: []github.Release{release}, failures: map[string]error{}}}
	resolver := upstream.New(nil, "", func() time.Time { return now }).WithActions(actions)
	resolved, err := resolver.Resolve(t.Context(), update, upstream.PollAnswerAge)
	if err != nil {
		t.Fatal(err)
	}
	return resolved
}

func dockerfileOf(before, after []byte, arguments ...change.ToolArgument) change.File {
	return change.File{Path: "Dockerfile", Status: "modified", Regular: true, Before: before, After: after, Arguments: arguments}
}

func released(argument, repository, tag string) change.ToolArgument {
	return change.ToolArgument{Argument: argument, Repository: repository, ReleaseTag: tag}
}

// TestRecordedPullRequestsThatMoveAToolInADockerfile reads pull requests of
// this repository: the commit of the bot, which moves the version alone, and
// the files as a person completed them, with GitHub's answers about the releases.
func TestRecordedPullRequestsThatMoveAToolInADockerfile(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		argument              change.ToolArgument
		directory             string
		before, after, answer string
		moved                 string
	}{
		"syft":  {released("SYFT_VERSION", "anchore/syft", facts.DefaultToolTag), recordedPulls, "syft-base.txt", "syft-merged.txt", "syft-release.json", "ARG SYFT_VERSION=1.58.0"},
		"grype": {released("GRYPE_VERSION", "anchore/grype", facts.DefaultToolTag), grypePull, "base.txt", "fixed.txt", "release.json", "ARG GRYPE_VERSION=0.124.0"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			before, after := recorded(t, test.directory, test.before), recorded(t, test.directory, test.after)
			result := change.Analyze([]change.File{dockerfileOf(before, after, test.argument)})
			if len(result.Updates) != 1 || len(result.Unexpected) != 0 || len(result.Updates[0].LockedArtifacts) != 2 {
				t.Fatalf("result = %+v", result)
			}
			if release := asked(t, result.Updates[0], recorded(t, test.directory, test.answer)); release.Lock != facts.ContentMatches || release.LockProblem != "" {
				t.Errorf("release = %+v", release)
			}
			value := strings.SplitAfter(test.moved, "=")[0]
			lines := strings.Split(string(before), "\n")
			for index, line := range lines {
				if strings.HasPrefix(line, value) {
					lines[index] = test.moved
				}
			}
			alone := change.Analyze([]change.File{dockerfileOf(before, []byte(strings.Join(lines, "\n")), test.argument)})
			if len(alone.Updates) != 0 || len(alone.Unexpected) != 1 || alone.Unexpected[0].Text != test.moved {
				t.Errorf("the version alone: %+v", alone)
			}
		})
	}
}

// TestARecordedToolInAWorkflowAndInADockerfile has the two files of one pull
// request of this repository, which write the version with and without a v.
func TestARecordedToolInAWorkflowAndInADockerfile(t *testing.T) {
	t.Parallel()

	workflow := change.File{
		Path: ".github/workflows/release.yml", Status: "modified", Regular: true, Workflow: true,
		Before: recorded(t, recordedPulls, "syft-workflow-base.yml"), After: recorded(t, recordedPulls, "syft-workflow-merged.yml"),
		Tools: []change.ToolInput{{Action: "anchore/sbom-action", Input: "syft-version", Repository: "anchore/syft", ReleaseTag: facts.DefaultToolTag}},
	}
	dockerfile := dockerfileOf(recorded(t, recordedPulls, "syft-base.txt"), recorded(t, recordedPulls, "syft-merged.txt"), released("SYFT_VERSION", "anchore/syft", facts.DefaultToolTag))
	result := change.Analyze([]change.File{workflow, dockerfile})
	if len(result.Updates) != 1 || len(result.Unexpected) != 0 {
		t.Fatalf("result = %+v", result)
	}
	update := result.Updates[0]
	if !update.Tool.Passed() || !update.Tool.Built() || update.OldVersion != "1.57.2" || update.NewVersion != "1.58.0" || len(update.Uses) != 1 || len(update.LockedArtifacts) != 2 {
		t.Errorf("update = %+v", update)
	}
	if release := asked(t, update, recorded(t, recordedPulls, "syft-release.json")); release.Lock != facts.ContentMatches {
		t.Errorf("release = %+v", release)
	}
}

// TestARecordedToolInMiseAndInADockerfile has a pull request of the bot that
// moves mise.toml, mise.lock and the argument, but no checksum of the
// Dockerfile. With the checksums that GitHub states it is one update.
func TestARecordedToolInMiseAndInADockerfile(t *testing.T) {
	t.Parallel()

	file := func(name string) []byte { return recorded(t, recordedPulls, name) }
	compared := miselock.Compare(miselock.Files{Config: file("uv-base-mise.toml"), Lock: file("uv-base-mise.lock")}, miselock.Files{Config: file("uv-bot-mise.toml"), Lock: file("uv-bot-mise.lock")}, []string{"uv"})
	if len(compared.Moved) != 1 || len(compared.Problems) != 0 {
		t.Fatalf("compared = %+v", compared)
	}
	managed := compared.Moved[0].Update([]string{facts.MiseConfig, facts.MiseLock}, "astral-sh/uv", facts.VersionMark, nil)
	argument := released("UV_VERSION", "astral-sh/uv", facts.VersionMark)
	bot := change.Analyze([]change.File{dockerfileOf(file("uv-base.txt"), file("uv-bot.txt"), argument)})
	updates, unexpected := change.OneTargetForATool(append(bot.Updates, managed), bot.Unexpected)
	if len(updates) != 1 || updates[0].Tool.Built() || len(unexpected) != 1 || unexpected[0] != (facts.Line{Path: "Dockerfile", Text: "ARG UV_VERSION=0.14.0"}) {
		t.Errorf("the pull request of the bot: %+v, %+v", updates, unexpected)
	}

	completed := strings.NewReplacer(
		"57ef9d9ccb01fb1bd998df995b0dd221b52f7d7841fbea93f2d4463bf61fb7a9", "faea6f7a44be208b108a0356a889cad02491e558920276c8622cf8c9d2caca08",
		"7906c79adb21c81abd559841ba76bb1d9af9d791acac7a041b2972e03ae16538", "b2e6fd5c9810c7a510850c23d53b673c46c38cbdf88c20c20a4e2f2fcc6c699c",
	).Replace(string(file("uv-bot.txt")))
	whole := change.Analyze([]change.File{dockerfileOf(file("uv-base.txt"), []byte(completed), argument)})
	updates, unexpected = change.OneTargetForATool(append(whole.Updates, managed), whole.Unexpected)
	if len(updates) != 1 || len(unexpected) != 0 || !updates[0].Tool.Built() || !updates[0].Tool.Managed() || len(updates[0].LockedLines()) != 2 || len(updates[0].LockedPlatforms()) != 7 {
		t.Fatalf("with its checksums: %+v, %+v", updates, unexpected)
	}
	if release := asked(t, updates[0], file("uv-release.json")); release.Lock != facts.ContentMatches {
		t.Errorf("release = %+v", release)
	}
}

// TestAnAddressIsNotDecoded has a tool whose tags have a slash. GitHub states
// the address with the slash, and the Dockerfile of this repository has %2F.
func TestAnAddressIsNotDecoded(t *testing.T) {
	t.Parallel()

	after := string(recorded(t, recordedPulls, "syft-merged.txt"))
	before := strings.NewReplacer("KUSTOMIZE_VERSION=5.8.3", "KUSTOMIZE_VERSION=5.8.2", "cb9e31198d3f63b4", "0000000000000000", "9867b76482cfc6d2", "0000000000000000").Replace(after)
	argument := released("KUSTOMIZE_VERSION", "kubernetes-sigs/kustomize", "kustomize/v"+facts.VersionMark)
	for slash, want := range map[string]string{
		"%2F": "the address for line 30 of Dockerfile is not that of one file of the release",
		"/":   "",
	} {
		written := func(text string) []byte {
			return []byte(strings.ReplaceAll(text, "download/kustomize%2F", "download/kustomize"+slash))
		}
		result := change.Analyze([]change.File{dockerfileOf(written(before), written(after), argument)})
		if len(result.Updates) != 1 || len(result.Unexpected) != 0 {
			t.Fatalf("%s: result = %+v", slash, result)
		}
		if release := asked(t, result.Updates[0], recorded(t, recordedPulls, "kustomize-release.json")); release.LockProblem != want {
			t.Errorf("%s: %q, want %q", slash, release.LockProblem, want)
		}
	}
}

// TestALineOfADockerfileIsNamedInTheProblem changes the release under two lines.
func TestALineOfADockerfileIsNamedInTheProblem(t *testing.T) {
	t.Parallel()

	result := change.Analyze([]change.File{dockerfileOf(recorded(t, recordedPulls, "syft-base.txt"), recorded(t, recordedPulls, "syft-merged.txt"), released("SYFT_VERSION", "anchore/syft", facts.DefaultToolTag))})
	answer := string(recorded(t, recordedPulls, "syft-release.json"))
	for name, test := range map[string]struct{ old, next, want string }{
		"another checksum":       {"sha256:3d9c44f7", "sha256:00000000", "the checksum for line 62 of Dockerfile is not the one that GitHub states for the file"},
		"no checksum":            {"sha256:8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8", "", "GitHub states no checksum of the file for line 56 of Dockerfile"},
		"a file that is no more": {"download/v1.58.0/syft_1.58.0_linux_amd64", "download/v1.58.0/other", "the address for line 56 of Dockerfile is not that of one file of the release"},
	} {
		if !strings.Contains(answer, test.old) {
			t.Fatalf("%s: the answer does not have %q", name, test.old)
		}
		if release := asked(t, result.Updates[0], []byte(strings.ReplaceAll(answer, test.old, test.next))); release.Lock != facts.ContentDiffers || release.LockProblem != test.want {
			t.Errorf("%s: %q, want %q", name, release.LockProblem, test.want)
		}
	}
}
