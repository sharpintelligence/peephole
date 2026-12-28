package replay_test

import (
	"encoding/base64"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/github"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/replay"
)

const (
	changelogCase = "fine-module-changelog-gained-one-entry"
	tallyEntry    = "\n  - {module: github.com/acme-example/tally, changelog: CHANGELOG.md}"
	tallyFile     = "CHANGELOG.md of acme-example/tally at v1.6.1"
	atOldTag      = "    tag: v1.6.1\n    path: CHANGELOG.md\n"
	filesOfTally  = "source_files:\n"
)

func TestTheReasonsOfTheChangelogCases(t *testing.T) {
	t.Parallel()

	for name, want := range map[string]string{
		"module-changelog-rewritten-between-the-tags":     "in more than one place (github.com/acme-example/tally v1.7.0, CHANGELOG.md at v1.6.1, from line 3)",
		"module-changelog-that-does-not-name-the-release": "do not name a version that the update brings (github.com/acme-example/tally v1.7.0, CHANGELOG.md without 1.7.0)",
		"module-changelog-that-only-gained-a-heading":     "gained no line of text besides those that name a version and those that were in it before, so what changed may stand in the lines from before (github.com/acme-example/tally v1.7.0, CHANGELOG.md at v1.7.0)",
	} {
		reasons := synthetic(t, name)[0].Code.Reasons
		if !slices.ContainsFunc(reasons, func(reason policy.Reason) bool { return strings.Contains(reason.Detail, want) }) {
			t.Errorf("%s: reasons %+v, want %q", name, reasons, want)
		}
	}
}

func TestAReviewerReadsOnlyTheLinesTheChangelogGained(t *testing.T) {
	t.Parallel()

	text := bundleText(t, synthetic(t, changelogCase)[0])
	if !strings.Contains(text, "Read stops at the first empty line") || strings.Contains(text, "unknown currencies") || !strings.Contains(text, "https://github.com/acme-example/tally/blob/v1.7.0/CHANGELOG.md") {
		t.Errorf("the bundle has other lines: %s", text)
	}
}

func TestSourceFilesAreCompleteAndAllAsked(t *testing.T) {
	t.Parallel()

	const another = "  - {repository: acme-example/tally, tag: v1.6.0, path: CHANGELOG.md, text: Old.}\n"
	for name, test := range map[string]struct {
		old, replacement string
		loads            bool
		want             string
	}{
		"not recorded":          {atOldTag, strings.Replace(atOldTag, "v1.6.1", "v1.6.0", 1), true, "source_files has no entry for CHANGELOG.md of acme-example/tally"},
		"nobody asks for it":    {filesOfTally, filesOfTally + another, true, "nothing asks for the file CHANGELOG.md of acme-example/tally at v1.6.0, which source_files lists"},
		"another file":          {filesOfTally, filesOfTally + strings.Replace(another, "path: CHANGELOG.md", "path: NEWS", 1), true, "nothing asks for the file NEWS of"},
		"listed twice":          {filesOfTally, filesOfTally + strings.Replace(another, "v1.6.0", "v1.6.1", 1), false, tallyFile + " is listed twice"},
		"neither text nor gone": {filesOfTally, filesOfTally + strings.Replace(another, ", text: Old.", "", 1), false, "needs either text or absent"},
		"text and gone":         {filesOfTally, filesOfTally + strings.Replace(another, "text: Old.", "text: Old., absent: true", 1), false, "needs either text or absent"},
		"no tag":                {filesOfTally, filesOfTally + strings.Replace(another, "tag: v1.6.0, ", "", 1), false, "needs repository, tag and path"},
		"on a Forgejo host":     {filesOfTally, filesOfTally + strings.Replace(another, "acme-example/", "git.example.org/acme-example/", 1), false, "needs repository, tag and path"},
		"unknown field":         {filesOfTally, filesOfTally + strings.Replace(another, "tag:", "ref:", 1), false, "ref"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			directory := copyCase(t, changelogCase)
			edit(t, filepath.Join(directory, replay.CaseName), test.old, test.replacement)
			loaded, err := replay.Load(t.Context(), directory)
			if (err == nil) != test.loads {
				t.Fatalf("loaded: %v", err)
			}
			if test.loads {
				_, err = replay.Rehearse(t.Context(), loaded, syntheticPolicy(t))
			}
			if !errors.Is(err, replay.ErrCase) || !strings.Contains(err.Error(), test.want) {
				t.Errorf("error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestAFileThatIsNotThereOrTooLargeIsReplayed(t *testing.T) {
	t.Parallel()

	const atNewTag = "    tag: v1.7.0\n    path: CHANGELOG.md\n"
	for name, test := range map[string]struct{ kept, want string }{
		"not there": {"absent: true", "is not in the source repository at the tag of the old or of the new version"},
		"too large": {"text: " + strings.Repeat("x", github.MaxFileBytes+1), "the changelog file is too large to compare"},
		"empty":     {`text: ""`, "lines of the old version's file are changed, gone"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			directory := copyCase(t, changelogCase)
			path := filepath.Join(directory, replay.CaseName)
			before, _, _ := strings.Cut(string(readFile(t, path)), atNewTag)
			write(t, path, before+atNewTag+"    "+test.kept+"\n")
			reasons := rehearse(t, syntheticPolicy(t), filepath.Dir(directory))[0].Code.Reasons
			if !slices.ContainsFunc(reasons, func(reason policy.Reason) bool {
				return reason.Code == policy.ReviewImpossible && strings.Contains(reason.Detail, test.want)
			}) {
				t.Errorf("reasons = %+v, want %q", reasons, test.want)
			}
		})
	}
}

func TestSourceFilesUnderAPolicyThatNamesNoChangelog(t *testing.T) {
	t.Parallel()

	without := policyWith(t, tallyEntry, "")
	recorded, err := replay.Load(t.Context(), filepath.Join(syntheticCases, changelogCase))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := replay.Rehearse(t.Context(), recorded, without); !errors.Is(err, replay.ErrCase) || !strings.Contains(err.Error(), "nothing asks for the file "+tallyFile) {
		t.Errorf("without being told that the policy is another one: %v", err)
	}
	rehearsal, err := replay.RehearseUnderAnotherPolicy(t.Context(), recorded, without)
	if err != nil {
		t.Fatal(err)
	}
	if rehearsal.Offered || !slices.Equal(rehearsal.Codes(), []policy.Code{policy.ReviewImpossible}) {
		t.Errorf("offered %t, codes %v", rehearsal.Offered, rehearsal.Codes())
	}
}

func contentOf(path, text string) object {
	return object{"type": "file", "path": path, "encoding": "base64", "size": len(text), "content": base64.StdEncoding.EncodeToString([]byte(text)), "html_url": "https://github.com/another/address"}
}

func TestCaptureRecordsAChangelogAtBothTags(t *testing.T) {
	t.Parallel()

	const (
		file  = "/repos/acme-example/quill/contents/docs/NEWS.md?ref="
		older = "1.4.2\n"
		newer = "1.4.3\nTwo fixes.\n1.4.2\n"
	)
	for name, test := range map[string]struct {
		change func(recordedGitHub)
		files  int
		gone   int
		noted  string
		want   string
	}{
		"at both":        {func(recordedGitHub) {}, 2, 0, "Two fixes.\n", ""},
		"not at the new": {func(r recordedGitHub) { delete(r, file+objectAt("v1.4.3")) }, 2, 1, "", ""},
		"a directory":    {func(r recordedGitHub) { r[file+objectAt("v1.4.3")] = list{} }, 0, 0, "", "docs/NEWS.md of acme-example/quill at v1.4.3: read file: the path is not a file"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			answers := newRecordedModules(t)
			answers[file+objectAt("v1.4.2")], answers[file+objectAt("v1.4.3")] = contentOf("docs/NEWS.md", older), contentOf("docs/NEWS.md", newer)
			test.change(answers)
			rules := parsePolicy(t, strings.Replace(strings.Replace(string(readFile(t, filepath.Join(syntheticCases, replay.PolicyName))), "[docker]", "[docker, go]", 1), tallyEntry, "\n  - {module: "+quill+", changelog: docs/NEWS.md}", 1))
			recorded, err := capture(t, answers, func(r *replay.CaptureRequest) {
				withModules(r)
				r.Policy = rules
			})
			if test.want != "" {
				if !errors.Is(err, replay.ErrCapture) || !strings.Contains(err.Error(), test.want) {
					t.Errorf("error = %v, want %q", err, test.want)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			gone := 0
			for _, kept := range recorded.SourceFiles {
				if kept.Absent {
					gone++
				}
			}
			if len(recorded.SourceFiles) != test.files || gone != test.gone || len(recorded.ReleaseNotes) != 0 || len(recorded.BareTags) != 2 {
				t.Errorf("files %+v, notes %+v, bare tags %+v", recorded.SourceFiles, recorded.ReleaseNotes, recorded.BareTags)
			}
			rehearsal, err := replay.Rehearse(t.Context(), recorded, rules)
			if err != nil {
				t.Fatal(err)
			}
			if rehearsal.Offered != (test.noted != "") || test.noted != "" && !strings.Contains(rehearsal.Material.ReleaseNotes[0].Text, test.noted) {
				t.Errorf("offered %t, notes %+v", rehearsal.Offered, rehearsal.Material.ReleaseNotes)
			}
		})
	}
}

func parsePolicy(t *testing.T, text string) *policy.Policy {
	t.Helper()
	rules, err := policy.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return rules
}

// TestCaptureKeepsEveryTagOfARepositoryWithBothKindsOfNotes has two images from
// one repository, one with releases and one with a changelog file.
func TestCaptureKeepsEveryTagOfARepositoryWithBothKindsOfNotes(t *testing.T) {
	t.Parallel()

	const file = "/repos/acme-example/tool/contents/NEWS?ref="
	answers := newRecordedGitHub(t)
	answers["tags acme-example/tool"] = "v1.2.3 v1.2.4 v2.0.0 v2.0.1"
	answers[file+objectAt("v2.0.0")], answers[file+objectAt("v2.0.1")] = contentOf("NEWS", "2.0.0\n"), contentOf("NEWS", "2.0.1\nA patch.\n2.0.0\n")
	rules := policyWith(t, "{image: docker.io/acmeexample/anvil, repository: acme-example/anvil}", "{image: docker.io/acmeexample/anvil, repository: acme-example/tool, changelog: NEWS}")
	recorded, err := capture(t, answers, func(r *replay.CaptureRequest) { r.Policy = rules })
	if err != nil {
		t.Fatal(err)
	}
	var tags []string
	for _, bare := range recorded.BareTags {
		tags = append(tags, bare.Tag)
	}
	if !slices.Equal(tags, []string{"v1.2.3", "v2.0.0", "v2.0.1"}) || len(recorded.ReleaseNotes) != 1 || len(recorded.SourceFiles) != 2 {
		t.Errorf("bare tags %q, notes %+v, files %+v", tags, recorded.ReleaseNotes, recorded.SourceFiles)
	}
}
