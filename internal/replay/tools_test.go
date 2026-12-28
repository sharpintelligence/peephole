package replay_test

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/replay"
)

const (
	toolCase        = "tool-version-patch"
	quillTool       = "acme-example/quill"
	quillAnswers    = "actions/" + quillTool + "/repository.yaml"
	newQuill        = "01892cf6878bbcf6089aa80f1e326bc4a8f89dea"
	newQuillTag     = "  - {name: v3.1.7, commit: " + newQuill + "}\n"
	quillRelease    = "  - tag: v3.1.7\n    published_at: 2026-05-01T10:00:00Z\n"
	quillChecksums  = "{name: checksums.txt, size: 198"
	quillRange      = `ranges: ["< 3.0.2"]`
	quillAdvisories = "advisories:\n"
	rangeOfTheNew   = `ranges: ["= 3.1.7"]`
	toolRule        = "datasources: [github-releases]"
	quillFirstSeen  = "first_seen_at: 2026-05-02T08:00:00Z"
)

// TestAToolCaseIsJudgedByWhatItRecords changes one answer of a complete case
// at a time. The checks of production then conclude what they would from that
// answer of GitHub.
func TestAToolCaseIsJudgedByWhatItRecords(t *testing.T) {
	t.Parallel()

	answers := func(old, replacement string) func(*testing.T, string) {
		return replaced(quillAnswers, old, replacement)
	}
	document := func(old, replacement string) func(*testing.T, string) {
		return replaced(replay.CaseName, old, replacement)
	}
	withoutNotes := cutFrom(replay.CaseName, notesOfTheCase)
	newerTag := answers(newQuillTag, newQuillTag+"  - {name: v3.1.8, commit: "+otherCommit+"}\n")
	newer := func(publishedAt string) func(*testing.T, string) {
		return answers("releases:\n", "releases:\n  - {tag: v3.1.8, published_at: "+publishedAt+"}\n")
	}
	for name, test := range map[string]struct {
		changes []func(*testing.T, string)
		want    []policy.Code
	}{
		"as recorded":                    {nil, []policy.Code{}},
		"file of another size":           {[]func(*testing.T, string){answers("size: 198", "size: 199")}, []policy.Code{policy.Soaking, policy.TagMoved}},
		"file with another checksum":     {[]func(*testing.T, string){answers("sha256:d3be", "sha256:d3bf")}, []policy.Code{policy.Soaking, policy.TagMoved}},
		"file without a checksum":        {[]func(*testing.T, string){answers(quillChecksums, "{name: notes.txt, size: 1}\n      - "+quillChecksums)}, []policy.Code{policy.Soaking, policy.TagMoved}},
		"tag at another commit":          {[]func(*testing.T, string){answers(newQuill, otherCommit)}, []policy.Code{policy.Soaking, policy.TagMoved}},
		"version without a release":      {[]func(*testing.T, string){answers("  - tag: v3.1.7", "  - tag: v3.0.0"), answers(newQuillTag, newQuillTag+"  - {name: v3.0.0, commit: "+otherCommit+"}\n"), withoutNotes}, []policy.Code{policy.ReleaseMissing, policy.Soaking}},
		"version that was gone":          {[]func(*testing.T, string){document("    sightings:\n", "    sightings:\n      - {digest: missing, first_seen_at: 2026-05-18T08:00:00Z, last_seen_at: 2026-05-18T09:00:00Z}\n")}, []policy.Code{policy.Soaking}},
		"pre-release":                    {[]func(*testing.T, string){answers(quillRelease, quillRelease+"    prerelease: true\n")}, []policy.Code{policy.ReleaseWithdrawn}},
		"newer release of the line":      {[]func(*testing.T, string){newerTag, newer("2026-05-05T10:00:00Z")}, []policy.Code{policy.NewerRelease}},
		"newer tag without a release":    {[]func(*testing.T, string){newerTag}, []policy.Code{}},
		"release replaced within hours":  {[]func(*testing.T, string){newerTag, newer("2026-05-01T16:00:00Z")}, []policy.Code{policy.NewerRelease, policy.QuicklyReplaced}},
		"name that changed hands":        {[]func(*testing.T, string){answers("id: 7301", "id: 7301\nseen_before: [{id: 6550, first_seen_at: 2026-01-10T08:00:00Z, last_seen_at: 2026-03-10T08:00:00Z}]")}, []policy.Code{policy.RepositoryReplaced}},
		"no advisory at all":             {[]func(*testing.T, string){cutFrom(quillAnswers, quillAdvisories), func(t *testing.T, directory string) { t.Helper(); extend(t, directory, "advisories: []\n") }}, []policy.Code{}},
		"advisory about the new version": {[]func(*testing.T, string){answers(quillRange, rangeOfTheNew)}, []policy.Code{policy.AdvisoryIntroduced}},
		"repository that is not public":  {[]func(*testing.T, string){removed("actions"), withoutNotes, document("checks:", "private_sources: ["+quillTool+"]\nchecks:")}, []policy.Code{policy.AdvisoriesUnscanned, policy.ContentUnverified, policy.IncompleteData, policy.Soaking}},
		"advisory without any range":     {[]func(*testing.T, string){answers("    "+quillRange+"\n", "")}, []policy.Code{policy.AdvisoryIntroduced}},
		"advisory that was withdrawn":    {[]func(*testing.T, string){answers(quillRange, rangeOfTheNew+"\n    withdrawn_at: 2026-05-02T10:00:00Z")}, []policy.Code{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			loaded, err := replay.Load(t.Context(), changed(t, toolCase, test.changes...))
			if err != nil {
				t.Fatal(err)
			}
			rehearsal, err := replay.Rehearse(t.Context(), loaded, syntheticPolicy(t))
			if err != nil {
				t.Fatal(err)
			}
			if codes := rehearsal.Codes(); !slices.Equal(codes, test.want) {
				t.Errorf("codes = %v, want %v\n%+v", codes, test.want, rehearsal.Code.Reasons)
			}
		})
	}
}

func extend(t *testing.T, directory, more string) {
	t.Helper()
	path := filepath.Join(directory, quillAnswers)
	write(t, path, string(readFile(t, path))+more)
}

func TestAToolCaseRecordsExactlyWhatGitHubIsAsked(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		change func(*testing.T, string)
		want   string
	}{
		"repository not recorded":                {removed("actions"), quillAnswers + " is asked for and not there, and private_sources does not name " + quillTool},
		"advisories not recorded":                {cutFrom(quillAnswers, quillAdvisories), quillAnswers + " does not say what the repository publishes about itself"},
		"notes of a listed release":              {cutFrom(replay.CaseName, notesOfTheCase), "release_notes has no entry for " + quillTool + " v3.1.7, which " + quillAnswers + " lists as a release"},
		"sightings of another version":           {replaced(replay.CaseName, "    version: v3.1.7", "    version: v3.1.9"), "the change does not move to " + quillTool + " v3.1.9"},
		"repository of a tool nobody asks about": {written("actions/acme-example/other/repository.yaml", "id: 9\ndefault_branch: main\nadvisories: []\n"), "nothing asks for actions/acme-example/other/repository.yaml; nothing asks for advisories in actions/acme-example/other/repository.yaml"},
		"global advisories":                      {written(malwareList, "[]"), "nothing asks for " + malwareList},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			loaded, err := replay.Load(t.Context(), changed(t, toolCase, test.change))
			if err != nil {
				t.Fatal(err)
			}
			if _, err = replay.Rehearse(t.Context(), loaded, syntheticPolicy(t)); !errors.Is(err, replay.ErrCase) || !strings.Contains(err.Error(), test.want) {
				t.Errorf("error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestAToolCaseCannotAnswerForAPackageOfTheAdvisoryDatabase(t *testing.T) {
	t.Parallel()

	loaded, err := replay.Load(t.Context(), changed(t, toolCase))
	if err != nil {
		t.Fatal(err)
	}
	rules := policyWith(t, "repository: "+quillTool+"}", "repository: "+quillTool+", advisory_packages: [{ecosystem: go, name: example.org/quill}]}")
	want := "the policy names the package go example.org/quill for a tool, and a case cannot record what the advisory database lists about a package"
	if _, err = replay.Rehearse(t.Context(), loaded, rules); !errors.Is(err, replay.ErrCase) || !strings.Contains(err.Error(), want) {
		t.Errorf("error = %v, want %q", err, want)
	}
}

func TestLoadRefusesWhatGitHubCouldNotHaveSaidAboutATool(t *testing.T) {
	t.Parallel()

	answers := func(old, replacement string) func(*testing.T, string) {
		return replaced(quillAnswers, old, replacement)
	}
	for name, test := range map[string]struct {
		change func(*testing.T, string)
		want   string
	}{
		"file without a name":      {answers("name: checksums.txt, ", ""), `the file "" of v3.1.7 needs a name`},
		"file of a negative size":  {answers("size: 198", "size: -1"), `the file "checksums.txt" of v3.1.7 needs a name, its size`},
		"file with a short digest": {answers("sha256:d3be", "sha256:"), `the file "checksums.txt" of v3.1.7 needs a name, its size and as digest`},
		"file listed twice":        {answers(quillChecksums, "{name: checksums.txt, size: 1}\n      - "+quillChecksums), "the file checksums.txt of v3.1.7 is listed twice"},
		"advisory without a name":  {answers("- id: GHSA-0000-0000-0005\n    url", "- url"), `advisories: "" needs id and published_at`},
		"advisory without a date":  {answers("    published_at: 2025-11-03T09:00:00Z\n", ""), `advisories: "GHSA-0000-0000-0005" needs id and published_at`},
		"advisory from later":      {answers("2025-11-03T09:00:00Z", afterTheCase), "advisories: GHSA-0000-0000-0005 has a date after as_of"},
		"advisory withdrawn later": {answers(quillRange, "withdrawn_at: "+afterTheCase), "advisories: GHSA-0000-0000-0005 has a date after as_of"},
		"sighting of a commit":     {replaced(replay.CaseName, "sightings:\n", "sightings:\n      - {digest: "+newQuill+", "+quillFirstSeen+", last_seen_at: 2026-05-03T08:00:00Z}\n"), "a sighting of " + quillTool + " needs as digest the sha256 of the commit and the files of its release"},
		"digest of a tool": {
			replaced(replay.CaseName, "    version: v3.1.7", "    version: v3.1.7\n    digest: sha256:d82490e96df52db4081c249345610f093a9ab0293f4cf3db6d2ea0f05ac483bc"),
			"releases: " + quillTool + " cannot have a digest, because a workflow names a tool only by its version",
		},
		"tool that says what it serves": {
			replaced(replay.CaseName, "    version: v3.1.7", "    version: v3.1.7\n    availability: available"),
			quillTool + " is the release of a tool, so only package, version and sightings can be set; the files in actions say the rest",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if _, err := replay.Load(t.Context(), changed(t, toolCase, test.change)); !errors.Is(err, replay.ErrCase) || !strings.Contains(err.Error(), test.want) {
				t.Errorf("error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestAToolCaseShowsWhatGitHubSaid(t *testing.T) {
	t.Parallel()

	rehearsal := synthetic(t, toolCase)[0]
	if len(rehearsal.Snapshot.Updates) != 1 {
		t.Fatalf("updates = %+v", rehearsal.Snapshot.Updates)
	}
	update := rehearsal.Snapshot.Updates[0]
	if update.Datasource != facts.GitHubReleases || update.Package != quillTool || update.OldVersion != "v3.1.6" || update.NewVersion != "v3.1.7" || update.NewDigest != "" ||
		update.Tool == nil || update.Tool.Action != "acme-example/quill-installer" || update.Tool.Input != "quill-release" {
		t.Errorf("update = %+v", update)
	}
	release := update.Release
	if release.RepositoryID != 7301 || release.Content != facts.ContentMatches || release.OtherContent || release.AnotherRepository || !release.CheckedAt.Equal(rehearsal.Case.AsOf) ||
		release.ServedDigest != rehearsal.Case.Releases[0].Sightings[0].Digest || release.FirstSeenAt.Format("2006-01-02") != "2026-05-02" {
		t.Errorf("release = %+v", release)
	}
	advisories := rehearsal.Snapshot.Advisories
	if advisories == nil || len(advisories.Updates) != 1 || advisories.Updates[0].Unscanned != "" || !advisories.Updates[0].ScannedAt.Equal(rehearsal.Case.AsOf) {
		t.Errorf("advisories = %+v", advisories)
	}
	if notes := rehearsal.Material.ReleaseNotes; len(notes) != 1 || notes[0].URL != "https://github.com/"+quillTool+"/releases/tag/v3.1.7" || !rehearsal.Offered {
		t.Errorf("notes = %+v, offered = %t", notes, rehearsal.Offered)
	}
}

// TestAPolicyWithoutARuleForToolsAsksNothingAboutThem replays a tool case under
// policies that do not allow tools in its repository. The line of the tool is
// then a change that nobody reads, and nothing the case records of the tool is
// missed.
func TestAPolicyWithoutARuleForToolsAsksNothingAboutThem(t *testing.T) {
	t.Parallel()

	for name, rules := range map[string]*policy.Policy{
		"no rule at all":        policyWith(t, "repositories: [acme/press]", "repositories: [acme/other]"),
		"only one for actions":  policyWith(t, toolRule, "datasources: [github-actions]"),
		"only one for packages": policyWith(t, toolRule, "datasources: [pypi]"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			recorded, err := replay.Load(t.Context(), filepath.Join(syntheticCases, toolCase))
			if err != nil {
				t.Fatal(err)
			}
			rehearsal, err := replay.RehearseUnderAnotherPolicy(t.Context(), recorded, rules)
			if err != nil {
				t.Fatal(err)
			}
			if rehearsal.CodeOutcome() != policy.NeedsPerson || rehearsal.Offered || len(rehearsal.Unused) != 1 || len(rehearsal.Snapshot.Updates) != 0 {
				t.Errorf("codes = %v, outcome = %s, unused = %+v, updates = %+v", rehearsal.Codes(), rehearsal.CodeOutcome(), rehearsal.Unused, rehearsal.Snapshot.Updates)
			}
		})
	}
}

// TestOnlyTheRepositoryOfAToolMayGoUnasked replays cases with a repository that
// nothing asks for under policies that allow actions and no tools. Advisories
// in its file do not make it that of a tool.
func TestOnlyTheRepositoryOfAToolMayGoUnasked(t *testing.T) {
	t.Parallel()

	const (
		otherAnswers = "actions/acme-example/other/repository.yaml"
		toolInput    = "input: quill-release, repository: " + quillTool
	)
	withoutRule := policyWith(t, toolRule, "datasources: [github-actions]")
	withoutInput, err := policy.Parse([]byte(strings.NewReplacer(toolRule, "datasources: [github-actions]", toolInput, "input: quill-release, repository: acme-example/another").
		Replace(string(readFile(t, filepath.Join(syntheticCases, replay.PolicyName))))))
	if err != nil {
		t.Fatal(err)
	}
	if _, named := withoutInput.ToolSource(quillTool); named {
		t.Fatal("the policy still names the tool")
	}
	withoutEntry := func(t *testing.T, directory string) {
		t.Helper()
		path := filepath.Join(directory, replay.CaseName)
		before, rest, _ := strings.Cut(string(readFile(t, path)), "\nreleases:\n")
		_, after, found := strings.Cut(rest, "\nrelease_notes:")
		if !found {
			t.Fatal("the case has no releases before its release_notes")
		}
		write(t, path, before+"\nreleases: []\nrelease_notes:"+after)
	}
	for name, test := range map[string]struct {
		rules       *policy.Policy
		change      func(*testing.T, string)
		otherPolicy bool
		unasked     string
	}{
		"named by tool_inputs":                   {withoutRule, withoutEntry, false, ""},
		"named by releases":                      {withoutInput, func(*testing.T, string) {}, false, ""},
		"named by neither":                       {withoutInput, withoutEntry, false, quillAnswers},
		"named by neither, under another policy": {withoutInput, withoutEntry, true, ""},
		"one more with advisories":               {withoutRule, written(otherAnswers, "id: 9\ndefault_branch: main\nadvisories: []\n"), false, otherAnswers},
		"one more without advisories":            {withoutRule, written(otherAnswers, "id: 9\ndefault_branch: main\n"), true, otherAnswers},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			recorded, err := replay.Load(t.Context(), changed(t, toolCase, test.change, cutFrom(replay.CaseName, notesOfTheCase)))
			if err != nil {
				t.Fatal(err)
			}
			rehearse := replay.Rehearse
			if test.otherPolicy {
				rehearse = replay.RehearseUnderAnotherPolicy
			}
			_, err = rehearse(t.Context(), recorded, test.rules)
			if test.unasked == "" {
				if err != nil {
					t.Error(err)
				}
				return
			}
			if !errors.Is(err, replay.ErrCase) || !strings.HasSuffix(err.Error(), ": nothing asks for "+test.unasked) {
				t.Errorf("error = %v, want only that nothing asks for %s", err, test.unasked)
			}
		})
	}
}

// TestACaseOfAToolOfMiseIsJudgedByWhatItRecords changes one answer of GitHub
// about the release under a lock file that agrees with it.
func TestACaseOfAToolOfMiseIsJudgedByWhatItRecords(t *testing.T) {
	t.Parallel()

	const (
		miseCase    = "mise-tool-patch"
		loomAnswers = "actions/acme-example/loom/repository.yaml"
		address     = "        url: https://github.com/acme-example/loom/releases/download/v2.4.1/loom-2.4.1-linux-x64.tar.gz\n"
		apiAddress  = "        api_url: https://api.github.com/repos/acme-example/loom/releases/assets/3135302680\n"
	)
	for name, test := range map[string]struct {
		change func(*testing.T, string)
		codes  []policy.Code
		load   string
		replay string
	}{
		"as recorded":                           {func(*testing.T, string) {}, []policy.Code{}, "", ""},
		"another file at the API":               {replaced(loomAnswers, "releases/assets/", "releases/assets/9"), []policy.Code{policy.ContentMismatch}, "", ""},
		"a file of another address":             {replaced(loomAnswers, "v2.4.1/loom-2.4.1-linux-arm64", "v2.4.1/loom-2.4.1-linux-arm"), []policy.Code{policy.ContentMismatch}, "", ""},
		"a file with one address":               {replaced(loomAnswers, address, ""), nil, "the file loom-2.4.1-linux-x64.tar.gz of v2.4.1 needs url as an https address, and may have api_url as another one beside it", ""},
		"a file without any address":            {withoutAddresses(loomAnswers), nil, "", loomAnswers + " does not give url of the file loom-2.4.1-linux-arm64.tar.gz of v2.4.1, which mise.lock is compared with"},
		"a file without the address at the API": {replaced(loomAnswers, apiAddress, ""), nil, "", loomAnswers + " does not give api_url of the file loom-2.4.1-linux-x64.tar.gz of v2.4.1, which mise.lock is compared with"},
		"nothing about the release":             {removed("actions"), nil, "", loomAnswers + " is asked for and not there"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			loaded, err := replay.Load(t.Context(), changed(t, miseCase, test.change))
			if test.load != "" {
				if !errors.Is(err, replay.ErrCase) || !strings.Contains(err.Error(), test.load) {
					t.Errorf("error = %v, want %q", err, test.load)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			rehearsal, err := replay.Rehearse(t.Context(), loaded, syntheticPolicy(t))
			if test.replay != "" {
				if !errors.Is(err, replay.ErrCase) || !strings.Contains(err.Error(), test.replay) {
					t.Errorf("error = %v, want %q", err, test.replay)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if codes := rehearsal.Codes(); !slices.Equal(codes, test.codes) {
				t.Errorf("codes = %v, want %v\n%+v", codes, test.codes, rehearsal.Code.Reasons)
			}
		})
	}
}

func withoutAddresses(name string) func(*testing.T, string) {
	return func(t *testing.T, directory string) {
		t.Helper()
		var kept []string
		for line := range strings.Lines(string(readFile(t, filepath.Join(directory, name)))) {
			if text := strings.TrimSpace(line); !strings.HasPrefix(text, "url:") && !strings.HasPrefix(text, "api_url:") {
				kept = append(kept, line)
			}
		}
		write(t, filepath.Join(directory, name), strings.Join(kept, ""))
	}
}

// TestACaseOfAToolOfADockerfileIsJudgedByWhatItRecords changes one answer of
// GitHub about the release under a Dockerfile that agrees with it. Its files
// have no address at the API, which only a lock file names.
func TestACaseOfAToolOfADockerfileIsJudgedByWhatItRecords(t *testing.T) {
	t.Parallel()

	const (
		argumentCase = "dockerfile-arg-patch"
		answers      = "actions/acme-example/auger/repository.yaml"
	)
	for name, test := range map[string]struct {
		change func(*testing.T, string)
		codes  []policy.Code
		replay string
	}{
		"as recorded":               {func(*testing.T, string) {}, []policy.Code{}, ""},
		"a file of another address": {replaced(answers, "v2.7.4/auger-2.7.4-linux-arm64", "v2.7.4/auger-2.7.4-linux-arm"), []policy.Code{policy.ContentMismatch}, ""},
		"a file without an address": {withoutAddresses(answers), nil, answers + " does not give url of the file auger-2.7.4-linux-arm64.tar.gz of v2.7.4, which build/Dockerfile is compared with"},
		"nothing about the release": {removed("actions"), nil, answers + " is asked for and not there"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			loaded, err := replay.Load(t.Context(), changed(t, argumentCase, test.change))
			if err != nil {
				t.Fatal(err)
			}
			rehearsal, err := replay.Rehearse(t.Context(), loaded, syntheticPolicy(t))
			if test.replay != "" {
				if !errors.Is(err, replay.ErrCase) || !strings.Contains(err.Error(), test.replay) {
					t.Errorf("error = %v, want %q", err, test.replay)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if codes := rehearsal.Codes(); !slices.Equal(codes, test.codes) {
				t.Errorf("codes = %v, want %v\n%+v", codes, test.codes, rehearsal.Code.Reasons)
			}
		})
	}
}
