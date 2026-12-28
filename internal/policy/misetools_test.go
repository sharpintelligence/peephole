package policy_test

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
)

const (
	miseEntry = "mise_tools:\n  - {tool: quill, repository: acme/tool}\n"
	miseSaid  = "acme/tool 1.2.4, which is quill in mise.toml"
)

func goodMiseTool() facts.Snapshot {
	snapshot := goodTool()
	files := []string{"mise.toml", "mise.lock"}
	snapshot.Title, snapshot.Files, snapshot.WorkflowFiles, snapshot.PackageFiles = "Update dependency quill to v1.2.4", files, nil, files
	update := &snapshot.Updates[0]
	update.OldVersion, update.NewVersion, update.Files, update.Uses = "1.2.3", "1.2.4", files, nil
	update.Tool = &facts.ToolInput{Manager: facts.Mise, Name: "quill", ReleaseTag: facts.DefaultToolTag}
	update.LockedArtifacts = []facts.LockedArtifact{{Platform: "linux-x64", URL: "https://github.com/acme/tool/releases/download/v1.2.4/quill", Checksum: "sha256:aa"}}
	update.Release.Lock = facts.ContentMatches
	scanned(&snapshot)
	return snapshot
}

func miseRules() string {
	return strings.Replace(toolPolicy, `packages: ["acme/*"]
    paths: [".github/workflows/*"]`, `packages: ["acme/*"]
    paths: ["**/mise.toml", "**/mise.lock"]`, 1) + miseEntry
}

func TestExactReasonsForToolsOfMise(t *testing.T) {
	t.Parallel()

	const (
		noPlace = "evidence-missing (hold): " + miseSaid + ": there is no input of an action, entry of a lock file or argument of a Dockerfile that names the version"
		differs = "the checksum for linux-x64 is not the one that GitHub states for the file"
	)
	for name, test := range map[string]struct {
		change func(*facts.Snapshot)
		want   []string
	}{
		"nothing wrong": {func(*facts.Snapshot) {}, nil},
		"the lock file names something else": {func(s *facts.Snapshot) {
			s.Updates[0].Release.Lock, s.Updates[0].Release.LockProblem = facts.ContentDiffers, differs
		}, []string{"content-mismatch (needs-person): " + miseSaid + ": mise.lock names an address or a checksum that the release does not have: " + differs}},
		"the lock file was not compared": {func(s *facts.Snapshot) { s.Updates[0].Release.Lock = "" }, []string{
			"evidence-missing (hold): " + miseSaid + ": there is no comparison of the locked addresses and checksums with the files of the release",
		}},
		"nothing is locked": {func(s *facts.Snapshot) { s.Updates[0].LockedArtifacts = nil }, []string{noPlace}},
		"another manager":   {func(s *facts.Snapshot) { s.Updates[0].Tool.Manager = "other" }, []string{noPlace}},
		"a file nobody read": {func(s *facts.Snapshot) { s.PackageFiles = nil }, []string{
			"package-file (needs-person): mise.lock: no check covers this lock file yet: a person has to see which packages it moves, where each comes from, how old each release is and whether it has known vulnerabilities",
			"package-file (needs-person): mise.toml: no check covers package manifests and lock files yet",
		}},
		"the release is gone": {func(s *facts.Snapshot) {
			s.Updates[0].Release = facts.Release{Availability: facts.Missing, Content: facts.ContentUnverified, CheckedAt: now}
		}, []string{
			"release-missing (hold): " + miseSaid + ": the registry does not have this version",
			"soaking (hold): " + miseSaid + ": starts when the registry serves this content",
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			snapshot := goodMiseTool()
			test.change(&snapshot)
			verdict := goodVerdict()
			verdict.Subject = snapshot.Subject
			if got := reasonsOf(parse(t, miseRules()).Evaluate(snapshot, verdict, now)); !slices.Equal(got, test.want) {
				t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(test.want, "\n"))
			}
		})
	}
}

// goodToolInBoth moves the tool in two workflows as well.
func goodToolInBoth() facts.Snapshot {
	snapshot := goodMiseTool()
	workflows := []string{workflowFile, ".github/workflows/release.yml"}
	snapshot.Files, snapshot.WorkflowFiles = slices.Concat(workflows, snapshot.PackageFiles), workflows
	update := &snapshot.Updates[0]
	update.Files = snapshot.Files
	update.Uses = []facts.ActionUse{{Path: workflows[0], Line: 12}, {Path: workflows[1], Line: 9}}
	update.Tool.Action, update.Tool.Input = "acme/setup-tool", "tool-version"
	return snapshot
}

func TestExactReasonsForAToolInAnInputAndInMise(t *testing.T) {
	t.Parallel()

	const (
		said     = miseSaid + " and is passed to acme/setup-tool as tool-version"
		noPlace  = "evidence-missing (hold): " + said + ": there is no input of an action, entry of a lock file or argument of a Dockerfile that names the version"
		workflow = `".github/workflows/*"`
		files    = `"**/mise.toml", "**/mise.lock"`
		all      = workflow + ", " + files
		differs  = "the checksum for linux-x64 is not the one that GitHub states for the file"
	)
	nothing := func(*facts.Snapshot) {}
	for name, test := range map[string]struct {
		paths   string
		change  func(*facts.Snapshot)
		want    []string
		refused bool
	}{
		"one rule covers every file":     {all, nothing, nil, false},
		"a rule for the workflows":       {workflow, nothing, nil, true},
		"a rule for the files of mise":   {files, nothing, nil, true},
		"a rule for one workflow":        {`"` + workflowFile + `", ` + files, nothing, nil, true},
		"a rule without the lock file":   {workflow + `, "**/mise.toml"`, nothing, nil, true},
		"no line of the input is known":  {all, func(s *facts.Snapshot) { s.Updates[0].Uses = nil }, []string{noPlace}, false},
		"nothing is locked":              {all, func(s *facts.Snapshot) { s.Updates[0].LockedArtifacts = nil }, []string{noPlace}, false},
		"another manager":                {all, func(s *facts.Snapshot) { s.Updates[0].Tool.Manager = "other" }, []string{noPlace}, false},
		"the lock file was not compared": {all, func(s *facts.Snapshot) { s.Updates[0].Release.Lock = "" }, []string{"evidence-missing (hold): " + said + ": there is no comparison of the locked addresses and checksums with the files of the release"}, false},
		"the lock file names something else": {all, func(s *facts.Snapshot) {
			s.Updates[0].Release.Lock, s.Updates[0].Release.LockProblem = facts.ContentDiffers, differs
		}, []string{"content-mismatch (needs-person): " + said + ": mise.lock names an address or a checksum that the release does not have: " + differs}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			snapshot := goodToolInBoth()
			test.change(&snapshot)
			verdict := goodVerdict()
			verdict.Subject = snapshot.Subject
			text := strings.Replace(toolPolicy, `packages: ["acme/*"]
    paths: [".github/workflows/*"]`, `packages: ["acme/*"]
    paths: [`+test.paths+`]`, 1) + miseEntry
			decision := parse(t, text).Evaluate(snapshot, verdict, now)
			if test.refused {
				if decision.CodeOutcome != policy.NeedsPerson || !slices.Contains(codes(decision), policy.NotAllowed) {
					t.Errorf("reasons = %+v", decision.Reasons)
				}
				return
			}
			if got := reasonsOf(decision); !slices.Equal(got, test.want) {
				t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(test.want, "\n"))
			}
		})
	}
}

// TestABuildThatDoesNotKnowToolsOfMiseHolds takes away what such a build does
// not read. What is left has no input and no place, which it held already
// before there were such tools.
func TestABuildThatDoesNotKnowToolsOfMiseHolds(t *testing.T) {
	t.Parallel()

	snapshot := goodMiseTool()
	update := &snapshot.Updates[0]
	if len(update.Uses) > 0 {
		t.Fatal("the update has a place that such a build knows")
	}
	update.Tool.Manager, update.Tool.Name, update.LockedArtifacts, update.Release.Lock = "", "", nil, ""
	decision := parse(t, miseRules()).Evaluate(snapshot, goodVerdict(), now)
	if decision.CodeOutcome != policy.Hold || !slices.Equal(codes(decision), []policy.Code{policy.EvidenceMissing}) {
		t.Errorf("reasons = %+v", decision.Reasons)
	}
}

func TestToolsOfMiseAreValidated(t *testing.T) {
	t.Parallel()

	const (
		input = "tool_inputs: [{action: acme/setup-tool, input: tool-version, repository: acme/tool}]\n"
		name  = "must be the name of one tool as mise.toml has it"
	)
	for title, test := range map[string]struct{ text, want string }{
		"two tools":                      {"mise_tools: [{tool: quill, repository: acme/tool}, {tool: needle-lint, repository: acme/needle, release_tag: \"needle/{version}\"}]", ""},
		"one repository in both lists":   {input + "mise_tools: [{tool: quill, repository: Acme/Tool, release_tag: \"v{version}\"}]", ""},
		"no name":                        {"mise_tools: [{repository: acme/tool}]", name},
		"a backend":                      {"mise_tools: [{tool: \"aqua:acme/tool\", repository: acme/tool}]", name},
		"a pattern":                      {"mise_tools: [{tool: \"*\", repository: acme/tool}]", name},
		"upper case":                     {"mise_tools: [{tool: Quill, repository: acme/tool}]", name},
		"twice":                          {"mise_tools: [{tool: quill, repository: acme/tool}, {tool: quill, repository: acme/other}]", "mise_tools: quill is listed twice"},
		"no repository":                  {"mise_tools: [{tool: quill}]", "mise_tools of quill: repository \"\" is not owner/name"},
		"a tag without the version":      {"mise_tools: [{tool: quill, repository: acme/tool, release_tag: latest}]", "mise_tools of quill: release_tag needs {version} once"},
		"an unknown ecosystem":           {"mise_tools: [{tool: quill, repository: acme/tool, advisory_packages: [{ecosystem: golang, name: x}]}]", "mise_tools of quill: ecosystem \"golang\" of advisory_packages must be one of actions,"},
		"another tag than the input has": {input + "mise_tools: [{tool: quill, repository: Acme/Tool, release_tag: \"{version}\"}]", "mise_tools: acme/tool has two different release_tag"},
		"other packages than the input":  {input + "mise_tools: [{tool: quill, repository: acme/tool, advisory_packages: [{ecosystem: go, name: x}]}]", "mise_tools: acme/tool has two different advisory_packages"},
		"an unknown field":               {"mise_tools: [{tool: quill, repository: acme/tool, version: 1.2.3}]", "version"},
		"two tools of one repository":    {"mise_tools: [{tool: quill, repository: acme/tool}, {tool: ink, repository: acme/tool}]", ""},
	} {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			_, err := policy.Parse([]byte(policyText + test.text + "\n"))
			switch {
			case test.want == "" && err != nil:
				t.Errorf("refused: %v", err)
			case test.want != "" && (!errors.Is(err, policy.ErrInvalid) || !strings.Contains(err.Error(), test.want)):
				t.Errorf("error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestToolsOfMiseAsTheyAreCompared(t *testing.T) {
	t.Parallel()

	parsed := parse(t, policyText+miseEntry)
	if got, want := parsed.ToolsOfMise(), []policy.MiseTool{{Tool: "quill", Repository: "acme/tool", ReleaseTag: "v{version}"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("tools = %+v", got)
	}
	if source, known := parsed.ToolSource("Acme/Tool"); !known || source != (policy.ReleaseSource{Image: "acme/tool", Repository: "acme/tool", ReleaseTag: "v{version}"}) {
		t.Errorf("source = %+v, %t", source, known)
	}
}

// TestSourcesDigestFollowsTheToolsOfMise uses the digests of policies from
// before the list existed, which TestSourcesDigestFollowsTheToolInputs records.
func TestSourcesDigestFollowsTheToolsOfMise(t *testing.T) {
	t.Parallel()

	const inputs = "tool_inputs:\n  - {action: acme/setup-tool, input: tool-version, repository: acme/tool}\n"
	digest := func(text string) string {
		found, err := parse(t, text).ReleaseSourcesDigest()
		if err != nil {
			t.Fatal(err)
		}
		return found
	}
	for text, want := range map[string]string{
		sourcesText + "mise_tools: []\n":          "sha256:ebbe9b5e08ff62e8fde1b3f544287eb04200b9756b16ca0c4ee4f957beb408ad",
		sourcesText + inputs + "mise_tools: []\n": "sha256:911e4910f19c3a387e77de1e6edfa86d2e31181dd727b361cfa0935aec7efb37",
	} {
		if got := digest(text); got != want {
			t.Errorf("the digest of a policy without tools of mise is %s, want %s", got, want)
		}
	}
	seen := map[string]string{}
	for name, text := range map[string]string{
		"no list":            sourcesText,
		"only inputs":        sourcesText + inputs,
		"only a tool":        sourcesText + miseEntry,
		"both":               sourcesText + inputs + miseEntry,
		"another name":       sourcesText + strings.Replace(miseEntry, "quill", "ink", 1),
		"another repository": sourcesText + strings.Replace(miseEntry, "acme/tool", "acme/other", 1),
	} {
		found := digest(text)
		if other, taken := seen[found]; taken {
			t.Errorf("%s has the digest of %s", name, other)
		}
		seen[found] = name
	}
}

// TestTheFilesOfMiseSayWhatTurnsTheirCheckOn has a rule for the releases of
// tools and no tool of mise.
func TestTheFilesOfMiseSayWhatTurnsTheirCheckOn(t *testing.T) {
	t.Parallel()

	snapshot := goodMiseTool()
	snapshot.PackageFiles = nil
	got := reasonsOf(parse(t, toolPolicy).Evaluate(snapshot, goodVerdict(), now))
	for _, file := range snapshot.Files {
		if want := "package-file (needs-person): " + file + ": not checked, because mise_tools of the policy names no tool"; !slices.Contains(got, want) {
			t.Errorf("%q is not among %q", want, got)
		}
	}
}
