package policy_test

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/policy"
	"github.com/sharpintelligence/peephole/internal/version"
)

func TestToolInputsAreValidated(t *testing.T) {
	t.Parallel()

	const good = "{action: acme/setup-tool, input: tool-version, repository: acme/tool}"
	for name, test := range map[string]struct{ entries, want string }{
		"the four shapes": {`
  - {action: sigstore/cosign-installer, input: cosign-release, repository: sigstore/cosign}
  - {action: jdx/mise-action, input: version, repository: jdx/mise}
  - {action: golangci/golangci-lint-action, input: version, repository: golangci/golangci-lint}
  - {action: anchore/sbom-action, input: syft-version, repository: anchore/syft, release_tag: "v{version}"}`, ""},
		"an action in a directory":           {"[{action: acme/tools/setup, input: tool_version, repository: acme/tool, release_tag: \"cli/v{version}\"}]", ""},
		"one repository through two":         {"[" + good + ", {action: acme/other, input: version, repository: Acme/Tool}]", ""},
		"action with a version":              {"[{action: acme/setup-tool@v1, input: tool-version, repository: acme/tool}]", "full name of an action"},
		"action as a pattern":                {"[{action: \"acme/*\", input: tool-version, repository: acme/tool}]", "full name of an action"},
		"only an owner":                      {"[{action: acme, input: tool-version, repository: acme/tool}]", "full name of an action"},
		"a local action":                     {"[{action: ./setup, input: tool-version, repository: acme/tool}]", "full name of an action"},
		"a path that leaves":                 {"[{action: acme/tools/../setup, input: tool-version, repository: acme/tool}]", "full name of an action"},
		"no action":                          {"[{input: tool-version, repository: acme/tool}]", "full name of an action"},
		"no input":                           {"[{action: acme/setup-tool, repository: acme/tool}]", "name of one input"},
		"input as a pattern":                 {"[{action: acme/setup-tool, input: \"*-version\", repository: acme/tool}]", "name of one input"},
		"input with a space":                 {"[{action: acme/setup-tool, input: \"tool version\", repository: acme/tool}]", "name of one input"},
		"listed twice":                       {"[" + good + ", " + good + "]", "tool-version of acme/setup-tool is listed twice"},
		"listed twice in another case":       {"[" + good + ", {action: Acme/Setup-Tool, input: TOOL-VERSION, repository: acme/other}]", "listed twice"},
		"repository with a host":             {"[{action: acme/setup-tool, input: tool-version, repository: \"https://github.com/acme/tool\"}]", "not owner/name"},
		"no repository":                      {"[{action: acme/setup-tool, input: tool-version}]", "not owner/name"},
		"tag without the version":            {"[{action: acme/setup-tool, input: tool-version, repository: acme/tool, release_tag: latest}]", "release_tag needs {version} once"},
		"tag with two versions":              {"[{action: acme/setup-tool, input: tool-version, repository: acme/tool, release_tag: \"{version}-{version}\"}]", "release_tag needs {version} once"},
		"open tag":                           {"[{action: acme/setup-tool, input: tool-version, repository: acme/tool, release_tag: \"v{version}*\"}]", "release_tag needs {version} once"},
		"underscored version":                {"[{action: acme/setup-tool, input: tool-version, repository: acme/tool, release_tag: \"v{version_}\"}]", "release_tag needs {version} once"},
		"tag with a space":                   {"[{action: acme/setup-tool, input: tool-version, repository: acme/tool, release_tag: \"v {version}\"}]", "release_tag needs {version} once"},
		"two tags for one repository":        {"[" + good + ", {action: acme/other, input: version, repository: Acme/Tool, release_tag: \"{version}\"}]", "acme/tool has two different release_tag"},
		"the default written out and not":    {"[" + good + ", {action: acme/other, input: version, repository: acme/tool, release_tag: \"v{version}\"}]", ""},
		"packages of one ecosystem":          {"[{action: acme/setup-tool, input: tool-version, repository: acme/tool, advisory_packages: [{ecosystem: go, name: github.com/acme/tool}, {ecosystem: go, name: github.com/acme/tool/v3}]}]", ""},
		"names of other ecosystems":          {"[{action: acme/setup-tool, input: tool-version, repository: acme/tool, advisory_packages: [{ecosystem: npm, name: \"@acme/tool\"}, {ecosystem: maven, name: \"org.acme:tool\"}]}]", ""},
		"unknown ecosystem":                  {"[{action: acme/setup-tool, input: tool-version, repository: acme/tool, advisory_packages: [{ecosystem: golang, name: github.com/acme/tool}]}]", "ecosystem \"golang\" of advisory_packages must be one of actions,"},
		"no ecosystem":                       {"[{action: acme/setup-tool, input: tool-version, repository: acme/tool, advisory_packages: [{name: github.com/acme/tool}]}]", "ecosystem \"\" of advisory_packages"},
		"no package name":                    {"[{action: acme/setup-tool, input: tool-version, repository: acme/tool, advisory_packages: [{ecosystem: go}]}]", "full name of one package"},
		"package with a version":             {"[{action: acme/setup-tool, input: tool-version, repository: acme/tool, advisory_packages: [{ecosystem: go, name: github.com/acme/tool@1.2.3}]}]", "full name of one package"},
		"two packages in one name":           {"[{action: acme/setup-tool, input: tool-version, repository: acme/tool, advisory_packages: [{ecosystem: go, name: \"a,b\"}]}]", "full name of one package"},
		"package as a pattern":               {"[{action: acme/setup-tool, input: tool-version, repository: acme/tool, advisory_packages: [{ecosystem: go, name: \"github.com/acme/*\"}]}]", "full name of one package"},
		"package listed twice":               {"[{action: acme/setup-tool, input: tool-version, repository: acme/tool, advisory_packages: [{ecosystem: go, name: acme/tool}, {ecosystem: go, name: Acme/Tool}]}]", "twice"},
		"packages in one entry of two":       {"[" + good + ", {action: acme/other, input: version, repository: Acme/Tool, advisory_packages: [{ecosystem: go, name: acme/tool}]}]", "acme/tool has two different advisory_packages"},
		"the same packages in another order": {"[{action: acme/setup-tool, input: tool-version, repository: acme/tool, advisory_packages: [{ecosystem: go, name: a}, {ecosystem: go, name: b}]}, {action: acme/other, input: version, repository: acme/tool, advisory_packages: [{ecosystem: go, name: b}, {ecosystem: go, name: a}]}]", ""},
		"unknown field":                      {"[{action: acme/setup-tool, input: tool-version, repository: acme/tool, ecosystem: go}]", "ecosystem"},
		"a field of the wrong kind":          {"{action: acme/setup-tool}", "ToolInput"},
		"a repository written by its host":   {"[{action: acme/setup-tool, input: tool-version, repository: github.com/acme/tool}]", "not owner/name"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := policy.Parse([]byte(policyText + "tool_inputs: " + test.entries + "\n"))
			switch {
			case test.want == "" && err != nil:
				t.Errorf("refused: %v", err)
			case test.want != "" && (!errors.Is(err, policy.ErrInvalid) || !strings.Contains(err.Error(), test.want)):
				t.Errorf("error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestToolInputsAsTheyAreCompared(t *testing.T) {
	t.Parallel()

	parsed := parse(t, policyText+`tool_inputs:
  - {action: Acme/Setup-Tool, input: Tool-Version, repository: Acme/Tool}
  - {action: acme/tools/setup, input: version, repository: acme/cli, release_tag: "cli/v{version}", advisory_packages: [{ecosystem: npm, name: cli}, {ecosystem: go, name: example.org/CLI}]}
`)
	want := []policy.ToolInput{
		{Action: "acme/setup-tool", Input: "tool-version", Repository: "Acme/Tool", ReleaseTag: "v{version}"},
		{Action: "acme/tools/setup", Input: "version", Repository: "acme/cli", ReleaseTag: "cli/v{version}", AdvisoryPackages: []facts.AdvisoryPackage{{Ecosystem: "go", Name: "example.org/CLI"}, {Ecosystem: "npm", Name: "cli"}}},
	}
	if got := parsed.Tools(); !reflect.DeepEqual(got, want) {
		t.Errorf("tools = %+v", got)
	}
	source, known := parsed.ToolSource("acme/tool")
	if !known || source != (policy.ReleaseSource{Image: "Acme/Tool", Repository: "Acme/Tool", ReleaseTag: "v{version}"}) {
		t.Errorf("source = %+v, %t", source, known)
	}
	if name, plain := source.VersionOfRelease("v1.2.4"); name != "1.2.4" || !plain {
		t.Errorf("the version of v1.2.4 is %q, %t", name, plain)
	}
	if _, known := parsed.ToolSource("acme/setup-tool"); known {
		t.Error("an action is taken for the repository of a tool")
	}
	if len(parse(t, policyText).Tools()) != 0 {
		t.Error("a policy without the list has tools")
	}
}

// TestSourcesDigestFollowsTheToolInputs keeps the digest of every policy from
// before the list existed, and ends open reviews when the list changes.
func TestSourcesDigestFollowsTheToolInputs(t *testing.T) {
	t.Parallel()

	const (
		before = "sha256:ebbe9b5e08ff62e8fde1b3f544287eb04200b9756b16ca0c4ee4f957beb408ad"
		entry  = "tool_inputs:\n  - {action: acme/setup-tool, input: tool-version, repository: acme/tool"
	)
	digest := func(text string) string {
		found, err := parse(t, text).ReleaseSourcesDigest()
		if err != nil {
			t.Fatal(err)
		}
		return found
	}
	if got := digest(sourcesText + "tool_inputs: []\n"); got != before {
		t.Errorf("the digest of a policy with an empty list is %s, want %s", got, before)
	}
	with := digest(sourcesText + entry + "}\n")
	for name, other := range map[string]string{
		"no list":            sourcesText,
		"another repository": sourcesText + "tool_inputs:\n  - {action: acme/setup-tool, input: tool-version, repository: acme/other}\n",
		"another tag":        sourcesText + entry + ", release_tag: \"{version}\"}\n",
		"a package":          sourcesText + entry + ", advisory_packages: [{ecosystem: go, name: acme/tool}]}\n",
		"one more":           sourcesText + entry + "}\n  - {action: acme/other, input: version, repository: acme/tool}\n",
	} {
		if digest(other) == with {
			t.Errorf("%s: the digest stays", name)
		}
	}
	const withoutPackages = "sha256:911e4910f19c3a387e77de1e6edfa86d2e31181dd727b361cfa0935aec7efb37"
	if with != withoutPackages {
		t.Errorf("the digest of a policy whose tools name no package is %s, want %s", with, withoutPackages)
	}
	for name, same := range map[string]string{
		"an empty list of packages": sourcesText + entry + ", advisory_packages: []}\n",
		"the default written out":   sourcesText + entry + ", release_tag: \"v{version}\"}\n",
		"another case":              sourcesText + "tool_inputs:\n  - {action: Acme/Setup-Tool, input: TOOL-VERSION, repository: acme/tool}\n",
	} {
		if digest(same) != with {
			t.Errorf("%s: the digest changes", name)
		}
	}
}

func TestExactReasonsForTools(t *testing.T) {
	t.Parallel()

	const tool = "acme/tool v1.2.4, passed to acme/setup-tool as tool-version"
	published := now.Add(-2 * day)
	for name, test := range map[string]struct {
		change func(*facts.Snapshot)
		want   []string
	}{
		"nothing wrong": {func(*facts.Snapshot) {}, nil},
		"seen only since yesterday": {func(s *facts.Snapshot) { s.Updates[0].Release.FirstSeenAt = now.Add(-day) }, []string{
			"soaking (hold): " + tool + " until 2026-05-26T12:00:00Z",
		}},
		"seen for long, published the day before yesterday": {func(s *facts.Snapshot) { s.Updates[0].Release.PublishedAt = &published }, []string{
			"soaking (hold): " + tool + " until 2026-05-25T12:00:00Z",
		}},
		"never seen as it is": {func(s *facts.Snapshot) {
			s.Updates[0].Release.Content, s.Updates[0].Release.FirstSeenAt = facts.ContentUnverified, now.Add(-20*day)
		}, []string{
			"content-unverified (needs-person): " + tool + ": nothing to compare the pinned content with",
			"soaking (hold): " + tool + ": starts when the registry serves this content",
		}},
		"the release was seen with other files": {func(s *facts.Snapshot) { s.Updates[0].Release.OtherContent = true }, []string{
			"tag-moved (needs-person): " + tool + ": peephole saw this release with another commit or other files before, so it was changed after it was published",
		}},
		"the release has no such tag": {func(s *facts.Snapshot) {
			s.Updates[0].Release = facts.Release{Availability: facts.Missing, Content: facts.ContentUnverified, CheckedAt: now}
		}, []string{
			"release-missing (hold): " + tool + ": the registry does not have this version",
			"soaking (hold): " + tool + ": starts when the registry serves this content",
		}},
		"a pre-release": {func(s *facts.Snapshot) {
			s.Updates[0].Release.Withdrawn = "its publisher marks the release as a pre-release"
		}, []string{
			"release-withdrawn (hold): " + tool + ": its publisher marks the release as a pre-release",
		}},
		"a newer release of the line": {func(s *facts.Snapshot) { s.Updates[0].Release.Newer = []facts.NewerTag{{Version: "v1.2.5"}} }, []string{
			"newer-release (hold): " + tool + ": the registry also lists v1.2.5, which was there when peephole first looked",
		}},
		"followed within days": {func(s *facts.Snapshot) { s.Updates[0].Release.SupersededBy = "v1.2.5" }, []string{
			"quickly-replaced (needs-person): " + tool + " was followed within days by v1.2.5, so it may have been replaced because it was broken; today's version v1.2.3 is older than both",
		}},
		"an advisory of any severity is new": {func(s *facts.Snapshot) {
			s.Advisories.Updates[0].Introduced = []facts.Advisory{{ID: "GHSA-1", Severity: facts.Low, Package: "acme/tool"}}
		}, []string{"advisory-introduced (hold): " + tool + ": new is GHSA-1 (low) in acme/tool"}},
		"an advisory is fixed": {func(s *facts.Snapshot) {
			s.Advisories.Updates[0].Fixed = []facts.Advisory{{ID: "GHSA-1", Severity: facts.Critical, Package: "acme/tool"}}
		}, nil},
		"the advisories were not read": {func(s *facts.Snapshot) { s.Advisories.Updates[0].Unscanned = "GitHub did not answer" }, []string{
			"advisories-unscanned (hold): " + tool + ": GitHub did not answer",
		}},
		"a major version": {func(s *facts.Snapshot) { s.Updates[0].Kind = version.Major }, []string{
			"not-allowed (needs-person): no rule allows " + tool + " in .github/workflows/ci.yml",
		}},
		"a repository no rule names": {func(s *facts.Snapshot) { s.Updates[0].Package = "other/tool"; scanned(s) }, []string{
			"not-allowed (needs-person): no rule allows other/tool v1.2.4, passed to acme/setup-tool as tool-version in .github/workflows/ci.yml",
		}},
		"something else on the line": {func(s *facts.Snapshot) {
			s.Unexpected = []facts.Line{{Path: workflowFile, Text: "tool-version: v1.2.4 # checked"}}
		}, []string{"unexpected-change (needs-person): .github/workflows/ci.yml: no check covers this change yet: tool-version: v1.2.4 # checked"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			snapshot := goodTool()
			test.change(&snapshot)
			if got := reasonsOf(decide(t, snapshot)); !slices.Equal(got, test.want) {
				t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(test.want, "\n"))
			}
		})
	}
}

func TestAToolNeedsItsEvidence(t *testing.T) {
	t.Parallel()

	const tool = "acme/tool v1.2.4, passed to acme/setup-tool as tool-version"
	for name, test := range map[string]struct {
		change func(*facts.Snapshot)
		want   string
	}{
		"no input is known":           {func(s *facts.Snapshot) { s.Updates[0].Tool = nil }, "acme/tool v1.2.4: there is no input of an action, entry of a lock file or argument of a Dockerfile that names the version"},
		"no place is known":           {func(s *facts.Snapshot) { s.Updates[0].Uses = nil }, tool + ": there is no input of an action, entry of a lock file or argument of a Dockerfile that names the version"},
		"repository without a number": {func(s *facts.Snapshot) { s.Updates[0].Release.RepositoryID = 0 }, tool + ": there is no number of its repository"},
		"never looked up":             {func(s *facts.Snapshot) { s.Advisories.Updates = nil }, tool + ": there is no lookup of its known vulnerabilities"},
		"never asked":                 {func(s *facts.Snapshot) { s.Updates[0].Release.Availability = "" }, tool + ": there is no answer of its registry"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			snapshot := goodTool()
			test.change(&snapshot)
			decision := decide(t, snapshot)
			index := slices.IndexFunc(decision.Reasons, func(reason policy.Reason) bool { return reason.Code == policy.EvidenceMissing })
			if index < 0 || decision.Reasons[index].Detail != test.want || decision.Reasons[index].Outcome != policy.Hold || decision.CodeOutcome == policy.Merge {
				t.Errorf("reasons = %+v", decision.Reasons)
			}
		})
	}
}

// TestToolsAreOffUntilARuleNamesThem uses policies that allow every image and
// every action: neither says anything about the version of a tool.
func TestToolsAreOffUntilARuleNamesThem(t *testing.T) {
	t.Parallel()

	for name, text := range map[string]string{"images only": policyText, "actions as well": actionPolicy} {
		parsed := parse(t, text)
		decision := parsed.Evaluate(goodTool(), goodVerdict(), now)
		if decision.Outcome != policy.NeedsPerson || !slices.Contains(codes(decision), policy.NotAllowed) || parsed.Names("acme/shop", facts.GitHubReleases) {
			t.Errorf("%s: reasons = %+v", name, decision.Reasons)
		}
	}
	if with := parse(t, toolPolicy); !with.Names("acme/shop", facts.GitHubReleases) || !with.Names("acme/shop", facts.GitHubActions) {
		t.Error("the datasources of the rules are read wrongly")
	}
	onlyTools := parse(t, "version: 1\nupdate_bot: {id: 1, login: bot}\nrules: [{name: a, datasources: [github-releases], packages: ['**'], paths: ['**'], kinds: [patch], soak: 7d}]\n")
	if !onlyTools.Names("acme/shop", facts.GitHubReleases) || onlyTools.Names("acme/shop", facts.GitHubActions) {
		t.Error("a rule for tools names actions, or does not name tools")
	}
	action := goodAction()
	if decision := onlyTools.Evaluate(action, goodVerdict(), now); decision.Outcome != policy.NeedsPerson || !slices.Contains(codes(decision), policy.NotAllowed) {
		t.Errorf("an action is approved by a rule for tools: %+v", decision.Reasons)
	}
}
