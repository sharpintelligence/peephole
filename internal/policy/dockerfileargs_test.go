package policy_test

import (
	"errors"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/facts"
	"github.com/sharpintelligence/peephole/internal/pinfix"
	"github.com/sharpintelligence/peephole/internal/policy"
)

const (
	argumentEntry = "dockerfile_args:\n  - {arg: TOOL_VERSION, repository: acme/tool}\n"
	argumentSaid  = "acme/tool 1.2.4, which is the argument TOOL_VERSION of web/Dockerfile"
	toolDocker    = "web/Dockerfile"
)

func goodArgument() facts.Snapshot {
	snapshot := goodTool()
	snapshot.Title, snapshot.Files, snapshot.WorkflowFiles = "Update acme/tool to v1.2.4", []string{toolDocker}, nil
	update := &snapshot.Updates[0]
	update.OldVersion, update.NewVersion, update.Files, update.Uses = "1.2.3", "1.2.4", snapshot.Files, nil
	update.Tool = &facts.ToolInput{Argument: "TOOL_VERSION", ReleaseTag: facts.DefaultToolTag}
	update.LockedArtifacts = []facts.LockedArtifact{{File: toolDocker, Line: 9, URL: "https://github.com/acme/tool/releases/download/v1.2.4/tool", Checksum: "sha256:aa"}}
	update.Release.Lock = facts.ContentMatches
	scanned(&snapshot)
	return snapshot
}

// alsoIn adds the places of a tool that a workflow passes to an action, and of
// a tool of mise.toml, to one that is an argument.
func alsoIn(snapshot facts.Snapshot, workflow, mise bool) facts.Snapshot {
	update := &snapshot.Updates[0]
	if mise {
		files := []string{"mise.toml", "mise.lock"}
		snapshot.PackageFiles = files
		update.Files = slices.Concat(update.Files, files)
		update.Tool.Manager, update.Tool.Name = facts.Mise, "quill"
		update.LockedArtifacts = append(update.LockedArtifacts, facts.LockedArtifact{Platform: "linux-x64", Checksum: "sha256:aa"})
	}
	if workflow {
		snapshot.WorkflowFiles = []string{workflowFile}
		update.Files = append([]string{workflowFile}, update.Files...)
		update.Tool.Action, update.Tool.Input = "acme/setup-tool", "tool-version"
		update.Uses = []facts.ActionUse{{Path: workflowFile, Line: 12}}
	}
	snapshot.Files = update.Files
	return snapshot
}

func rulesFor(paths string) string {
	return strings.Replace(toolPolicy, `packages: ["acme/*"]
    paths: [".github/workflows/*"]`, `packages: ["acme/*"]
    paths: [`+paths+`]`, 1) + argumentEntry
}

func TestExactReasonsForArgumentsOfDockerfiles(t *testing.T) {
	t.Parallel()

	const (
		all        = `".github/workflows/*", "**/Dockerfile", "**/mise.toml", "**/mise.lock"`
		noPlace    = ": there is no input of an action, entry of a lock file or argument of a Dockerfile that names the version"
		noAnswer   = ": there is no comparison of the locked addresses and checksums with the files of the release"
		differs    = "the checksum for line 9 of web/Dockerfile is not the one that GitHub states for the file"
		everywhere = "acme/tool 1.2.4, which is quill in mise.toml and is the argument TOOL_VERSION of web/Dockerfile and is passed to acme/setup-tool as tool-version"
		withInput  = argumentSaid + " and is passed to acme/setup-tool as tool-version"
		withMise   = "acme/tool 1.2.4, which is quill in mise.toml and is the argument TOOL_VERSION of web/Dockerfile"
		missing    = "evidence-missing (hold): "
		mismatch   = "content-mismatch (needs-person): "
	)
	onlyLines := func(s *facts.Snapshot) {
		s.Updates[0].LockedArtifacts = slices.DeleteFunc(s.Updates[0].LockedArtifacts, func(artifact facts.LockedArtifact) bool { return artifact.Platform != "" })
	}
	onlyPlatforms := func(s *facts.Snapshot) {
		s.Updates[0].LockedArtifacts = slices.DeleteFunc(s.Updates[0].LockedArtifacts, func(artifact facts.LockedArtifact) bool { return artifact.File != "" })
	}
	unlike := func(s *facts.Snapshot) {
		s.Updates[0].Release.Lock, s.Updates[0].Release.LockProblem = facts.ContentDiffers, differs
	}
	for name, test := range map[string]struct {
		paths          string
		workflow, mise bool
		change         func(*facts.Snapshot)
		want           []string
	}{
		"nothing wrong":                 {paths: `"**/Dockerfile"`},
		"a workflow as well":            {paths: all, workflow: true},
		"mise.toml as well":             {paths: all, mise: true},
		"both as well":                  {paths: all, workflow: true, mise: true},
		"no download is known":          {paths: all, change: func(s *facts.Snapshot) { s.Updates[0].LockedArtifacts = nil }, want: []string{missing + "acme/tool 1.2.4, which is the argument TOOL_VERSION of a Dockerfile" + noPlace}},
		"nobody compared the checksums": {paths: all, change: func(s *facts.Snapshot) { s.Updates[0].Release.Lock = "" }, want: []string{missing + argumentSaid + noAnswer}},
		"another checksum":              {paths: all, change: unlike, want: []string{mismatch + argumentSaid + ": web/Dockerfile names an address or a checksum that the release does not have: " + differs}},
		"another checksum on another host": {paths: all, change: func(s *facts.Snapshot) {
			s.Updates[0].LockedArtifacts[0].URL = "https://get.example.org/tool-1.2.4"
			s.Updates[0].Release.Lock, s.Updates[0].Release.LockProblem = facts.ContentDiffers, "line 9 of web/Dockerfile: no checksum file"
		}, want: []string{mismatch + argumentSaid + ": web/Dockerfile names an address or a checksum that was not confirmed: line 9 of web/Dockerfile: no checksum file"}},
		"nobody compared, with a workflow": {paths: all, workflow: true, change: func(s *facts.Snapshot) { s.Updates[0].Release.Lock = "" }, want: []string{missing + withInput + noAnswer}},
		"no line of the workflow":          {paths: all, workflow: true, change: func(s *facts.Snapshot) { s.Updates[0].Uses = nil }, want: []string{missing + withInput + noPlace}},
		"only the lock file, with mise":    {paths: all, mise: true, change: onlyPlatforms, want: []string{missing + "acme/tool 1.2.4, which is quill in mise.toml and is the argument TOOL_VERSION of a Dockerfile" + noPlace}},
		"only the Dockerfile, with mise":   {paths: all, mise: true, change: onlyLines, want: []string{missing + withMise + noPlace}},
		"another checksum, everywhere":     {paths: all, workflow: true, mise: true, change: unlike, want: []string{mismatch + everywhere + ": web/Dockerfile or mise.lock names an address or a checksum that the release does not have: " + differs}},
		"no rule for the Dockerfile": {paths: `".github/workflows/*", "**/mise.toml", "**/mise.lock"`, mise: true, want: []string{
			"not-allowed (needs-person): no rule allows " + withMise + " in web/Dockerfile, mise.toml, mise.lock",
		}},
		"no rule for the workflow": {paths: `"**/Dockerfile"`, workflow: true, want: []string{
			"not-allowed (needs-person): no rule allows " + withInput + " in .github/workflows/ci.yml, web/Dockerfile",
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			snapshot := alsoIn(goodArgument(), test.workflow, test.mise)
			if test.change != nil {
				test.change(&snapshot)
			}
			verdict := goodVerdict()
			verdict.Subject = snapshot.Subject
			if got := reasonsOf(parse(t, rulesFor(test.paths)).Evaluate(snapshot, verdict, now)); !slices.Equal(got, test.want) {
				t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(test.want, "\n"))
			}
		})
	}
}

// TestABuildThatDoesNotKnowArgumentsHolds takes away the one field that such a
// build does not read. It finds no place that names the version.
func TestABuildThatDoesNotKnowArgumentsHolds(t *testing.T) {
	t.Parallel()

	snapshot := goodArgument()
	snapshot.Updates[0].Tool.Argument = ""
	decision := parse(t, rulesFor(`"**/Dockerfile"`)).Evaluate(snapshot, goodVerdict(), now)
	if decision.CodeOutcome != policy.Hold || !slices.Equal(codes(decision), []policy.Code{policy.EvidenceMissing}) {
		t.Errorf("reasons = %+v", decision.Reasons)
	}
}

func TestArgumentsOfDockerfilesAreValidated(t *testing.T) {
	t.Parallel()

	const (
		others = "tool_inputs: [{action: acme/setup-tool, input: tool-version, repository: acme/tool}]\nmise_tools: [{tool: quill, repository: acme/tool}]\n"
		name   = "must be the name of one ARG as the Dockerfile has it"
	)
	for title, test := range map[string]struct{ text, want string }{
		"two arguments":                  {`dockerfile_args: [{arg: TOOL_VERSION, repository: acme/tool}, {arg: _n2, repository: acme/needle, release_tag: "needle/{version}"}]`, ""},
		"one repository in three lists":  {others + `dockerfile_args: [{arg: TOOL_VERSION, repository: Acme/Tool, release_tag: "v{version}"}]`, ""},
		"two arguments of one tool":      {"dockerfile_args: [{arg: A, repository: acme/tool}, {arg: B, repository: acme/tool}]", ""},
		"no name":                        {"dockerfile_args: [{repository: acme/tool}]", name},
		"a value behind the name":        {`dockerfile_args: [{arg: "TOOL=1.2.3", repository: acme/tool}]`, name},
		"a reference":                    {`dockerfile_args: [{arg: "${TOOL}", repository: acme/tool}]`, name},
		"a pattern":                      {`dockerfile_args: [{arg: "*_VERSION", repository: acme/tool}]`, name},
		"a digit in front":               {`dockerfile_args: [{arg: "1TOOL", repository: acme/tool}]`, name},
		"a very long name":               {"dockerfile_args: [{arg: " + strings.Repeat("A", 65) + ", repository: acme/tool}]", name},
		"twice":                          {"dockerfile_args: [{arg: TOOL, repository: acme/tool}, {arg: TOOL, repository: acme/other}]", "dockerfile_args: TOOL is listed twice"},
		"no repository":                  {"dockerfile_args: [{arg: TOOL}]", `dockerfile_args of TOOL: repository "" is not owner/name`},
		"a tag without the version":      {"dockerfile_args: [{arg: TOOL, repository: acme/tool, release_tag: latest}]", "dockerfile_args of TOOL: release_tag needs {version} once"},
		"another tag than the others":    {others + `dockerfile_args: [{arg: TOOL, repository: acme/tool, release_tag: "{version}"}]`, "dockerfile_args: acme/tool has two different release_tag"},
		"other packages than the others": {others + "dockerfile_args: [{arg: TOOL, repository: acme/tool, advisory_packages: [{ecosystem: go, name: x}]}]", "dockerfile_args: acme/tool has two different advisory_packages"},
		"a host":                         {`dockerfile_args: [{arg: TOOL, repository: acme/tool, hosts: [get.example.org, dl.example.org]}, {arg: B, repository: Acme/Tool, hosts: [get.example.org]}]`, ""},
		"a host twice":                   {"dockerfile_args: [{arg: TOOL, repository: acme/tool, hosts: [get.example.org, get.example.org]}]", "dockerfile_args of TOOL: hosts lists get.example.org twice"},
		"a host of two projects":         {"dockerfile_args: [{arg: A, repository: acme/tool, hosts: [get.example.org]}, {arg: B, repository: acme/other, hosts: [get.example.org]}]", "the host get.example.org is listed for acme/tool and for acme/other"},
		"github.com as a host":           {"dockerfile_args: [{arg: TOOL, repository: acme/tool, hosts: [github.com]}]", `"github.com" of hosts must be a host name in lowercase`},
		"a pattern as a host":            {`dockerfile_args: [{arg: TOOL, repository: acme/tool, hosts: ["*.example.org"]}]`, `"*.example.org" of hosts must be`},
		"an unknown field":               {"dockerfile_args: [{arg: TOOL, repository: acme/tool, file: Dockerfile}]", "file"},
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

func TestArgumentsOfDockerfilesAsTheyAreCompared(t *testing.T) {
	t.Parallel()

	parsed := parse(t, policyText+argumentEntry)
	if got, want := parsed.ArgumentsOfDockerfiles(), []policy.DockerfileArg{{Arg: "TOOL_VERSION", Repository: "acme/tool", ReleaseTag: "v{version}"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("arguments = %+v", got)
	}
	if source, known := parsed.ToolSource("Acme/Tool"); !known || source != (policy.ReleaseSource{Image: "acme/tool", Repository: "acme/tool", ReleaseTag: "v{version}"}) {
		t.Errorf("source = %+v, %t", source, known)
	}
}

// TestSourcesDigestFollowsTheArgumentsOfDockerfiles uses digests of policies
// from before the list existed.
func TestSourcesDigestFollowsTheArgumentsOfDockerfiles(t *testing.T) {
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
		sourcesText + "dockerfile_args: []\n":          "sha256:ebbe9b5e08ff62e8fde1b3f544287eb04200b9756b16ca0c4ee4f957beb408ad",
		sourcesText + inputs + "dockerfile_args: []\n": "sha256:911e4910f19c3a387e77de1e6edfa86d2e31181dd727b361cfa0935aec7efb37",
		sourcesText + argumentEntry:                    "sha256:897352456dfd1b6cb384b4fa413a180c588d5cd445a35ba08067b541792d4c23",
	} {
		if got := digest(text); got != want {
			t.Errorf("the digest of a policy without arguments or without hosts is %s, want %s", got, want)
		}
	}
	seen := map[string]string{}
	for name, text := range map[string]string{
		"no list":            sourcesText,
		"only a mise tool":   sourcesText + miseEntry,
		"only an argument":   sourcesText + argumentEntry,
		"both":               sourcesText + miseEntry + argumentEntry,
		"a host":             sourcesText + argumentWithHosts("get.example.org"),
		"another host":       sourcesText + argumentWithHosts("dl.example.org"),
		"another name":       sourcesText + strings.Replace(argumentEntry, "TOOL_VERSION", "TOOL", 1),
		"another repository": sourcesText + strings.Replace(argumentEntry, "acme/tool", "acme/other", 1),
	} {
		found := digest(text)
		if other, taken := seen[found]; taken {
			t.Errorf("%s has the digest of %s", name, other)
		}
		seen[found] = name
	}
	if digest(sourcesText+argumentWithHosts("a.example.org, b.example.org")) != digest(sourcesText+argumentWithHosts("b.example.org, a.example.org")) {
		t.Error("the order of the hosts changes the digest")
	}
}

func argumentWithHosts(hosts string) string {
	return strings.Replace(argumentEntry, "acme/tool}", "acme/tool, hosts: ["+hosts+"]}", 1)
}

// TestHostsAreNamedAsInTheConfiguration keeps the rule for a host in the policy
// the same as the one for fixes.hosts, which has to list each as well.
func TestHostsAreNamedAsInTheConfiguration(t *testing.T) {
	t.Parallel()

	for _, host := range []string{
		"get.helm.sh", "a-b.example.org", "x.xn--p1ai", "github.com", "raw.github.com", "GET.helm.sh", "get.helm.sh:443", "get.helm.sh.", "localhost", "192.0.2.1", "example.0x7f", "-a.example.org", "a..org", "a_b.org", "me@a.org", "a.org/x", "https://a.org",
	} {
		_, err := policy.Parse([]byte(policyText + argumentWithHosts(strconv.Quote(host))))
		if valid := err == nil; valid != pinfix.ValidHost(host) {
			t.Errorf("%s: %v", host, err)
		}
	}
}
